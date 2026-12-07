//! Minimal Horizon client: async submission, transaction lookup, accounts.

use std::time::Duration;

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum HorizonError {
    #[error("horizon request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("horizon returned {status}: {detail}")]
    Status { status: u16, detail: String },
}

impl HorizonError {
    /// Network errors, timeouts and 5xx are safe to retry for reads and for
    /// resubmitting an identical signed envelope.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Http(e) => e.is_timeout() || e.is_connect() || e.is_request(),
            Self::Status { status, .. } => *status >= 500 || *status == 429,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HorizonClient {
    http: reqwest::Client,
    base: String,
}

/// `tx_status` from `POST /transactions_async`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AsyncStatus {
    Pending,
    Duplicate,
    TryAgainLater,
    Error,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AsyncSubmitResponse {
    pub tx_status: AsyncStatus,
    pub hash: String,
    #[serde(alias = "errorResultXdr", default)]
    pub error_result_xdr: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TransactionRecord {
    pub hash: String,
    pub successful: bool,
    pub ledger: u32,
    pub result_xdr: String,
    #[serde(deserialize_with = "de_i64_string")]
    pub fee_charged: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Balance {
    pub asset_type: String,
    pub balance: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Signer {
    pub key: String,
    pub weight: u32,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccountRecord {
    pub account_id: String,
    #[serde(deserialize_with = "de_i64_string")]
    pub sequence: i64,
    pub balances: Vec<Balance>,
    pub signers: Vec<Signer>,
    #[serde(default)]
    pub subentry_count: u32,
    #[serde(default)]
    pub num_sponsoring: u32,
    #[serde(default)]
    pub num_sponsored: u32,
    /// Account that sponsors this account's base reserve, if any.
    #[serde(default)]
    pub sponsor: Option<String>,
}

impl AccountRecord {
    /// Native balance in stroops.
    pub fn native_stroops(&self) -> Option<i64> {
        self.balances
            .iter()
            .find(|b| b.asset_type == "native")
            .and_then(|b| parse_amount(&b.balance))
    }

    /// Minimum native balance: `(2 + subentries + sponsoring - sponsored) * base_reserve`.
    pub fn min_balance_stroops(&self, base_reserve: i64) -> i64 {
        let units = 2 + i64::from(self.subentry_count) + i64::from(self.num_sponsoring)
            - i64::from(self.num_sponsored);
        units.max(0).saturating_mul(base_reserve)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Root {
    pub network_passphrase: String,
    pub core_latest_ledger: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FeeStats {
    #[serde(deserialize_with = "de_i64_string")]
    pub last_ledger_base_fee: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct LedgerPage {
    #[serde(rename = "_embedded")]
    embedded: LedgerRecords,
}

#[derive(Debug, Clone, Deserialize)]
struct LedgerRecords {
    records: Vec<LedgerRecord>,
}

#[derive(Debug, Clone, Deserialize)]
struct LedgerRecord {
    base_reserve_in_stroops: i64,
}

impl HorizonClient {
    pub fn new(base: impl Into<String>, timeout: Duration) -> Result<Self, HorizonError> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("relay/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            base: base.into().trim_end_matches('/').to_owned(),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    pub async fn root(&self) -> Result<Root, HorizonError> {
        self.get_json(&format!("{}/", self.base)).await
    }

    pub async fn fee_stats(&self) -> Result<FeeStats, HorizonError> {
        self.get_json(&format!("{}/fee_stats", self.base)).await
    }

    /// Base reserve of the latest ledger, in stroops.
    pub async fn base_reserve(&self) -> Result<i64, HorizonError> {
        let page: LedgerPage = self
            .get_json(&format!("{}/ledgers?order=desc&limit=1", self.base))
            .await?;
        page.embedded
            .records
            .first()
            .map(|r| r.base_reserve_in_stroops)
            .ok_or(HorizonError::Status {
                status: 404,
                detail: "no ledgers".into(),
            })
    }

    /// Submits without waiting for ledger close.
    pub async fn submit_async(
        &self,
        envelope_b64: &str,
    ) -> Result<AsyncSubmitResponse, HorizonError> {
        let resp = self
            .http
            .post(format!("{}/transactions_async", self.base))
            .form(&[("tx", envelope_b64)])
            .send()
            .await?;
        let status = resp.status().as_u16();
        let body = resp.bytes().await?;
        // 201/409/503/400 all carry the async body; anything else is a problem document.
        match serde_json::from_slice::<AsyncSubmitResponse>(&body) {
            Ok(r) => Ok(r),
            Err(_) => Err(HorizonError::Status {
                status,
                detail: problem_detail(&body),
            }),
        }
    }

    /// Returns `None` until the transaction is in a closed ledger.
    pub async fn transaction(&self, hash: &str) -> Result<Option<TransactionRecord>, HorizonError> {
        self.get_optional(&format!("{}/transactions/{hash}", self.base))
            .await
    }

    pub async fn account(&self, id: &str) -> Result<Option<AccountRecord>, HorizonError> {
        self.get_optional(&format!("{}/accounts/{id}", self.base))
            .await
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, HorizonError> {
        self.get_optional(url).await?.ok_or(HorizonError::Status {
            status: 404,
            detail: "not found".into(),
        })
    }

    async fn get_optional<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<Option<T>, HorizonError> {
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let body = resp.bytes().await?;
            return Err(HorizonError::Status {
                status: status.as_u16(),
                detail: problem_detail(&body),
            });
        }
        Ok(Some(resp.json().await?))
    }
}

/// Short description from a Horizon problem document; never echoes request bodies.
fn problem_detail(body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Problem {
        title: Option<String>,
        detail: Option<String>,
    }
    match serde_json::from_slice::<Problem>(body) {
        Ok(p) => p
            .detail
            .or(p.title)
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect(),
        Err(_) => String::from("unparseable response"),
    }
}

/// Parses a 7-decimal XLM amount ("12.3456789") into stroops.
pub fn parse_amount(s: &str) -> Option<i64> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 7 {
        return None;
    }
    let whole: i64 = whole.parse().ok()?;
    let frac_padded = format!("{frac:0<7}");
    let frac: i64 = frac_padded.parse().ok()?;
    whole.checked_mul(10_000_000)?.checked_add(frac)
}

fn de_i64_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum S {
        Str(String),
        Num(i64),
    }
    match S::deserialize(d)? {
        S::Str(s) => s.parse().map_err(serde::de::Error::custom),
        S::Num(n) => Ok(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_amounts() {
        assert_eq!(parse_amount("1.0000000"), Some(10_000_000));
        assert_eq!(parse_amount("0.0000100"), Some(100));
        assert_eq!(parse_amount("10000"), Some(100_000_000_000));
        assert_eq!(parse_amount("1.00000001"), None);
    }

    #[test]
    fn decodes_async_response() {
        let r: AsyncSubmitResponse =
            serde_json::from_str(r#"{"tx_status":"ERROR","hash":"ab","error_result_xdr":"AAAA"}"#)
                .unwrap();
        assert_eq!(r.tx_status, AsyncStatus::Error);
        assert_eq!(r.error_result_xdr.as_deref(), Some("AAAA"));
    }
}
