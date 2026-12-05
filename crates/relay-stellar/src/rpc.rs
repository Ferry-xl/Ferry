//! Minimal Stellar RPC (JSON-RPC 2.0) client for Soroban submission.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("rpc request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("rpc returned HTTP {0}")]
    Status(u16),
    #[error("rpc error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("rpc response had neither result nor error")]
    Empty,
}

impl RpcError {
    /// Transport failures and server errors are safe to retry.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Http(e) => e.is_timeout() || e.is_connect() || e.is_request(),
            Self::Status(s) => *s >= 500 || *s == 429,
            // -32603 internal error, -32000..-32099 server errors.
            Self::Rpc { code, .. } => *code == -32603 || (-32099..=-32000).contains(code),
            Self::Empty => true,
        }
    }
}

#[derive(Debug)]
pub struct RpcClient {
    http: reqwest::Client,
    url: String,
    next_id: AtomicU64,
}

impl Clone for RpcClient {
    fn clone(&self) -> Self {
        Self {
            http: self.http.clone(),
            url: self.url.clone(),
            next_id: AtomicU64::new(1),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SendStatus {
    Pending,
    Duplicate,
    TryAgainLater,
    Error,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendResponse {
    pub status: SendStatus,
    pub hash: String,
    #[serde(default)]
    pub error_result_xdr: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TxStatus {
    Success,
    Failed,
    NotFound,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTransactionResponse {
    pub status: TxStatus,
    #[serde(default)]
    pub ledger: u32,
    #[serde(default)]
    pub result_xdr: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulateResult {
    #[serde(default)]
    pub auth: Vec<String>,
    #[serde(default)]
    pub xdr: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulateResponse {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub transaction_data: Option<String>,
    #[serde(default)]
    pub min_resource_fee: Option<String>,
    #[serde(default)]
    pub results: Vec<SimulateResult>,
    pub latest_ledger: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkResponse {
    pub passphrase: String,
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestLedger {
    pub sequence: u32,
    pub protocol_version: u32,
}

#[derive(Deserialize)]
struct Envelope<T> {
    result: Option<T>,
    error: Option<ErrorObj>,
}

#[derive(Deserialize)]
struct ErrorObj {
    code: i64,
    message: String,
}

#[derive(Serialize)]
struct Request<'a, P> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: P,
}

impl RpcClient {
    pub fn new(url: impl Into<String>, timeout: Duration) -> Result<Self, RpcError> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("relay/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            url: url.into(),
            next_id: AtomicU64::new(1),
        })
    }

    pub async fn send_transaction(&self, envelope_b64: &str) -> Result<SendResponse, RpcError> {
        self.call("sendTransaction", json!({ "transaction": envelope_b64 }))
            .await
    }

    pub async fn get_transaction(&self, hash: &str) -> Result<GetTransactionResponse, RpcError> {
        self.call("getTransaction", json!({ "hash": hash })).await
    }

    pub async fn simulate_transaction(
        &self,
        envelope_b64: &str,
    ) -> Result<SimulateResponse, RpcError> {
        self.call(
            "simulateTransaction",
            json!({ "transaction": envelope_b64 }),
        )
        .await
    }

    pub async fn network(&self) -> Result<NetworkResponse, RpcError> {
        self.call("getNetwork", json!({})).await
    }

    pub async fn latest_ledger(&self) -> Result<LatestLedger, RpcError> {
        self.call("getLatestLedger", json!({})).await
    }

    async fn call<P: Serialize, T: DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> Result<T, RpcError> {
        let req = Request {
            jsonrpc: "2.0",
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            method,
            params,
        };
        let resp = self.http.post(&self.url).json(&req).send().await?;
        if !resp.status().is_success() {
            return Err(RpcError::Status(resp.status().as_u16()));
        }
        let env: Envelope<T> = resp.json().await?;
        match (env.result, env.error) {
            (Some(r), _) => Ok(r),
            (None, Some(e)) => Err(RpcError::Rpc {
                code: e.code,
                message: e.message.chars().take(200).collect(),
            }),
            (None, None) => Err(RpcError::Empty),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_send_and_get() {
        let s: SendResponse = serde_json::from_str(
            r#"{"status":"ERROR","hash":"ab","errorResultXdr":"AAAA","latestLedger":5}"#,
        )
        .unwrap();
        assert_eq!(s.status, SendStatus::Error);
        assert_eq!(s.error_result_xdr.as_deref(), Some("AAAA"));
        let g: GetTransactionResponse = serde_json::from_str(
            r#"{"status":"NOT_FOUND","txHash":"ab","ledger":0,"latestLedger":9}"#,
        )
        .unwrap();
        assert_eq!(g.status, TxStatus::NotFound);
    }

    #[test]
    fn transient_classification() {
        assert!(RpcError::Status(503).is_transient());
        assert!(!RpcError::Status(400).is_transient());
        assert!(
            !RpcError::Rpc {
                code: -32602,
                message: String::new()
            }
            .is_transient()
        );
    }
}
