//! Webhook signing, URL safety checks and delivery.
//!
//! Each webhook's signing secret is `HMAC(server key, label || webhook id)`,
//! so no secret is stored; replacing a webhook gives it a new ID and secret.
//! Requests carry `Relay-Signature: t=<unix>,v1=<hex HMAC(secret, "<t>.<body>")>`.
//!
//! Webhook URLs are chosen by tenants, so requests are guarded against SSRF:
//! https only, no IP literals or names resolving to non-public addresses
//! (checked at connect time by the DNS resolver, so rebinding cannot bypass
//! it), and no redirects. `allow_insecure` lifts this for local development.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hmac::{Hmac, KeyInit, Mac};
use relay_db::{
    PgPool, transactions as txs,
    webhooks::{self, DueDelivery, EVENT_TEST},
};
use reqwest::{
    Url,
    dns::{Addrs, Name, Resolve, Resolving},
};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sha2::Sha256;
use time::OffsetDateTime;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::views::TransactionView;

const SECRET_LABEL: &[u8] = b"relay/webhook/v1";
const BATCH: i64 = 32;
const LEASE_SECS: f64 = 60.0;
const TIMEOUT: Duration = Duration::from_secs(10);
/// Delay before each retry, in seconds; after the last, the delivery fails.
/// Covers about a day.
const RETRY_DELAYS: [f64; 10] = [
    10.0, 30.0, 60.0, 300.0, 900.0, 1800.0, 3600.0, 10800.0, 21600.0, 43200.0,
];

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    #[error("webhook signing key must be at least 32 bytes")]
    WeakKey,
    #[error("invalid webhook URL: {0}")]
    InvalidUrl(&'static str),
}

/// Derives webhook secrets and signs payloads.
pub struct WebhookSigner {
    key: Zeroizing<Vec<u8>>,
}

impl WebhookSigner {
    pub fn new(key: &SecretString) -> Result<Self, WebhookError> {
        let bytes = key.expose_secret().as_bytes();
        if bytes.len() < 32 {
            return Err(WebhookError::WeakKey);
        }
        Ok(Self {
            key: Zeroizing::new(bytes.to_vec()),
        })
    }

    /// The secret tenants use to verify deliveries to webhook `id`.
    pub fn secret_for(&self, id: Uuid) -> Zeroizing<String> {
        let mut mac = mac(&self.key);
        mac.update(SECRET_LABEL);
        mac.update(id.as_bytes());
        Zeroizing::new(format!(
            "whsec_{}",
            hex::encode(mac.finalize().into_bytes())
        ))
    }

    /// `Relay-Signature` header value for `body` sent at `timestamp`.
    pub fn signature(&self, id: Uuid, timestamp: i64, body: &[u8]) -> String {
        format!(
            "t={timestamp},v1={}",
            sign(&self.secret_for(id), timestamp, body)
        )
    }
}

fn mac(key: &[u8]) -> HmacSha256 {
    // HMAC accepts keys of any length.
    match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable_hmac(),
    }
}

#[allow(clippy::panic)]
fn unreachable_hmac() -> ! {
    panic!("HMAC rejected a key; HMAC takes keys of any length")
}

/// Hex `HMAC-SHA256(secret, "<timestamp>.<body>")`: what receivers recompute.
pub fn sign(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut m = mac(secret.as_bytes());
    m.update(timestamp.to_string().as_bytes());
    m.update(b".");
    m.update(body);
    hex::encode(m.finalize().into_bytes())
}

/// Checks a webhook URL before it is stored or called.
pub fn check_url(raw: &str, allow_insecure: bool) -> Result<Url, WebhookError> {
    if raw.len() > 2048 {
        return Err(WebhookError::InvalidUrl("too long"));
    }
    let url = Url::parse(raw).map_err(|_| WebhookError::InvalidUrl("not a URL"))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure => {}
        _ => return Err(WebhookError::InvalidUrl("must use https")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(WebhookError::InvalidUrl("must not contain credentials"));
    }
    let host = url
        .host_str()
        .ok_or(WebhookError::InvalidUrl("must have a host"))?;
    if !allow_insecure {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if bare.parse::<IpAddr>().is_ok() {
            return Err(WebhookError::InvalidUrl("must use a host name, not an IP"));
        }
        if bare.eq_ignore_ascii_case("localhost") || !bare.contains('.') {
            return Err(WebhookError::InvalidUrl("must be a public host name"));
        }
    }
    Ok(url)
}

/// True for addresses reachable on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64/10 shared
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18/15 benchmarking
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xff9b)) // NAT64 can reach private v4
        }
    }
}

/// Resolves names and keeps only public addresses.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_public(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            let it: Addrs = Box::new(addrs.into_iter());
            Ok(it)
        })
    }
}

/// HTTP client for webhook delivery.
pub fn http_client(allow_insecure: bool) -> reqwest::Result<reqwest::Client> {
    let b = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("relay-webhooks/", env!("CARGO_PKG_VERSION")));
    if allow_insecure {
        b.build()
    } else {
        b.dns_resolver(Arc::new(PublicResolver)).build()
    }
}

#[derive(Serialize)]
struct Event<'a, T: Serialize> {
    id: Uuid,
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    data: T,
}

#[derive(Serialize)]
struct TransactionData {
    #[serde(flatten)]
    transaction: TransactionView,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_request_id: Option<Uuid>,
}

#[derive(Serialize)]
struct TestData {
    tenant_id: Uuid,
}

#[derive(Clone)]
pub struct Dispatcher {
    pub pool: PgPool,
    pub client: reqwest::Client,
    pub signer: Arc<WebhookSigner>,
    pub allow_insecure: bool,
}

/// Result of one delivery attempt.
enum Attempt {
    Delivered(u16),
    Retry(Option<u16>, String),
    /// Will never succeed (bad URL, webhook removed, ...).
    Give(Option<u16>, String),
}

impl Dispatcher {
    pub async fn run(self, interval: Duration, shutdown: CancellationToken) {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        info!("webhook dispatcher started");
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = tick.tick() => {}
            }
            if let Err(e) = self.run_batch().await {
                error!(error = %e, "webhook batch failed");
            }
        }
        info!("webhook dispatcher stopped");
    }

    /// Delivers one batch of due events. Returns how many were attempted.
    pub async fn run_batch(&self) -> Result<usize, relay_db::Error> {
        let due = webhooks::claim_due(&self.pool, BATCH, LEASE_SECS).await?;
        let n = due.len();
        let mut set = JoinSet::new();
        for d in due {
            let me = self.clone();
            set.spawn(async move {
                if let Err(e) = me.deliver(&d).await {
                    error!(delivery_id = %d.id, error = %e, "webhook delivery bookkeeping failed");
                }
            });
        }
        while set.join_next().await.is_some() {}
        Ok(n)
    }

    async fn deliver(&self, d: &DueDelivery) -> Result<(), relay_db::Error> {
        let attempt = match (d.webhook_id, d.url.as_deref()) {
            (Some(webhook_id), Some(url)) => match self.body(d).await? {
                Some(body) => self.send(webhook_id, url, d, &body).await,
                None => Attempt::Give(None, "transaction not found".into()),
            },
            _ => Attempt::Give(None, "webhook removed".into()),
        };
        let (ok, status, err, next) = match attempt {
            Attempt::Delivered(s) => (true, Some(s), None, None),
            Attempt::Retry(s, e) => {
                let next = usize::try_from(d.attempts)
                    .ok()
                    .and_then(|i| RETRY_DELAYS.get(i))
                    .copied();
                (false, s, Some(e), next)
            }
            Attempt::Give(s, e) => (false, s, Some(e), None),
        };
        match (ok, next) {
            (true, _) => info!(delivery_id = %d.id, event = %d.event, "webhook delivered"),
            (false, Some(n)) => {
                warn!(delivery_id = %d.id, error = ?err, retry_in_secs = n, "webhook delivery failed, will retry");
            }
            (false, None) => {
                warn!(alert = "webhook_failed", delivery_id = %d.id, tenant_id = %d.tenant_id, error = ?err, "webhook delivery failed permanently");
            }
        }
        webhooks::record_attempt(
            &self.pool,
            d.id,
            ok,
            status.map(i32::from),
            err.as_deref(),
            next,
        )
        .await
    }

    async fn body(&self, d: &DueDelivery) -> Result<Option<Vec<u8>>, relay_db::Error> {
        let encoded = if d.event == EVENT_TEST {
            serde_json::to_vec(&Event {
                id: d.id,
                kind: &d.event,
                created_at: d.created_at,
                data: TestData {
                    tenant_id: d.tenant_id,
                },
            })
        } else {
            let Some(tx_id) = d.transaction_id else {
                return Ok(None);
            };
            let Some(row) = txs::get_any(&self.pool, tx_id).await? else {
                return Ok(None);
            };
            let account_request_id = webhooks::account_request_for(&self.pool, tx_id).await?;
            serde_json::to_vec(&Event {
                id: d.id,
                kind: &d.event,
                created_at: d.created_at,
                data: TransactionData {
                    transaction: row.into(),
                    account_request_id,
                },
            })
        };
        Ok(encoded.ok())
    }

    async fn send(&self, webhook_id: Uuid, url: &str, d: &DueDelivery, body: &[u8]) -> Attempt {
        let url = match check_url(url, self.allow_insecure) {
            Ok(u) => u,
            Err(e) => return Attempt::Give(None, e.to_string()),
        };
        let ts = OffsetDateTime::now_utc().unix_timestamp();
        let resp = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("Relay-Event-Id", d.id.to_string())
            .header("Relay-Event-Type", &d.event)
            .header(
                "Relay-Signature",
                self.signer.signature(webhook_id, ts, body),
            )
            .body(body.to_vec())
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => Attempt::Delivered(r.status().as_u16()),
            Ok(r) => {
                let s = r.status().as_u16();
                Attempt::Retry(Some(s), format!("endpoint returned {s}"))
            }
            Err(e) => Attempt::Retry(None, short(&e)),
        }
    }
}

/// Error text without the URL (it may carry tokens in its query).
fn short(e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connection failed"
    } else {
        "request failed"
    };
    let mut src = std::error::Error::source(e);
    let mut detail = String::new();
    while let Some(s) = src {
        detail = s.to_string();
        src = s.source();
    }
    let mut out = format!("{kind}: {detail}");
    out.truncate(300);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn signature_is_hmac_of_timestamp_and_body() {
        let s = WebhookSigner::new(&SecretString::from("k".repeat(32))).unwrap();
        let id = Uuid::from_u128(7);
        let secret = s.secret_for(id);
        assert!(secret.starts_with("whsec_"));
        assert_eq!(*secret, *s.secret_for(id), "deterministic");
        assert_ne!(*secret, *s.secret_for(Uuid::from_u128(8)), "per webhook");
        let header = s.signature(id, 1_700_000_000, b"{}");
        assert_eq!(
            header,
            format!("t=1700000000,v1={}", sign(&secret, 1_700_000_000, b"{}"))
        );
        assert!(WebhookSigner::new(&SecretString::from("short")).is_err());
    }

    #[test]
    fn urls_must_be_public_https() {
        assert!(check_url("https://hooks.example.com/relay?x=1", false).is_ok());
        for bad in [
            "http://hooks.example.com/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://intranet/",
            "https://user:pw@hooks.example.com/",
            "ftp://hooks.example.com/",
            "not a url",
        ] {
            assert!(check_url(bad, false).is_err(), "{bad}");
        }
        assert!(check_url("http://127.0.0.1:9000/", true).is_ok());
    }

    #[test]
    fn private_addresses_are_not_public() {
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
