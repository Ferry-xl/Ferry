//! Process configuration, read from environment variables.

use std::{collections::HashSet, net::SocketAddr, time::Duration};

use anyhow::{Context, Result};
use relay_core::validate::ValidationConfig;
use relay_stellar::network::Network;

/// Upper bound on channel accounts; each locks one account reserve (1 XLM at
/// the current base reserve) on the sponsor.
pub const MAX_CHANNELS: u32 = 1_000;

#[derive(Debug, Clone)]
pub struct Settings {
    pub database_url: String,
    pub horizon_url: String,
    pub rpc_url: String,
    pub network: Network,
    pub bind: SocketAddr,
    /// Name of the secret holding the sponsor seed.
    pub sponsor_secret_name: String,
    /// Name of the secret holding the admin bearer token.
    pub admin_token_name: String,
    /// Name of the secret webhook signing secrets are derived from. Webhooks
    /// are disabled when it is not set.
    pub webhook_key_name: String,
    /// Allow http and private-network webhook URLs (local development only).
    pub webhook_allow_insecure: bool,
    /// Inclusion fee per operation, in stroops.
    pub inclusion_fee: i64,
    /// Cap on the inclusion part of any fee bump, in stroops.
    pub max_fee: i64,
    /// Cap on the Soroban resource fee of any inner transaction, in stroops.
    pub max_resource_fee: i64,
    pub max_time_window_secs: u64,
    /// Number of channel accounts; 0 disables account creation.
    pub channel_count: u32,
    /// How long a prepared account creation stays valid for the user to sign.
    pub account_ttl_secs: u64,
    /// Alert when the sponsor's balance above its reserves drops below this.
    pub low_balance_stroops: i64,
    pub poll_interval: Duration,
    pub balance_check_interval: Duration,
    /// Shutdown waits at most this long for in-flight work.
    pub shutdown_grace: Duration,
}

impl Settings {
    pub fn from_env() -> Result<Self> {
        let s = Self {
            database_url: req("DATABASE_URL")?,
            horizon_url: req("RELAY_HORIZON_URL")?,
            rpc_url: req("RELAY_RPC_URL")?,
            network: Network::new(req("RELAY_NETWORK_PASSPHRASE")?),
            bind: opt("RELAY_BIND", SocketAddr::from(([127, 0, 0, 1], 8080)))?,
            sponsor_secret_name: opt(
                "RELAY_SPONSOR_SECRET_NAME",
                "RELAY_SPONSOR_SECRET".to_owned(),
            )?,
            admin_token_name: opt("RELAY_ADMIN_TOKEN_NAME", "RELAY_ADMIN_TOKEN".to_owned())?,
            webhook_key_name: opt("RELAY_WEBHOOK_KEY_NAME", "RELAY_WEBHOOK_KEY".to_owned())?,
            webhook_allow_insecure: opt("RELAY_WEBHOOK_ALLOW_INSECURE", false)?,
            inclusion_fee: opt("RELAY_INCLUSION_FEE", 100)?,
            max_fee: opt("RELAY_MAX_FEE", 1_000_000)?,
            max_resource_fee: opt("RELAY_MAX_RESOURCE_FEE", 50_000_000)?,
            max_time_window_secs: opt("RELAY_MAX_TIME_WINDOW_SECS", 300)?,
            channel_count: opt("RELAY_CHANNEL_COUNT", 4)?,
            account_ttl_secs: opt("RELAY_ACCOUNT_TTL_SECS", 120)?,
            low_balance_stroops: opt("RELAY_LOW_BALANCE_STROOPS", 1_000 * 10_000_000)?,
            poll_interval: Duration::from_millis(opt("RELAY_POLL_INTERVAL_MS", 1_000)?),
            balance_check_interval: Duration::from_secs(opt("RELAY_BALANCE_CHECK_SECS", 30)?),
            shutdown_grace: Duration::from_secs(opt("RELAY_SHUTDOWN_GRACE_SECS", 30)?),
        };
        anyhow::ensure!(
            s.channel_count <= MAX_CHANNELS,
            "RELAY_CHANNEL_COUNT must be at most {MAX_CHANNELS}"
        );
        anyhow::ensure!(
            s.account_ttl_secs > 0 && s.account_ttl_secs <= s.max_time_window_secs,
            "RELAY_ACCOUNT_TTL_SECS must be between 1 and RELAY_MAX_TIME_WINDOW_SECS"
        );
        anyhow::ensure!(
            u32::try_from(s.inclusion_fee).is_ok(),
            "RELAY_INCLUSION_FEE is out of range"
        );
        Ok(s)
    }

    pub fn fee_limits(&self) -> relay_core::feebump::FeeLimits {
        relay_core::feebump::FeeLimits {
            max_inclusion_fee: self.max_fee,
            max_resource_fee: self.max_resource_fee,
        }
    }

    pub fn validation(&self, forbidden: HashSet<[u8; 32]>) -> ValidationConfig {
        ValidationConfig {
            network: self.network.clone(),
            max_time_window_secs: self.max_time_window_secs,
            min_time_skew_secs: 5,
            forbidden_sources: forbidden,
        }
    }
}

fn req(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("{name} is not set"))
}

fn opt<T: std::str::FromStr>(name: &str, default: T) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    match std::env::var(name) {
        Ok(v) => v
            .parse()
            .map_err(|e| anyhow::anyhow!("{name} is invalid: {e}")),
        Err(_) => Ok(default),
    }
}

/// Loads the webhook signing key; `None` (webhooks disabled) when unset.
pub async fn webhook_signer(
    secrets: &impl relay_stellar::keys::SecretSource,
    name: &str,
) -> Result<Option<crate::webhooks::WebhookSigner>> {
    match secrets.secret(name).await {
        Ok(key) if !secrecy::ExposeSecret::expose_secret(&key).is_empty() => {
            Ok(Some(crate::webhooks::WebhookSigner::new(&key)?))
        }
        Ok(_) | Err(relay_stellar::keys::KeyError::Missing(_)) => {
            tracing::warn!("{name} is not set; webhooks are disabled");
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}
