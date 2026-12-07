//! Shared application state.

use std::sync::Arc;

use relay_core::{accounts::Channels, feebump::FeeLimits};
use relay_db::PgPool;
use relay_worker::{relayer::Relayer, webhooks::WebhookSigner};
use secrecy::SecretString;

use crate::policy::RateLimits;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub relayer: Relayer,
    pub admin_token: Arc<SecretString>,
    pub fee_limits: FeeLimits,
    /// Channel accounts for account creation; empty disables it.
    pub channels: Arc<Channels>,
    /// Validity of a prepared account creation, in seconds.
    pub account_ttl_secs: u64,
    pub rate_limits: Arc<RateLimits>,
    /// `None` when no webhook signing key is configured.
    pub webhooks: Option<Arc<WebhookSigner>>,
    pub webhook_allow_insecure: bool,
}

impl AppState {
    pub fn sponsor_address(&self) -> String {
        self.relayer.sponsor.address()
    }
}
