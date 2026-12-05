//! Shared application state.

use std::sync::Arc;

use relay_core::feebump::FeeLimits;
use relay_db::PgPool;
use relay_worker::relayer::Relayer;
use secrecy::SecretString;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub relayer: Relayer,
    pub admin_token: Arc<SecretString>,
    pub fee_limits: FeeLimits,
}

impl AppState {
    pub fn sponsor_address(&self) -> String {
        self.relayer.sponsor.address()
    }
}
