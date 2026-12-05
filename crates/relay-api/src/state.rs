//! Shared application state.

use std::sync::Arc;

use relay_db::PgPool;
use relay_worker::relayer::Relayer;
use secrecy::SecretString;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub relayer: Relayer,
    pub admin_token: Arc<SecretString>,
    /// Hard cap on outer fee, in stroops.
    pub max_fee: i64,
}

impl AppState {
    pub fn sponsor_address(&self) -> String {
        self.relayer.sponsor.address()
    }
}
