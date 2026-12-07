//! HTTP API for Relay.

pub mod accounts;
pub mod admin;
pub mod auth;
pub mod error;
pub mod health;
pub mod state;
pub mod transactions;

use std::time::Duration;

use axum::{
    Router,
    routing::{get, post},
};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

pub use state::AppState;

/// Max request body. Envelopes are far smaller; this bounds abuse.
const MAX_BODY: usize = 512 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health))
        .route("/v1/transactions", post(transactions::submit))
        .route("/v1/transactions/{id}", get(transactions::get))
        .route("/v1/accounts", post(accounts::prepare))
        .route("/v1/accounts/{id}", get(accounts::get))
        .route("/v1/accounts/{id}/submit", post(accounts::submit))
        .route("/admin/v1/tenants", post(admin::create_tenant))
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
