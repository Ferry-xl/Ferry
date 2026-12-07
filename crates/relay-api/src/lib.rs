//! HTTP API for Relay.

pub mod accounts;
pub mod admin;
pub mod auth;
pub mod error;
pub mod health;
pub mod policy;
pub mod state;
pub mod transactions;
pub mod usage;
pub mod webhooks;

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
        .route(
            "/v1/transactions",
            post(transactions::submit).get(transactions::list),
        )
        .route("/v1/transactions/{id}", get(transactions::get))
        .route("/v1/accounts", post(accounts::prepare))
        .route("/v1/accounts/{id}", get(accounts::get))
        .route("/v1/accounts/{id}/submit", post(accounts::submit))
        .route("/v1/usage", get(usage::usage))
        .route(
            "/v1/webhook",
            get(webhooks::get)
                .put(webhooks::put)
                .delete(webhooks::delete),
        )
        .route("/v1/webhook/test", post(webhooks::test))
        .route("/v1/webhook/deliveries", get(webhooks::deliveries))
        .route(
            "/admin/v1/tenants",
            post(admin::create_tenant).get(admin::list_tenants),
        )
        .route(
            "/admin/v1/tenants/{id}",
            get(admin::get_tenant).patch(admin::patch_tenant),
        )
        .route(
            "/admin/v1/tenants/{id}/keys",
            get(admin::list_keys).post(admin::create_key),
        )
        .route(
            "/admin/v1/tenants/{id}/keys/{key_id}",
            axum::routing::delete(admin::revoke_key),
        )
        .route("/admin/v1/transactions", get(admin::list_transactions))
        .route("/admin/v1/channels", get(admin::list_channels))
        .route(
            "/admin/v1/tenants/{id}/policy",
            get(admin::get_policy).patch(admin::patch_policy),
        )
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
