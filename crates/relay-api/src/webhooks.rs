//! Tenant webhook management: `/v1/webhook`.

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
};
use relay_db::webhooks::{self as db, DeliveryRow, WebhookRow};
use relay_worker::webhooks::check_url;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{auth::TenantAuth, error::ApiError, policy::Policed, state::AppState};

#[derive(Deserialize)]
pub struct PutWebhook {
    pub url: String,
}

#[derive(Serialize)]
pub struct WebhookView {
    pub id: Uuid,
    pub url: String,
    /// Shown only when the webhook is set; setting it again rotates it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl WebhookView {
    fn new(w: WebhookRow, secret: Option<String>) -> Self {
        Self {
            id: w.id,
            url: w.url,
            secret,
            created_at: w.created_at,
        }
    }
}

fn disabled() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "webhooks_disabled",
        "webhooks are not enabled on this server",
    )
}

/// `PUT /v1/webhook`: sets the endpoint and returns a new signing secret.
pub async fn put(
    Policed { tenant, .. }: Policed,
    State(st): State<AppState>,
    Json(req): Json<PutWebhook>,
) -> Result<Json<WebhookView>, ApiError> {
    let signer = st.webhooks.as_ref().ok_or_else(disabled)?;
    let url = check_url(req.url.trim(), st.webhook_allow_insecure)
        .map_err(|e| ApiError::unprocessable("invalid_webhook_url", e.to_string()))?;
    let row = db::put(&st.pool, tenant, url.as_str()).await?;
    tracing::info!(%tenant, webhook_id = %row.id, "webhook set");
    let secret = signer.secret_for(row.id).to_string();
    Ok(Json(WebhookView::new(row, Some(secret))))
}

pub async fn get(
    TenantAuth(tenant): TenantAuth,
    State(st): State<AppState>,
) -> Result<Json<WebhookView>, ApiError> {
    let row = db::get(&st.pool, tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(WebhookView::new(row, None)))
}

pub async fn delete(
    Policed { tenant, .. }: Policed,
    State(st): State<AppState>,
) -> Result<StatusCode, ApiError> {
    if db::delete(&st.pool, tenant).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

#[derive(Serialize)]
pub struct TestQueued {
    pub delivery_id: Uuid,
}

/// `POST /v1/webhook/test`: queues a `webhook.test` event.
pub async fn test(
    Policed { tenant, .. }: Policed,
    State(st): State<AppState>,
) -> Result<(StatusCode, Json<TestQueued>), ApiError> {
    st.webhooks.as_ref().ok_or_else(disabled)?;
    let id = db::enqueue_test(&st.pool, tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::ACCEPTED, Json(TestQueued { delivery_id: id })))
}

#[derive(Deserialize)]
pub struct Limit {
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct DeliveryView {
    pub id: Uuid,
    pub event: String,
    pub transaction_id: Option<Uuid>,
    pub status: String,
    pub attempts: i32,
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub next_attempt_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub delivered_at: Option<OffsetDateTime>,
}

impl From<DeliveryRow> for DeliveryView {
    fn from(d: DeliveryRow) -> Self {
        Self {
            id: d.id,
            event: d.event,
            transaction_id: d.transaction_id,
            status: d.status,
            attempts: d.attempts,
            last_status: d.last_status,
            last_error: d.last_error,
            next_attempt_at: d.next_attempt_at,
            created_at: d.created_at,
            delivered_at: d.delivered_at,
        }
    }
}

/// `GET /v1/webhook/deliveries`: most recent first.
pub async fn deliveries(
    TenantAuth(tenant): TenantAuth,
    State(st): State<AppState>,
    Query(q): Query<Limit>,
) -> Result<Json<Vec<DeliveryView>>, ApiError> {
    let rows = db::list(&st.pool, tenant, page_limit(q.limit)?).await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// Page size: default 50, 1 to 100.
pub fn page_limit(limit: Option<i64>) -> Result<i64, ApiError> {
    match limit {
        None => Ok(50),
        Some(n @ 1..=100) => Ok(n),
        Some(_) => Err(ApiError::unprocessable(
            "invalid_limit",
            "limit must be between 1 and 100",
        )),
    }
}
