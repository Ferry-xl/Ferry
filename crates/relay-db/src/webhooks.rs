//! Tenant webhooks and the delivery outbox.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

pub const EVENT_SUCCEEDED: &str = "transaction.succeeded";
pub const EVENT_FAILED: &str = "transaction.failed";
pub const EVENT_TEST: &str = "webhook.test";

#[derive(Debug, Clone)]
pub struct WebhookRow {
    pub id: Uuid,
    pub url: String,
    pub created_at: OffsetDateTime,
}

/// Sets the tenant's webhook, always with a new id (and so a new secret).
pub async fn put(pool: &PgPool, tenant_id: Uuid, url: &str) -> Result<WebhookRow, sqlx::Error> {
    sqlx::query_as!(
        WebhookRow,
        r#"INSERT INTO webhooks (tenant_id, id, url) VALUES ($1, $2, $3)
           ON CONFLICT (tenant_id) DO UPDATE
           SET id = EXCLUDED.id, url = EXCLUDED.url, created_at = now()
           RETURNING id, url, created_at"#,
        tenant_id,
        Uuid::now_v7(),
        url
    )
    .fetch_one(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid) -> Result<Option<WebhookRow>, sqlx::Error> {
    sqlx::query_as!(
        WebhookRow,
        "SELECT id, url, created_at FROM webhooks WHERE tenant_id = $1",
        tenant_id
    )
    .fetch_optional(pool)
    .await
}

pub async fn delete(pool: &PgPool, tenant_id: Uuid) -> Result<bool, sqlx::Error> {
    let r = sqlx::query!("DELETE FROM webhooks WHERE tenant_id = $1", tenant_id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// Queues a `webhook.test` event. Returns None if the tenant has no webhook.
pub async fn enqueue_test(pool: &PgPool, tenant_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar!(
        r#"INSERT INTO webhook_deliveries (id, tenant_id, event)
           SELECT $2, tenant_id, $3 FROM webhooks WHERE tenant_id = $1
           RETURNING id"#,
        tenant_id,
        Uuid::now_v7(),
        EVENT_TEST
    )
    .fetch_optional(pool)
    .await
}

/// A delivery due now, with the tenant's current webhook (None if removed).
#[derive(Debug, Clone)]
pub struct DueDelivery {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub event: String,
    pub transaction_id: Option<Uuid>,
    pub attempts: i32,
    pub created_at: OffsetDateTime,
    pub webhook_id: Option<Uuid>,
    pub url: Option<String>,
}

/// Leases up to `limit` due deliveries for `lease_secs`.
pub async fn claim_due(
    pool: &PgPool,
    limit: i64,
    lease_secs: f64,
) -> Result<Vec<DueDelivery>, sqlx::Error> {
    sqlx::query_as!(
        DueDelivery,
        r#"WITH claimed AS (
               UPDATE webhook_deliveries SET next_attempt_at = now() + make_interval(secs => $2)
               WHERE id IN (
                   SELECT id FROM webhook_deliveries
                   WHERE status = 'pending' AND next_attempt_at <= now()
                   ORDER BY next_attempt_at LIMIT $1
                   FOR UPDATE SKIP LOCKED)
               RETURNING id, tenant_id, event, transaction_id, attempts, created_at)
           SELECT c.id AS "id!", c.tenant_id AS "tenant_id!", c.event AS "event!",
                  c.transaction_id, c.attempts AS "attempts!", c.created_at AS "created_at!",
                  w.id AS "webhook_id?", w.url AS "url?"
           FROM claimed c LEFT JOIN webhooks w ON w.tenant_id = c.tenant_id"#,
        limit,
        lease_secs
    )
    .fetch_all(pool)
    .await
}

/// Records an attempt. `next_in_secs` None makes the outcome final:
/// `delivered` when `ok`, else `failed`.
pub async fn record_attempt(
    pool: &PgPool,
    id: Uuid,
    ok: bool,
    http_status: Option<i32>,
    error: Option<&str>,
    next_in_secs: Option<f64>,
) -> Result<(), sqlx::Error> {
    let status = match (ok, next_in_secs) {
        (true, _) => "delivered",
        (false, Some(_)) => "pending",
        (false, None) => "failed",
    };
    sqlx::query!(
        r#"UPDATE webhook_deliveries
           SET status = $2, attempts = attempts + 1, last_status = $3, last_error = $4,
               next_attempt_at = now() + make_interval(secs => COALESCE($5::float8, 0)),
               delivered_at = CASE WHEN $2 = 'delivered' THEN now() END
           WHERE id = $1"#,
        id,
        status,
        http_status,
        error,
        next_in_secs
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct DeliveryRow {
    pub id: Uuid,
    pub event: String,
    pub transaction_id: Option<Uuid>,
    pub status: String,
    pub attempts: i32,
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
    pub next_attempt_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub delivered_at: Option<OffsetDateTime>,
}

/// Most recent deliveries first.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    limit: i64,
) -> Result<Vec<DeliveryRow>, sqlx::Error> {
    sqlx::query_as!(
        DeliveryRow,
        r#"SELECT id, event, transaction_id, status, attempts, last_status, last_error,
                  next_attempt_at, created_at, delivered_at
           FROM webhook_deliveries WHERE tenant_id = $1
           ORDER BY created_at DESC LIMIT $2"#,
        tenant_id,
        limit
    )
    .fetch_all(pool)
    .await
}

/// Account creation request carried by a transaction, if any.
pub async fn account_request_for(
    pool: &PgPool,
    transaction_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar!(
        "SELECT id FROM account_requests WHERE transaction_id = $1",
        transaction_id
    )
    .fetch_optional(pool)
    .await
}
