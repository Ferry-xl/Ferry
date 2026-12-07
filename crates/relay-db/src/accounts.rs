//! Channel account leases and prepared account creations.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// Records channels that exist on-chain. Existing rows are kept.
pub async fn register_channels(pool: &PgPool, public_keys: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"INSERT INTO channel_accounts (public_key)
           SELECT * FROM UNNEST($1::text[]) ON CONFLICT DO NOTHING"#,
        public_keys
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Leases a free channel among `candidates` to `lease_id` until `until`.
/// A channel is free when unleased or its lease has expired.
pub async fn lease_channel(
    pool: &PgPool,
    candidates: &[String],
    lease_id: Uuid,
    until: OffsetDateTime,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar!(
        r#"UPDATE channel_accounts SET lease_id = $2, leased_until = $3
           WHERE public_key = (
               SELECT public_key FROM channel_accounts
               WHERE public_key = ANY($1) AND (leased_until IS NULL OR leased_until < now())
               ORDER BY leased_until NULLS FIRST, public_key
               LIMIT 1
               FOR UPDATE SKIP LOCKED)
           RETURNING public_key"#,
        candidates,
        lease_id,
        until
    )
    .fetch_optional(pool)
    .await
}

/// Releases the channel held by `lease_id`, if it still holds it.
pub async fn release_channel(pool: &PgPool, lease_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE channel_accounts SET lease_id = NULL, leased_until = NULL WHERE lease_id = $1",
        lease_id
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// `(total, leased)` channel counts among `candidates`.
pub async fn channel_counts(
    pool: &PgPool,
    candidates: &[String],
) -> Result<(i64, i64), sqlx::Error> {
    let r = sqlx::query!(
        r#"SELECT count(*) AS "total!",
                  count(*) FILTER (WHERE leased_until >= now()) AS "leased!"
           FROM channel_accounts WHERE public_key = ANY($1)"#,
        candidates
    )
    .fetch_one(pool)
    .await?;
    Ok((r.total, r.leased))
}

#[derive(Debug, Clone)]
pub struct AccountRequest {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub account: String,
    pub channel: String,
    pub tx_hash: String,
    /// Unsigned envelope, base64.
    pub tx_xdr: String,
    pub max_time: OffsetDateTime,
    pub transaction_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct NewAccountRequest {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub account: String,
    pub channel: String,
    pub tx_hash: String,
    pub tx_xdr: String,
    pub max_time: OffsetDateTime,
}

pub async fn insert_request(pool: &PgPool, r: &NewAccountRequest) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"INSERT INTO account_requests (id, tenant_id, account, channel, tx_hash, tx_xdr, max_time)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
        r.id,
        r.tenant_id,
        r.account,
        r.channel,
        r.tx_hash,
        r.tx_xdr,
        r.max_time
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_request(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
) -> Result<Option<AccountRequest>, sqlx::Error> {
    sqlx::query_as!(
        AccountRequest,
        r#"SELECT id, tenant_id, account, channel, tx_hash, tx_xdr, max_time, transaction_id, created_at
           FROM account_requests WHERE id = $1 AND tenant_id = $2"#,
        id,
        tenant_id
    )
    .fetch_optional(pool)
    .await
}

/// Links a request to its transaction. Returns the linked transaction, which
/// is the existing one if another submission got there first.
pub async fn attach_transaction(
    pool: &PgPool,
    id: Uuid,
    transaction_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query!(
        "UPDATE account_requests SET transaction_id = $2 WHERE id = $1 AND transaction_id IS NULL",
        id,
        transaction_id
    )
    .execute(pool)
    .await?;
    sqlx::query_scalar!(
        "SELECT transaction_id FROM account_requests WHERE id = $1",
        id
    )
    .fetch_one(pool)
    .await
}

#[derive(Debug, Clone)]
pub struct ChannelRow {
    pub public_key: String,
    pub lease_id: Option<Uuid>,
    pub leased_until: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

pub async fn list_channels(
    pool: &PgPool,
    candidates: &[String],
) -> Result<Vec<ChannelRow>, sqlx::Error> {
    sqlx::query_as!(
        ChannelRow,
        r#"SELECT public_key, lease_id, leased_until, created_at FROM channel_accounts
           WHERE public_key = ANY($1) ORDER BY public_key"#,
        candidates
    )
    .fetch_all(pool)
    .await
}
