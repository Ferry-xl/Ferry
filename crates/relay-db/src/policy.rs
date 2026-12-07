//! Tenant policies and usage.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// A `tenant_policies` row. NULL limits are unlimited, NULL lists allow all.
#[derive(Debug, Clone)]
pub struct PolicyRow {
    pub daily_fee_budget_stroops: Option<i64>,
    pub max_fee_per_tx_stroops: Option<i64>,
    pub max_sponsored_accounts: Option<i32>,
    pub allow_soroban: bool,
    pub allowed_operations: Option<Vec<String>>,
    pub allowed_contracts: Option<Vec<String>>,
    pub rate_per_sec: i32,
    pub rate_burst: i32,
    pub updated_at: OffsetDateTime,
}

pub async fn get(pool: &PgPool, tenant_id: Uuid) -> Result<Option<PolicyRow>, sqlx::Error> {
    sqlx::query_as!(
        PolicyRow,
        r#"SELECT daily_fee_budget_stroops, max_fee_per_tx_stroops, max_sponsored_accounts,
                  allow_soroban, allowed_operations, allowed_contracts, rate_per_sec, rate_burst,
                  updated_at
           FROM tenant_policies WHERE tenant_id = $1"#,
        tenant_id
    )
    .fetch_optional(pool)
    .await
}

/// Replaces a tenant's policy. Returns false if the tenant does not exist.
pub async fn put(pool: &PgPool, tenant_id: Uuid, p: &PolicyRow) -> Result<bool, sqlx::Error> {
    let done = sqlx::query!(
        r#"UPDATE tenant_policies
           SET daily_fee_budget_stroops = $2, max_fee_per_tx_stroops = $3,
               max_sponsored_accounts = $4, allow_soroban = $5, allowed_operations = $6,
               allowed_contracts = $7, rate_per_sec = $8, rate_burst = $9, updated_at = now()
           WHERE tenant_id = $1"#,
        tenant_id,
        p.daily_fee_budget_stroops,
        p.max_fee_per_tx_stroops,
        p.max_sponsored_accounts,
        p.allow_soroban,
        p.allowed_operations.as_deref(),
        p.allowed_contracts.as_deref(),
        p.rate_per_sec,
        p.rate_burst
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

#[derive(Debug, Clone)]
pub struct Usage {
    pub day: time::Date,
    /// Fees charged today plus fees held by open transactions.
    pub fee_stroops: i64,
    pub tx_count: i32,
    pub sponsored_accounts: i32,
}

/// Today's (UTC) usage.
pub async fn usage(pool: &PgPool, tenant_id: Uuid) -> Result<Usage, sqlx::Error> {
    sqlx::query_as!(
        Usage,
        r#"SELECT (now() AT TIME ZONE 'utc')::date AS "day!",
                  COALESCE(u.fee_stroops, 0) AS "fee_stroops!",
                  COALESCE(u.tx_count, 0) AS "tx_count!",
                  t.sponsored_accounts
           FROM tenants t
           LEFT JOIN tenant_usage u
             ON u.tenant_id = t.id AND u.day = (now() AT TIME ZONE 'utc')::date
           WHERE t.id = $1"#,
        tenant_id
    )
    .fetch_one(pool)
    .await
}

/// Sponsored accounts created or in flight, and the tenant's cap.
pub async fn account_quota(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<(i32, Option<i32>), sqlx::Error> {
    let r = sqlx::query!(
        r#"SELECT t.sponsored_accounts, p.max_sponsored_accounts
           FROM tenants t JOIN tenant_policies p ON p.tenant_id = t.id WHERE t.id = $1"#,
        tenant_id
    )
    .fetch_one(pool)
    .await?;
    Ok((r.sponsored_accounts, r.max_sponsored_accounts))
}
