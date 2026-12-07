//! Sponsor balance status shared between worker and API.

use sqlx::PgPool;
use time::OffsetDateTime;

#[derive(Debug, Clone)]
pub struct SponsorStatus {
    pub account: String,
    pub balance_stroops: i64,
    /// Balance above the minimum (reserves, including sponsored entries).
    pub available_stroops: Option<i64>,
    pub low: bool,
    pub checked_at: OffsetDateTime,
}

pub async fn upsert(
    pool: &PgPool,
    account: &str,
    balance: i64,
    available: i64,
    low: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"INSERT INTO sponsor_status (account, balance_stroops, available_stroops, low, checked_at)
           VALUES ($1, $2, $3, $4, now())
           ON CONFLICT (account) DO UPDATE
           SET balance_stroops = EXCLUDED.balance_stroops,
               available_stroops = EXCLUDED.available_stroops,
               low = EXCLUDED.low, checked_at = now()"#,
        account,
        balance,
        available,
        low
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get(pool: &PgPool, account: &str) -> Result<Option<SponsorStatus>, sqlx::Error> {
    sqlx::query_as!(
        SponsorStatus,
        r#"SELECT account, balance_stroops, available_stroops, low, checked_at
           FROM sponsor_status WHERE account = $1"#,
        account
    )
    .fetch_optional(pool)
    .await
}
