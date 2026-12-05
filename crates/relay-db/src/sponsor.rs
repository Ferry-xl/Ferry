//! Sponsor balance status shared between worker and API.

use sqlx::PgPool;
use time::OffsetDateTime;

#[derive(Debug, Clone)]
pub struct SponsorStatus {
    pub account: String,
    pub balance_stroops: i64,
    pub low: bool,
    pub checked_at: OffsetDateTime,
}

pub async fn upsert(
    pool: &PgPool,
    account: &str,
    balance: i64,
    low: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"INSERT INTO sponsor_status (account, balance_stroops, low, checked_at)
           VALUES ($1, $2, $3, now())
           ON CONFLICT (account) DO UPDATE
           SET balance_stroops = EXCLUDED.balance_stroops, low = EXCLUDED.low, checked_at = now()"#,
        account,
        balance,
        low
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get(pool: &PgPool, account: &str) -> Result<Option<SponsorStatus>, sqlx::Error> {
    sqlx::query_as!(
        SponsorStatus,
        "SELECT account, balance_stroops, low, checked_at FROM sponsor_status WHERE account = $1",
        account
    )
    .fetch_optional(pool)
    .await
}
