//! `GET /v1/usage`: today's spend against the tenant's limits.

use axum::{Json, extract::State};
use serde::Serialize;

use crate::{auth::TenantAuth, error::ApiError, state::AppState};

#[derive(Serialize)]
pub struct UsageView {
    /// UTC day the budget applies to.
    pub day: String,
    /// Fees charged today plus fees held by transactions still open.
    pub fee_stroops: i64,
    pub daily_fee_budget_stroops: Option<i64>,
    pub transactions: i32,
    pub sponsored_accounts: i32,
    pub max_sponsored_accounts: Option<i32>,
}

pub async fn usage(
    TenantAuth(tenant): TenantAuth,
    State(st): State<AppState>,
) -> Result<Json<UsageView>, ApiError> {
    let u = relay_db::policy::usage(&st.pool, tenant).await?;
    let p = relay_db::policy::get(&st.pool, tenant)
        .await?
        .ok_or_else(|| ApiError::internal("tenant has no policy"))?;
    Ok(Json(UsageView {
        day: u.day.to_string(),
        fee_stroops: u.fee_stroops,
        daily_fee_budget_stroops: p.daily_fee_budget_stroops,
        transactions: u.tx_count,
        sponsored_accounts: u.sponsored_accounts,
        max_sponsored_accounts: p.max_sponsored_accounts,
    }))
}
