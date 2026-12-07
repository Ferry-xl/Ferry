//! Tenant policy enforcement: the `Policed` extractor (auth, policy load and
//! rate limit), policy errors, and per-tenant rate limiters.
//!
//! Rate limits are per process: with N API instances a tenant gets up to N
//! times its configured rate.

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
    sync::{Arc, Mutex},
};

use axum::{extract::FromRequestParts, http::request::Parts};
use governor::{
    DefaultDirectRateLimiter, Quota, RateLimiter,
    clock::{Clock, DefaultClock},
};
use relay_core::policy::{Policy, PolicyError};
use relay_db::{policy::PolicyRow, transactions::InsertOutcome};
use relay_stellar::address::parse_contract;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{auth::TenantAuth, error::ApiError, state::AppState};

/// An authenticated tenant whose request passed its rate limit.
pub struct Policed {
    pub tenant: Uuid,
    pub policy: Policy,
}

impl FromRequestParts<AppState> for Policed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, ApiError> {
        let TenantAuth(tenant) = TenantAuth::from_request_parts(parts, st).await?;
        let row = relay_db::policy::get(&st.pool, tenant)
            .await?
            .ok_or_else(|| ApiError::internal(format!("tenant {tenant} has no policy")))?;
        let policy = to_policy(&row)?;
        st.rate_limits
            .check(tenant, policy.rate_per_sec, policy.rate_burst)?;
        Ok(Self { tenant, policy })
    }
}

pub fn to_policy(row: &PolicyRow) -> Result<Policy, ApiError> {
    let positive = |v: i32| u32::try_from(v).ok().filter(|v| *v > 0);
    Ok(Policy {
        daily_fee_budget: row.daily_fee_budget_stroops,
        max_fee_per_tx: row.max_fee_per_tx_stroops,
        max_sponsored_accounts: row.max_sponsored_accounts,
        allow_soroban: row.allow_soroban,
        allowed_operations: row
            .allowed_operations
            .as_ref()
            .map(|v| v.iter().cloned().collect()),
        allowed_contracts: row
            .allowed_contracts
            .as_ref()
            .map(|v| {
                v.iter()
                    .map(|c| parse_contract(c))
                    .collect::<Result<HashSet<_>, _>>()
            })
            .transpose()
            .map_err(|_| ApiError::internal("stored policy has an invalid contract"))?,
        rate_per_sec: positive(row.rate_per_sec)
            .ok_or_else(|| ApiError::internal("stored policy has an invalid rate"))?,
        rate_burst: positive(row.rate_burst)
            .ok_or_else(|| ApiError::internal("stored policy has an invalid burst"))?,
    })
}

pub fn policy_error(e: &PolicyError) -> ApiError {
    match e {
        PolicyError::FeeOverLimit { .. } => ApiError::unprocessable(e.code(), e.to_string()),
        _ => ApiError::forbidden(e.code(), e.to_string()),
    }
}

pub fn over_budget() -> ApiError {
    ApiError::too_many(
        "budget_exceeded",
        "this transaction would exceed the tenant's daily fee budget",
        secs_to_utc_midnight(),
    )
}

pub fn account_limit() -> ApiError {
    ApiError::forbidden(
        "account_limit_reached",
        "the tenant's sponsored account limit is reached",
    )
}

/// Maps budget and account-limit insert outcomes to errors.
pub fn limit_error(o: &InsertOutcome) -> Option<ApiError> {
    match o {
        InsertOutcome::OverBudget => Some(over_budget()),
        InsertOutcome::AccountLimitReached => Some(account_limit()),
        _ => None,
    }
}

fn secs_to_utc_midnight() -> u64 {
    let now = OffsetDateTime::now_utc();
    let elapsed =
        i64::from(now.hour()) * 3600 + i64::from(now.minute()) * 60 + i64::from(now.second());
    u64::try_from(86_400 - elapsed).unwrap_or(1)
}

/// One token bucket per tenant, rebuilt when its quota changes.
#[derive(Default)]
pub struct RateLimits {
    buckets: Mutex<HashMap<Uuid, Bucket>>,
}

struct Bucket {
    rate: u32,
    burst: u32,
    limiter: Arc<DefaultDirectRateLimiter>,
}

impl RateLimits {
    pub fn check(&self, tenant: Uuid, rate: u32, burst: u32) -> Result<(), ApiError> {
        let limiter = {
            let mut map = self
                .buckets
                .lock()
                .map_err(|_| ApiError::internal("rate limiter lock poisoned"))?;
            let b = map
                .entry(tenant)
                .or_insert_with(|| Bucket::new(rate, burst));
            if b.rate != rate || b.burst != burst {
                *b = Bucket::new(rate, burst);
            }
            b.limiter.clone()
        };
        limiter.check().map_err(|not_until| {
            let wait = not_until.wait_time_from(DefaultClock::default().now());
            ApiError::too_many(
                "rate_limited",
                "too many requests for this tenant",
                wait.as_secs() + u64::from(wait.subsec_nanos() > 0),
            )
        })
    }
}

impl Bucket {
    fn new(rate: u32, burst: u32) -> Self {
        let rate_nz = NonZeroU32::new(rate).unwrap_or(NonZeroU32::MIN);
        let burst_nz = NonZeroU32::new(burst).unwrap_or(NonZeroU32::MIN);
        Self {
            rate,
            burst,
            limiter: Arc::new(RateLimiter::direct(
                Quota::per_second(rate_nz).allow_burst(burst_nz),
            )),
        }
    }
}
