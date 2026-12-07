//! Admin endpoints: tenant creation and tenant policy.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use relay_core::policy::is_operation_name;
use relay_db::policy::PolicyRow;
use relay_stellar::address::{encode_contract, parse_contract};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::{AdminAuth, generate_key},
    error::ApiError,
    state::AppState,
};

#[derive(Deserialize)]
pub struct CreateTenant {
    pub name: String,
}

#[derive(Serialize)]
pub struct CreatedTenant {
    pub tenant_id: Uuid,
    /// Shown once; only its hash is stored.
    pub api_key: String,
}

pub async fn create_tenant(
    _: AdminAuth,
    State(st): State<AppState>,
    Json(req): Json<CreateTenant>,
) -> Result<(StatusCode, Json<CreatedTenant>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(ApiError::unprocessable(
            "invalid_name",
            "name must be 1-200 characters",
        ));
    }
    let tenant_id = relay_db::tenants::create_tenant(&st.pool, name).await?;
    let key = generate_key();
    relay_db::tenants::insert_api_key(&st.pool, tenant_id, &key.prefix, &key.hash).await?;
    tracing::info!(%tenant_id, "tenant created");
    Ok((
        StatusCode::CREATED,
        Json(CreatedTenant {
            tenant_id,
            api_key: key.token,
        }),
    ))
}

/// Policy as shown and edited through the admin API.
#[derive(Serialize)]
pub struct PolicyView {
    pub daily_fee_budget_stroops: Option<i64>,
    pub max_fee_per_tx_stroops: Option<i64>,
    pub max_sponsored_accounts: Option<i32>,
    pub allow_soroban: bool,
    pub allowed_operations: Option<Vec<String>>,
    pub allowed_contracts: Option<Vec<String>>,
    pub rate_per_sec: i32,
    pub rate_burst: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: time::OffsetDateTime,
}

impl From<PolicyRow> for PolicyView {
    fn from(p: PolicyRow) -> Self {
        Self {
            daily_fee_budget_stroops: p.daily_fee_budget_stroops,
            max_fee_per_tx_stroops: p.max_fee_per_tx_stroops,
            max_sponsored_accounts: p.max_sponsored_accounts,
            allow_soroban: p.allow_soroban,
            allowed_operations: p.allowed_operations,
            allowed_contracts: p.allowed_contracts,
            rate_per_sec: p.rate_per_sec,
            rate_burst: p.rate_burst,
            updated_at: p.updated_at,
        }
    }
}

/// A partial update: omitted fields are unchanged; `null` lifts a limit or
/// allow-list.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PolicyPatch {
    #[serde(default, deserialize_with = "present")]
    pub daily_fee_budget_stroops: Option<Option<i64>>,
    #[serde(default, deserialize_with = "present")]
    pub max_fee_per_tx_stroops: Option<Option<i64>>,
    #[serde(default, deserialize_with = "present")]
    pub max_sponsored_accounts: Option<Option<i32>>,
    pub allow_soroban: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    pub allowed_operations: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "present")]
    pub allowed_contracts: Option<Option<Vec<String>>>,
    pub rate_per_sec: Option<i32>,
    pub rate_burst: Option<i32>,
}

/// Distinguishes an explicit `null` (`Some(None)`) from an omitted field (`None`).
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

impl PolicyPatch {
    fn apply(self, p: &mut PolicyRow) -> Result<(), ApiError> {
        let bad = |field: &str, why: &str| {
            ApiError::unprocessable("invalid_policy", format!("{field}: {why}"))
        };
        if let Some(v) = self.daily_fee_budget_stroops {
            if v.is_some_and(|v| v < 0) {
                return Err(bad("daily_fee_budget_stroops", "must be >= 0"));
            }
            p.daily_fee_budget_stroops = v;
        }
        if let Some(v) = self.max_fee_per_tx_stroops {
            if v.is_some_and(|v| v <= 0) {
                return Err(bad("max_fee_per_tx_stroops", "must be > 0"));
            }
            p.max_fee_per_tx_stroops = v;
        }
        if let Some(v) = self.max_sponsored_accounts {
            if v.is_some_and(|v| v < 0) {
                return Err(bad("max_sponsored_accounts", "must be >= 0"));
            }
            p.max_sponsored_accounts = v;
        }
        if let Some(v) = self.allow_soroban {
            p.allow_soroban = v;
        }
        if let Some(v) = self.allowed_operations {
            if let Some(op) = v.iter().flatten().find(|o| !is_operation_name(o)) {
                return Err(bad(
                    "allowed_operations",
                    &format!("unknown operation {op}"),
                ));
            }
            p.allowed_operations = v;
        }
        if let Some(v) = self.allowed_contracts {
            let normalized = v
                .map(|cs| {
                    cs.iter()
                        .map(|c| parse_contract(c.trim()).map(|id| encode_contract(&id)))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()
                .map_err(|_| bad("allowed_contracts", "must be C... contract addresses"))?;
            p.allowed_contracts = normalized;
        }
        if let Some(v) = self.rate_per_sec {
            if v <= 0 {
                return Err(bad("rate_per_sec", "must be > 0"));
            }
            p.rate_per_sec = v;
        }
        if let Some(v) = self.rate_burst {
            if v <= 0 {
                return Err(bad("rate_burst", "must be > 0"));
            }
            p.rate_burst = v;
        }
        Ok(())
    }
}

pub async fn get_policy(
    _: AdminAuth,
    State(st): State<AppState>,
    Path(tenant): Path<Uuid>,
) -> Result<Json<PolicyView>, ApiError> {
    let p = relay_db::policy::get(&st.pool, tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(p.into()))
}

pub async fn patch_policy(
    _: AdminAuth,
    State(st): State<AppState>,
    Path(tenant): Path<Uuid>,
    Json(patch): Json<PolicyPatch>,
) -> Result<Json<PolicyView>, ApiError> {
    let mut p = relay_db::policy::get(&st.pool, tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    patch.apply(&mut p)?;
    if !relay_db::policy::put(&st.pool, tenant, &p).await? {
        return Err(ApiError::not_found());
    }
    tracing::info!(%tenant, "tenant policy updated");
    let p = relay_db::policy::get(&st.pool, tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(p.into()))
}
