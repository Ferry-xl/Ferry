//! Admin endpoints: tenants, API keys, policy, transactions and channels.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use relay_core::policy::is_operation_name;
use relay_db::policy::PolicyRow;
use relay_db::tenants::{ApiKeyRow, TenantRow};
use relay_stellar::address::{encode_contract, parse_contract};
use relay_worker::views::TransactionView;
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

#[derive(Deserialize)]
pub struct Page {
    pub before: Option<Uuid>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct TenantView {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub sponsored_accounts: i32,
    /// Fees charged or held today (UTC), in stroops.
    pub fee_today_stroops: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
}

impl From<TenantRow> for TenantView {
    fn from(t: TenantRow) -> Self {
        Self {
            id: t.id,
            name: t.name,
            status: t.status,
            sponsored_accounts: t.sponsored_accounts,
            fee_today_stroops: t.fee_today,
            created_at: t.created_at,
        }
    }
}

/// `GET /admin/v1/tenants`: newest first.
pub async fn list_tenants(
    _: AdminAuth,
    State(st): State<AppState>,
    Query(q): Query<Page>,
) -> Result<Json<Vec<TenantView>>, ApiError> {
    let limit = crate::webhooks::page_limit(q.limit)?;
    let rows = relay_db::tenants::list(&st.pool, q.before, limit).await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

pub async fn get_tenant(
    _: AdminAuth,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<TenantView>, ApiError> {
    let t = relay_db::tenants::get(&st.pool, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(t.into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantPatch {
    pub name: Option<String>,
    /// `active` or `suspended`. Suspended tenants' keys are refused; their
    /// open transactions still complete.
    pub status: Option<String>,
}

pub async fn patch_tenant(
    _: AdminAuth,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(p): Json<TenantPatch>,
) -> Result<Json<TenantView>, ApiError> {
    let name = p.name.as_deref().map(str::trim);
    if name.is_some_and(|n| n.is_empty() || n.len() > 200) {
        return Err(ApiError::unprocessable(
            "invalid_name",
            "name must be 1-200 characters",
        ));
    }
    if p.status
        .as_deref()
        .is_some_and(|s| s != "active" && s != "suspended")
    {
        return Err(ApiError::unprocessable(
            "invalid_status",
            "status must be active or suspended",
        ));
    }
    if !relay_db::tenants::update(&st.pool, id, name, p.status.as_deref()).await? {
        return Err(ApiError::not_found());
    }
    tracing::info!(tenant = %id, status = ?p.status, "tenant updated");
    let t = relay_db::tenants::get(&st.pool, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(t.into()))
}

#[derive(Serialize)]
pub struct ApiKeyView {
    pub id: Uuid,
    pub prefix: String,
    /// The full key, shown only when created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<time::OffsetDateTime>,
}

impl From<ApiKeyRow> for ApiKeyView {
    fn from(k: ApiKeyRow) -> Self {
        Self {
            id: k.id,
            prefix: k.prefix,
            api_key: None,
            created_at: k.created_at,
            revoked_at: k.revoked_at,
        }
    }
}

pub async fn list_keys(
    _: AdminAuth,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<ApiKeyView>>, ApiError> {
    relay_db::tenants::get(&st.pool, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let keys = relay_db::tenants::list_keys(&st.pool, id).await?;
    Ok(Json(keys.into_iter().map(Into::into).collect()))
}

/// `POST /admin/v1/tenants/{id}/keys`: an additional key, for rotation.
pub async fn create_key(
    _: AdminAuth,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<ApiKeyView>), ApiError> {
    relay_db::tenants::get(&st.pool, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let key = generate_key();
    let key_id = relay_db::tenants::insert_api_key(&st.pool, id, &key.prefix, &key.hash).await?;
    tracing::info!(tenant = %id, %key_id, "api key created");
    Ok((
        StatusCode::CREATED,
        Json(ApiKeyView {
            id: key_id,
            prefix: key.prefix,
            api_key: Some(key.token),
            created_at: time::OffsetDateTime::now_utc(),
            revoked_at: None,
        }),
    ))
}

pub async fn revoke_key(
    _: AdminAuth,
    State(st): State<AppState>,
    Path((id, key_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    if relay_db::tenants::revoke_key(&st.pool, id, key_id).await? {
        tracing::info!(tenant = %id, %key_id, "api key revoked");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

#[derive(Deserialize)]
pub struct TransactionQuery {
    pub tenant_id: Option<Uuid>,
    pub status: Option<String>,
    pub before: Option<Uuid>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct AdminTransactionView {
    pub tenant_id: Uuid,
    #[serde(flatten)]
    pub transaction: TransactionView,
}

/// `GET /admin/v1/transactions`: all tenants, newest first.
pub async fn list_transactions(
    _: AdminAuth,
    State(st): State<AppState>,
    Query(q): Query<TransactionQuery>,
) -> Result<Json<Vec<AdminTransactionView>>, ApiError> {
    let rows = relay_db::transactions::list(
        &st.pool,
        q.tenant_id,
        crate::transactions::status_filter(q.status.as_deref())?,
        q.before,
        crate::webhooks::page_limit(q.limit)?,
    )
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AdminTransactionView {
                tenant_id: r.tenant_id,
                transaction: r.into(),
            })
            .collect(),
    ))
}

#[derive(Serialize)]
pub struct ChannelView {
    pub account: String,
    pub leased: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub leased_until: Option<time::OffsetDateTime>,
    pub account_request_id: Option<Uuid>,
}

/// `GET /admin/v1/channels`: configured channels that exist on-chain.
pub async fn list_channels(
    _: AdminAuth,
    State(st): State<AppState>,
) -> Result<Json<Vec<ChannelView>>, ApiError> {
    let now = time::OffsetDateTime::now_utc();
    let rows = relay_db::accounts::list_channels(&st.pool, &st.channels.addresses()).await?;
    Ok(Json(
        rows.into_iter()
            .map(|c| ChannelView {
                leased: c.leased_until.is_some_and(|t| t >= now),
                account: c.public_key,
                leased_until: c.leased_until,
                account_request_id: c.lease_id,
            })
            .collect(),
    ))
}
