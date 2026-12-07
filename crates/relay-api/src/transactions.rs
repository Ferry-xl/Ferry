//! `POST /v1/transactions` and `GET /v1/transactions/{id}`.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use relay_core::{
    feebump::{FeeBumpError, build_fee_bump, checked_fee},
    validate::{TxKind, ValidatedTx, check_signatures, validate},
};
use relay_db::transactions::{
    self as txs, Idempotency, InsertOutcome, NewTransaction, TransactionRow,
};
use relay_stellar::{
    address::{encode_g, parse_account},
    envelope::encode_envelope,
    xdr::TransactionEnvelope,
};
use relay_worker::relayer::{SubmitOutcome, unix_now};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tracing::{Instrument, info};
use uuid::Uuid;

use crate::{
    auth::TenantAuth,
    error::ApiError,
    policy::{Policed, limit_error, policy_error},
    state::AppState,
};

const IDEMPOTENCY_HEADER: &str = "idempotency-key";
const MAX_IDEMPOTENCY_KEY_LEN: usize = 200;

#[derive(Deserialize)]
pub struct SubmitRequest {
    /// Base64 XDR of the signed inner transaction envelope.
    pub xdr: String,
}

pub use relay_worker::views::TransactionView;

#[derive(Deserialize)]
pub struct ListQuery {
    pub status: Option<String>,
    /// Transaction ID from a previous page; returns older transactions.
    pub before: Option<Uuid>,
    pub limit: Option<i64>,
}

/// Rejects unknown status filters.
pub(crate) fn status_filter(s: Option<&str>) -> Result<Option<&str>, ApiError> {
    match s {
        None => Ok(None),
        Some(v) if txs::Status::parse(v).is_some() => Ok(Some(v)),
        Some(_) => Err(ApiError::unprocessable(
            "invalid_status",
            "status must be submitting, pending, success or failed",
        )),
    }
}

/// `GET /v1/transactions`: the tenant's transactions, newest first.
pub async fn list(
    TenantAuth(tenant): TenantAuth,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Vec<TransactionView>>, ApiError> {
    let rows = txs::list(
        &st.pool,
        Some(tenant),
        status_filter(q.status.as_deref())?,
        q.before,
        crate::webhooks::page_limit(q.limit)?,
    )
    .await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

pub async fn get(
    TenantAuth(tenant): TenantAuth,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<TransactionView>, ApiError> {
    let row = txs::get(&st.pool, tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(row.into()))
}

pub async fn submit(
    Policed { tenant, policy }: Policed,
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SubmitRequest>,
) -> Result<(StatusCode, Json<TransactionView>), ApiError> {
    let xdr = req.xdr.trim();
    let idem = idempotency(&headers, xdr)?;

    // A replay returns the original transaction, even if it has since expired.
    if let Some(i) = &idem
        && let Some((hash, id)) = txs::find_idempotent(&st.pool, tenant, &i.key).await?
    {
        return replay(&st, tenant, i, &hash, id).await;
    }

    let v = validate(xdr, &st.relayer.validation, unix_now())
        .map_err(|e| ApiError::unprocessable(e.code(), e.to_string()))?;
    let span = tracing::info_span!("submit", %tenant, inner_hash = %v.hash_hex());
    async move {
        verify_signatures(&st, &v).await?;

        let fee = checked_fee(&v, st.relayer.inclusion_fee, st.fee_limits).map_err(fee_error)?;
        policy.check(&v, fee).map_err(|e| policy_error(&e))?;
        let signed = build_fee_bump(&v, &st.relayer.sponsor, &st.relayer.validation.network, fee)
            .map_err(ApiError::internal)?;
        let outer_xdr = encode_envelope(&signed.envelope).map_err(ApiError::internal)?;
        let inner_xdr = encode_envelope(&TransactionEnvelope::Tx(v.envelope.clone()))
            .map_err(ApiError::internal)?;
        let max_time = i64::try_from(v.max_time)
            .ok()
            .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
            .ok_or_else(|| {
                ApiError::unprocessable("invalid_time_bounds", "max_time out of range")
            })?;

        let new = NewTransaction {
            tenant_id: tenant,
            inner_hash: v.hash_hex(),
            outer_hash: hex::encode(signed.hash),
            kind: match v.kind {
                TxKind::Classic => "classic",
                TxKind::Soroban { .. } => "soroban",
            },
            end_user: encode_g(&v.source),
            inner_xdr,
            outer_xdr,
            outer_fee: fee,
            max_fee: policy.max_outer_fee(st.fee_limits.max_outer_fee(&v)),
            inner_max_time: max_time,
        };
        let id = match txs::insert(&st.pool, &new, idem.as_ref()).await? {
            o @ (InsertOutcome::OverBudget | InsertOutcome::AccountLimitReached) => {
                return Err(limit_error(&o).unwrap_or_else(|| ApiError::internal("limit")));
            }
            InsertOutcome::Created(id) => id,
            InsertOutcome::Replay(id) => return current(&st, tenant, id, StatusCode::OK).await,
            InsertOutcome::KeyReused => return Err(key_reused()),
            InsertOutcome::Duplicate { existing } => {
                let e = ApiError::new(
                    StatusCode::CONFLICT,
                    "duplicate_transaction",
                    "this transaction was already submitted",
                );
                return Err(match existing {
                    Some(id) => e.with_tx(id),
                    None => e,
                });
            }
        };

        let row = send_new(&st, tenant, id).await?;
        info!(tx_id = %id, fee, "submitted");
        Ok((StatusCode::ACCEPTED, Json(row.into())))
    }
    .instrument(span)
    .await
}

/// Maps fee limit violations to API errors.
pub(crate) fn fee_error(e: FeeBumpError) -> ApiError {
    match e {
        FeeBumpError::FeeTooHigh { .. } => ApiError::unprocessable("fee_too_high", e.to_string()),
        FeeBumpError::ResourceFeeTooHigh { .. } => {
            ApiError::unprocessable("resource_fee_too_high", e.to_string())
        }
        other => ApiError::internal(other),
    }
}

/// Makes the first submission of a newly inserted transaction. Returns the
/// updated row, or the network's rejection as an error carrying its ID.
pub(crate) async fn send_new(
    st: &AppState,
    tenant: Uuid,
    id: Uuid,
) -> Result<TransactionRow, ApiError> {
    let row = txs::get(&st.pool, tenant, id)
        .await?
        .ok_or_else(|| ApiError::internal("row vanished"))?;
    let outcome = st.relayer.submit(&row).await?;
    info!(tx_id = %id, ?outcome, "first submission");
    match outcome {
        SubmitOutcome::Pending | SubmitOutcome::Queued => txs::get(&st.pool, tenant, id)
            .await?
            .ok_or_else(|| ApiError::internal("row vanished")),
        SubmitOutcome::Failed { code, op_codes } => {
            let mut e =
                ApiError::unprocessable(code, "the network rejected the transaction").with_tx(id);
            e.op_codes = op_codes;
            Err(e)
        }
    }
}

pub(crate) fn upstream(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "upstream_unavailable",
        e.to_string(),
    )
}

/// Checks that some signature is valid for our network. Tries the source and
/// op-source keys first, then the source account's on-chain signers.
async fn verify_signatures(st: &AppState, v: &ValidatedTx) -> Result<(), ApiError> {
    if check_signatures(v, &v.signer_candidates()).is_ok() {
        return Ok(());
    }
    let account = st
        .relayer
        .horizon
        .account(&encode_g(&v.source))
        .await
        .map_err(upstream)?
        .ok_or_else(|| {
            ApiError::unprocessable(
                "source_account_missing",
                "the source account does not exist",
            )
        })?;
    let signers: Vec<[u8; 32]> = account
        .signers
        .iter()
        .filter(|s| s.kind == "ed25519_public_key" && s.weight > 0)
        .filter_map(|s| parse_account(&s.key).ok())
        .collect();
    check_signatures(v, &signers).map_err(|e| ApiError::unprocessable(e.code(), e.to_string()))
}

fn idempotency(headers: &HeaderMap, xdr: &str) -> Result<Option<Idempotency>, ApiError> {
    let Some(v) = headers.get(IDEMPOTENCY_HEADER) else {
        return Ok(None);
    };
    let key = v
        .to_str()
        .ok()
        .filter(|k| !k.is_empty() && k.len() <= MAX_IDEMPOTENCY_KEY_LEN)
        .ok_or_else(|| {
            ApiError::unprocessable(
                "invalid_idempotency_key",
                "Idempotency-Key must be 1-200 visible ASCII characters",
            )
        })?;
    Ok(Some(Idempotency {
        key: key.to_owned(),
        request_hash: Sha256::digest(xdr.as_bytes()).to_vec(),
    }))
}

async fn replay(
    st: &AppState,
    tenant: Uuid,
    i: &Idempotency,
    stored_hash: &[u8],
    id: Uuid,
) -> Result<(StatusCode, Json<TransactionView>), ApiError> {
    if stored_hash != i.request_hash.as_slice() {
        return Err(key_reused());
    }
    current(st, tenant, id, StatusCode::OK).await
}

async fn current(
    st: &AppState,
    tenant: Uuid,
    id: Uuid,
    code: StatusCode,
) -> Result<(StatusCode, Json<TransactionView>), ApiError> {
    let row = txs::get(&st.pool, tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((code, Json(row.into())))
}

fn key_reused() -> ApiError {
    ApiError::unprocessable(
        "idempotency_key_reused",
        "this Idempotency-Key was used with a different request",
    )
}
