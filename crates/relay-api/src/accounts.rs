//! Sponsored account creation.
//!
//! `POST /v1/accounts` leases a channel and returns the creation transaction
//! for the new account to sign. `POST /v1/accounts/{id}/submit` takes it back
//! signed, adds the channel and sponsor signatures, and relays it like any
//! other transaction. `GET /v1/accounts/{id}` reports progress.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use relay_core::{
    accounts::{build_create_account, find_signature},
    feebump::{build_fee_bump, checked_fee},
    validate::validate_internal,
};
use relay_db::{
    accounts::{self, AccountRequest, NewAccountRequest},
    transactions::{self as txs, InsertOutcome, NewTransaction},
};
use relay_stellar::{
    address::{encode_g, parse_account},
    envelope::{decode_envelope, encode_envelope, into_v1},
    hash::tx_hash,
    xdr::{TransactionEnvelope, TransactionV1Envelope},
};
use relay_worker::relayer::{KIND_CREATE_ACCOUNT, unix_now};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::{Instrument, info, warn};
use uuid::Uuid;

use crate::{
    auth::TenantAuth,
    error::ApiError,
    policy::{Policed, account_limit, limit_error, policy_error},
    state::AppState,
    transactions::{TransactionView, fee_error, send_new, upstream},
};

/// A channel stays leased this long past the transaction's max_time, covering
/// the worker's too-late grace period and Horizon ingestion lag.
const LEASE_GRACE_SECS: i64 = 60;

#[derive(Deserialize)]
pub struct CreateAccountRequest {
    /// `G...` address of the account to create.
    pub account: String,
}

#[derive(Deserialize)]
pub struct SubmitAccountRequest {
    /// The transaction from `POST /v1/accounts`, signed by the new account.
    pub xdr: String,
}

#[derive(Serialize)]
pub struct AccountView {
    pub id: Uuid,
    pub account: String,
    /// `prepared`, `expired`, or the status of the carrying transaction.
    pub status: String,
    /// Hash the new account signs.
    pub hash: String,
    /// Unsigned transaction to sign; present while `prepared`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xdr: Option<String>,
    pub network_passphrase: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub transaction: Option<TransactionView>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn disabled() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "accounts_disabled",
        "account creation is not enabled (no channel accounts)",
    )
}

pub async fn prepare(
    Policed { tenant, .. }: Policed,
    State(st): State<AppState>,
    Json(req): Json<CreateAccountRequest>,
) -> Result<(StatusCode, Json<AccountView>), ApiError> {
    if st.channels.is_empty() {
        return Err(disabled());
    }
    // Checked again atomically at submit; this avoids leasing a channel for nothing.
    let (created, max) = relay_db::policy::account_quota(&st.pool, tenant).await?;
    if max.is_some_and(|m| created >= m) {
        return Err(account_limit());
    }
    let address = req.account.trim();
    let account = parse_account(address)
        .ok()
        .filter(|_| address.starts_with('G'))
        .ok_or_else(|| {
            ApiError::unprocessable("invalid_account", "account must be a G... address")
        })?;
    if st.relayer.validation.forbidden_sources.contains(&account) {
        return Err(ApiError::unprocessable(
            "forbidden_account",
            "a sponsor or channel account cannot be created",
        ));
    }
    let address = encode_g(&account);
    if st
        .relayer
        .horizon
        .account(&address)
        .await
        .map_err(upstream)?
        .is_some()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "account_exists",
            "the account already exists",
        ));
    }

    let id = Uuid::now_v7();
    let now = unix_now();
    let max_time = now + st.account_ttl_secs;
    let expires_at = to_datetime(max_time)?;
    let channel = accounts::lease_channel(
        &st.pool,
        &st.channels.addresses(),
        id,
        expires_at + time::Duration::seconds(LEASE_GRACE_SECS),
    )
    .await?
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_channel_available",
            "all channel accounts are busy; retry shortly",
        )
    })?;

    let span = tracing::info_span!("prepare_account", %tenant, account = %address, %channel);
    let built = async {
        let seq = st
            .relayer
            .horizon
            .account(&channel)
            .await
            .map_err(upstream)?
            .ok_or_else(|| ApiError::internal(format!("channel {channel} does not exist")))?
            .sequence;
        let channel_key = parse_account(&channel).map_err(ApiError::internal)?;
        let tx = build_create_account(
            &st.relayer.validation.network,
            channel_key,
            seq + 1,
            st.relayer.sponsor.public_key(),
            account,
            max_time,
        )
        .map_err(ApiError::internal)?;
        let new = NewAccountRequest {
            id,
            tenant_id: tenant,
            account: address.clone(),
            channel: channel.clone(),
            tx_hash: hex::encode(tx.hash),
            tx_xdr: encode_envelope(&TransactionEnvelope::Tx(tx.unsigned_envelope()))
                .map_err(ApiError::internal)?,
            max_time: expires_at,
        };
        accounts::insert_request(&st.pool, &new).await?;
        info!(request_id = %id, "account creation prepared");
        Ok::<_, ApiError>(())
    }
    .instrument(span)
    .await;
    if let Err(e) = built {
        if let Err(re) = accounts::release_channel(&st.pool, id).await {
            warn!(error = %re, %channel, "could not release channel; it frees at lease expiry");
        }
        return Err(e);
    }
    view(&st, tenant, id, StatusCode::CREATED).await
}

pub async fn get(
    TenantAuth(tenant): TenantAuth,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AccountView>, ApiError> {
    view(&st, tenant, id, StatusCode::OK).await.map(|(_, v)| v)
}

pub async fn submit(
    Policed { tenant, policy }: Policed,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<SubmitAccountRequest>,
) -> Result<(StatusCode, Json<AccountView>), ApiError> {
    let r = accounts::get_request(&st.pool, tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    // Submitting again returns the transaction already carrying it.
    if r.transaction_id.is_some() {
        return view(&st, tenant, id, StatusCode::OK).await;
    }
    if OffsetDateTime::now_utc() >= r.max_time {
        return Err(ApiError::unprocessable(
            "expired",
            "this account creation has expired; prepare a new one",
        ));
    }

    let span =
        tracing::info_span!("submit_account", %tenant, request_id = %id, account = %r.account);
    async move {
        let signed = cosign(&st, &r, req.xdr.trim())?;
        let xdr = encode_envelope(&TransactionEnvelope::Tx(signed)).map_err(ApiError::internal)?;
        let v = validate_internal(&xdr, &st.relayer.validation, unix_now())
            .map_err(|e| ApiError::unprocessable(e.code(), e.to_string()))?;
        let fee = checked_fee(&v, st.relayer.inclusion_fee, st.fee_limits).map_err(fee_error)?;
        policy.check_fee(fee).map_err(|e| policy_error(&e))?;
        let bump = build_fee_bump(&v, &st.relayer.sponsor, &st.relayer.validation.network, fee)
            .map_err(ApiError::internal)?;
        let new = NewTransaction {
            tenant_id: tenant,
            inner_hash: v.hash_hex(),
            outer_hash: hex::encode(bump.hash),
            kind: KIND_CREATE_ACCOUNT,
            end_user: r.account.clone(),
            inner_xdr: xdr,
            outer_xdr: encode_envelope(&bump.envelope).map_err(ApiError::internal)?,
            outer_fee: fee,
            max_fee: policy.max_outer_fee(st.fee_limits.max_outer_fee(&v)),
            inner_max_time: r.max_time,
        };
        let tx_id = match txs::insert(&st.pool, &new, None).await? {
            InsertOutcome::Created(tx_id) => tx_id,
            // A concurrent submission of the same request won.
            InsertOutcome::Duplicate {
                existing: Some(tx_id),
            } => {
                accounts::attach_transaction(&st.pool, id, tx_id).await?;
                return view(&st, tenant, id, StatusCode::OK).await;
            }
            other => {
                return Err(limit_error(&other).unwrap_or_else(|| {
                    ApiError::internal(format!("unexpected insert: {other:?}"))
                }));
            }
        };
        accounts::attach_transaction(&st.pool, id, tx_id).await?;
        // A rejection is final for the transaction and frees the channel.
        send_new(&st, tenant, tx_id).await?;
        info!(tx_id = %tx_id, fee, "account creation submitted");
        view(&st, tenant, id, StatusCode::ACCEPTED).await
    }
    .instrument(span)
    .await
}

/// Checks that `xdr` is the prepared transaction signed by the new account,
/// and returns it signed by the channel, the sponsor and the account.
fn cosign(st: &AppState, r: &AccountRequest, xdr: &str) -> Result<TransactionV1Envelope, ApiError> {
    let env = decode_envelope(xdr)
        .and_then(into_v1)
        .map_err(|_| ApiError::unprocessable("malformed_xdr", "malformed transaction XDR"))?;
    let hash = tx_hash(st.relayer.validation.network.id(), &env.tx).map_err(ApiError::internal)?;
    if hex::encode(hash) != r.tx_hash {
        return Err(ApiError::unprocessable(
            "transaction_mismatch",
            "sign the transaction returned when the account creation was prepared, unchanged",
        ));
    }
    let account = parse_account(&r.account).map_err(ApiError::internal)?;
    let user_sig = find_signature(&account, &hash, &env.signatures).ok_or_else(|| {
        ApiError::unprocessable(
            "bad_signature_or_network",
            "no valid signature by the new account; check the network passphrase",
        )
    })?;
    let channel_key = parse_account(&r.channel).map_err(ApiError::internal)?;
    let channel = st.channels.get(&channel_key).ok_or_else(|| {
        ApiError::internal(format!("channel {} is no longer configured", r.channel))
    })?;
    let sigs = vec![
        channel.sign_hash(&hash).map_err(ApiError::internal)?,
        st.relayer
            .sponsor
            .sign_hash(&hash)
            .map_err(ApiError::internal)?,
        user_sig,
    ];
    let signatures = sigs.try_into().map_err(ApiError::internal)?;
    Ok(TransactionV1Envelope {
        tx: env.tx,
        signatures,
    })
}

async fn view(
    st: &AppState,
    tenant: Uuid,
    id: Uuid,
    code: StatusCode,
) -> Result<(StatusCode, Json<AccountView>), ApiError> {
    let r = accounts::get_request(&st.pool, tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let transaction = match r.transaction_id {
        Some(tx_id) => txs::get(&st.pool, tenant, tx_id)
            .await?
            .map(TransactionView::from),
        None => None,
    };
    let status = match &transaction {
        Some(t) => t.status.clone(),
        None if OffsetDateTime::now_utc() >= r.max_time => "expired".into(),
        None => "prepared".into(),
    };
    Ok((
        code,
        Json(AccountView {
            id: r.id,
            account: r.account,
            xdr: (status == "prepared").then_some(r.tx_xdr),
            status,
            hash: r.tx_hash,
            network_passphrase: st.relayer.validation.network.passphrase().to_owned(),
            expires_at: r.max_time,
            transaction,
            created_at: r.created_at,
        }),
    ))
}

fn to_datetime(unix: u64) -> Result<OffsetDateTime, ApiError> {
    i64::try_from(unix)
        .ok()
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .ok_or_else(|| ApiError::internal("time out of range"))
}
