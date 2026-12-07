//! Validation of inner transactions submitted for fee sponsorship.

use std::collections::HashSet;

use crate::soroban::{auth_signer_accounts, host_function_kind, invoked_contract};
use relay_stellar::{
    address::muxed_to_ed25519,
    envelope::{EnvelopeError, any_valid_signature, decode_envelope, into_v1},
    hash::tx_hash,
    network::Network,
    xdr::{OperationBody, Preconditions, TimeBounds, TransactionExt, TransactionV1Envelope},
};

/// Static validation settings.
#[derive(Debug, Clone)]
pub struct ValidationConfig {
    pub network: Network,
    /// Max allowed `max_time - now`, in seconds.
    pub max_time_window_secs: u64,
    /// Allowed clock skew for `min_time`, in seconds.
    pub min_time_skew_secs: u64,
    /// Sponsor and channel accounts; none may be a transaction or operation source.
    pub forbidden_sources: HashSet<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxKind {
    Classic,
    Soroban { resource_fee: i64 },
}

/// An inner transaction that passed structural checks.
#[derive(Debug, Clone)]
pub struct ValidatedTx {
    pub envelope: TransactionV1Envelope,
    pub hash: [u8; 32],
    /// Transaction source (the end user), muxing stripped.
    pub source: [u8; 32],
    pub op_count: u32,
    /// Operation type names, e.g. `Payment`, for policy checks.
    pub op_types: Vec<&'static str>,
    pub kind: TxKind,
    pub max_time: u64,
    /// Top-level contract invoked, for Soroban contract calls.
    pub contract_id: Option<[u8; 32]>,
    /// Host function kind for Soroban (`InvokeContract`, `CreateContract`, ...).
    pub host_function: Option<&'static str>,
}

impl ValidatedTx {
    pub fn hash_hex(&self) -> String {
        hex::encode(self.hash)
    }

    /// All accounts that may need to sign: the source, then distinct op sources.
    pub fn signer_candidates(&self) -> Vec<[u8; 32]> {
        let mut out = vec![self.source];
        for op in self.envelope.tx.operations.iter() {
            if let Some(s) = &op.source_account {
                let k = muxed_to_ed25519(s);
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    #[error("malformed transaction XDR")]
    Malformed,
    #[error("envelope is too large")]
    TooLarge,
    #[error("submit the inner transaction, not a fee bump")]
    AlreadyFeeBump,
    #[error("transaction has no operations")]
    NoOperations,
    #[error("transaction has no signatures")]
    Unsigned,
    #[error("a sponsor or channel account is used as a source")]
    ForbiddenSource,
    #[error("transaction must set time bounds with a non-zero max_time")]
    MissingTimeBounds,
    #[error("max_time is more than {0} seconds in the future")]
    TimeBoundsTooWide(u64),
    #[error("transaction has expired (max_time is in the past)")]
    Expired,
    #[error("transaction is not valid yet (min_time is in the future)")]
    TooEarly,
    #[error("no signature is valid for this network; check the network passphrase")]
    WrongNetworkOrBadSignature,
    #[error("soroban transaction declares a negative resource fee")]
    BadSorobanFee,
    #[error("soroban transactions must have exactly one operation")]
    SorobanOpCount,
    #[error("a sponsor or channel account appears in soroban authorization")]
    ForbiddenAuthAddress,
}

impl ValidationError {
    /// Stable machine-readable code for API responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed_xdr",
            Self::TooLarge => "envelope_too_large",
            Self::AlreadyFeeBump => "already_fee_bump",
            Self::NoOperations => "no_operations",
            Self::Unsigned => "unsigned",
            Self::ForbiddenSource => "forbidden_source",
            Self::MissingTimeBounds => "missing_time_bounds",
            Self::TimeBoundsTooWide(_) => "time_bounds_too_wide",
            Self::Expired => "expired",
            Self::TooEarly => "too_early",
            Self::WrongNetworkOrBadSignature => "bad_signature_or_network",
            Self::BadSorobanFee => "bad_soroban_fee",
            Self::SorobanOpCount => "soroban_op_count",
            Self::ForbiddenAuthAddress => "forbidden_auth_address",
        }
    }
}

impl From<EnvelopeError> for ValidationError {
    fn from(e: EnvelopeError) -> Self {
        match e {
            EnvelopeError::Xdr(_) => Self::Malformed,
            EnvelopeError::AlreadyFeeBump => Self::AlreadyFeeBump,
            EnvelopeError::TooLarge => Self::TooLarge,
        }
    }
}

/// Structural and policy-independent checks. `now` is unix seconds.
pub fn validate(
    envelope_b64: &str,
    cfg: &ValidationConfig,
    now: u64,
) -> Result<ValidatedTx, ValidationError> {
    validate_with(envelope_b64, cfg, now, true)
}

/// Like `validate`, for transactions Relay built itself (account creation),
/// whose sources are channel and sponsor accounts by design.
pub fn validate_internal(
    envelope_b64: &str,
    cfg: &ValidationConfig,
    now: u64,
) -> Result<ValidatedTx, ValidationError> {
    validate_with(envelope_b64, cfg, now, false)
}

fn validate_with(
    envelope_b64: &str,
    cfg: &ValidationConfig,
    now: u64,
    check_sources: bool,
) -> Result<ValidatedTx, ValidationError> {
    let env = into_v1(decode_envelope(envelope_b64)?)?;
    let tx = &env.tx;

    if tx.operations.is_empty() {
        return Err(ValidationError::NoOperations);
    }
    if env.signatures.is_empty() {
        return Err(ValidationError::Unsigned);
    }

    let source = muxed_to_ed25519(&tx.source_account);
    let forbidden = |k: &[u8; 32]| check_sources && cfg.forbidden_sources.contains(k);
    if forbidden(&source) {
        return Err(ValidationError::ForbiddenSource);
    }
    for op in tx.operations.iter() {
        if let Some(s) = &op.source_account
            && forbidden(&muxed_to_ed25519(s))
        {
            return Err(ValidationError::ForbiddenSource);
        }
    }

    let tb = time_bounds(&tx.cond).ok_or(ValidationError::MissingTimeBounds)?;
    if tb.max_time.0 == 0 {
        return Err(ValidationError::MissingTimeBounds);
    }
    if tb.max_time.0 <= now {
        return Err(ValidationError::Expired);
    }
    if tb.max_time.0 - now > cfg.max_time_window_secs {
        return Err(ValidationError::TimeBoundsTooWide(cfg.max_time_window_secs));
    }
    if tb.min_time.0 > now + cfg.min_time_skew_secs {
        return Err(ValidationError::TooEarly);
    }

    let op_types: Vec<&'static str> = tx.operations.iter().map(|o| o.body.name()).collect();
    let is_soroban_op = tx.operations.iter().any(|o| {
        matches!(
            o.body,
            OperationBody::InvokeHostFunction(_)
                | OperationBody::ExtendFootprintTtl(_)
                | OperationBody::RestoreFootprint(_)
        )
    });
    let kind = match &tx.ext {
        TransactionExt::V1(data) => {
            // The inner fee may be below the resource fee: when fee-bumped, the
            // outer fee covers it (verified on a local network, protocol 30).
            if data.resource_fee < 0 {
                return Err(ValidationError::BadSorobanFee);
            }
            TxKind::Soroban {
                resource_fee: data.resource_fee,
            }
        }
        TransactionExt::V0 => TxKind::Classic,
    };
    if is_soroban_op && (tx.operations.len() != 1 || kind == TxKind::Classic) {
        return Err(ValidationError::SorobanOpCount);
    }

    let mut contract_id = None;
    let mut host_function = None;
    for op in tx.operations.iter() {
        if let OperationBody::InvokeHostFunction(ihf) = &op.body {
            if auth_signer_accounts(&ihf.auth).iter().any(&forbidden) {
                return Err(ValidationError::ForbiddenAuthAddress);
            }
            contract_id = invoked_contract(ihf);
            host_function = Some(host_function_kind(ihf));
        }
    }

    let hash = tx_hash(cfg.network.id(), tx)?;
    let op_count = u32::try_from(tx.operations.len()).map_err(|_| ValidationError::Malformed)?;
    Ok(ValidatedTx {
        hash,
        source,
        op_count,
        op_types,
        kind,
        max_time: tb.max_time.0,
        contract_id,
        host_function,
        envelope: env,
    })
}

/// Proves the transaction was signed for our network: at least one signature
/// must verify under our network ID against one of `signers`.
pub fn check_signatures(tx: &ValidatedTx, signers: &[[u8; 32]]) -> Result<(), ValidationError> {
    if any_valid_signature(signers, &tx.hash, &tx.envelope.signatures) {
        Ok(())
    } else {
        Err(ValidationError::WrongNetworkOrBadSignature)
    }
}

fn time_bounds(cond: &Preconditions) -> Option<&TimeBounds> {
    match cond {
        Preconditions::None => None,
        Preconditions::Time(tb) => Some(tb),
        Preconditions::V2(p) => p.time_bounds.as_ref(),
    }
}
