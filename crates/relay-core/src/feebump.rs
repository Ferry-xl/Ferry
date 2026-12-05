//! Fee bump fee calculation and envelope construction.

use relay_stellar::{
    hash::fee_bump_hash,
    keys::{KeyError, Keypair},
    network::Network,
    xdr::{
        FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
        FeeBumpTransactionInnerTx, MuxedAccount, TransactionEnvelope, Uint256, VecM,
    },
};

use crate::validate::{TxKind, ValidatedTx};

#[derive(Debug, thiserror::Error)]
pub enum FeeBumpError {
    #[error("required inclusion fee {required} exceeds the limit {limit}")]
    FeeTooHigh { required: i64, limit: i64 },
    #[error("soroban resource fee {required} exceeds the limit {limit}")]
    ResourceFeeTooHigh { required: i64, limit: i64 },
    #[error("fee overflow")]
    Overflow,
    #[error("hashing failed")]
    Hash,
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// Minimum outer fee for `tx` at `inclusion_rate` stroops per operation.
///
/// Outer fee = resource_fee + rate * (ops + 1), where the `+ 1` counts the fee
/// bump itself and rate is at least the inner transaction's inclusion fee rate
/// (rounded up), as stellar-core requires.
pub fn required_fee(tx: &ValidatedTx, inclusion_rate: i64) -> Result<i64, FeeBumpError> {
    let ops = i64::from(tx.op_count);
    let resource_fee = resource_fee(tx);
    let inner_inclusion = i64::from(tx.envelope.tx.fee) - resource_fee;
    let inner_rate = (inner_inclusion.max(0) + ops - 1) / ops;
    let rate = inclusion_rate.max(inner_rate);
    rate.checked_mul(ops + 1)
        .and_then(|f| f.checked_add(resource_fee))
        .ok_or(FeeBumpError::Overflow)
}

/// Fee limits, in stroops.
#[derive(Debug, Clone, Copy)]
pub struct FeeLimits {
    /// Max inclusion part of the outer fee (`rate * (ops + 1)`).
    pub max_inclusion_fee: i64,
    /// Max Soroban resource fee declared by the inner transaction.
    pub max_resource_fee: i64,
}

impl FeeLimits {
    /// Highest outer fee a re-bump may reach for `tx`.
    pub fn max_outer_fee(&self, tx: &ValidatedTx) -> i64 {
        self.max_inclusion_fee.saturating_add(resource_fee(tx))
    }
}

pub fn resource_fee(tx: &ValidatedTx) -> i64 {
    match tx.kind {
        TxKind::Classic => 0,
        TxKind::Soroban { resource_fee } => resource_fee,
    }
}

/// Like `required_fee`, but enforces the resource and inclusion fee limits.
pub fn checked_fee(
    tx: &ValidatedTx,
    inclusion_rate: i64,
    limits: FeeLimits,
) -> Result<i64, FeeBumpError> {
    let res = resource_fee(tx);
    if res > limits.max_resource_fee {
        return Err(FeeBumpError::ResourceFeeTooHigh {
            required: res,
            limit: limits.max_resource_fee,
        });
    }
    let required = required_fee(tx, inclusion_rate)?;
    if required - res > limits.max_inclusion_fee {
        return Err(FeeBumpError::FeeTooHigh {
            required: required - res,
            limit: limits.max_inclusion_fee,
        });
    }
    Ok(required)
}

/// A signed fee bump ready for submission.
#[derive(Debug, Clone)]
pub struct SignedFeeBump {
    pub envelope: TransactionEnvelope,
    pub hash: [u8; 32],
    pub fee: i64,
}

pub fn build_fee_bump(
    tx: &ValidatedTx,
    sponsor: &Keypair,
    network: &Network,
    fee: i64,
) -> Result<SignedFeeBump, FeeBumpError> {
    let fb = FeeBumpTransaction {
        fee_source: MuxedAccount::Ed25519(Uint256(sponsor.public_key())),
        fee,
        inner_tx: FeeBumpTransactionInnerTx::Tx(tx.envelope.clone()),
        ext: FeeBumpTransactionExt::V0,
    };
    let hash = fee_bump_hash(network.id(), &fb).map_err(|_| FeeBumpError::Hash)?;
    let sig = sponsor.sign_hash(&hash)?;
    let signatures = VecM::try_from(vec![sig]).map_err(|_| FeeBumpError::Hash)?;
    Ok(SignedFeeBump {
        envelope: TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope { tx: fb, signatures }),
        hash,
        fee,
    })
}
