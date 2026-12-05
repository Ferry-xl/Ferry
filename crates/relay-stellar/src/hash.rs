//! Transaction hashing: `sha256(network_id || envelope_type || tx_xdr)`.

use sha2::{Digest, Sha256};
use stellar_xdr::{
    FeeBumpTransaction, Hash, Limits, Transaction, TransactionSignaturePayload,
    TransactionSignaturePayloadTaggedTransaction, WriteXdr,
};

use crate::envelope::EnvelopeError;

/// Hash of a V1 transaction (also used for V0, after conversion to V1).
pub fn tx_hash(network_id: [u8; 32], tx: &Transaction) -> Result<[u8; 32], EnvelopeError> {
    payload_hash(
        network_id,
        TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone()),
    )
}

/// Hash of a fee bump transaction.
pub fn fee_bump_hash(
    network_id: [u8; 32],
    tx: &FeeBumpTransaction,
) -> Result<[u8; 32], EnvelopeError> {
    payload_hash(
        network_id,
        TransactionSignaturePayloadTaggedTransaction::TxFeeBump(tx.clone()),
    )
}

fn payload_hash(
    network_id: [u8; 32],
    tagged: TransactionSignaturePayloadTaggedTransaction,
) -> Result<[u8; 32], EnvelopeError> {
    // The tagged union's discriminant is the 4-byte envelope type.
    let payload = TransactionSignaturePayload {
        network_id: Hash(network_id),
        tagged_transaction: tagged,
    };
    let bytes = payload.to_xdr(Limits::none())?;
    Ok(Sha256::digest(bytes).into())
}
