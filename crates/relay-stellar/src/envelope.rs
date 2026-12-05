//! Decoding, normalising and encoding transaction envelopes.

use ed25519_dalek::{Signature as DalekSig, Verifier, VerifyingKey};
use stellar_xdr::{
    DecoratedSignature, Limits, ReadXdr, Transaction, TransactionEnvelope, TransactionV1Envelope,
    WriteXdr,
};

/// Max accepted envelope size; Stellar caps transactions well below this.
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;
const MAX_XDR_DEPTH: u32 = 500;

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("malformed transaction XDR")]
    Xdr(#[from] stellar_xdr::Error),
    #[error("fee bump envelopes cannot be relayed; send the inner transaction")]
    AlreadyFeeBump,
    #[error("envelope exceeds {MAX_ENVELOPE_BYTES} bytes")]
    TooLarge,
}

fn limits() -> Limits {
    Limits {
        depth: MAX_XDR_DEPTH,
        len: MAX_ENVELOPE_BYTES,
    }
}

pub fn decode_envelope(b64: &str) -> Result<TransactionEnvelope, EnvelopeError> {
    // base64 expands 3 bytes to 4, so this bounds the decoded size.
    if b64.len() > MAX_ENVELOPE_BYTES / 3 * 4 + 4 {
        return Err(EnvelopeError::TooLarge);
    }
    Ok(TransactionEnvelope::from_xdr_base64(b64.trim(), limits())?)
}

pub fn encode_envelope(env: &TransactionEnvelope) -> Result<String, EnvelopeError> {
    Ok(env.to_xdr_base64(Limits::none())?)
}

/// Returns a V1 envelope. V0 converts losslessly: its signatures cover the V1 hash.
pub fn into_v1(env: TransactionEnvelope) -> Result<TransactionV1Envelope, EnvelopeError> {
    match env {
        TransactionEnvelope::Tx(e) => Ok(e),
        TransactionEnvelope::TxV0(e) => Ok(TransactionV1Envelope {
            tx: Transaction::from(e.tx),
            signatures: e.signatures,
        }),
        TransactionEnvelope::TxFeeBump(_) => Err(EnvelopeError::AlreadyFeeBump),
    }
}

/// Last four bytes of a public key, used as the signature hint.
pub fn signature_hint(public_key: &[u8; 32]) -> [u8; 4] {
    [
        public_key[28],
        public_key[29],
        public_key[30],
        public_key[31],
    ]
}

/// True if `sig` is a valid ed25519 signature of `hash` by `public_key`.
pub fn verify_signature(public_key: &[u8; 32], hash: &[u8; 32], sig: &DecoratedSignature) -> bool {
    if sig.hint.0 != signature_hint(public_key) {
        return false;
    }
    let Ok(bytes) = <[u8; 64]>::try_from(sig.signature.0.as_slice()) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    vk.verify(hash, &DalekSig::from_bytes(&bytes)).is_ok()
}

/// True if any signature in `sigs` verifies for any key in `signers`.
pub fn any_valid_signature(
    signers: &[[u8; 32]],
    hash: &[u8; 32],
    sigs: &[DecoratedSignature],
) -> bool {
    sigs.iter()
        .any(|s| signers.iter().any(|k| verify_signature(k, hash, s)))
}
