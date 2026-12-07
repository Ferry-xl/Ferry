//! Conversions between strkeys and XDR account types.

use stellar_strkey::ed25519::{MuxedAccount as StrMuxed, PublicKey as StrPublicKey};
use stellar_xdr::{AccountId, MuxedAccount, PublicKey, Uint256};

#[derive(Debug, thiserror::Error)]
#[error("invalid Stellar address")]
pub struct InvalidAddress;

/// Raw ed25519 key of a muxed or plain account; muxing is ignored.
pub fn muxed_to_ed25519(m: &MuxedAccount) -> [u8; 32] {
    match m {
        MuxedAccount::Ed25519(Uint256(k)) => *k,
        MuxedAccount::MuxedEd25519(med) => med.ed25519.0,
    }
}

pub fn account_id_to_ed25519(a: &AccountId) -> [u8; 32] {
    let AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k))) = a;
    *k
}

pub fn ed25519_to_account_id(k: [u8; 32]) -> AccountId {
    AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k)))
}

/// Encodes a raw key as a `G...` address.
pub fn encode_g(k: &[u8; 32]) -> String {
    StrPublicKey(*k).to_string().as_str().to_owned()
}

/// Encodes a contract ID as a `C...` address.
pub fn encode_contract(id: &[u8; 32]) -> String {
    stellar_strkey::Contract(*id)
        .to_string()
        .as_str()
        .to_owned()
}

/// Parses a `C...` contract address.
pub fn parse_contract(s: &str) -> Result<[u8; 32], InvalidAddress> {
    stellar_strkey::Contract::from_string(s)
        .map(|c| c.0)
        .map_err(|_| InvalidAddress)
}

/// Parses a `G...` address or `M...` muxed address to its raw ed25519 key.
pub fn parse_account(s: &str) -> Result<[u8; 32], InvalidAddress> {
    if let Ok(pk) = StrPublicKey::from_string(s) {
        return Ok(pk.0);
    }
    StrMuxed::from_string(s)
        .map(|m| m.ed25519)
        .map_err(|_| InvalidAddress)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_g_address() {
        let g = "GDLWWFBT2UOC7DJ3ZDIGP5GUHX42KDDQFAT3LBPQSU2G5NOB2AISDYEM";
        let k = parse_account(g).unwrap();
        assert_eq!(encode_g(&k), g);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_account("GABC").is_err());
    }
}
