#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Hash and signature checks against real testnet transactions.

use relay_stellar::{
    address::{muxed_to_ed25519, parse_account},
    envelope::{any_valid_signature, decode_envelope, encode_envelope, into_v1},
    hash::{fee_bump_hash, tx_hash},
    network::Network,
    xdr::{FeeBumpTransactionInnerTx, TransactionEnvelope},
};

#[derive(serde::Deserialize)]
struct Fixtures {
    network_passphrase: String,
    transactions: Vec<Fixture>,
}

#[derive(serde::Deserialize)]
struct Fixture {
    hash: String,
    inner_hash: Option<String>,
    fee_account: String,
    envelope_xdr: String,
}

fn fixtures() -> Fixtures {
    serde_json::from_str(include_str!("fixtures/testnet_txs.json")).unwrap()
}

#[test]
fn hashes_match_horizon() {
    let f = fixtures();
    let net = Network::new(&f.network_passphrase);
    assert!(!f.transactions.is_empty());
    for t in &f.transactions {
        let env = decode_envelope(&t.envelope_xdr).unwrap();
        // Round trip must be byte-identical or hashes and signatures would drift.
        assert_eq!(encode_envelope(&env).unwrap(), t.envelope_xdr);
        let ours = match &env {
            TransactionEnvelope::TxFeeBump(fb) => {
                let FeeBumpTransactionInnerTx::Tx(inner) = &fb.tx.inner_tx;
                let inner_hash = tx_hash(net.id(), &inner.tx).unwrap();
                assert_eq!(
                    Some(hex::encode(inner_hash)),
                    t.inner_hash,
                    "inner {}",
                    t.hash
                );
                fee_bump_hash(net.id(), &fb.tx).unwrap()
            }
            other => tx_hash(net.id(), &into_v1(other.clone()).unwrap().tx).unwrap(),
        };
        assert_eq!(hex::encode(ours), t.hash);
        // Cross-check against stellar-xdr's own implementation.
        assert_eq!(env.hash(net.id()).unwrap(), ours);
    }
}

#[test]
fn signatures_verify_and_fail_on_wrong_network() {
    let f = fixtures();
    let net = Network::new(&f.network_passphrase);
    let public = Network::new(relay_stellar::network::PUBLIC_PASSPHRASE);
    let mut checked = 0;
    for t in &f.transactions {
        let env = decode_envelope(&t.envelope_xdr).unwrap();
        match &env {
            TransactionEnvelope::TxFeeBump(fb) => {
                let fee_src = parse_account(&t.fee_account).unwrap();
                let h = fee_bump_hash(net.id(), &fb.tx).unwrap();
                assert!(any_valid_signature(&[fee_src], &h, &fb.signatures));
                let wrong = fee_bump_hash(public.id(), &fb.tx).unwrap();
                assert!(!any_valid_signature(&[fee_src], &wrong, &fb.signatures));
                checked += 1;
            }
            other => {
                let v1 = into_v1(other.clone()).unwrap();
                let src = muxed_to_ed25519(&v1.tx.source_account);
                // Only check when the source signed (multisig txs may not).
                let h = tx_hash(net.id(), &v1.tx).unwrap();
                if any_valid_signature(&[src], &h, &v1.signatures) {
                    let wrong = tx_hash(public.id(), &v1.tx).unwrap();
                    assert!(!any_valid_signature(&[src], &wrong, &v1.signatures));
                    checked += 1;
                }
            }
        }
    }
    assert!(
        checked >= 3,
        "only {checked} fixtures had verifiable signatures"
    );
}

#[test]
fn sign_then_verify_roundtrip() {
    let kp = relay_stellar::keys::Keypair::from_raw(&[7u8; 32]);
    let h = [9u8; 32];
    let sig = kp.sign_hash(&h).unwrap();
    assert!(any_valid_signature(&[kp.public_key()], &h, &[sig]));
}
