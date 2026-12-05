#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use relay_core::{
    feebump::{FeeBumpError, build_fee_bump, checked_fee, required_fee},
    validate::{TxKind, ValidationConfig, ValidationError, check_signatures, validate},
};
use relay_stellar::{
    envelope::{any_valid_signature, encode_envelope},
    hash::{fee_bump_hash, tx_hash},
    keys::Keypair,
    network::Network,
    xdr::{
        Asset, Memo, MuxedAccount, Operation, OperationBody, PaymentOp, Preconditions,
        SequenceNumber, TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
        TransactionV1Envelope, Uint256, VecM,
    },
};

const NOW: u64 = 1_800_000_000;

fn kp(n: u8) -> Keypair {
    Keypair::from_raw(&[n; 32])
}

fn payment(dest: [u8; 32], source: Option<[u8; 32]>) -> Operation {
    Operation {
        source_account: source.map(|k| MuxedAccount::Ed25519(Uint256(k))),
        body: OperationBody::Payment(PaymentOp {
            destination: MuxedAccount::Ed25519(Uint256(dest)),
            asset: Asset::Native,
            amount: 10_000_000,
        }),
    }
}

fn tx(src: &Keypair, ops: Vec<Operation>, cond: Preconditions, fee: u32) -> Transaction {
    Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(src.public_key())),
        fee,
        seq_num: SequenceNumber(42),
        cond,
        memo: Memo::None,
        operations: VecM::try_from(ops).unwrap(),
        ext: TransactionExt::V0,
    }
}

fn tb(min: u64, max: u64) -> Preconditions {
    Preconditions::Time(TimeBounds {
        min_time: TimePoint(min),
        max_time: TimePoint(max),
    })
}

fn sign(tx: Transaction, signer: &Keypair, net: &Network) -> String {
    let h = tx_hash(net.id(), &tx).unwrap();
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::try_from(vec![signer.sign_hash(&h).unwrap()]).unwrap(),
    });
    encode_envelope(&env).unwrap()
}

fn cfg(sponsor: &Keypair) -> ValidationConfig {
    ValidationConfig {
        network: Network::standalone(),
        max_time_window_secs: 300,
        min_time_skew_secs: 5,
        forbidden_sources: HashSet::from([sponsor.public_key()]),
    }
}

#[test]
fn accepts_valid_payment_and_checks_network() {
    let (user, sponsor) = (kp(1), kp(2));
    let c = cfg(&sponsor);
    let xdr = sign(
        tx(&user, vec![payment([3; 32], None)], tb(0, NOW + 60), 100),
        &user,
        &c.network,
    );
    let v = validate(&xdr, &c, NOW).unwrap();
    assert_eq!(v.source, user.public_key());
    assert_eq!(v.kind, TxKind::Classic);
    assert_eq!(v.op_types, vec!["Payment"]);
    check_signatures(&v, &v.signer_candidates()).unwrap();
}

#[test]
fn rejects_signature_for_other_network() {
    let (user, sponsor) = (kp(1), kp(2));
    let c = cfg(&sponsor);
    let xdr = sign(
        tx(&user, vec![payment([3; 32], None)], tb(0, NOW + 60), 100),
        &user,
        &Network::testnet(),
    );
    let v = validate(&xdr, &c, NOW).unwrap();
    assert_eq!(
        check_signatures(&v, &v.signer_candidates()),
        Err(ValidationError::WrongNetworkOrBadSignature)
    );
}

#[test]
fn rejects_sponsor_as_tx_or_op_source() {
    let (user, sponsor) = (kp(1), kp(2));
    let c = cfg(&sponsor);
    let as_tx = sign(
        tx(&sponsor, vec![payment([3; 32], None)], tb(0, NOW + 60), 100),
        &sponsor,
        &c.network,
    );
    assert_eq!(
        validate(&as_tx, &c, NOW).unwrap_err(),
        ValidationError::ForbiddenSource
    );
    let as_op = sign(
        tx(
            &user,
            vec![
                payment([3; 32], None),
                payment([3; 32], Some(sponsor.public_key())),
            ],
            tb(0, NOW + 60),
            200,
        ),
        &user,
        &c.network,
    );
    assert_eq!(
        validate(&as_op, &c, NOW).unwrap_err(),
        ValidationError::ForbiddenSource
    );
}

#[test]
fn rejects_bad_time_bounds() {
    let (user, sponsor) = (kp(1), kp(2));
    let c = cfg(&sponsor);
    let mk = |cond| {
        sign(
            tx(&user, vec![payment([3; 32], None)], cond, 100),
            &user,
            &c.network,
        )
    };
    let cases = [
        (Preconditions::None, ValidationError::MissingTimeBounds),
        (tb(0, 0), ValidationError::MissingTimeBounds),
        (tb(0, NOW + 3600), ValidationError::TimeBoundsTooWide(300)),
        (tb(0, NOW - 1), ValidationError::Expired),
        (tb(NOW + 120, NOW + 200), ValidationError::TooEarly),
    ];
    for (cond, want) in cases {
        assert_eq!(validate(&mk(cond), &c, NOW).unwrap_err(), want);
    }
}

#[test]
fn rejects_unsigned_and_garbage() {
    let sponsor = kp(2);
    let c = cfg(&sponsor);
    assert_eq!(
        validate("not-xdr", &c, NOW).unwrap_err(),
        ValidationError::Malformed
    );
    let unsigned = encode_envelope(&TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: tx(&kp(1), vec![payment([3; 32], None)], tb(0, NOW + 60), 100),
        signatures: VecM::default(),
    }))
    .unwrap();
    assert_eq!(
        validate(&unsigned, &c, NOW).unwrap_err(),
        ValidationError::Unsigned
    );
}

#[test]
fn fee_math_and_limits() {
    let (user, sponsor) = (kp(1), kp(2));
    let c = cfg(&sponsor);
    // Inner fee 0: outer pays base rate for 2 ops + the bump.
    let zero = validate(
        &sign(
            tx(
                &user,
                vec![payment([3; 32], None), payment([4; 32], None)],
                tb(0, NOW + 60),
                0,
            ),
            &user,
            &c.network,
        ),
        &c,
        NOW,
    )
    .unwrap();
    assert_eq!(required_fee(&zero, 100).unwrap(), 300);
    // Inner rate 250/op exceeds base, so outer must match it, rounded up.
    let high = validate(
        &sign(
            tx(
                &user,
                vec![payment([3; 32], None), payment([4; 32], None)],
                tb(0, NOW + 60),
                501,
            ),
            &user,
            &c.network,
        ),
        &c,
        NOW,
    )
    .unwrap();
    assert_eq!(required_fee(&high, 100).unwrap(), 251 * 3);
    assert!(matches!(
        checked_fee(&high, 100, 500),
        Err(FeeBumpError::FeeTooHigh {
            required: 753,
            limit: 500
        })
    ));
}

#[test]
fn fee_bump_is_signed_by_sponsor() {
    let (user, sponsor) = (kp(1), kp(2));
    let c = cfg(&sponsor);
    let v = validate(
        &sign(
            tx(&user, vec![payment([3; 32], None)], tb(0, NOW + 60), 100),
            &user,
            &c.network,
        ),
        &c,
        NOW,
    )
    .unwrap();
    let fb = build_fee_bump(&v, &sponsor, &c.network, 200).unwrap();
    let TransactionEnvelope::TxFeeBump(env) = &fb.envelope else {
        panic!("not a fee bump");
    };
    assert_eq!(fee_bump_hash(c.network.id(), &env.tx).unwrap(), fb.hash);
    assert!(any_valid_signature(
        &[sponsor.public_key()],
        &fb.hash,
        &env.signatures
    ));
    assert_eq!(env.tx.fee, 200);
}
