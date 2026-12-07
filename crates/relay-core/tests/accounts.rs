#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use relay_core::{
    accounts::{
        AccountTxError, CHANNEL_LABEL, Channels, build_channel_bootstrap, build_create_account,
        find_signature,
    },
    feebump::required_fee,
    validate::{ValidationConfig, ValidationError, validate, validate_internal},
};
use relay_stellar::{
    address::muxed_to_ed25519,
    envelope::encode_envelope,
    hash::tx_hash,
    keys::Keypair,
    network::Network,
    xdr::{OperationBody, Preconditions, TransactionEnvelope},
};

const NOW: u64 = 1_800_000_000;

fn kp(n: u8) -> Keypair {
    Keypair::from_raw(&[n; 32])
}

fn cfg(forbidden: &[[u8; 32]]) -> ValidationConfig {
    ValidationConfig {
        network: Network::testnet(),
        max_time_window_secs: 300,
        min_time_skew_secs: 5,
        forbidden_sources: forbidden.iter().copied().collect::<HashSet<_>>(),
    }
}

#[test]
fn channels_are_derived_from_the_sponsor() {
    let sponsor = kp(1);
    let ch = Channels::derive(&sponsor, 3);
    assert_eq!(ch.len(), 3);
    let keys = ch.public_keys();
    assert_eq!(keys[1], sponsor.derive(CHANNEL_LABEL, 1).public_key());
    assert_eq!(keys.iter().collect::<HashSet<_>>().len(), 3);
    assert!(!keys.contains(&sponsor.public_key()));
    assert!(ch.get(&keys[2]).is_some());
    assert!(ch.get(&sponsor.public_key()).is_none());
    assert!(Channels::derive(&sponsor, 0).is_empty());
}

#[test]
fn create_account_is_a_sponsorship_sandwich_from_the_channel() {
    let (net, channel, sponsor, user) = (Network::testnet(), kp(2), kp(1), kp(3));
    let t = build_create_account(
        &net,
        channel.public_key(),
        77,
        sponsor.public_key(),
        user.public_key(),
        NOW + 60,
    )
    .unwrap();

    assert_eq!(muxed_to_ed25519(&t.tx.source_account), channel.public_key());
    assert_eq!(t.tx.fee, 0, "the fee bump pays");
    assert_eq!(t.tx.seq_num.0, 77);
    let Preconditions::Time(tb) = &t.tx.cond else {
        panic!("time bounds expected")
    };
    assert_eq!(tb.max_time.0, NOW + 60);
    assert_eq!(t.hash, tx_hash(net.id(), &t.tx).unwrap());

    let ops = t.tx.operations.as_slice();
    let src = |i: usize| ops[i].source_account.as_ref().map(muxed_to_ed25519);
    assert!(matches!(
        &ops[0].body,
        OperationBody::BeginSponsoringFutureReserves(b)
            if relay_stellar::address::account_id_to_ed25519(&b.sponsored_id) == user.public_key()
    ));
    assert_eq!(src(0), Some(sponsor.public_key()));
    assert!(matches!(
        &ops[1].body,
        OperationBody::CreateAccount(c) if c.starting_balance == 0
    ));
    assert_eq!(src(1), Some(sponsor.public_key()));
    assert!(matches!(
        ops[2].body,
        OperationBody::EndSponsoringFutureReserves
    ));
    assert_eq!(src(2), Some(user.public_key()), "the new account must sign");
}

#[test]
fn internal_validation_allows_relay_sources_only_when_asked() {
    let (net, channel, sponsor, user) = (Network::testnet(), kp(2), kp(1), kp(3));
    let t = build_create_account(
        &net,
        channel.public_key(),
        1,
        sponsor.public_key(),
        user.public_key(),
        NOW + 60,
    )
    .unwrap();
    let sigs = [&channel, &sponsor, &user]
        .iter()
        .map(|k| k.sign_hash(&t.hash).unwrap())
        .collect();
    let xdr = encode_envelope(&TransactionEnvelope::Tx(t.with_signatures(sigs).unwrap())).unwrap();
    let c = cfg(&[channel.public_key(), sponsor.public_key()]);

    assert_eq!(
        validate(&xdr, &c, NOW).unwrap_err(),
        ValidationError::ForbiddenSource
    );
    let v = validate_internal(&xdr, &c, NOW).unwrap();
    assert_eq!(v.op_count, 3);
    assert_eq!(v.hash, t.hash);
    assert_eq!(required_fee(&v, 100).unwrap(), 400);
    // Time bounds are still enforced.
    assert_eq!(
        validate_internal(&xdr, &c, NOW + 61).unwrap_err(),
        ValidationError::Expired
    );
}

#[test]
fn find_signature_picks_the_accounts_signature() {
    let (user, other) = (kp(3), kp(4));
    let hash = [5u8; 32];
    let sigs = vec![
        other.sign_hash(&hash).unwrap(),
        user.sign_hash(&hash).unwrap(),
    ];
    assert_eq!(
        find_signature(&user.public_key(), &hash, &sigs),
        Some(sigs[1].clone())
    );
    assert_eq!(find_signature(&user.public_key(), &[6u8; 32], &sigs), None);
}

#[test]
fn bootstrap_fits_33_channels_per_transaction() {
    let net = Network::testnet();
    let sponsor = kp(1);
    let keys = Channels::derive(&sponsor, 34).public_keys();
    let t = build_channel_bootstrap(&net, sponsor.public_key(), 9, &keys[..33], 100, NOW).unwrap();
    assert_eq!(t.tx.operations.len(), 99);
    assert_eq!(t.tx.fee, 9_900);
    assert_eq!(muxed_to_ed25519(&t.tx.source_account), sponsor.public_key());
    assert!(matches!(
        build_channel_bootstrap(&net, sponsor.public_key(), 9, &keys, 100, NOW),
        Err(AccountTxError::TooManyOps)
    ));
}
