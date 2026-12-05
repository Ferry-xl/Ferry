#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use relay_core::{
    feebump::{FeeBumpError, FeeLimits, build_fee_bump, checked_fee, required_fee},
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
        checked_fee(&high, 100, limits(500, 0)),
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

fn limits(max_inclusion_fee: i64, max_resource_fee: i64) -> FeeLimits {
    FeeLimits {
        max_inclusion_fee,
        max_resource_fee,
    }
}

mod soroban {
    use super::*;
    use relay_stellar::xdr::{
        AccountId, ContractId, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp,
        LedgerFootprint, PublicKey, ScAddress, ScSymbol, ScVal, SorobanAddressCredentials,
        SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, SorobanResources, SorobanTransactionData, SorobanTransactionDataExt,
    };

    const CONTRACT: [u8; 32] = [0xC0; 32];

    fn invoke(auth: Vec<SorobanAuthorizationEntry>) -> Operation {
        let args = InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(CONTRACT))),
            function_name: ScSymbol("transfer".try_into().unwrap()),
            args: VecM::default(),
        };
        Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::InvokeContract(args),
                auth: auth.try_into().unwrap(),
            }),
        }
    }

    fn address_auth(who: [u8; 32]) -> SorobanAuthorizationEntry {
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    who,
                )))),
                nonce: 1,
                signature_expiration_ledger: 100,
                signature: ScVal::Void,
            }),
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash(CONTRACT))),
                    function_name: ScSymbol("transfer".try_into().unwrap()),
                    args: VecM::default(),
                }),
                sub_invocations: VecM::default(),
            },
        }
    }

    fn soroban_tx(src: &Keypair, op: Operation, fee: u32, resource_fee: i64) -> Transaction {
        let mut t = tx(src, vec![op], tb(0, NOW + 60), fee);
        t.ext = TransactionExt::V1(SorobanTransactionData {
            ext: SorobanTransactionDataExt::V0,
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: VecM::default(),
                    read_write: VecM::default(),
                },
                instructions: 1000,
                disk_read_bytes: 0,
                write_bytes: 0,
            },
            resource_fee,
        });
        t
    }

    #[test]
    fn extracts_contract_and_computes_fee() {
        let (user, sponsor) = (kp(1), kp(2));
        let c = cfg(&sponsor);
        let v = validate(
            &sign(
                soroban_tx(&user, invoke(vec![]), 50_000, 50_000),
                &user,
                &c.network,
            ),
            &c,
            NOW,
        )
        .unwrap();
        assert_eq!(
            v.kind,
            TxKind::Soroban {
                resource_fee: 50_000
            }
        );
        assert_eq!(v.contract_id, Some(CONTRACT));
        assert_eq!(v.host_function, Some("InvokeContract"));
        // resource fee + base rate * (1 op + the bump)
        assert_eq!(required_fee(&v, 100).unwrap(), 50_200);
        assert_eq!(checked_fee(&v, 100, limits(1_000, 50_000)).unwrap(), 50_200);
        assert!(matches!(
            checked_fee(&v, 100, limits(1_000, 49_999)),
            Err(FeeBumpError::ResourceFeeTooHigh {
                required: 50_000,
                limit: 49_999
            })
        ));
    }

    #[test]
    fn inner_fee_below_resource_fee_is_accepted() {
        let (user, sponsor) = (kp(1), kp(2));
        let c = cfg(&sponsor);
        let x = sign(
            soroban_tx(&user, invoke(vec![]), 0, 50_000),
            &user,
            &c.network,
        );
        let v = validate(&x, &c, NOW).unwrap();
        assert_eq!(required_fee(&v, 100).unwrap(), 50_200);
        let neg = sign(soroban_tx(&user, invoke(vec![]), 0, -1), &user, &c.network);
        assert_eq!(
            validate(&neg, &c, NOW).unwrap_err(),
            ValidationError::BadSorobanFee
        );
    }

    #[test]
    fn sponsor_in_auth_entry_is_rejected() {
        let (user, sponsor) = (kp(1), kp(2));
        let c = cfg(&sponsor);
        let ok = sign(
            soroban_tx(
                &user,
                invoke(vec![address_auth(kp(3).public_key())]),
                100,
                50,
            ),
            &user,
            &c.network,
        );
        assert!(validate(&ok, &c, NOW).is_ok());
        let bad = sign(
            soroban_tx(
                &user,
                invoke(vec![address_auth(sponsor.public_key())]),
                100,
                50,
            ),
            &user,
            &c.network,
        );
        assert_eq!(
            validate(&bad, &c, NOW).unwrap_err(),
            ValidationError::ForbiddenAuthAddress
        );
    }

    #[test]
    fn soroban_op_needs_soroban_data_and_single_op() {
        let (user, sponsor) = (kp(1), kp(2));
        let c = cfg(&sponsor);
        let no_data = sign(
            tx(&user, vec![invoke(vec![])], tb(0, NOW + 60), 100),
            &user,
            &c.network,
        );
        assert_eq!(
            validate(&no_data, &c, NOW).unwrap_err(),
            ValidationError::SorobanOpCount
        );
        let mut two = soroban_tx(&user, invoke(vec![]), 100, 50);
        two.operations = vec![invoke(vec![]), payment([3; 32], None)]
            .try_into()
            .unwrap();
        assert_eq!(
            validate(&sign(two, &user, &c.network), &c, NOW).unwrap_err(),
            ValidationError::SorobanOpCount
        );
    }
}
