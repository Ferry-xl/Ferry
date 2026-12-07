#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use relay_core::{
    policy::{Policy, PolicyError, is_operation_name},
    validate::{TxKind, ValidatedTx},
};
use relay_stellar::xdr::{
    Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction, TransactionExt,
    TransactionV1Envelope, Uint256, VecM,
};

fn tx(
    op_types: Vec<&'static str>,
    kind: TxKind,
    host: Option<&'static str>,
    contract: Option<[u8; 32]>,
) -> ValidatedTx {
    ValidatedTx {
        envelope: TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([1; 32])),
                fee: 0,
                seq_num: SequenceNumber(1),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        },
        hash: [0; 32],
        source: [1; 32],
        op_count: u32::try_from(op_types.len()).unwrap(),
        op_types,
        kind,
        max_time: 0,
        contract_id: contract,
        host_function: host,
    }
}

fn classic(ops: Vec<&'static str>) -> ValidatedTx {
    tx(ops, TxKind::Classic, None, None)
}

fn call(contract: Option<[u8; 32]>, host: &'static str) -> ValidatedTx {
    tx(
        vec!["InvokeHostFunction"],
        TxKind::Soroban { resource_fee: 1 },
        Some(host),
        contract,
    )
}

#[test]
fn default_policy_allows_everything_but_limits_spend() {
    let p = Policy::default();
    assert!(
        p.check(&classic(vec!["Payment", "ChangeTrust"]), i64::MAX)
            .is_ok()
    );
    assert!(p.check(&call(None, "CreateContract"), 1).is_ok());
    assert_eq!(p.daily_fee_budget, Some(1_000_000_000));
    assert_eq!(p.max_outer_fee(5_000), 5_000);
}

#[test]
fn operation_allow_list_names_the_first_offender() {
    let p = Policy {
        allowed_operations: Some(HashSet::from(["Payment".to_owned()])),
        ..Policy::default()
    };
    assert!(p.check(&classic(vec!["Payment", "Payment"]), 200).is_ok());
    assert_eq!(
        p.check(&classic(vec!["Payment", "SetOptions"]), 200),
        Err(PolicyError::OperationNotAllowed("SetOptions"))
    );
}

#[test]
fn soroban_switch_and_contract_allow_list() {
    let off = Policy {
        allow_soroban: false,
        ..Policy::default()
    };
    assert_eq!(
        off.check(&call(Some([1; 32]), "InvokeContract"), 1),
        Err(PolicyError::SorobanNotAllowed)
    );
    assert!(off.check(&classic(vec!["Payment"]), 1).is_ok());

    let only = Policy {
        allowed_contracts: Some(HashSet::from([[1; 32]])),
        ..Policy::default()
    };
    assert!(
        only.check(&call(Some([1; 32]), "InvokeContract"), 1)
            .is_ok()
    );
    assert_eq!(
        only.check(&call(Some([2; 32]), "InvokeContract"), 1),
        Err(PolicyError::ContractNotAllowed)
    );
    // Deployments have no contract to match.
    assert_eq!(
        only.check(&call(None, "CreateContract"), 1),
        Err(PolicyError::ContractNotAllowed)
    );
    // Classic transactions are unaffected by the contract list.
    assert!(only.check(&classic(vec!["Payment"]), 1).is_ok());
}

#[test]
fn per_transaction_fee_cap_also_caps_rebumps() {
    let p = Policy {
        max_fee_per_tx: Some(1_000),
        ..Policy::default()
    };
    assert!(p.check(&classic(vec!["Payment"]), 1_000).is_ok());
    assert_eq!(
        p.check(&classic(vec!["Payment"]), 1_001),
        Err(PolicyError::FeeOverLimit {
            fee: 1_001,
            limit: 1_000
        })
    );
    assert_eq!(p.max_outer_fee(5_000), 1_000);
    assert_eq!(p.max_outer_fee(500), 500);
}

#[test]
fn operation_names_match_xdr() {
    assert!(is_operation_name("Payment"));
    assert!(is_operation_name("InvokeHostFunction"));
    assert!(!is_operation_name("payment"));
}
