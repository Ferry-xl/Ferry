//! Phase (b): Soroban fee bump relay against a local quickstart network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Harness, MAX_RESOURCE_FEE};
use relay_stellar::xdr::TransactionExt;
use relay_testkit::soroban::{ensure_native_sac, prepare, sac_transfer_op, sign_tx};
use reqwest::StatusCode;

#[tokio::test]
async fn soroban_relay() {
    let h = Harness::start().await;
    let deployer = h.stellar.funded_keypair().await.unwrap();
    ensure_native_sac(&h.stellar, &deployer).await.unwrap();

    contract_call_succeeds_and_sponsor_pays_resources(&h).await;
    resource_fee_limit_is_enforced(&h).await;
    out_of_budget_call_fails_and_is_charged(&h).await;
    inner_fee_below_resource_fee_is_relayed(&h).await;
    h.shutdown.cancel();
}

async fn contract_call_succeeds_and_sponsor_pays_resources(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let dest = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let op = sac_transfer_op(h.net(), user.public_key(), dest.public_key(), 7_000_000).unwrap();
    // Inner fee = resource fee exactly: the user offers no inclusion fee.
    let tx = prepare(&h.stellar.rpc, &user, seq, op, 0).await.unwrap();
    let TransactionExt::V1(data) = &tx.ext else {
        panic!("not soroban")
    };
    let resource_fee = data.resource_fee;

    let user_before = h.stellar.native_balance(&user.address()).await.unwrap();
    let sponsor_before = h
        .stellar
        .native_balance(&h.sponsor.address())
        .await
        .unwrap();

    let (s, body) = h.submit(&sign_tx(tx, &user, h.net()).unwrap(), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["kind"], "soroban");
    assert_eq!(body["fee_bump_fee"], resource_fee + 200);

    let fin = h.wait_final(body["id"].as_str().unwrap()).await;
    assert_eq!(fin["status"], "success", "{fin}");
    let charged = fin["fee_charged"].as_i64().unwrap();
    assert!(
        charged > 0 && charged <= resource_fee + 200,
        "charged {charged}"
    );

    let user_after = h.stellar.native_balance(&user.address()).await.unwrap();
    let sponsor_after = h
        .stellar
        .native_balance(&h.sponsor.address())
        .await
        .unwrap();
    assert_eq!(
        user_before - user_after,
        7_000_000,
        "user pays only the transfer"
    );
    // fee_charged must be the final fee after the resource refund.
    assert_eq!(
        sponsor_before - sponsor_after,
        charged,
        "recorded fee matches the sponsor's real cost"
    );
}

async fn resource_fee_limit_is_enforced(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let dest = h.stellar.funded_keypair().await.unwrap();
    let op = sac_transfer_op(h.net(), user.public_key(), dest.public_key(), 1).unwrap();
    let mut tx = prepare(&h.stellar.rpc, &user, seq, op, 0).await.unwrap();
    if let TransactionExt::V1(d) = &mut tx.ext {
        d.resource_fee = MAX_RESOURCE_FEE + 1;
    }
    tx.fee = u32::try_from(MAX_RESOURCE_FEE + 1).unwrap();
    let (s, b) = h.submit(&sign_tx(tx, &user, h.net()).unwrap(), None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b["error"]["code"], "resource_fee_too_high");
}

async fn out_of_budget_call_fails_and_is_charged(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let dest = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let op = sac_transfer_op(h.net(), user.public_key(), dest.public_key(), 1).unwrap();
    let mut tx = prepare(&h.stellar.rpc, &user, seq, op, 0).await.unwrap();
    // Too few instructions: valid to submit, fails during execution.
    if let TransactionExt::V1(d) = &mut tx.ext {
        d.resources.instructions = 10;
    }
    let (s, b) = h.submit(&sign_tx(tx, &user, h.net()).unwrap(), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    let fin = h.wait_final(b["id"].as_str().unwrap()).await;
    assert_eq!(fin["status"], "failed", "{fin}");
    assert_eq!(fin["result_code"], "tx_failed");
    assert_eq!(
        fin["op_codes"][0],
        "invoke_host_function_resource_limit_exceeded"
    );
    assert!(fin["fee_charged"].as_i64().unwrap() > 0);
}

/// A fee-bumped Soroban inner transaction may declare a fee below its
/// resource fee (here 0); the outer fee covers resources and inclusion.
async fn inner_fee_below_resource_fee_is_relayed(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let dest = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let op = sac_transfer_op(h.net(), user.public_key(), dest.public_key(), 1).unwrap();
    let mut tx = prepare(&h.stellar.rpc, &user, seq, op, 0).await.unwrap();
    let TransactionExt::V1(d) = &tx.ext else {
        panic!()
    };
    let resource_fee = d.resource_fee;
    tx.fee = 0;
    let (s, b) = h.submit(&sign_tx(tx, &user, h.net()).unwrap(), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    assert_eq!(b["fee_bump_fee"], resource_fee + 200);
    let fin = h.wait_final(b["id"].as_str().unwrap()).await;
    assert_eq!(fin["status"], "success", "{fin}");
}
