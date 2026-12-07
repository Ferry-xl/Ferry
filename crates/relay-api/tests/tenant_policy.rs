//! Phase (d): tenant policy, budgets and rate limits.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{ADMIN, Harness};
use relay_stellar::{
    address::encode_contract,
    envelope::{decode_envelope, encode_envelope, into_v1},
    hash::tx_hash,
    keys::Keypair,
    xdr::{
        BumpSequenceOp, Operation, OperationBody, SequenceNumber, TransactionEnvelope,
        TransactionV1Envelope,
    },
};
use relay_testkit::{
    soroban::{ensure_native_sac, native_sac_id, prepare, sac_transfer_op, sign_tx},
    txbuilder::TxSpec,
};
use reqwest::StatusCode;
use serde_json::{Value, json};

#[tokio::test]
async fn tenant_policy() {
    let h = Harness::start().await;
    let deployer = h.stellar.funded_keypair().await.unwrap();
    ensure_native_sac(&h.stellar, &deployer).await.unwrap();

    default_policy_and_admin_validation(&h).await;
    operation_allow_list(&h).await;
    soroban_and_contract_rules(&h).await;
    per_transaction_fee_cap(&h).await;
    daily_budget_holds_and_settles_fees(&h).await;
    sponsored_account_cap(&h).await;
    rate_limit(&h).await;
    h.shutdown.cancel();
}

async fn default_policy_and_admin_validation(h: &Harness) {
    let (tenant, key) = h.new_tenant("defaults").await;
    let p: Value = h
        .http
        .get(format!("{}/admin/v1/tenants/{tenant}/policy", h.base))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p["daily_fee_budget_stroops"], 1_000_000_000, "{p}");
    assert_eq!(p["max_sponsored_accounts"], 100);
    assert_eq!(p["allowed_operations"], Value::Null);
    assert_eq!(p["rate_per_sec"], 10);

    let usage = h.get_as(&key, "/v1/usage").await;
    assert_eq!(usage["fee_stroops"], 0, "{usage}");
    assert_eq!(usage["daily_fee_budget_stroops"], 1_000_000_000);

    let code = |v: &(StatusCode, Value)| (v.0, v.1["error"]["code"].clone());
    let r = h
        .patch_policy(&tenant, json!({"allowed_operations": ["Paymnt"]}))
        .await;
    assert_eq!(
        code(&r),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("invalid_policy"))
    );
    let r = h
        .patch_policy(&tenant, json!({"allowed_contracts": ["GABC"]}))
        .await;
    assert_eq!(
        code(&r),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("invalid_policy"))
    );
    let r = h.patch_policy(&tenant, json!({"rate_per_sec": 0})).await;
    assert_eq!(
        code(&r),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("invalid_policy"))
    );
    let r = h.patch_policy(&tenant, json!({"no_such_field": 1})).await;
    assert_eq!(r.0, StatusCode::UNPROCESSABLE_ENTITY);

    // Omitted fields are kept; null lifts a limit.
    let (s, p) = h
        .patch_policy(&tenant, json!({"daily_fee_budget_stroops": null}))
        .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["daily_fee_budget_stroops"], Value::Null);
    assert_eq!(p["max_sponsored_accounts"], 100);

    let unknown = h
        .patch_policy(&uuid::Uuid::new_v4().to_string(), json!({}))
        .await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    let not_admin = h
        .http
        .patch(format!("{}/admin/v1/tenants/{tenant}/policy", h.base))
        .bearer_auth(&key)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(not_admin.status(), StatusCode::UNAUTHORIZED);
}

async fn operation_allow_list(h: &Harness) {
    let (tenant, key) = h.new_tenant("bump-only").await;
    let (s, _) = h
        .patch_policy(&tenant, json!({"allowed_operations": ["BumpSequence"]}))
        .await;
    assert_eq!(s, StatusCode::OK);

    let user = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let pay = TxSpec::payment(seq, [9; 32], 1)
        .sign(&user, &[&user], h.net())
        .unwrap();
    let r = h
        .post_as(&key, "/v1/transactions", json!({"xdr": pay}))
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let b: Value = r.json().await.unwrap();
    assert_eq!(b["error"]["code"], "operation_not_allowed", "{b}");

    let r = h
        .post_as(
            &key,
            "/v1/transactions",
            json!({"xdr": bump(h, &user, seq)}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let id = r.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(wait_final(h, &key, &id).await["status"], "success");
}

async fn soroban_and_contract_rules(h: &Harness) {
    let (tenant, key) = h.new_tenant("contracts").await;
    let user = h.stellar.funded_keypair().await.unwrap();
    let dest = h.stellar.funded_keypair().await.unwrap();
    let call = || async {
        let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
        let op = sac_transfer_op(h.net(), user.public_key(), dest.public_key(), 1).unwrap();
        let tx = prepare(&h.stellar.rpc, &user, seq, op, 0).await.unwrap();
        let xdr = sign_tx(tx, &user, h.net()).unwrap();
        let r = h
            .post_as(&key, "/v1/transactions", json!({"xdr": xdr}))
            .await;
        (r.status(), r.json::<Value>().await.unwrap())
    };

    h.patch_policy(&tenant, json!({"allow_soroban": false}))
        .await;
    let (s, b) = call().await;
    assert_eq!(
        (s, b["error"]["code"].clone()),
        (StatusCode::FORBIDDEN, json!("soroban_not_allowed"))
    );

    let other = encode_contract(&[7; 32]);
    h.patch_policy(
        &tenant,
        json!({"allow_soroban": true, "allowed_contracts": [other]}),
    )
    .await;
    let (s, b) = call().await;
    assert_eq!(
        (s, b["error"]["code"].clone()),
        (StatusCode::FORBIDDEN, json!("contract_not_allowed"))
    );

    let sac = encode_contract(&native_sac_id(h.net()).unwrap());
    let (_, p) = h
        .patch_policy(&tenant, json!({"allowed_contracts": [other, sac]}))
        .await;
    assert_eq!(p["allowed_contracts"][1], sac);
    let (s, b) = call().await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    assert_eq!(
        wait_final(h, &key, b["id"].as_str().unwrap()).await["status"],
        "success"
    );
}

async fn per_transaction_fee_cap(h: &Harness) {
    let (tenant, key) = h.new_tenant("fee-cap").await;
    // A one-operation fee bump costs 200 at the default inclusion fee.
    h.patch_policy(&tenant, json!({"max_fee_per_tx_stroops": 150}))
        .await;
    let user = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let r = h
        .post_as(
            &key,
            "/v1/transactions",
            json!({"xdr": bump(h, &user, seq)}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "fee_over_tenant_limit"
    );
}

async fn daily_budget_holds_and_settles_fees(h: &Harness) {
    let (tenant, key) = h.new_tenant("budget").await;
    h.patch_policy(&tenant, json!({"daily_fee_budget_stroops": 400}))
        .await;
    let user = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap();

    // First: holds 200, settles to fee_charged.
    let r = h
        .post_as(
            &key,
            "/v1/transactions",
            json!({"xdr": bump(h, &user, seq + 1)}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let first = r.json::<Value>().await.unwrap();
    let fin = wait_final(h, &key, first["id"].as_str().unwrap()).await;
    let charged = fin["fee_charged"].as_i64().unwrap();
    let usage = h.get_as(&key, "/v1/usage").await;
    assert_eq!(usage["fee_stroops"], charged, "{usage}");
    assert_eq!(usage["transactions"], 1);

    // Second fits exactly when the first was charged its full 200.
    assert_eq!(charged, 200);
    let r = h
        .post_as(
            &key,
            "/v1/transactions",
            json!({"xdr": bump(h, &user, seq + 2)}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let second = r.json::<Value>().await.unwrap();

    // Third would exceed the budget (open fees count).
    let r = h
        .post_as(
            &key,
            "/v1/transactions",
            json!({"xdr": bump(h, &user, seq + 3)}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = r.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=86_400).contains(&retry));
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "budget_exceeded"
    );
    wait_final(h, &key, second["id"].as_str().unwrap()).await;

    // Raising the budget takes effect immediately.
    h.patch_policy(&tenant, json!({"daily_fee_budget_stroops": 1_000}))
        .await;
    let r = h
        .post_as(
            &key,
            "/v1/transactions",
            json!({"xdr": bump(h, &user, seq + 3)}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);
}

async fn sponsored_account_cap(h: &Harness) {
    let (tenant, key) = h.new_tenant("accounts").await;
    h.patch_policy(&tenant, json!({"max_sponsored_accounts": 1}))
        .await;

    let user = Keypair::from_raw(&rand::random());
    let r = h
        .post_as(&key, "/v1/accounts", json!({"account": user.address()}))
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let prepared = r.json::<Value>().await.unwrap();
    let id = prepared["id"].as_str().unwrap();
    let signed = sign_prepared(prepared["xdr"].as_str().unwrap(), &user, h);
    let r = h
        .post_as(
            &key,
            &format!("/v1/accounts/{id}/submit"),
            json!({"xdr": signed}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);

    let r = h
        .post_as(
            &key,
            "/v1/accounts",
            json!({"account": Keypair::from_raw(&rand::random()).address()}),
        )
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "account_limit_reached"
    );

    for _ in 0..120 {
        if h.get_as(&key, &format!("/v1/accounts/{id}")).await["status"] == "success" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let usage = h.get_as(&key, "/v1/usage").await;
    assert_eq!(usage["sponsored_accounts"], 1, "{usage}");
    assert_eq!(usage["max_sponsored_accounts"], 1);
}

async fn rate_limit(h: &Harness) {
    let (tenant, key) = h.new_tenant("slow").await;
    h.patch_policy(&tenant, json!({"rate_per_sec": 1, "rate_burst": 2}))
        .await;
    let mut statuses = Vec::new();
    for _ in 0..3 {
        let r = h
            .post_as(&key, "/v1/transactions", json!({"xdr": "AAAA"}))
            .await;
        statuses.push((r.status(), r.headers().get("retry-after").is_some()));
    }
    assert_eq!(
        statuses,
        vec![
            (StatusCode::UNPROCESSABLE_ENTITY, false),
            (StatusCode::UNPROCESSABLE_ENTITY, false),
            (StatusCode::TOO_MANY_REQUESTS, true),
        ]
    );
    // Status reads are not rate limited.
    assert!(h.get_as(&key, "/v1/usage").await["fee_stroops"].is_number());
    // Other tenants are unaffected.
    let r = h
        .post_as(&h.key, "/v1/transactions", json!({"xdr": "AAAA"}))
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// A no-op BumpSequence from `user` at `seq`, inner fee 0.
fn bump(h: &Harness, user: &Keypair, seq: i64) -> String {
    let mut spec = TxSpec::payment(seq, [0; 32], 1);
    spec.ops = vec![Operation {
        source_account: None,
        body: OperationBody::BumpSequence(BumpSequenceOp {
            bump_to: SequenceNumber(0),
        }),
    }];
    spec.sign(user, &[user], h.net()).unwrap()
}

fn sign_prepared(xdr: &str, kp: &Keypair, h: &Harness) -> String {
    let env = into_v1(decode_envelope(xdr).unwrap()).unwrap();
    let hash = tx_hash(h.net().id(), &env.tx).unwrap();
    encode_envelope(&TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: env.tx,
        signatures: vec![kp.sign_hash(&hash).unwrap()].try_into().unwrap(),
    }))
    .unwrap()
}

async fn wait_final(h: &Harness, key: &str, id: &str) -> Value {
    for _ in 0..120 {
        let v = h.get_as(key, &format!("/v1/transactions/{id}")).await;
        if v["status"] == "success" || v["status"] == "failed" {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("transaction {id} did not finalise");
}
