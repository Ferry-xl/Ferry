//! Phase (c): sponsored account creation through channel accounts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{CHANNELS, Harness};
use relay_stellar::{
    envelope::{decode_envelope, encode_envelope, into_v1},
    hash::tx_hash,
    keys::Keypair,
    network::Network,
    xdr::{
        BumpSequenceOp, Operation, OperationBody, SequenceNumber, TransactionEnvelope,
        TransactionV1Envelope,
    },
};
use relay_testkit::txbuilder::TxSpec;
use reqwest::StatusCode;
use serde_json::{Value, json};

#[tokio::test]
async fn sponsored_accounts() {
    let h = Harness::start().await;
    channels_hold_no_xlm_and_are_sponsored(&h).await;
    creates_account_with_zero_balance(&h).await;
    rejects_bad_requests(&h).await;
    channels_cannot_be_used_by_clients(&h).await;
    concurrent_creations_use_separate_channels(&h).await;
    busy_channels_return_503(&h).await;
    h.shutdown.cancel();
}

async fn channels_hold_no_xlm_and_are_sponsored(h: &Harness) {
    for addr in h.channels.addresses() {
        let acct = h.stellar.horizon.account(&addr).await.unwrap().unwrap();
        assert_eq!(acct.native_stroops(), Some(0), "channel {addr} holds XLM");
        assert_eq!(acct.sponsor.as_deref(), Some(h.sponsor.address().as_str()));
    }
    let health = health(h).await;
    assert_eq!(health["channels"]["ready"], CHANNELS, "{health}");
    assert_eq!(health["channels"]["leased"], 0);
}

async fn creates_account_with_zero_balance(h: &Harness) {
    let user = Keypair::from_raw(&rand::random());
    let sponsor_before = h
        .stellar
        .horizon
        .account(&h.sponsor.address())
        .await
        .unwrap()
        .unwrap();

    let (s, prepared) = h
        .post("/v1/accounts", json!({"account": user.address()}))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{prepared}");
    assert_eq!(prepared["status"], "prepared");
    assert_eq!(prepared["network_passphrase"], h.net().passphrase());
    let id = prepared["id"].as_str().unwrap();
    assert_eq!(health(h).await["channels"]["leased"], 1);

    let signed = sign_prepared(prepared["xdr"].as_str().unwrap(), &user, h.net());
    let (s, submitted) = h
        .post(&format!("/v1/accounts/{id}/submit"), json!({"xdr": signed}))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{submitted}");
    assert_eq!(submitted["transaction"]["kind"], "create_account");
    // 3 operations plus the fee bump, at 100 stroops each.
    assert_eq!(submitted["transaction"]["fee_bump_fee"], 400);
    assert!(
        submitted.get("xdr").is_none(),
        "xdr is only shown while prepared"
    );

    let fin = wait_account(h, id).await;
    assert_eq!(fin["status"], "success", "{fin}");
    assert_eq!(fin["transaction"]["result_code"], "tx_success");

    let acct = h
        .stellar
        .horizon
        .account(&user.address())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acct.native_stroops(), Some(0));
    assert_eq!(acct.sponsor.as_deref(), Some(h.sponsor.address().as_str()));

    // Sponsoring locks reserves but spends nothing beyond the fee.
    let sponsor_after = h
        .stellar
        .horizon
        .account(&h.sponsor.address())
        .await
        .unwrap()
        .unwrap();
    let charged = fin["transaction"]["fee_charged"].as_i64().unwrap();
    assert_eq!(
        sponsor_before.native_stroops().unwrap() - sponsor_after.native_stroops().unwrap(),
        charged
    );
    assert_eq!(
        sponsor_after.num_sponsoring,
        sponsor_before.num_sponsoring + 2
    );
    assert_eq!(health(h).await["channels"]["leased"], 0, "channel released");

    // Submitting again is a no-op returning the same transaction.
    let (s, again) = h
        .post(&format!("/v1/accounts/{id}/submit"), json!({"xdr": signed}))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(again["transaction"]["id"], fin["transaction"]["id"]);

    // The new account holds no XLM, yet can transact through the relay.
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let mut spec = TxSpec::payment(seq, [0; 32], 1);
    spec.ops = vec![Operation {
        source_account: None,
        body: OperationBody::BumpSequence(BumpSequenceOp {
            bump_to: SequenceNumber(0),
        }),
    }];
    let (s, b) = h
        .submit(&spec.sign(&user, &[&user], h.net()).unwrap(), None)
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    let tx = h.wait_final(b["id"].as_str().unwrap()).await;
    assert_eq!(tx["status"], "success", "{tx}");

    // An existing account cannot be created again.
    let (s, b) = h
        .post("/v1/accounts", json!({"account": user.address()}))
        .await;
    assert_eq!(
        (s, b["error"]["code"].clone()),
        (StatusCode::CONFLICT, json!("account_exists"))
    );
}

async fn rejects_bad_requests(h: &Harness) {
    let code = |b: &Value| b["error"]["code"].as_str().unwrap_or_default().to_owned();

    let (s, b) = h.post("/v1/accounts", json!({"account": "GABC"})).await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::UNPROCESSABLE_ENTITY, "invalid_account".into())
    );
    let (_, b) = h
        .post(
            "/v1/accounts",
            json!({"account": h.channels.addresses()[0]}),
        )
        .await;
    assert_eq!(code(&b), "forbidden_account");

    let user = Keypair::from_raw(&rand::random());
    let (s, prepared) = h
        .post("/v1/accounts", json!({"account": user.address()}))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{prepared}");
    let id = prepared["id"].as_str().unwrap();
    let xdr = prepared["xdr"].as_str().unwrap();
    let path = format!("/v1/accounts/{id}/submit");

    let stranger = Keypair::from_raw(&rand::random());
    let (_, b) = h
        .post(
            &path,
            json!({"xdr": sign_prepared(xdr, &stranger, h.net())}),
        )
        .await;
    assert_eq!(code(&b), "bad_signature_or_network");

    let (_, b) = h
        .post(
            &path,
            json!({"xdr": sign_prepared(xdr, &user, &Network::testnet())}),
        )
        .await;
    assert_eq!(code(&b), "bad_signature_or_network");

    // Any change to the prepared transaction is refused, even if signed.
    let mut env = into_v1(decode_envelope(xdr).unwrap()).unwrap();
    env.tx.fee = 1_000;
    let tampered = encode_envelope(&TransactionEnvelope::Tx(env)).unwrap();
    let (_, b) = h
        .post(
            &path,
            json!({"xdr": sign_prepared(&tampered, &user, h.net())}),
        )
        .await;
    assert_eq!(code(&b), "transaction_mismatch");

    let (_, b) = h.post(&path, json!({"xdr": "AAAA"})).await;
    assert_eq!(code(&b), "malformed_xdr");

    let missing = h
        .http
        .get(format!("{}/v1/accounts/{}", h.base, uuid::Uuid::new_v4()))
        .bearer_auth(&h.key)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Finish the request so its channel is released for later tests.
    let (s, b) = h
        .post(&path, json!({"xdr": sign_prepared(xdr, &user, h.net())}))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    assert_eq!(wait_account(h, id).await["status"], "success");
}

async fn channels_cannot_be_used_by_clients(h: &Harness) {
    let channel = h.channels.iter().next().unwrap();
    let seq = h.stellar.sequence(&channel.address()).await.unwrap() + 1;
    let xdr = TxSpec::payment(seq, [9; 32], 1)
        .sign(channel, &[channel], h.net())
        .unwrap();
    let (s, b) = h.submit(&xdr, None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b["error"]["code"], "forbidden_source");
}

async fn concurrent_creations_use_separate_channels(h: &Harness) {
    let users: Vec<Keypair> = (0..CHANNELS)
        .map(|_| Keypair::from_raw(&rand::random()))
        .collect();
    let mut prepared = Vec::new();
    for u in &users {
        let (s, p) = h
            .post("/v1/accounts", json!({"account": u.address()}))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{p}");
        prepared.push(p);
    }
    let submits = users.iter().zip(&prepared).map(|(u, p)| {
        let signed = sign_prepared(p["xdr"].as_str().unwrap(), u, h.net());
        let path = format!("/v1/accounts/{}/submit", p["id"].as_str().unwrap());
        async move { h.post(&path, json!({"xdr": signed})).await }
    });
    for (s, b) in futures::future::join_all(submits).await {
        assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    }
    for p in &prepared {
        let fin = wait_account(h, p["id"].as_str().unwrap()).await;
        assert_eq!(fin["status"], "success", "{fin}");
    }
    for u in &users {
        assert!(
            h.stellar
                .horizon
                .account(&u.address())
                .await
                .unwrap()
                .is_some()
        );
    }
}

async fn busy_channels_return_503(h: &Harness) {
    for _ in 0..CHANNELS {
        let u = Keypair::from_raw(&rand::random());
        let (s, b) = h
            .post("/v1/accounts", json!({"account": u.address()}))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
    }
    let u = Keypair::from_raw(&rand::random());
    let (s, b) = h
        .post("/v1/accounts", json!({"account": u.address()}))
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_eq!(b["error"]["code"], "no_channel_available");
}

/// Adds `kp`'s signature to a prepared transaction, signed for `net`.
fn sign_prepared(xdr: &str, kp: &Keypair, net: &Network) -> String {
    let env = into_v1(decode_envelope(xdr).unwrap()).unwrap();
    let hash = tx_hash(net.id(), &env.tx).unwrap();
    let mut sigs = env.signatures.to_vec();
    sigs.push(kp.sign_hash(&hash).unwrap());
    encode_envelope(&TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: env.tx,
        signatures: sigs.try_into().unwrap(),
    }))
    .unwrap()
}

async fn wait_account(h: &Harness, id: &str) -> Value {
    for _ in 0..120 {
        let v = h.get(&format!("/v1/accounts/{id}")).await;
        if v["status"] == "success" || v["status"] == "failed" {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("account request {id} did not finalise");
}

async fn health(h: &Harness) -> Value {
    h.http
        .get(format!("{}/health", h.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}
