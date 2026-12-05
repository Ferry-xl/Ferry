//! Phase (a): classic fee bump relay against a local quickstart network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{collections::HashSet, sync::Arc, time::Duration};

use relay_api::{AppState, router};
use relay_stellar::{keys::Keypair, network::Network};
use relay_testkit::{
    PgEnv, StellarEnv,
    txbuilder::{TxSpec, now, payment_op, time_bounds},
};
use relay_worker::{monitor::BalanceMonitor, relayer::Relayer, worker};
use reqwest::StatusCode;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const ADMIN: &str = "test-admin-token";

struct Harness {
    stellar: StellarEnv,
    _pg: PgEnv,
    pool: relay_db::PgPool,
    base: String,
    key: String,
    sponsor: Arc<Keypair>,
    http: reqwest::Client,
    shutdown: CancellationToken,
}

impl Harness {
    async fn start() -> Self {
        let (stellar, pg) = tokio::join!(StellarEnv::start(), PgEnv::start());
        let (stellar, pg) = (stellar.unwrap(), pg.unwrap());
        let pool = relay_db::connect(&pg.url, 10).await.unwrap();
        relay_db::migrate(&pool).await.unwrap();
        let sponsor = Arc::new(stellar.funded_keypair().await.unwrap());

        let relayer = Relayer {
            pool: pool.clone(),
            horizon: stellar.horizon.clone(),
            sponsor: sponsor.clone(),
            validation: Arc::new(relay_core::validate::ValidationConfig {
                network: stellar.network.clone(),
                max_time_window_secs: 300,
                min_time_skew_secs: 5,
                forbidden_sources: HashSet::from([sponsor.public_key()]),
            }),
            inclusion_fee: 100,
        };
        let state = AppState {
            pool: pool.clone(),
            relayer: relayer.clone(),
            admin_token: Arc::new(SecretString::from(ADMIN)),
            max_fee: 100_000,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let shutdown = CancellationToken::new();
        let s = shutdown.clone();
        tokio::spawn(async move {
            axum::serve(listener, router(state))
                .with_graceful_shutdown(async move { s.cancelled().await })
                .await
        });
        tokio::spawn(worker::run(
            relayer,
            Duration::from_millis(250),
            shutdown.clone(),
        ));

        let http = reqwest::Client::new();
        let created: Value = http
            .post(format!("{base}/admin/v1/tenants"))
            .bearer_auth(ADMIN)
            .json(&json!({"name": "test-app"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let key = created["api_key"].as_str().unwrap().to_owned();
        Self {
            stellar,
            _pg: pg,
            pool,
            base,
            key,
            sponsor,
            http,
            shutdown,
        }
    }

    async fn submit(&self, xdr: &str, idem: Option<&str>) -> (StatusCode, Value) {
        let mut req = self
            .http
            .post(format!("{}/v1/transactions", self.base))
            .bearer_auth(&self.key)
            .json(&json!({ "xdr": xdr }));
        if let Some(k) = idem {
            req = req.header("Idempotency-Key", k);
        }
        let resp = req.send().await.unwrap();
        (resp.status(), resp.json().await.unwrap())
    }

    async fn wait_final(&self, id: &str) -> Value {
        for _ in 0..120 {
            let v: Value = self
                .http
                .get(format!("{}/v1/transactions/{id}", self.base))
                .bearer_auth(&self.key)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if v["status"] == "success" || v["status"] == "failed" {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("transaction {id} did not finalise");
    }

    fn net(&self) -> &Network {
        &self.stellar.network
    }
}

#[tokio::test]
async fn classic_relay() {
    let h = Harness::start().await;
    sponsored_payment_succeeds_and_user_pays_no_fee(&h).await;
    duplicate_and_idempotency(&h).await;
    rejects_invalid_inner_transactions(&h).await;
    network_rejection_maps_to_error(&h).await;
    failed_operation_is_final_and_charged(&h).await;
    health_reports_sponsor_balance(&h).await;
    h.shutdown.cancel();
}

async fn sponsored_payment_succeeds_and_user_pays_no_fee(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let dest = h.stellar.funded_keypair().await.unwrap();
    let user_before = h.stellar.native_balance(&user.address()).await.unwrap();
    let sponsor_before = h
        .stellar
        .native_balance(&h.sponsor.address())
        .await
        .unwrap();

    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    // Inner fee 0: the user offers nothing; the sponsor pays everything.
    let xdr = TxSpec::payment(seq, dest.public_key(), 5_000_000)
        .sign(&user, &[&user], h.net())
        .unwrap();
    let (status, body) = h.submit(&xdr, None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "pending");
    assert_eq!(body["fee_bump_fee"], 200);

    let fin = h.wait_final(body["id"].as_str().unwrap()).await;
    assert_eq!(fin["status"], "success", "{fin}");
    assert_eq!(fin["result_code"], "tx_success");
    let charged = fin["fee_charged"].as_i64().unwrap();
    assert!(charged > 0 && charged <= 200, "fee_charged {charged}");

    let user_after = h.stellar.native_balance(&user.address()).await.unwrap();
    let sponsor_after = h
        .stellar
        .native_balance(&h.sponsor.address())
        .await
        .unwrap();
    assert_eq!(
        user_before - user_after,
        5_000_000,
        "user must pay only the payment"
    );
    assert_eq!(
        sponsor_before - sponsor_after,
        charged,
        "sponsor pays the fee"
    );
}

async fn duplicate_and_idempotency(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let dest = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let a = TxSpec::payment(seq, dest.public_key(), 1)
        .sign(&user, &[&user], h.net())
        .unwrap();
    let b = TxSpec::payment(seq, dest.public_key(), 2)
        .sign(&user, &[&user], h.net())
        .unwrap();

    let (s1, first) = h.submit(&a, Some("order-1")).await;
    assert_eq!(s1, StatusCode::ACCEPTED, "{first}");
    let (s2, replay) = h.submit(&a, Some("order-1")).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(replay["id"], first["id"]);
    let (s3, reused) = h.submit(&b, Some("order-1")).await;
    assert_eq!(s3, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(reused["error"]["code"], "idempotency_key_reused");

    let (s4, dup) = h.submit(&a, None).await;
    assert_eq!(s4, StatusCode::CONFLICT);
    assert_eq!(dup["error"]["code"], "duplicate_transaction");
    assert_eq!(dup["error"]["transaction_id"], first["id"]);
    h.wait_final(first["id"].as_str().unwrap()).await;
}

async fn rejects_invalid_inner_transactions(h: &Harness) {
    let user = Keypair::from_raw(&rand_seed());
    let dest = [9u8; 32];
    let code = |b: &Value| b["error"]["code"].as_str().unwrap_or_default().to_owned();

    let mut sponsor_op = TxSpec::payment(1, dest, 1);
    sponsor_op
        .ops
        .push(payment_op(dest, 1, Some(h.sponsor.public_key())));
    let (s, b) = h
        .submit(&sponsor_op.sign(&user, &[&user], h.net()).unwrap(), None)
        .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::UNPROCESSABLE_ENTITY, "forbidden_source".into())
    );

    let as_source = TxSpec::payment(1, dest, 1)
        .sign(&h.sponsor, &[&h.sponsor], h.net())
        .unwrap();
    assert_eq!(
        code(&h.submit(&as_source, None).await.1),
        "forbidden_source"
    );

    let testnet = TxSpec::payment(1, dest, 1)
        .sign(&user, &[&user], &Network::testnet())
        .unwrap();
    // The account doesn't exist, so the on-chain signer fallback reports that instead.
    let c = code(&h.submit(&testnet, None).await.1);
    assert!(
        c == "bad_signature_or_network" || c == "source_account_missing",
        "{c}"
    );

    let funded = h.stellar.funded_keypair().await.unwrap();
    let wrong_net = TxSpec::payment(1, dest, 1)
        .sign(&funded, &[&funded], &Network::testnet())
        .unwrap();
    assert_eq!(
        code(&h.submit(&wrong_net, None).await.1),
        "bad_signature_or_network"
    );

    let mut no_bounds = TxSpec::payment(1, dest, 1);
    no_bounds.cond = relay_stellar::xdr::Preconditions::None;
    assert_eq!(
        code(
            &h.submit(&no_bounds.sign(&user, &[&user], h.net()).unwrap(), None)
                .await
                .1
        ),
        "missing_time_bounds"
    );

    let mut wide = TxSpec::payment(1, dest, 1);
    wide.cond = time_bounds(0, now() + 86_400);
    assert_eq!(
        code(
            &h.submit(&wide.sign(&user, &[&user], h.net()).unwrap(), None)
                .await
                .1
        ),
        "time_bounds_too_wide"
    );

    assert_eq!(code(&h.submit("AAAA", None).await.1), "malformed_xdr");

    let unauth = h
        .http
        .post(format!("{}/v1/transactions", h.base))
        .bearer_auth("rk_0000000000000000_nope")
        .json(&json!({"xdr": "AAAA"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
}

async fn network_rejection_maps_to_error(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 5;
    let xdr = TxSpec::payment(seq, [9u8; 32], 1)
        .sign(&user, &[&user], h.net())
        .unwrap();
    let (s, b) = h.submit(&xdr, None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["error"]["code"], "tx_bad_seq");
    let id = b["error"]["transaction_id"].as_str().unwrap();
    let fin = h.wait_final(id).await;
    assert_eq!(fin["status"], "failed");
    assert_eq!(
        fin["fee_charged"],
        Value::Null,
        "rejected transactions cost nothing"
    );
}

async fn failed_operation_is_final_and_charged(h: &Harness) {
    let user = h.stellar.funded_keypair().await.unwrap();
    let missing = Keypair::from_raw(&rand_seed());
    let seq = h.stellar.sequence(&user.address()).await.unwrap() + 1;
    let xdr = TxSpec::payment(seq, missing.public_key(), 1)
        .sign(&user, &[&user], h.net())
        .unwrap();
    let (s, b) = h.submit(&xdr, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    let fin = h.wait_final(b["id"].as_str().unwrap()).await;
    assert_eq!(fin["status"], "failed", "{fin}");
    assert_eq!(fin["result_code"], "tx_failed");
    assert_eq!(fin["op_codes"], json!(["payment_no_destination"]));
    assert!(fin["fee_charged"].as_i64().unwrap() > 0);
}

async fn health_reports_sponsor_balance(h: &Harness) {
    let mut monitor = BalanceMonitor {
        pool: h.pool.clone(),
        horizon: h.stellar.horizon.clone(),
        account: h.sponsor.address(),
        threshold_stroops: 1,
    };
    monitor.check().await.unwrap();
    let v: Value = h
        .http
        .get(format!("{}/health", h.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["sponsor_low_balance"], false);

    monitor.threshold_stroops = i64::MAX;
    monitor.check().await.unwrap();
    let v: Value = h
        .http
        .get(format!("{}/health", h.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["status"], "degraded");
    assert_eq!(v["sponsor_low_balance"], true);
}

fn rand_seed() -> [u8; 32] {
    rand::random()
}
