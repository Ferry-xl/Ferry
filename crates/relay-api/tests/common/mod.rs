//! Shared integration test harness: API + worker against quickstart and Postgres.
#![allow(dead_code)]

use std::{collections::HashSet, sync::Arc, time::Duration};

use relay_api::{AppState, router};
use relay_core::feebump::FeeLimits;
use relay_stellar::{keys::Keypair, network::Network};
use relay_testkit::{PgEnv, StellarEnv};
use relay_worker::{relayer::Relayer, worker};
use reqwest::StatusCode;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

pub const ADMIN: &str = "test-admin-token";
pub const MAX_RESOURCE_FEE: i64 = 50_000_000;

pub struct Harness {
    pub stellar: StellarEnv,
    pub _pg: PgEnv,
    pub pool: relay_db::PgPool,
    pub base: String,
    pub key: String,
    pub sponsor: Arc<Keypair>,
    pub http: reqwest::Client,
    pub shutdown: CancellationToken,
}

impl Harness {
    pub async fn start() -> Self {
        let (stellar, pg) = tokio::join!(StellarEnv::start(), PgEnv::start());
        let (stellar, pg) = (stellar.unwrap(), pg.unwrap());
        let pool = relay_db::connect(&pg.url, 10).await.unwrap();
        relay_db::migrate(&pool).await.unwrap();
        let sponsor = Arc::new(stellar.funded_keypair().await.unwrap());

        let relayer = Relayer {
            pool: pool.clone(),
            horizon: stellar.horizon.clone(),
            rpc: stellar.rpc.clone(),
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
            fee_limits: FeeLimits {
                max_inclusion_fee: 100_000,
                max_resource_fee: MAX_RESOURCE_FEE,
            },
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

    pub async fn submit(&self, xdr: &str, idem: Option<&str>) -> (StatusCode, Value) {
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

    pub async fn wait_final(&self, id: &str) -> Value {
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

    pub fn net(&self) -> &Network {
        &self.stellar.network
    }
}
