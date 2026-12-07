//! Shared integration test harness: API + worker against quickstart and Postgres.
#![allow(dead_code)]

use std::{collections::HashSet, sync::Arc, time::Duration};

use relay_api::{AppState, router};
use relay_core::{accounts::Channels, feebump::FeeLimits};
use relay_stellar::{keys::Keypair, network::Network};
use relay_testkit::{PgEnv, StellarEnv};
use relay_worker::{
    channels::Bootstrap,
    relayer::Relayer,
    webhooks::{Dispatcher, WebhookSigner, http_client},
    worker,
};
use reqwest::StatusCode;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

pub const ADMIN: &str = "test-admin-token";
pub const MAX_RESOURCE_FEE: i64 = 50_000_000;
pub const CHANNELS: u32 = 2;
pub const WEBHOOK_KEY: &str = "test-webhook-key-at-least-32-bytes-long";

pub struct Harness {
    pub stellar: StellarEnv,
    pub _pg: PgEnv,
    pub pool: relay_db::PgPool,
    pub base: String,
    pub key: String,
    pub sponsor: Arc<Keypair>,
    pub channels: Arc<Channels>,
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
        let channels = Arc::new(Channels::derive(&sponsor, CHANNELS));
        Bootstrap {
            pool: &pool,
            horizon: &stellar.horizon,
            network: &stellar.network,
            sponsor: &sponsor,
            channels: &channels,
            fee_per_op: 100,
        }
        .run()
        .await
        .unwrap();
        let mut forbidden: HashSet<[u8; 32]> = channels.public_keys().into_iter().collect();
        forbidden.insert(sponsor.public_key());

        let relayer = Relayer {
            pool: pool.clone(),
            horizon: stellar.horizon.clone(),
            rpc: stellar.rpc.clone(),
            sponsor: sponsor.clone(),
            validation: Arc::new(relay_core::validate::ValidationConfig {
                network: stellar.network.clone(),
                max_time_window_secs: 300,
                min_time_skew_secs: 5,
                forbidden_sources: forbidden,
            }),
            inclusion_fee: 100,
        };
        let signer = Arc::new(WebhookSigner::new(&SecretString::from(WEBHOOK_KEY)).unwrap());
        let state = AppState {
            pool: pool.clone(),
            relayer: relayer.clone(),
            admin_token: Arc::new(SecretString::from(ADMIN)),
            fee_limits: FeeLimits {
                max_inclusion_fee: 100_000,
                max_resource_fee: MAX_RESOURCE_FEE,
            },
            channels: channels.clone(),
            account_ttl_secs: 60,
            rate_limits: Default::default(),
            webhooks: Some(signer.clone()),
            // Test receivers listen on 127.0.0.1 over http.
            webhook_allow_insecure: true,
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
        tokio::spawn(
            Dispatcher {
                pool: pool.clone(),
                client: http_client(true).unwrap(),
                signer,
                allow_insecure: true,
            }
            .run(Duration::from_millis(250), shutdown.clone()),
        );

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
            channels,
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

    /// Creates another tenant; returns `(tenant_id, api_key)`.
    pub async fn new_tenant(&self, name: &str) -> (String, String) {
        let v: Value = self
            .http
            .post(format!("{}/admin/v1/tenants", self.base))
            .bearer_auth(ADMIN)
            .json(&json!({ "name": name }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        (
            v["tenant_id"].as_str().unwrap().to_owned(),
            v["api_key"].as_str().unwrap().to_owned(),
        )
    }

    /// `PATCH /admin/v1/tenants/{id}/policy`.
    pub async fn patch_policy(&self, tenant: &str, patch: Value) -> (StatusCode, Value) {
        let resp = self
            .http
            .patch(format!("{}/admin/v1/tenants/{tenant}/policy", self.base))
            .bearer_auth(ADMIN)
            .json(&patch)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    /// JSON POST to `path` as the tenant holding `key`. Returns the response.
    pub async fn post_as(&self, key: &str, path: &str, body: Value) -> reqwest::Response {
        self.http
            .post(format!("{}{path}", self.base))
            .bearer_auth(key)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    /// GET `path` as the tenant holding `key`.
    pub async fn get_as(&self, key: &str, path: &str) -> Value {
        self.http
            .get(format!("{}{path}", self.base))
            .bearer_auth(key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// Authenticated JSON POST to `path`.
    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.key)
            .json(&body)
            .send()
            .await
            .unwrap();
        (resp.status(), resp.json().await.unwrap())
    }

    /// Authenticated GET of `path`.
    pub async fn get(&self, path: &str) -> Value {
        self.http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    pub fn net(&self) -> &Network {
        &self.stellar.network
    }
}
