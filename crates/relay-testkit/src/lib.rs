//! Test environment: a local Stellar network and Postgres.
//!
//! Set `RELAY_TEST_HORIZON_URL` / `RELAY_TEST_DATABASE_URL` to reuse running
//! services (e.g. `docker compose up`); otherwise containers are started.

pub mod soroban;
pub mod txbuilder;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use relay_stellar::{
    horizon::HorizonClient,
    keys::Keypair,
    network::{Network, STANDALONE_PASSPHRASE},
    rpc::RpcClient,
};
use testcontainers_modules::{
    postgres::Postgres,
    testcontainers::{
        ContainerAsync, GenericImage, ImageExt,
        core::{ContainerPort, WaitFor},
        runners::AsyncRunner,
    },
};

pub struct StellarEnv {
    pub horizon_url: String,
    pub network: Network,
    pub horizon: HorizonClient,
    pub rpc: RpcClient,
    _container: Option<ContainerAsync<GenericImage>>,
}

impl StellarEnv {
    pub async fn start() -> Result<Self> {
        let (url, container) = match std::env::var("RELAY_TEST_HORIZON_URL") {
            Ok(u) => (u, None),
            Err(_) => {
                let c = GenericImage::new("stellar/quickstart", "latest")
                    .with_exposed_port(ContainerPort::Tcp(8000))
                    .with_wait_for(WaitFor::Nothing)
                    .with_cmd(["--local", "--enable", "core,horizon,rpc"])
                    .with_startup_timeout(Duration::from_secs(300))
                    .start()
                    .await
                    .context("starting stellar/quickstart")?;
                let port = c.get_host_port_ipv4(8000).await?;
                (format!("http://127.0.0.1:{port}"), Some(c))
            }
        };
        let horizon = HorizonClient::new(&url, Duration::from_secs(15))?;
        let rpc = RpcClient::new(format!("{url}/rpc"), Duration::from_secs(15))?;
        let env = Self {
            rpc,
            horizon_url: url,
            network: Network::new(STANDALONE_PASSPHRASE),
            horizon,
            _container: container,
        };
        env.wait_ready().await?;
        Ok(env)
    }

    /// Waits until Horizon is ingesting and friendbot can fund accounts.
    async fn wait_ready(&self) -> Result<()> {
        let probe = Keypair::from_raw(&rand::random());
        for _ in 0..180 {
            if self
                .horizon
                .root()
                .await
                .is_ok_and(|r| r.core_latest_ledger > 2)
                && self.fund(&probe.address()).await.is_ok()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        bail!("local network did not become ready")
    }

    /// Funds an account with friendbot (10,000 XLM).
    pub async fn fund(&self, address: &str) -> Result<()> {
        let resp = reqwest::get(format!("{}/friendbot?addr={address}", self.horizon_url)).await?;
        if !resp.status().is_success() {
            bail!("friendbot returned {}", resp.status());
        }
        // Friendbot can answer before Horizon has ingested the ledger.
        for _ in 0..50 {
            if self.horizon.account(address).await?.is_some() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        bail!("funded account {address} never appeared in Horizon")
    }

    /// A new random keypair funded by friendbot.
    pub async fn funded_keypair(&self) -> Result<Keypair> {
        let kp = Keypair::from_raw(&rand::random());
        self.fund(&kp.address()).await?;
        Ok(kp)
    }

    pub async fn sequence(&self, address: &str) -> Result<i64> {
        Ok(self
            .horizon
            .account(address)
            .await?
            .context("account not found")?
            .sequence)
    }

    pub async fn native_balance(&self, address: &str) -> Result<i64> {
        self.horizon
            .account(address)
            .await?
            .and_then(|a| a.native_stroops())
            .context("no native balance")
    }
}

pub struct PgEnv {
    pub url: String,
    _container: Option<ContainerAsync<Postgres>>,
}

impl PgEnv {
    /// Starts Postgres (or reuses one) and creates a fresh database.
    pub async fn start() -> Result<Self> {
        let (admin_url, container) = match std::env::var("RELAY_TEST_DATABASE_URL") {
            Ok(u) => (u, None),
            Err(_) => {
                let c = Postgres::default().with_tag("17-alpine").start().await?;
                let port = c.get_host_port_ipv4(5432).await?;
                (
                    format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres"),
                    Some(c),
                )
            }
        };
        let db = format!("relay_test_{}", uuid::Uuid::new_v4().simple());
        let admin = sqlx::PgPool::connect(&admin_url).await?;
        // db is generated from a UUID, never from input.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db}")))
            .execute(&admin)
            .await?;
        admin.close().await;
        let base = admin_url
            .rsplit_once('/')
            .map(|(b, _)| b)
            .context("database url has no path")?;
        Ok(Self {
            url: format!("{base}/{db}"),
            _container: container,
        })
    }
}
