//! Background worker: polls open transactions and monitors the sponsor balance.

use std::{collections::HashSet, sync::Arc, time::Duration};

use anyhow::Context;
use relay_stellar::{
    horizon::HorizonClient,
    keys::{EnvSecretSource, Keypair},
    rpc::RpcClient,
};
use relay_worker::{
    config::Settings, monitor::BalanceMonitor, relayer::Relayer, shutdown_signal, telemetry, worker,
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _telemetry = telemetry::init("relay-worker")?;
    let s = Settings::from_env()?;
    let sponsor = Arc::new(Keypair::load(&EnvSecretSource, &s.sponsor_secret_name).await?);
    let pool = relay_db::connect(&s.database_url, 10)
        .await
        .context("database")?;
    relay_db::migrate(&pool).await.context("migrations")?;
    let horizon = HorizonClient::new(&s.horizon_url, Duration::from_secs(10))?;
    let rpc = RpcClient::new(&s.rpc_url, Duration::from_secs(10))?;

    let relayer = Relayer {
        pool: pool.clone(),
        horizon: horizon.clone(),
        rpc,
        validation: Arc::new(s.validation(HashSet::from([sponsor.public_key()]))),
        sponsor: sponsor.clone(),
        inclusion_fee: s.inclusion_fee,
    };
    let monitor = BalanceMonitor {
        pool,
        horizon,
        account: sponsor.address(),
        threshold_stroops: s.low_balance_stroops,
    };

    let shutdown = CancellationToken::new();
    let w = tokio::spawn(worker::run(relayer, s.poll_interval, shutdown.clone()));
    let m = tokio::spawn(monitor.run(s.balance_check_interval, shutdown.clone()));
    info!(sponsor = %sponsor.address(), "relay-worker running");

    shutdown_signal().await;
    info!("shutdown requested, finishing in-flight work");
    shutdown.cancel();
    if tokio::time::timeout(s.shutdown_grace, async {
        let _ = tokio::join!(w, m);
    })
    .await
    .is_err()
    {
        warn!("shutdown grace period elapsed with work still running");
    }
    Ok(())
}
