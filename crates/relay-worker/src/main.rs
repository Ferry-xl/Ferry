//! Background worker: polls open transactions and monitors the sponsor balance.

use std::{collections::HashSet, sync::Arc, time::Duration};

use relay_core::accounts::Channels;

use anyhow::Context;
use relay_stellar::{
    horizon::HorizonClient,
    keys::{EnvSecretSource, Keypair},
    rpc::RpcClient,
};
use relay_worker::{
    channels::Bootstrap,
    config::{Settings, webhook_signer},
    monitor::BalanceMonitor,
    relayer::Relayer,
    shutdown_signal, telemetry,
    webhooks::{Dispatcher, http_client},
    worker,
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

    let channels = Channels::derive(&sponsor, s.channel_count);
    Bootstrap {
        pool: &pool,
        horizon: &horizon,
        network: &s.network,
        sponsor: &sponsor,
        channels: &channels,
        fee_per_op: u32::try_from(s.inclusion_fee)?,
    }
    .run()
    .await
    .context("channel accounts")?;
    let mut forbidden: HashSet<[u8; 32]> = channels.public_keys().into_iter().collect();
    forbidden.insert(sponsor.public_key());

    let relayer = Relayer {
        pool: pool.clone(),
        horizon: horizon.clone(),
        rpc,
        validation: Arc::new(s.validation(forbidden)),
        sponsor: sponsor.clone(),
        inclusion_fee: s.inclusion_fee,
    };
    let monitor = BalanceMonitor {
        pool: pool.clone(),
        horizon,
        account: sponsor.address(),
        threshold_stroops: s.low_balance_stroops,
    };

    let signer = webhook_signer(&EnvSecretSource, &s.webhook_key_name).await?;

    let shutdown = CancellationToken::new();
    let w = tokio::spawn(worker::run(relayer, s.poll_interval, shutdown.clone()));
    let m = tokio::spawn(monitor.run(s.balance_check_interval, shutdown.clone()));
    let d = match signer {
        Some(signer) => tokio::spawn(
            Dispatcher {
                pool: pool.clone(),
                client: http_client(s.webhook_allow_insecure)?,
                signer: Arc::new(signer),
                allow_insecure: s.webhook_allow_insecure,
            }
            .run(s.poll_interval, shutdown.clone()),
        ),
        None => tokio::spawn(async {}),
    };
    info!(sponsor = %sponsor.address(), "relay-worker running");

    shutdown_signal().await;
    info!("shutdown requested, finishing in-flight work");
    shutdown.cancel();
    if tokio::time::timeout(s.shutdown_grace, async {
        let _ = tokio::join!(w, m, d);
    })
    .await
    .is_err()
    {
        warn!("shutdown grace period elapsed with work still running");
    }
    Ok(())
}
