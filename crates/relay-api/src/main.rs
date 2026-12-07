//! Relay API server. With `--all-in-one` it also runs the worker and balance monitor.

use std::{collections::HashSet, sync::Arc, time::Duration};

use anyhow::Context;
use relay_api::{AppState, router};
use relay_core::accounts::Channels;
use relay_stellar::{
    horizon::HorizonClient,
    keys::{EnvSecretSource, Keypair, SecretSource},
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
    let _telemetry = telemetry::init("relay-api")?;
    let all_in_one = std::env::args().any(|a| a == "--all-in-one");
    let s = Settings::from_env()?;
    let secrets = EnvSecretSource;
    let sponsor = Arc::new(Keypair::load(&secrets, &s.sponsor_secret_name).await?);
    let admin_token = Arc::new(secrets.secret(&s.admin_token_name).await?);

    let pool = relay_db::connect(&s.database_url, 20)
        .await
        .context("database")?;
    relay_db::migrate(&pool).await.context("migrations")?;
    let horizon = HorizonClient::new(&s.horizon_url, Duration::from_secs(10))?;
    let rpc = RpcClient::new(&s.rpc_url, Duration::from_secs(10))?;
    let rpc_net = rpc.network().await.context("rpc unreachable")?;
    anyhow::ensure!(
        rpc_net.passphrase == s.network.passphrase(),
        "rpc serves a different network than RELAY_NETWORK_PASSPHRASE"
    );
    let root = horizon.root().await.context("horizon unreachable")?;
    anyhow::ensure!(
        root.network_passphrase == s.network.passphrase(),
        "horizon serves a different network than RELAY_NETWORK_PASSPHRASE"
    );

    let channels = Arc::new(Channels::derive(&sponsor, s.channel_count));
    if all_in_one {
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
    }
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
    let webhooks = webhook_signer(&secrets, &s.webhook_key_name)
        .await?
        .map(Arc::new);
    let state = AppState {
        pool: pool.clone(),
        relayer: relayer.clone(),
        admin_token,
        fee_limits: s.fee_limits(),
        channels,
        account_ttl_secs: s.account_ttl_secs,
        rate_limits: Default::default(),
        webhooks: webhooks.clone(),
        webhook_allow_insecure: s.webhook_allow_insecure,
    };

    let shutdown = CancellationToken::new();
    let mut background = Vec::new();
    if all_in_one {
        background.push(tokio::spawn(worker::run(
            relayer,
            s.poll_interval,
            shutdown.clone(),
        )));
        if let Some(signer) = webhooks {
            background.push(tokio::spawn(
                Dispatcher {
                    pool: pool.clone(),
                    client: http_client(s.webhook_allow_insecure)?,
                    signer,
                    allow_insecure: s.webhook_allow_insecure,
                }
                .run(s.poll_interval, shutdown.clone()),
            ));
        }
        let monitor = BalanceMonitor {
            pool,
            horizon,
            account: sponsor.address(),
            threshold_stroops: s.low_balance_stroops,
        };
        background.push(tokio::spawn(
            monitor.run(s.balance_check_interval, shutdown.clone()),
        ));
    }

    let listener = tokio::net::TcpListener::bind(s.bind).await?;
    info!(addr = %s.bind, sponsor = %sponsor.address(), all_in_one, "relay-api listening");
    let server_shutdown = shutdown.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router(state))
            .with_graceful_shutdown(async move { server_shutdown.cancelled().await })
            .await
    });

    shutdown_signal().await;
    info!("shutdown requested, draining in-flight requests");
    shutdown.cancel();
    let drained = tokio::time::timeout(s.shutdown_grace, async {
        let _ = server.await;
        for t in background {
            let _ = t.await;
        }
    })
    .await;
    if drained.is_err() {
        warn!("shutdown grace period elapsed with requests still in flight");
    }
    Ok(())
}
