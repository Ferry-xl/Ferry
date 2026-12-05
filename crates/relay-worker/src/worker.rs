//! Polls open transactions until they are final.

use std::time::Duration;

use relay_db::transactions as txs;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::relayer::Relayer;

const BATCH: i64 = 32;
/// Rows are leased for this long; a crashed worker's rows become due again after it.
const LEASE_SECS: f64 = 30.0;

/// Runs until `shutdown` fires. The batch in progress always completes.
pub async fn run(relayer: Relayer, interval: Duration, shutdown: CancellationToken) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    info!("transaction worker started");
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            _ = tick.tick() => {}
        }
        if let Err(e) = run_batch(&relayer).await {
            error!(error = %e, "worker batch failed");
        }
    }
    info!("transaction worker stopped");
}

/// Processes one batch of due rows. Returns how many were processed.
pub async fn run_batch(relayer: &Relayer) -> Result<usize, relay_db::Error> {
    let rows = txs::claim_due(&relayer.pool, BATCH, LEASE_SECS).await?;
    let n = rows.len();
    let mut set = JoinSet::new();
    for row in rows {
        let r = relayer.clone();
        set.spawn(async move {
            if let Err(e) = r.process(&row).await {
                error!(tx_id = %row.id, error = %e, "processing failed");
            }
        });
    }
    while set.join_next().await.is_some() {}
    Ok(n)
}
