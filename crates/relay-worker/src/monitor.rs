//! Sponsor balance monitoring. The threshold applies to the balance above the
//! sponsor's minimum, which grows by the base reserve for every entry it sponsors.

use std::time::Duration;

use relay_db::{PgPool, sponsor};
use relay_stellar::horizon::HorizonClient;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

#[derive(Clone)]
pub struct BalanceMonitor {
    pub pool: PgPool,
    pub horizon: HorizonClient,
    pub account: String,
    pub threshold_stroops: i64,
}

impl BalanceMonitor {
    /// Checks once and stores the result. Returns the available balance in stroops.
    pub async fn check(&self) -> anyhow::Result<i64> {
        let acct = self
            .horizon
            .account(&self.account)
            .await?
            .ok_or_else(|| anyhow::anyhow!("sponsor account does not exist"))?;
        let balance = acct
            .native_stroops()
            .ok_or_else(|| anyhow::anyhow!("sponsor has no native balance"))?;
        let base_reserve = self.horizon.base_reserve().await?;
        let available = balance.saturating_sub(acct.min_balance_stroops(base_reserve));
        let low = available < self.threshold_stroops;
        if low {
            warn!(
                alert = "sponsor_low_balance",
                account = %self.account,
                balance_stroops = balance,
                available_stroops = available,
                num_sponsoring = acct.num_sponsoring,
                threshold_stroops = self.threshold_stroops,
                "sponsor balance below threshold"
            );
        }
        sponsor::upsert(&self.pool, &self.account, balance, available, low).await?;
        Ok(available)
    }

    pub async fn run(self, interval: Duration, shutdown: CancellationToken) {
        let mut tick = tokio::time::interval(interval);
        info!(account = %self.account, "balance monitor started");
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = tick.tick() => {}
            }
            if let Err(e) = self.check().await {
                error!(error = %e, "sponsor balance check failed");
            }
        }
    }
}
