//! Creates channel accounts on-chain at startup.
//!
//! Channels are created with a starting balance of 0 and reserves sponsored by
//! the sponsor, so they hold no XLM: they only provide sequence numbers for
//! the transactions Relay builds, which are always fee-bumped by the sponsor.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use relay_core::accounts::{Channels, MAX_OPS, build_channel_bootstrap};
use relay_db::{PgPool, accounts};
use relay_stellar::{
    envelope::encode_envelope,
    horizon::{AsyncStatus, HorizonClient},
    keys::Keypair,
    network::Network,
    results::{decode_result, summarize},
    xdr::TransactionEnvelope,
};
use tracing::{info, warn};

use crate::relayer::unix_now;

const ATTEMPTS: usize = 3;
const VALID_FOR_SECS: u64 = 60;

pub struct Bootstrap<'a> {
    pub pool: &'a PgPool,
    pub horizon: &'a HorizonClient,
    pub network: &'a Network,
    pub sponsor: &'a Keypair,
    pub channels: &'a Channels,
    pub fee_per_op: u32,
}

impl Bootstrap<'_> {
    /// Creates missing channels and records all of them. Safe to run from
    /// several processes at once: a losing creator just re-checks.
    pub async fn run(&self) -> Result<()> {
        if self.channels.is_empty() {
            return Ok(());
        }
        for attempt in 0..ATTEMPTS {
            let missing = self.missing().await?;
            if missing.is_empty() {
                accounts::register_channels(self.pool, &self.channels.addresses()).await?;
                info!(channels = self.channels.len(), "channel accounts ready");
                return Ok(());
            }
            info!(
                missing = missing.len(),
                attempt, "creating channel accounts"
            );
            for chunk in missing.chunks(MAX_OPS / 3) {
                if let Err(e) = self.create(chunk).await {
                    warn!(error = %e, "channel creation attempt failed");
                    break;
                }
            }
        }
        let missing = self.missing().await?;
        if !missing.is_empty() {
            bail!(
                "{} channel accounts could not be created; check the sponsor balance",
                missing.len()
            );
        }
        accounts::register_channels(self.pool, &self.channels.addresses()).await?;
        Ok(())
    }

    async fn missing(&self) -> Result<Vec<&Keypair>> {
        let mut out = Vec::new();
        for c in self.channels.iter() {
            if self.horizon.account(&c.address()).await?.is_none() {
                out.push(c);
            }
        }
        Ok(out)
    }

    async fn create(&self, chunk: &[&Keypair]) -> Result<()> {
        let seq = self
            .horizon
            .account(&self.sponsor.address())
            .await?
            .context("sponsor account does not exist")?
            .sequence;
        let keys: Vec<[u8; 32]> = chunk.iter().map(|k| k.public_key()).collect();
        let tx = build_channel_bootstrap(
            self.network,
            self.sponsor.public_key(),
            seq + 1,
            &keys,
            self.fee_per_op,
            unix_now() + VALID_FOR_SECS,
        )?;
        let mut sigs = vec![self.sponsor.sign_hash(&tx.hash)?];
        for k in chunk {
            sigs.push(k.sign_hash(&tx.hash)?);
        }
        let xdr = encode_envelope(&TransactionEnvelope::Tx(tx.with_signatures(sigs)?))?;
        let hash = hex::encode(tx.hash);

        let r = self.horizon.submit_async(&xdr).await?;
        match r.tx_status {
            AsyncStatus::Pending | AsyncStatus::Duplicate => {}
            AsyncStatus::TryAgainLater => bail!("network busy"),
            AsyncStatus::Error => {
                let code = r
                    .error_result_xdr
                    .as_deref()
                    .and_then(|x| decode_result(x).ok())
                    .map(|res| summarize(&res).code)
                    .unwrap_or_default();
                bail!("channel creation rejected: {code}");
            }
        }
        for _ in 0..(VALID_FOR_SECS + 30) {
            if let Some(rec) = self.horizon.transaction(&hash).await? {
                if rec.successful {
                    return Ok(());
                }
                let res = decode_result(&rec.result_xdr).map(|r| summarize(&r))?;
                bail!("channel creation failed: {} {:?}", res.code, res.op_codes);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        bail!("channel creation transaction {hash} did not land")
    }
}
