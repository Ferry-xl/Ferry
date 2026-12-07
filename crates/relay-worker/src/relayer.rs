//! Submission and finalisation of sponsored transactions.
//!
//! Invariants: the same signed envelope may be resubmitted any number of
//! times (same hash). A transaction is only marked failed once the network
//! says so, or once its max_time has passed and it is not in any ledger.

use std::sync::Arc;

use relay_core::{
    feebump::{build_fee_bump, required_fee},
    validate::{ValidationConfig, validate, validate_internal},
};
use relay_db::{
    PgPool,
    transactions::{self as txs, FinalResult, Status, TransactionRow},
};
use relay_stellar::{
    envelope::encode_envelope,
    horizon::{AsyncStatus, HorizonClient},
    keys::Keypair,
    results::{Disposition, decode_result, summarize, summarize_fee_bump},
    rpc::{RpcClient, SendStatus, TxStatus},
};
use time::OffsetDateTime;
use tracing::{error, info, warn};

/// Delay before the first status check after the network accepts a transaction.
const FIRST_CHECK_SECS: f64 = 2.0;
/// How long after max_time we keep looking before declaring tx_too_late (ingestion lag).
const TOO_LATE_GRACE_SECS: i64 = 30;
/// Resubmit a pending transaction this often in case a node dropped it.
const RESUBMIT_EVERY_SECS: i64 = 15;

#[derive(Clone)]
pub struct Relayer {
    pub pool: PgPool,
    pub horizon: HorizonClient,
    /// Soroban transactions are submitted and tracked through RPC.
    pub rpc: RpcClient,
    pub sponsor: Arc<Keypair>,
    pub validation: Arc<ValidationConfig>,
    pub inclusion_fee: i64,
}

/// Status after a submission attempt, as reported to API callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    Pending,
    /// Will be retried by the worker.
    Queued,
    Failed {
        code: String,
        op_codes: Vec<String>,
    },
}

/// Result of handing an envelope to Horizon or RPC.
enum Sent {
    Accepted,
    TryAgainLater,
    Rejected(Option<String>),
}

struct SendError {
    transient: bool,
    message: String,
}

/// A transaction found in a closed ledger.
struct Landed {
    successful: bool,
    result_xdr: String,
    fee_charged: Option<i64>,
    ledger: u32,
}

pub use relay_db::transactions::KIND_CREATE_ACCOUNT;

fn is_soroban(row: &TransactionRow) -> bool {
    row.kind == "soroban"
}

impl Relayer {
    /// Sends classic transactions to Horizon and Soroban ones to RPC.
    async fn send(&self, row: &TransactionRow) -> Result<Sent, SendError> {
        if is_soroban(row) {
            let r = self
                .rpc
                .send_transaction(&row.outer_xdr)
                .await
                .map_err(|e| SendError {
                    transient: e.is_transient(),
                    message: e.to_string(),
                })?;
            Ok(match r.status {
                SendStatus::Pending | SendStatus::Duplicate => Sent::Accepted,
                SendStatus::TryAgainLater => Sent::TryAgainLater,
                SendStatus::Error => Sent::Rejected(r.error_result_xdr),
            })
        } else {
            let r = self
                .horizon
                .submit_async(&row.outer_xdr)
                .await
                .map_err(|e| SendError {
                    transient: e.is_transient(),
                    message: e.to_string(),
                })?;
            Ok(match r.tx_status {
                AsyncStatus::Pending | AsyncStatus::Duplicate => Sent::Accepted,
                AsyncStatus::TryAgainLater => Sent::TryAgainLater,
                AsyncStatus::Error => Sent::Rejected(r.error_result_xdr),
            })
        }
    }

    /// Submits the row's current outer envelope and records the outcome.
    pub async fn submit(&self, row: &TransactionRow) -> Result<SubmitOutcome, relay_db::Error> {
        let sent = match self.send(row).await {
            Ok(r) => r,
            Err(e) if e.transient => {
                // The node may or may not have it; the worker checks before resubmitting.
                warn!(tx_id = %row.id, error = %e.message, "submission transport error, will retry");
                txs::record_submit(
                    &self.pool,
                    row.id,
                    Status::Submitting,
                    Some("transport_error"),
                    backoff(row.attempts),
                )
                .await?;
                return Ok(SubmitOutcome::Queued);
            }
            Err(e) => {
                warn!(tx_id = %row.id, error = %e.message, "submission refused");
                self.fail(row, "submission_rejected", &[], Some(&e.message))
                    .await?;
                return Ok(failed("submission_rejected", vec![]));
            }
        };

        match sent {
            Sent::Accepted => {
                txs::record_submit(&self.pool, row.id, Status::Pending, None, FIRST_CHECK_SECS)
                    .await?;
                Ok(SubmitOutcome::Pending)
            }
            Sent::TryAgainLater => {
                txs::record_submit(
                    &self.pool,
                    row.id,
                    Status::Submitting,
                    Some("try_again_later"),
                    backoff(row.attempts),
                )
                .await?;
                Ok(SubmitOutcome::Queued)
            }
            Sent::Rejected(result_xdr) => {
                let Some(summary) = result_xdr
                    .as_deref()
                    .and_then(|x| decode_result(x).ok())
                    .map(|r| summarize_fee_bump(&r))
                else {
                    self.fail(row, "unknown_error", &[], None).await?;
                    return Ok(failed("unknown_error", vec![]));
                };
                self.handle_rejection(row, summary.code, summary.op_codes, summary.disposition)
                    .await
            }
        }
    }

    async fn handle_rejection(
        &self,
        row: &TransactionRow,
        code: String,
        op_codes: Vec<String>,
        disposition: Disposition,
    ) -> Result<SubmitOutcome, relay_db::Error> {
        match disposition {
            Disposition::RetrySame => {
                txs::record_submit(
                    &self.pool,
                    row.id,
                    Status::Submitting,
                    Some(&code),
                    backoff(row.attempts),
                )
                .await?;
                Ok(SubmitOutcome::Queued)
            }
            Disposition::RetryHigherFee => self.rebump(row).await,
            Disposition::RejectedSponsor => {
                error!(alert = "sponsor_rejected", tx_id = %row.id, code = %code, "network rejected sponsor; check sponsor balance");
                self.fail(row, &code, &op_codes, None).await?;
                Ok(failed(&code, op_codes))
            }
            Disposition::RejectedClient | Disposition::FailedCharged | Disposition::Success => {
                // A resubmission of an already-applied transaction reports tx_bad_seq.
                if code == "tx_bad_seq"
                    && row.attempts > 0
                    && let Some(rec) = self.lookup(row).await
                {
                    return self.finalize_from_record(row, &rec).await;
                }
                self.fail(row, &code, &op_codes, None).await?;
                Ok(failed(&code, op_codes))
            }
        }
    }

    /// Rebuilds the fee bump with a higher fee after tx_insufficient_fee.
    async fn rebump(&self, row: &TransactionRow) -> Result<SubmitOutcome, relay_db::Error> {
        let now = unix_now();
        // Account creations are built by Relay, with channel and sponsor sources.
        let checked = if row.kind == KIND_CREATE_ACCOUNT {
            validate_internal(&row.inner_xdr, &self.validation, now)
        } else {
            validate(&row.inner_xdr, &self.validation, now)
        };
        let Ok(v) = checked else {
            self.fail(
                row,
                "tx_too_late",
                &[],
                Some("expired before a sufficient fee was found"),
            )
            .await?;
            return Ok(failed("tx_too_late", vec![]));
        };
        let floor = required_fee(&v, self.inclusion_fee).unwrap_or(row.outer_fee);
        let fee = row.outer_fee.saturating_mul(2).max(floor).min(row.max_fee);
        if fee <= row.outer_fee {
            self.fail(row, "tx_insufficient_fee", &[], Some("max fee reached"))
                .await?;
            return Ok(failed("tx_insufficient_fee", vec![]));
        }
        let signed = match build_fee_bump(&v, &self.sponsor, &self.validation.network, fee) {
            Ok(s) => s,
            Err(e) => {
                error!(tx_id = %row.id, error = %e, "re-bump failed");
                self.fail(row, "internal_error", &[], None).await?;
                return Ok(failed("internal_error", vec![]));
            }
        };
        let Ok(xdr) = encode_envelope(&signed.envelope) else {
            self.fail(row, "internal_error", &[], None).await?;
            return Ok(failed("internal_error", vec![]));
        };
        let outer_hash = hex::encode(signed.hash);
        info!(tx_id = %row.id, old_fee = row.outer_fee, new_fee = fee, "re-bumping with higher fee");
        if !txs::replace_outer(&self.pool, row.id, &outer_hash, &xdr, fee).await? {
            self.fail(
                row,
                "budget_exceeded",
                &[],
                Some("a higher fee would exceed the tenant's daily budget"),
            )
            .await?;
            return Ok(failed("budget_exceeded", vec![]));
        }
        Ok(SubmitOutcome::Queued)
    }

    /// Advances an open transaction. Called by the worker for due rows.
    pub async fn process(&self, row: &TransactionRow) -> Result<(), relay_db::Error> {
        let status = Status::parse(&row.status);
        // Anything sent before might already be in a ledger.
        if (row.attempts > 0 || status == Some(Status::Pending))
            && let Some(rec) = self.lookup(row).await
        {
            self.finalize_from_record(row, &rec).await?;
            return Ok(());
        }

        let now = OffsetDateTime::now_utc();
        if now > row.inner_max_time + time::Duration::seconds(TOO_LATE_GRACE_SECS) {
            info!(tx_id = %row.id, "max_time passed without inclusion");
            self.fail(row, "tx_too_late", &[], None).await?;
            return Ok(());
        }

        let resubmit_due = row
            .last_submit_at
            .is_none_or(|t| now - t > time::Duration::seconds(RESUBMIT_EVERY_SECS));
        if status == Some(Status::Submitting) || resubmit_due {
            self.submit(row).await?;
        } else {
            txs::reschedule(&self.pool, row.id, FIRST_CHECK_SECS).await?;
        }
        Ok(())
    }

    /// Finds the transaction in a closed ledger. Soroban: RPC by outer hash.
    /// Then Horizon by outer and inner hash (inner covers earlier re-bumps).
    async fn lookup(&self, row: &TransactionRow) -> Option<Landed> {
        if is_soroban(row) {
            match self.rpc.get_transaction(&row.outer_hash).await {
                Ok(r) if r.status != TxStatus::NotFound => {
                    let result_xdr = r.result_xdr.unwrap_or_default();
                    let fee_charged = decode_result(&result_xdr).ok().map(|x| x.fee_charged);
                    return Some(Landed {
                        successful: r.status == TxStatus::Success,
                        result_xdr,
                        fee_charged,
                        ledger: r.ledger,
                    });
                }
                Ok(_) => {}
                Err(e) => warn!(tx_id = %row.id, error = %e, "rpc lookup failed"),
            }
        }
        for h in [&row.outer_hash, &row.inner_hash] {
            match self.horizon.transaction(h).await {
                Ok(Some(rec)) => {
                    return Some(Landed {
                        successful: rec.successful,
                        result_xdr: rec.result_xdr,
                        fee_charged: Some(rec.fee_charged),
                        ledger: rec.ledger,
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(tx_id = %row.id, error = %e, "transaction lookup failed");
                    return None;
                }
            }
        }
        None
    }

    async fn finalize_from_record(
        &self,
        row: &TransactionRow,
        rec: &Landed,
    ) -> Result<SubmitOutcome, relay_db::Error> {
        let (code, op_codes) = match decode_result(&rec.result_xdr) {
            Ok(r) => {
                let s = summarize(&r);
                (s.code, s.op_codes)
            }
            Err(_) => (String::from("unknown"), Vec::new()),
        };
        let status = if rec.successful {
            Status::Success
        } else {
            Status::Failed
        };
        txs::finalize(
            &self.pool,
            row.id,
            &FinalResult {
                status,
                result_code: &code,
                op_codes: &op_codes,
                fee_charged: rec.fee_charged,
                ledger: i32::try_from(rec.ledger).ok(),
                last_error: None,
            },
        )
        .await?;
        info!(tx_id = %row.id, status = status.as_str(), code = %code, fee_charged = ?rec.fee_charged, "transaction final");
        Ok(if rec.successful {
            SubmitOutcome::Pending
        } else {
            failed(&code, op_codes)
        })
    }

    async fn fail(
        &self,
        row: &TransactionRow,
        code: &str,
        op_codes: &[String],
        detail: Option<&str>,
    ) -> Result<(), relay_db::Error> {
        txs::finalize(
            &self.pool,
            row.id,
            &FinalResult {
                status: Status::Failed,
                result_code: code,
                op_codes,
                fee_charged: None,
                ledger: None,
                last_error: detail,
            },
        )
        .await?;
        info!(tx_id = %row.id, code, "transaction failed");
        Ok(())
    }
}

fn failed(code: &str, op_codes: Vec<String>) -> SubmitOutcome {
    SubmitOutcome::Failed {
        code: code.to_owned(),
        op_codes,
    }
}

/// Exponential backoff in seconds: 1, 2, 4 ... capped at 30.
pub fn backoff(attempts: i32) -> f64 {
    let exp = attempts.clamp(0, 5);
    f64::from(1u32 << exp).min(30.0)
}

pub fn unix_now() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0)
}
