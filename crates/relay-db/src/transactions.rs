//! Sponsored transactions and idempotency keys.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Signed and stored; not yet accepted by the network.
    Submitting,
    /// Accepted by the network; waiting for a ledger.
    Pending,
    Success,
    Failed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Submitting => "submitting",
            Self::Pending => "pending",
            Self::Success => "success",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "submitting" => Self::Submitting,
            "pending" => Self::Pending,
            "success" => Self::Success,
            "failed" => Self::Failed,
            _ => return None,
        })
    }

    pub fn is_final(self) -> bool {
        matches!(self, Self::Success | Self::Failed)
    }
}

#[derive(Debug, Clone)]
pub struct TransactionRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub inner_hash: String,
    pub outer_hash: String,
    pub kind: String,
    pub end_user: String,
    pub status: String,
    pub inner_xdr: String,
    pub outer_xdr: String,
    pub outer_fee: i64,
    pub max_fee: i64,
    pub inner_max_time: OffsetDateTime,
    pub fee_charged: Option<i64>,
    pub ledger: Option<i32>,
    pub result_code: Option<String>,
    pub op_codes: Vec<String>,
    pub attempts: i32,
    pub last_error: Option<String>,
    pub last_submit_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct NewTransaction {
    pub tenant_id: Uuid,
    pub inner_hash: String,
    pub outer_hash: String,
    pub kind: &'static str,
    pub end_user: String,
    pub inner_xdr: String,
    pub outer_xdr: String,
    pub outer_fee: i64,
    pub max_fee: i64,
    pub inner_max_time: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct Idempotency {
    pub key: String,
    pub request_hash: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertOutcome {
    Created(Uuid),
    /// Same idempotency key and request as before.
    Replay(Uuid),
    /// Same idempotency key, different request.
    KeyReused,
    /// The inner transaction was already submitted. `existing` is set only
    /// when it belongs to the same tenant.
    Duplicate {
        existing: Option<Uuid>,
    },
}

/// Inserts a transaction and its idempotency key atomically.
pub async fn insert(
    pool: &PgPool,
    new: &NewTransaction,
    idem: Option<&Idempotency>,
) -> Result<InsertOutcome, sqlx::Error> {
    let mut db = pool.begin().await?;

    if let Some(i) = idem
        && let Some(prev) = sqlx::query!(
            "SELECT request_hash, transaction_id FROM idempotency_keys WHERE tenant_id = $1 AND key = $2",
            new.tenant_id,
            i.key
        )
        .fetch_optional(&mut *db)
        .await?
        {
            return Ok(if prev.request_hash == i.request_hash {
                InsertOutcome::Replay(prev.transaction_id)
            } else {
                InsertOutcome::KeyReused
            });
        }

    let id = Uuid::now_v7();
    let inserted = sqlx::query_scalar!(
        r#"INSERT INTO transactions
             (id, tenant_id, inner_hash, outer_hash, kind, end_user, status,
              inner_xdr, outer_xdr, outer_fee, max_fee, inner_max_time)
           VALUES ($1, $2, $3, $4, $5, $6, 'submitting', $7, $8, $9, $10, $11)
           ON CONFLICT (inner_hash) DO NOTHING
           RETURNING id"#,
        id,
        new.tenant_id,
        new.inner_hash,
        new.outer_hash,
        new.kind,
        new.end_user,
        new.inner_xdr,
        new.outer_xdr,
        new.outer_fee,
        new.max_fee,
        new.inner_max_time
    )
    .fetch_optional(&mut *db)
    .await?;

    if inserted.is_none() {
        let existing = sqlx::query_scalar!(
            "SELECT id FROM transactions WHERE inner_hash = $1 AND tenant_id = $2",
            new.inner_hash,
            new.tenant_id
        )
        .fetch_optional(&mut *db)
        .await?;
        return Ok(InsertOutcome::Duplicate { existing });
    }

    if let Some(i) = idem {
        let ok = sqlx::query!(
            r#"INSERT INTO idempotency_keys (tenant_id, key, request_hash, transaction_id)
               VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING"#,
            new.tenant_id,
            i.key,
            i.request_hash,
            id
        )
        .execute(&mut *db)
        .await?;
        if ok.rows_affected() == 0 {
            // A concurrent request with the same key won; drop ours.
            db.rollback().await?;
            return Ok(InsertOutcome::KeyReused);
        }
    }

    db.commit().await?;
    Ok(InsertOutcome::Created(id))
}

pub async fn get(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
) -> Result<Option<TransactionRow>, sqlx::Error> {
    sqlx::query_as!(
        TransactionRow,
        r#"SELECT id, tenant_id, inner_hash, outer_hash, kind, end_user, status, inner_xdr,
                  outer_xdr, outer_fee, max_fee, inner_max_time, fee_charged, ledger,
                  result_code, op_codes, attempts, last_error, last_submit_at,
                  created_at, updated_at
           FROM transactions WHERE id = $1 AND tenant_id = $2"#,
        id,
        tenant_id
    )
    .fetch_optional(pool)
    .await
}

/// Leases up to `limit` open transactions that are due, pushing their next
/// check out by `lease_secs` so other workers skip them.
pub async fn claim_due(
    pool: &PgPool,
    limit: i64,
    lease_secs: f64,
) -> Result<Vec<TransactionRow>, sqlx::Error> {
    sqlx::query_as!(
        TransactionRow,
        r#"UPDATE transactions SET next_check_at = now() + make_interval(secs => $2)
           WHERE id IN (
               SELECT id FROM transactions
               WHERE status IN ('submitting', 'pending') AND next_check_at <= now()
               ORDER BY next_check_at LIMIT $1
               FOR UPDATE SKIP LOCKED)
           RETURNING id, tenant_id, inner_hash, outer_hash, kind, end_user, status, inner_xdr,
                     outer_xdr, outer_fee, max_fee, inner_max_time, fee_charged, ledger,
                     result_code, op_codes, attempts, last_error, last_submit_at,
                     created_at, updated_at"#,
        limit,
        lease_secs
    )
    .fetch_all(pool)
    .await
}

/// Records a submission attempt and schedules the next check.
pub async fn record_submit(
    pool: &PgPool,
    id: Uuid,
    status: Status,
    last_error: Option<&str>,
    next_check_in_secs: f64,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"UPDATE transactions
           SET status = $2, last_error = $3, attempts = attempts + 1, last_submit_at = now(),
               next_check_at = now() + make_interval(secs => $4), updated_at = now()
           WHERE id = $1 AND status IN ('submitting', 'pending')"#,
        id,
        status.as_str(),
        last_error,
        next_check_in_secs
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Schedules the next check without counting an attempt.
pub async fn reschedule(pool: &PgPool, id: Uuid, in_secs: f64) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"UPDATE transactions SET next_check_at = now() + make_interval(secs => $2), updated_at = now()
           WHERE id = $1 AND status IN ('submitting', 'pending')"#,
        id,
        in_secs
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Replaces the outer envelope after a re-bump with a higher fee.
pub async fn replace_outer(
    pool: &PgPool,
    id: Uuid,
    outer_hash: &str,
    outer_xdr: &str,
    outer_fee: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"UPDATE transactions
           SET outer_hash = $2, outer_xdr = $3, outer_fee = $4, status = 'submitting',
               next_check_at = now(), updated_at = now()
           WHERE id = $1 AND status IN ('submitting', 'pending')"#,
        id,
        outer_hash,
        outer_xdr,
        outer_fee
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct FinalResult<'a> {
    pub status: Status,
    pub result_code: &'a str,
    pub op_codes: &'a [String],
    pub fee_charged: Option<i64>,
    pub ledger: Option<i32>,
    pub last_error: Option<&'a str>,
}

/// Moves an open transaction to a final state. Returns false if it was already
/// final. Frees the channel of an account creation carried by it: once final,
/// the channel's sequence number is settled on-chain.
pub async fn finalize(pool: &PgPool, id: Uuid, r: &FinalResult<'_>) -> Result<bool, sqlx::Error> {
    let mut db = pool.begin().await?;
    let done = sqlx::query!(
        r#"UPDATE transactions
           SET status = $2, result_code = $3, op_codes = $4, fee_charged = $5, ledger = $6,
               last_error = COALESCE($7, last_error), updated_at = now()
           WHERE id = $1 AND status IN ('submitting', 'pending')"#,
        id,
        r.status.as_str(),
        r.result_code,
        r.op_codes,
        r.fee_charged,
        r.ledger,
        r.last_error
    )
    .execute(&mut *db)
    .await?;
    sqlx::query!(
        r#"UPDATE channel_accounts c SET lease_id = NULL, leased_until = NULL
           FROM account_requests a
           WHERE a.transaction_id = $1 AND c.lease_id = a.id"#,
        id
    )
    .execute(&mut *db)
    .await?;
    db.commit().await?;
    Ok(done.rows_affected() == 1)
}

/// Count of open transactions, for shutdown and metrics.
pub async fn open_count(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM transactions WHERE status IN ('submitting', 'pending')"#
    )
    .fetch_one(pool)
    .await
}

/// Looks up a previously used idempotency key: `(request_hash, transaction_id)`.
pub async fn find_idempotent(
    pool: &PgPool,
    tenant_id: Uuid,
    key: &str,
) -> Result<Option<(Vec<u8>, Uuid)>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT request_hash, transaction_id FROM idempotency_keys WHERE tenant_id = $1 AND key = $2",
        tenant_id,
        key
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| (r.request_hash, r.transaction_id)))
}
