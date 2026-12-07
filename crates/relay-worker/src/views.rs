//! JSON views shared by API responses and webhook payloads.

use relay_db::transactions::TransactionRow;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Serialize)]
pub struct TransactionView {
    pub id: Uuid,
    pub status: String,
    pub kind: String,
    pub inner_hash: String,
    pub outer_hash: String,
    pub end_user: String,
    pub fee_bump_fee: i64,
    pub fee_charged: Option<i64>,
    pub ledger: Option<i32>,
    pub result_code: Option<String>,
    pub op_codes: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<TransactionRow> for TransactionView {
    fn from(r: TransactionRow) -> Self {
        Self {
            id: r.id,
            status: r.status,
            kind: r.kind,
            inner_hash: r.inner_hash,
            outer_hash: r.outer_hash,
            end_user: r.end_user,
            fee_bump_fee: r.outer_fee,
            fee_charged: r.fee_charged,
            ledger: r.ledger,
            result_code: r.result_code,
            op_codes: r.op_codes,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}
