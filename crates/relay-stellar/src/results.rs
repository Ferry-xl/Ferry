//! Maps transaction result codes to outcomes and retry decisions.

use stellar_xdr::{
    InnerTransactionResultResult, Limits, OperationResult, ReadXdr, TransactionResult,
    TransactionResultCode, TransactionResultResult,
};

/// What a relayer should do with a result code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Applied successfully.
    Success,
    /// Applied but failed; the fee was charged. Final.
    FailedCharged,
    /// Rejected before apply because of the inner transaction. Final, no fee.
    RejectedClient,
    /// Rejected because our fee was too low. Safe to re-bump with a higher fee.
    RetryHigherFee,
    /// Rejected because of the sponsor (e.g. balance). Final for this attempt; alert.
    RejectedSponsor,
    /// Transient node error. Safe to resubmit the same envelope.
    RetrySame,
}

/// A decoded, human-readable result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultSummary {
    /// Snake-case transaction code, e.g. `tx_too_late`. Inner code for fee bumps.
    pub code: String,
    /// Per-operation codes when the transaction failed, e.g. `payment_underfunded`.
    pub op_codes: Vec<String>,
    pub disposition: Disposition,
    /// True when the code came from a fee bump's inner transaction.
    pub inner: bool,
    /// Fee charged to the outer fee source, in stroops.
    pub fee_charged: i64,
}

pub fn decode_result(b64: &str) -> Result<TransactionResult, stellar_xdr::Error> {
    TransactionResult::from_xdr_base64(b64, Limits::len(64 * 1024))
}

pub fn summarize(res: &TransactionResult) -> ResultSummary {
    let fee_charged = res.fee_charged;
    let inner = matches!(
        res.result,
        TransactionResultResult::TxFeeBumpInnerSuccess(_)
            | TransactionResultResult::TxFeeBumpInnerFailed(_)
    );
    let (code, ops) = match &res.result {
        TransactionResultResult::TxFeeBumpInnerSuccess(p)
        | TransactionResultResult::TxFeeBumpInnerFailed(p) => {
            let ops = match &p.result.result {
                InnerTransactionResultResult::TxSuccess(o)
                | InnerTransactionResultResult::TxFailed(o) => op_codes(o),
                _ => Vec::new(),
            };
            (p.result.result.discriminant(), ops)
        }
        TransactionResultResult::TxSuccess(o) | TransactionResultResult::TxFailed(o) => {
            (res.result.discriminant(), op_codes(o))
        }
        other => (other.discriminant(), Vec::new()),
    };
    let disposition = disposition(code);
    ResultSummary {
        code: code_name(code),
        op_codes: if disposition == Disposition::Success {
            Vec::new()
        } else {
            ops
        },
        disposition,
        inner,
        fee_charged,
    }
}

/// Like `summarize`, for an envelope we signed as fee bump source. Outer-level
/// rejections (other than fee and transient errors) concern our fee source,
/// never the inner transaction, so they are reported as sponsor problems.
pub fn summarize_fee_bump(res: &TransactionResult) -> ResultSummary {
    let mut s = summarize(res);
    if !s.inner && s.disposition == Disposition::RejectedClient {
        s.disposition = Disposition::RejectedSponsor;
    }
    s
}

/// Disposition of a single code. For fee bumps pass the inner code, except
/// for outer-only failures (fee, sponsor balance) which arrive as the outer code.
pub fn disposition(code: TransactionResultCode) -> Disposition {
    use TransactionResultCode as C;
    match code {
        C::TxSuccess | C::TxFeeBumpInnerSuccess => Disposition::Success,
        C::TxFailed | C::TxFeeBumpInnerFailed => Disposition::FailedCharged,
        C::TxInsufficientFee => Disposition::RetryHigherFee,
        C::TxInsufficientBalance => Disposition::RejectedSponsor,
        C::TxInternalError => Disposition::RetrySame,
        // tx_too_late can never become valid again; tx_too_early is the client's to retry.
        C::TxTooEarly
        | C::TxTooLate
        | C::TxMissingOperation
        | C::TxBadSeq
        | C::TxBadAuth
        | C::TxNoAccount
        | C::TxBadAuthExtra
        | C::TxNotSupported
        | C::TxBadSponsorship
        | C::TxBadMinSeqAgeOrGap
        | C::TxMalformed
        | C::TxSorobanInvalid
        | C::TxFrozenKeyAccessed => Disposition::RejectedClient,
    }
}

/// `TxTooLate` -> `tx_too_late`.
pub fn code_name(code: TransactionResultCode) -> String {
    snake(code.name())
}

fn op_codes(ops: &[OperationResult]) -> Vec<String> {
    ops.iter()
        .map(|o| match o {
            OperationResult::OpInner(tr) => {
                // Debug renders e.g. `Payment(Underfunded)`; keep the two variant names.
                let dbg = format!("{tr:?}");
                let mut parts = dbg
                    .split(|c: char| !c.is_alphanumeric())
                    .filter(|s| !s.is_empty());
                let op = parts.next().unwrap_or("op");
                let res = parts.next().unwrap_or("unknown");
                format!("{}_{}", snake(op), snake(res))
            }
            other => snake(other.name()),
        })
        .collect()
}

fn snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snake_names() {
        assert_eq!(code_name(TransactionResultCode::TxTooLate), "tx_too_late");
        assert_eq!(
            code_name(TransactionResultCode::TxFeeBumpInnerFailed),
            "tx_fee_bump_inner_failed"
        );
    }

    #[test]
    fn fee_bump_inner_bad_seq_is_client_error() {
        // Captured from quickstart: fee bump whose inner tx had a bad sequence.
        let r = decode_result(
            "AAAAAAAAAMj////zIiGN5XO/4MFL9bu6H4Zkcwf0AVcHEnJM9sHj0GOtAlAAAAAAAAAAAP////sAAAAAAAAAAA==",
        )
        .unwrap();
        let s = summarize_fee_bump(&r);
        assert_eq!(s.code, "tx_bad_seq");
        assert!(s.inner);
        assert_eq!(s.disposition, Disposition::RejectedClient);
    }

    #[test]
    fn outer_rejection_blames_sponsor() {
        use stellar_xdr::{TransactionResultExt, TransactionResultResult as R};
        let r = TransactionResult {
            fee_charged: 0,
            result: R::TxNoAccount,
            ext: TransactionResultExt::V0,
        };
        assert_eq!(
            summarize_fee_bump(&r).disposition,
            Disposition::RejectedSponsor
        );
        assert_eq!(summarize(&r).disposition, Disposition::RejectedClient);
        let fee = TransactionResult {
            fee_charged: 0,
            result: R::TxInsufficientFee,
            ext: TransactionResultExt::V0,
        };
        assert_eq!(
            summarize_fee_bump(&fee).disposition,
            Disposition::RetryHigherFee
        );
    }

    #[test]
    fn too_late_is_not_retryable() {
        assert_eq!(
            disposition(TransactionResultCode::TxTooLate),
            Disposition::RejectedClient
        );
        assert_eq!(
            disposition(TransactionResultCode::TxInsufficientFee),
            Disposition::RetryHigherFee
        );
    }
}
