//! Per-tenant policy: what a tenant may have sponsored, and how much.
//!
//! Static checks live here; budgets and rate limits need shared state and are
//! enforced by the database and the API.

use std::collections::HashSet;

use relay_stellar::xdr::OperationType;

use crate::validate::{TxKind, ValidatedTx};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Fee spend per UTC day, in stroops. `None` is unlimited.
    pub daily_fee_budget: Option<i64>,
    /// Cap on a single fee bump's fee, in stroops.
    pub max_fee_per_tx: Option<i64>,
    /// Accounts the sponsor may create for this tenant, ever.
    pub max_sponsored_accounts: Option<i32>,
    pub allow_soroban: bool,
    /// Operation type names (`Payment`, ...). `None` allows all.
    pub allowed_operations: Option<HashSet<String>>,
    /// Contracts a Soroban transaction may invoke at top level. `None` allows all.
    pub allowed_contracts: Option<HashSet<[u8; 32]>>,
    pub rate_per_sec: u32,
    pub rate_burst: u32,
}

impl Default for Policy {
    /// Matches the column defaults of `tenant_policies`.
    fn default() -> Self {
        Self {
            daily_fee_budget: Some(1_000_000_000),
            max_fee_per_tx: None,
            max_sponsored_accounts: Some(100),
            allow_soroban: true,
            allowed_operations: None,
            allowed_contracts: None,
            rate_per_sec: 10,
            rate_burst: 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("soroban transactions are not allowed for this tenant")]
    SorobanNotAllowed,
    #[error("operation {0} is not allowed for this tenant")]
    OperationNotAllowed(&'static str),
    #[error("this contract is not allowed for this tenant")]
    ContractNotAllowed,
    #[error("fee {fee} exceeds this tenant's per-transaction limit {limit}")]
    FeeOverLimit { fee: i64, limit: i64 },
}

impl PolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SorobanNotAllowed => "soroban_not_allowed",
            Self::OperationNotAllowed(_) => "operation_not_allowed",
            Self::ContractNotAllowed => "contract_not_allowed",
            Self::FeeOverLimit { .. } => "fee_over_tenant_limit",
        }
    }
}

/// True if `name` is a Stellar operation type name, e.g. `Payment`.
pub fn is_operation_name(name: &str) -> bool {
    OperationType::VARIANTS_STR.contains(&name)
}

impl Policy {
    /// Checks a client transaction against the policy, at outer fee `fee`.
    pub fn check(&self, tx: &ValidatedTx, fee: i64) -> Result<(), PolicyError> {
        self.check_fee(fee)?;
        if matches!(tx.kind, TxKind::Soroban { .. }) && !self.allow_soroban {
            return Err(PolicyError::SorobanNotAllowed);
        }
        if let Some(allowed) = &self.allowed_operations
            && let Some(op) = tx.op_types.iter().find(|op| !allowed.contains(**op))
        {
            return Err(PolicyError::OperationNotAllowed(op));
        }
        // Applies to contract calls; deployments and uploads have no contract
        // to match, so an allow-list rejects them.
        if let Some(allowed) = &self.allowed_contracts
            && tx.host_function.is_some()
            && !tx.contract_id.is_some_and(|c| allowed.contains(&c))
        {
            return Err(PolicyError::ContractNotAllowed);
        }
        Ok(())
    }

    pub fn check_fee(&self, fee: i64) -> Result<(), PolicyError> {
        match self.max_fee_per_tx {
            Some(limit) if fee > limit => Err(PolicyError::FeeOverLimit { fee, limit }),
            _ => Ok(()),
        }
    }

    /// Highest fee a re-bump may reach: the global cap, lowered by the tenant's.
    pub fn max_outer_fee(&self, global: i64) -> i64 {
        self.max_fee_per_tx.map_or(global, |l| l.min(global))
    }
}
