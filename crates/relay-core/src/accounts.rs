//! Sponsored account creation and channel accounts.
//!
//! A new account is created with a starting balance of 0 and its base reserve
//! sponsored (CAP-33):
//!
//! ```text
//! source: channel (sequence number only; fee 0, paid by the fee bump)
//!   BeginSponsoringFutureReserves(sponsored = account)  source: sponsor
//!   CreateAccount(account, starting_balance = 0)         source: sponsor
//!   EndSponsoringFutureReserves                          source: account
//! ```
//!
//! The new account must sign (it is the source of the last operation), which
//! is why creation takes two steps: Relay builds the transaction, the user
//! signs it, and Relay adds the channel and sponsor signatures.

use relay_stellar::{
    address::ed25519_to_account_id,
    envelope::{EnvelopeError, verify_signature},
    hash::tx_hash,
    keys::Keypair,
    network::Network,
    xdr::{
        BeginSponsoringFutureReservesOp, CreateAccountOp, DecoratedSignature, Memo, MuxedAccount,
        Operation, OperationBody, Preconditions, SequenceNumber, TimeBounds, TimePoint,
        Transaction, TransactionExt, TransactionV1Envelope, Uint256, VecM,
    },
};

/// Domain separation label for channel key derivation.
pub const CHANNEL_LABEL: &[u8] = b"relay/channel/v1";
/// Max operations per transaction on Stellar.
pub const MAX_OPS: usize = 100;

#[derive(Debug, thiserror::Error)]
pub enum AccountTxError {
    #[error("too many operations")]
    TooManyOps,
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
}

/// Channel accounts derived from the sponsor key.
pub struct Channels {
    keys: Vec<Keypair>,
}

impl Channels {
    pub fn derive(sponsor: &Keypair, count: u32) -> Self {
        Self {
            keys: (0..count)
                .map(|i| sponsor.derive(CHANNEL_LABEL, i))
                .collect(),
        }
    }

    pub fn get(&self, public_key: &[u8; 32]) -> Option<&Keypair> {
        self.keys.iter().find(|k| &k.public_key() == public_key)
    }

    pub fn public_keys(&self) -> Vec<[u8; 32]> {
        self.keys.iter().map(Keypair::public_key).collect()
    }

    pub fn addresses(&self) -> Vec<String> {
        self.keys.iter().map(Keypair::address).collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Keypair> {
        self.keys.iter()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

fn muxed(k: [u8; 32]) -> MuxedAccount {
    MuxedAccount::Ed25519(Uint256(k))
}

/// The three-operation sponsorship sandwich creating `account` with balance 0.
pub fn sponsored_create_ops(sponsor: [u8; 32], account: [u8; 32]) -> [Operation; 3] {
    [
        Operation {
            source_account: Some(muxed(sponsor)),
            body: OperationBody::BeginSponsoringFutureReserves(BeginSponsoringFutureReservesOp {
                sponsored_id: ed25519_to_account_id(account),
            }),
        },
        Operation {
            source_account: Some(muxed(sponsor)),
            body: OperationBody::CreateAccount(CreateAccountOp {
                destination: ed25519_to_account_id(account),
                starting_balance: 0,
            }),
        },
        Operation {
            source_account: Some(muxed(account)),
            body: OperationBody::EndSponsoringFutureReserves,
        },
    ]
}

fn transaction(
    source: [u8; 32],
    seq: i64,
    fee: u32,
    max_time: u64,
    ops: Vec<Operation>,
) -> Result<Transaction, AccountTxError> {
    if ops.len() > MAX_OPS {
        return Err(AccountTxError::TooManyOps);
    }
    Ok(Transaction {
        source_account: muxed(source),
        fee,
        seq_num: SequenceNumber(seq),
        cond: Preconditions::Time(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(max_time),
        }),
        memo: Memo::None,
        operations: VecM::try_from(ops).map_err(|_| AccountTxError::TooManyOps)?,
        ext: TransactionExt::V0,
    })
}

/// An unsigned transaction and its hash.
#[derive(Debug, Clone)]
pub struct UnsignedTx {
    pub tx: Transaction,
    pub hash: [u8; 32],
}

impl UnsignedTx {
    fn new(tx: Transaction, network: &Network) -> Result<Self, AccountTxError> {
        let hash = tx_hash(network.id(), &tx)?;
        Ok(Self { tx, hash })
    }

    /// Envelope with no signatures, for the user to sign.
    pub fn unsigned_envelope(&self) -> TransactionV1Envelope {
        TransactionV1Envelope {
            tx: self.tx.clone(),
            signatures: VecM::default(),
        }
    }

    /// Envelope with the given signatures.
    pub fn with_signatures(
        &self,
        sigs: Vec<DecoratedSignature>,
    ) -> Result<TransactionV1Envelope, AccountTxError> {
        Ok(TransactionV1Envelope {
            tx: self.tx.clone(),
            signatures: VecM::try_from(sigs).map_err(|_| AccountTxError::TooManyOps)?,
        })
    }
}

/// Builds the creation transaction for `account`, sourced from `channel`.
/// Its fee is 0: Relay fee-bumps it like any other transaction.
pub fn build_create_account(
    network: &Network,
    channel: [u8; 32],
    channel_seq: i64,
    sponsor: [u8; 32],
    account: [u8; 32],
    max_time: u64,
) -> Result<UnsignedTx, AccountTxError> {
    let tx = transaction(
        channel,
        channel_seq,
        0,
        max_time,
        sponsored_create_ops(sponsor, account).to_vec(),
    )?;
    UnsignedTx::new(tx, network)
}

/// Builds a sponsor-sourced transaction creating `channels` with sponsored
/// reserves. The sponsor pays the fee directly (`fee_per_op` per operation).
pub fn build_channel_bootstrap(
    network: &Network,
    sponsor: [u8; 32],
    sponsor_seq: i64,
    channels: &[[u8; 32]],
    fee_per_op: u32,
    max_time: u64,
) -> Result<UnsignedTx, AccountTxError> {
    let ops: Vec<Operation> = channels
        .iter()
        .flat_map(|c| sponsored_create_ops(sponsor, *c))
        .collect();
    let fee = u32::try_from(ops.len())
        .ok()
        .and_then(|n| n.checked_mul(fee_per_op))
        .ok_or(AccountTxError::TooManyOps)?;
    let tx = transaction(sponsor, sponsor_seq, fee, max_time, ops)?;
    UnsignedTx::new(tx, network)
}

/// The first signature in `sigs` that `account` made over `hash`.
pub fn find_signature(
    account: &[u8; 32],
    hash: &[u8; 32],
    sigs: &[DecoratedSignature],
) -> Option<DecoratedSignature> {
    sigs.iter()
        .find(|s| verify_signature(account, hash, s))
        .cloned()
}
