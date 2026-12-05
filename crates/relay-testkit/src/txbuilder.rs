//! Builds signed inner transactions for tests.

use anyhow::Result;
use relay_stellar::{
    envelope::encode_envelope,
    hash::tx_hash,
    keys::Keypair,
    network::Network,
    xdr::{
        Asset, Memo, MuxedAccount, Operation, OperationBody, PaymentOp, Preconditions,
        SequenceNumber, TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
        TransactionV1Envelope, Uint256, VecM,
    },
};

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn payment_op(dest: [u8; 32], stroops: i64, source: Option<[u8; 32]>) -> Operation {
    Operation {
        source_account: source.map(|k| MuxedAccount::Ed25519(Uint256(k))),
        body: OperationBody::Payment(PaymentOp {
            destination: MuxedAccount::Ed25519(Uint256(dest)),
            asset: Asset::Native,
            amount: stroops,
        }),
    }
}

pub fn time_bounds(min: u64, max: u64) -> Preconditions {
    Preconditions::Time(TimeBounds {
        min_time: TimePoint(min),
        max_time: TimePoint(max),
    })
}

pub struct TxSpec {
    pub fee: u32,
    pub seq: i64,
    pub cond: Preconditions,
    pub ops: Vec<Operation>,
}

impl TxSpec {
    /// One-op payment, fee 0, valid for 60 s.
    pub fn payment(seq: i64, dest: [u8; 32], stroops: i64) -> Self {
        Self {
            fee: 0,
            seq,
            cond: time_bounds(0, now() + 60),
            ops: vec![payment_op(dest, stroops, None)],
        }
    }

    pub fn build(&self, source: &Keypair) -> Result<Transaction> {
        Ok(Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(source.public_key())),
            fee: self.fee,
            seq_num: SequenceNumber(self.seq),
            cond: self.cond.clone(),
            memo: Memo::None,
            operations: VecM::try_from(self.ops.clone())?,
            ext: TransactionExt::V0,
        })
    }

    /// Signs with each signer under `network` and returns base64 XDR.
    pub fn sign(
        &self,
        source: &Keypair,
        signers: &[&Keypair],
        network: &Network,
    ) -> Result<String> {
        let tx = self.build(source)?;
        let h = tx_hash(network.id(), &tx)?;
        let sigs = signers
            .iter()
            .map(|k| k.sign_hash(&h))
            .collect::<Result<Vec<_>, _>>()?;
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::try_from(sigs)?,
        });
        Ok(encode_envelope(&env)?)
    }
}
