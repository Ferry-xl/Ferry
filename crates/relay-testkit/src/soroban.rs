//! Soroban helpers: native asset contract, simulation and assembly.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use relay_stellar::{
    envelope::encode_envelope,
    hash::tx_hash,
    keys::Keypair,
    network::Network,
    rpc::{RpcClient, TxStatus},
    xdr::{
        AccountId, Asset, ContractExecutable, ContractId, ContractIdPreimage, CreateContractArgs,
        Hash, HashIdPreimage, HashIdPreimageContractId, HostFunction, Int128Parts,
        InvokeContractArgs, InvokeHostFunctionOp, Limits, Operation, OperationBody, PublicKey,
        ReadXdr, ScAddress, ScSymbol, ScVal, SorobanAuthorizationEntry, SorobanTransactionData,
        Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM,
        WriteXdr,
    },
};
use sha2::{Digest, Sha256};

use crate::txbuilder::{TxSpec, now, time_bounds};

/// Contract ID of the native XLM Stellar Asset Contract.
pub fn native_sac_id(network: &Network) -> Result<[u8; 32]> {
    let pre = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(network.id()),
        contract_id_preimage: ContractIdPreimage::Asset(Asset::Native),
    });
    Ok(Sha256::digest(pre.to_xdr(Limits::none())?).into())
}

fn account(k: [u8; 32]) -> ScAddress {
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k))))
}

/// `transfer(from, to, amount)` on the native asset contract.
pub fn sac_transfer_op(
    network: &Network,
    from: [u8; 32],
    to: [u8; 32],
    amount: i64,
) -> Result<Operation> {
    let args = vec![
        ScVal::Address(account(from)),
        ScVal::Address(account(to)),
        ScVal::I128(Int128Parts {
            hi: if amount < 0 { -1 } else { 0 },
            lo: amount as u64,
        }),
    ];
    Ok(Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash(native_sac_id(network)?))),
                function_name: ScSymbol("transfer".try_into()?),
                args: args.try_into()?,
            }),
            auth: VecM::default(),
        }),
    })
}

fn deploy_native_sac_op() -> Operation {
    Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::CreateContract(CreateContractArgs {
                contract_id_preimage: ContractIdPreimage::Asset(Asset::Native),
                executable: ContractExecutable::StellarAsset,
            }),
            auth: VecM::default(),
        }),
    }
}

/// Simulates `op` from `source` and returns an assembled, unsigned transaction
/// whose fee equals the resource fee plus `inclusion_fee`.
pub async fn prepare(
    rpc: &RpcClient,
    source: &Keypair,
    seq: i64,
    op: Operation,
    inclusion_fee: u32,
) -> Result<Transaction> {
    let spec = TxSpec {
        fee: 0,
        seq,
        cond: time_bounds(0, now() + 120),
        ops: vec![op],
    };
    let mut tx = spec.build(source)?;
    let unsigned = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: tx.clone(),
        signatures: VecM::default(),
    });
    let sim = rpc
        .simulate_transaction(&encode_envelope(&unsigned)?)
        .await?;
    if let Some(e) = sim.error {
        bail!("simulation failed: {e}");
    }
    let data = SorobanTransactionData::from_xdr_base64(
        sim.transaction_data.context("no transaction data")?,
        Limits::none(),
    )?;
    let auth: Vec<SorobanAuthorizationEntry> = sim
        .results
        .first()
        .map(|r| {
            r.auth
                .iter()
                .map(|a| SorobanAuthorizationEntry::from_xdr_base64(a, Limits::none()))
                .collect::<Result<_, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let mut ops: Vec<Operation> = tx.operations.to_vec();
    if let Some(Operation {
        body: OperationBody::InvokeHostFunction(ihf),
        ..
    }) = ops.first_mut()
    {
        ihf.auth = auth.try_into()?;
    }
    tx.operations = ops.try_into()?;
    tx.fee = u32::try_from(data.resource_fee)? + inclusion_fee;
    tx.ext = TransactionExt::V1(data);
    Ok(tx)
}

pub fn sign_tx(tx: Transaction, signer: &Keypair, network: &Network) -> Result<String> {
    let h = tx_hash(network.id(), &tx)?;
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: vec![signer.sign_hash(&h)?].try_into()?,
    });
    Ok(encode_envelope(&env)?)
}

/// Sends directly through RPC (no relay) and waits for the result.
pub async fn submit_and_wait(rpc: &RpcClient, envelope: &str) -> Result<TxStatus> {
    let sent = rpc.send_transaction(envelope).await?;
    for _ in 0..60 {
        let r = rpc.get_transaction(&sent.hash).await?;
        if r.status != TxStatus::NotFound {
            return Ok(r.status);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    bail!(
        "transaction {} not found after 30 s (send status {:?})",
        sent.hash,
        sent.status
    )
}

/// Deploys the native asset contract if it is not deployed yet.
pub async fn ensure_native_sac(env: &crate::StellarEnv, payer: &Keypair) -> Result<()> {
    let seq = env.sequence(&payer.address()).await? + 1;
    let tx = match prepare(&env.rpc, payer, seq, deploy_native_sac_op(), 100).await {
        Ok(tx) => tx,
        // Simulation fails when the contract already exists.
        Err(e) if e.to_string().contains("ExistingValue") || e.to_string().contains("already") => {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let status = submit_and_wait(&env.rpc, &sign_tx(tx, payer, &env.network)?).await?;
    if status != TxStatus::Success {
        bail!("native SAC deployment returned {status:?}");
    }
    Ok(())
}
