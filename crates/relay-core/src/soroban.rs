//! Soroban-specific inspection of inner transactions.

use relay_stellar::{
    address::account_id_to_ed25519,
    xdr::{
        HostFunction, InvokeHostFunctionOp, ScAddress, SorobanAuthorizationEntry,
        SorobanCredentials, SorobanDelegateSignature,
    },
};

/// The host function kind, for policy (e.g. block deployments).
pub fn host_function_kind(op: &InvokeHostFunctionOp) -> &'static str {
    op.host_function.name()
}

/// The contract invoked at the top level, if this is a contract call.
pub fn invoked_contract(op: &InvokeHostFunctionOp) -> Option<[u8; 32]> {
    match &op.host_function {
        HostFunction::InvokeContract(args) => contract_of(&args.contract_address),
        _ => None,
    }
}

fn contract_of(a: &ScAddress) -> Option<[u8; 32]> {
    match a {
        ScAddress::Contract(id) => Some(id.0.0),
        ScAddress::MuxedContract(m) => Some(m.contract_id.0.0),
        _ => None,
    }
}

/// Raw account keys of every address that signs an auth entry,
/// including delegates. Contract addresses are skipped.
pub fn auth_signer_accounts(entries: &[SorobanAuthorizationEntry]) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for e in entries {
        match &e.credentials {
            SorobanCredentials::SourceAccount => {}
            SorobanCredentials::Address(c) | SorobanCredentials::AddressV2(c) => {
                push_account(&c.address, &mut out);
            }
            SorobanCredentials::AddressWithDelegates(c) => {
                push_account(&c.address_credentials.address, &mut out);
                push_delegates(&c.delegates, &mut out);
            }
        }
    }
    out
}

fn push_delegates(ds: &[SorobanDelegateSignature], out: &mut Vec<[u8; 32]>) {
    for d in ds {
        push_account(&d.address, out);
        push_delegates(&d.nested_delegates, out);
    }
}

fn push_account(a: &ScAddress, out: &mut Vec<[u8; 32]>) {
    match a {
        ScAddress::Account(id) => out.push(account_id_to_ed25519(id)),
        ScAddress::MuxedAccount(m) => out.push(m.ed25519.0),
        _ => {}
    }
}
