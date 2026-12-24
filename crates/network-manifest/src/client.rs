use std::time::Duration;

use serde_json::{Value, json};
use sha3::{Digest, Keccak256};

use crate::manifest::Manifest;

/// A connection to an Ethereum JSON-RPC node.
pub trait Rpc {
    /// Calls a method and returns its `result`.
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError>;
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RpcError(pub String);

/// Why a client must not use the node that it is connected to.
#[derive(Debug, thiserror::Error)]
pub enum NetworkMismatch {
    #[error("the node has chain ID {actual}, but the manifest has {expected}")]
    ChainId { expected: u64, actual: u64 },
    #[error("the node has genesis hash {actual}, but the manifest has {expected}")]
    GenesisHash { expected: String, actual: String },
    #[error("contract {name} has code hash {actual}, but the manifest has {expected}")]
    ContractCode {
        name: String,
        expected: String,
        actual: String,
    },
    #[error("the manifest is a draft, so it does not identify a network")]
    Draft,
    #[error("the network could not be checked, because {method} failed: {reason}")]
    Unverified {
        method: &'static str,
        reason: String,
    },
}

/// Checks that a node is on the network that the manifest defines.
///
/// This compares the chain ID, the genesis hash and the code of the listed
/// contracts. If anything cannot be checked, that is an error too.
pub fn check_network(manifest: &Manifest, rpc: &impl Rpc) -> Result<(), NetworkMismatch> {
    let (Some(chain_id), Some(genesis_hash), Some(contracts)) = (
        manifest.chain_id,
        &manifest.genesis_hash,
        &manifest.contracts,
    ) else {
        return Err(NetworkMismatch::Draft);
    };

    let actual = call(rpc, "eth_chainId", json!([]), |result| {
        u64::from_str_radix(result.as_str()?.strip_prefix("0x")?, 16).ok()
    })?;
    if actual != chain_id {
        return Err(NetworkMismatch::ChainId {
            expected: chain_id,
            actual,
        });
    }

    let actual = call(
        rpc,
        "eth_getBlockByNumber",
        json!(["0x0", false]),
        |block| Some(block.get("hash")?.as_str()?.to_lowercase()),
    )?;
    if actual != *genesis_hash {
        return Err(NetworkMismatch::GenesisHash {
            expected: genesis_hash.clone(),
            actual,
        });
    }

    for contract in contracts {
        let params = json!([contract.address, "latest"]);
        let code = call(rpc, "eth_getCode", params, |result| {
            hex::decode(result.as_str()?.strip_prefix("0x")?).ok()
        })?;
        let actual = format!("0x{}", hex::encode(Keccak256::digest(&code)));
        if actual != contract.code_hash {
            return Err(NetworkMismatch::ContractCode {
                name: contract.name.clone(),
                expected: contract.code_hash.clone(),
                actual,
            });
        }
    }
    Ok(())
}

fn call<T>(
    rpc: &impl Rpc,
    method: &'static str,
    params: Value,
    read: impl FnOnce(&Value) -> Option<T>,
) -> Result<T, NetworkMismatch> {
    let unverified = |reason| NetworkMismatch::Unverified { method, reason };
    let result = rpc
        .call(method, params)
        .map_err(|error| unverified(error.to_string()))?;
    read(&result).ok_or_else(|| unverified("the node sent an unexpected answer".into()))
}

/// JSON-RPC over HTTP.
pub struct HttpRpc {
    agent: ureq::Agent,
    url: String,
}

impl HttpRpc {
    pub fn new(url: impl Into<String>) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .build();
        Self {
            agent: config.into(),
            url: url.into(),
        }
    }
}

impl Rpc for HttpRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let mut response: Value = self
            .agent
            .post(&self.url)
            .send_json(request)
            .and_then(|mut response| response.body_mut().read_json())
            .map_err(|error| RpcError(error.to_string()))?;
        if let Some(error) = response.get("error").filter(|error| !error.is_null()) {
            return Err(RpcError(format!("the node answered with {error}")));
        }
        Ok(response["result"].take())
    }
}
