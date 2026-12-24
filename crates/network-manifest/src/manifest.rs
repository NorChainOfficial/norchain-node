use std::{collections::HashSet, sync::LazyLock};

use jsonschema::Validator;
use serde::Deserialize;
use serde_json::Value;
use sha3::{Digest, Keccak256};
use url::{Host, Url};

use crate::legacy::legacy_chain_ids;

/// A validated network manifest. A `None` value is not decided yet, which only
/// a draft may contain.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub network_id: String,
    pub display_name: String,
    pub status: Status,
    pub revision: u64,
    pub native_currency: Option<NativeCurrency>,
    pub chain_id: Option<u64>,
    pub genesis_hash: Option<String>,
    pub forks: Option<Vec<Fork>>,
    pub fee_model: Option<FeeModel>,
    pub contracts: Option<Vec<Contract>>,
    pub endpoints: Option<Endpoints>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Draft,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCurrency {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fork {
    pub name: ForkName,
    pub activation: Activation,
}

/// Ethereum forks, in the order in which they build on each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ForkName {
    Homestead,
    TangerineWhistle,
    SpuriousDragon,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    Berlin,
    London,
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
}

/// When a fork activates. Blocks sort before timestamps, as forks do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Activation {
    Block(u64),
    Timestamp(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum FeeModel {
    Zero {},
    Fixed {
        gas_price_wei: String,
    },
    Eip1559 {
        initial_base_fee_wei: String,
        min_base_fee_wei: String,
        elasticity_multiplier: u64,
        base_fee_change_denominator: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Contract {
    pub name: String,
    pub address: String,
    pub code_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoints {
    pub rpc_http: Vec<String>,
    pub rpc_ws: Vec<String>,
    pub explorer: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("the manifest is not valid JSON of the expected form: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the manifest does not match the schema:\n  {}", .0.join("\n  "))]
    Schema(Vec<String>),
    #[error("the manifest breaks these rules:\n  {}", .0.join("\n  "))]
    Rules(Vec<String>),
}

/// Parses a manifest and checks it against the JSON Schema and the rules that a
/// schema cannot express.
pub fn parse_manifest(json: &str) -> Result<Manifest, ManifestError> {
    let value: Value = serde_json::from_str(json)?;
    check_schema(&value)?;
    // Parsing the text, and not the value, also rejects duplicate keys.
    let manifest: Manifest = serde_json::from_str(json)?;
    check_rules(&manifest)?;
    Ok(manifest)
}

fn check_schema(value: &Value) -> Result<(), ManifestError> {
    static VALIDATOR: LazyLock<Validator> = LazyLock::new(|| {
        let schema =
            serde_json::from_str(include_str!("../../../schema/network-manifest.schema.json"))
                .expect("the built-in schema is valid JSON");
        jsonschema::draft202012::new(&schema).expect("the built-in schema is a valid schema")
    });

    let errors: Vec<String> = VALIDATOR
        .iter_errors(value)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ManifestError::Schema(errors))
    }
}

fn check_rules(manifest: &Manifest) -> Result<(), ManifestError> {
    let mut errors = Vec::new();

    if manifest.status == Status::Active {
        for field in undecided_fields(manifest) {
            errors.push(format!("{field} must be decided in an active manifest"));
        }
    }
    if let Some(chain_id) = manifest.chain_id
        && let Some(legacy) = legacy_chain_ids().iter().find(|l| l.chain_id == chain_id)
    {
        errors.push(format!(
            "chainId {chain_id} is a legacy ID. {}",
            legacy.reason
        ));
    }
    if let Some(forks) = &manifest.forks {
        check_forks(forks, &mut errors);
        if matches!(manifest.fee_model, Some(FeeModel::Eip1559 { .. }))
            && !forks.iter().any(|fork| fork.name == ForkName::London)
        {
            errors.push("the eip1559 fee model needs the london fork".into());
        }
    }
    check_contracts(
        manifest.contracts.as_deref().unwrap_or_default(),
        &mut errors,
    );
    if let Some(endpoints) = &manifest.endpoints {
        for (urls, secure, plain) in [
            (&endpoints.rpc_http, "https", "http"),
            (&endpoints.rpc_ws, "wss", "ws"),
            (&endpoints.explorer, "https", "http"),
        ] {
            for url in urls {
                if let Err(reason) = check_endpoint(url, secure, plain) {
                    // The URL is not repeated here, because it can hold a secret.
                    errors.push(format!("an endpoint {reason}"));
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ManifestError::Rules(errors))
    }
}

fn undecided_fields(manifest: &Manifest) -> Vec<&'static str> {
    [
        ("nativeCurrency", manifest.native_currency.is_none()),
        ("chainId", manifest.chain_id.is_none()),
        ("genesisHash", manifest.genesis_hash.is_none()),
        ("forks", manifest.forks.is_none()),
        ("feeModel", manifest.fee_model.is_none()),
        ("contracts", manifest.contracts.is_none()),
        ("endpoints", manifest.endpoints.is_none()),
    ]
    .into_iter()
    .filter_map(|(name, undecided)| undecided.then_some(name))
    .collect()
}

fn check_forks(forks: &[Fork], errors: &mut Vec<String>) {
    for pair in forks.windows(2) {
        let (earlier, later) = (&pair[0], &pair[1]);
        if later.name <= earlier.name {
            errors.push(format!(
                "fork {:?} must not come after {:?}",
                later.name, earlier.name
            ));
        }
        if later.activation < earlier.activation {
            errors.push(format!(
                "fork {:?} activates before {:?}",
                later.name, earlier.name
            ));
        }
    }
}

fn check_contracts(contracts: &[Contract], errors: &mut Vec<String>) {
    let mut names = HashSet::new();
    let mut addresses = HashSet::new();
    for contract in contracts {
        if !names.insert(&contract.name) {
            errors.push(format!("contract {} is listed twice", contract.name));
        }
        if !addresses.insert(contract.address.to_lowercase()) {
            errors.push(format!("address {} is listed twice", contract.address));
        }
        if contract.address != checksum_address(&contract.address) {
            errors.push(format!(
                "address {} of contract {} has a wrong EIP-55 checksum",
                contract.address, contract.name
            ));
        }
    }
}

/// Applies the EIP-55 mixed-case checksum to a 0x-prefixed address.
fn checksum_address(address: &str) -> String {
    let lower = address[2..].to_lowercase();
    let hash = hex::encode(Keccak256::digest(lower.as_bytes()));
    let checksummed: String = lower
        .chars()
        .zip(hash.chars())
        .map(|(c, h)| if h >= '8' { c.to_ascii_uppercase() } else { c })
        .collect();
    format!("0x{checksummed}")
}

fn check_endpoint(url: &str, secure: &str, plain: &str) -> Result<(), String> {
    let url = Url::parse(url).map_err(|error| format!("is not a URL: {error}"))?;
    let loopback = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if url.scheme() != secure && !(loopback && url.scheme() == plain) {
        return Err(format!("must use {secure}, or {plain} on this computer"));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("must not contain credentials, a query or a fragment".into());
    }
    Ok(())
}
