use std::sync::LazyLock;

use serde::Deserialize;

/// A chain ID that earlier NorChain material used and that no manifest may use.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyChainId {
    pub chain_id: u64,
    pub used_for: String,
    /// The network that holds this ID in the public chain registry, if any.
    pub registered_to: Option<String>,
    pub reason: String,
}

/// The entries of `networks/legacy-chain-ids.json`.
pub fn legacy_chain_ids() -> &'static [LegacyChainId] {
    static IDS: LazyLock<Vec<LegacyChainId>> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../../../networks/legacy-chain-ids.json"))
            .expect("the built-in list of legacy chain IDs is valid")
    });
    &IDS
}
