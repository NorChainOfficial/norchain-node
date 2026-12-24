//! The signed manifest that defines a NorChain network.
//!
//! A client pins a [`TrustPolicy`], loads the manifest with [`load_trusted`]
//! and then calls [`check_network`] on the node it is connected to, before it
//! reads state or signs anything.

mod client;
mod legacy;
mod manifest;
mod signing;

pub use client::{HttpRpc, NetworkMismatch, Rpc, RpcError, check_network};
pub use legacy::{LegacyChainId, legacy_chain_ids};
pub use manifest::{
    Activation, Contract, Endpoints, FeeModel, Fork, ForkName, Manifest, ManifestError,
    NativeCurrency, Status, parse_manifest,
};
pub use signing::{
    Algorithm, Signature, SignatureError, SignedManifest, TrustPolicy, TrustedKey,
    attach_signature, load_trusted, sign, signing_payload,
};
