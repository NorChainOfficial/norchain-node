use std::collections::HashSet;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::{Manifest, ManifestError, Status, parse_manifest};

/// Keeps a manifest signature from being valid for any other kind of message.
const DOMAIN: &[u8] = b"norchain-network-manifest-v1\n";

/// A manifest together with the signatures over it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub manifest: Value,
    pub signatures: Vec<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Signature {
    pub algorithm: Algorithm,
    /// 32 bytes, in hex.
    pub public_key: String,
    /// 64 bytes, in hex.
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    Ed25519,
}

/// What a client pins. It must reach the client separately from the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustPolicy {
    pub network_id: String,
    /// The lowest revision to accept, so that an old manifest cannot be replayed.
    pub minimum_revision: u64,
    /// How many different trusted keys must have signed.
    pub threshold: usize,
    pub keys: Vec<TrustedKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedKey {
    pub label: String,
    /// 32 bytes, in hex.
    pub public_key: String,
}

#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error("the signed manifest cannot be read: {0}")]
    Envelope(#[from] serde_json::Error),
    #[error("a draft manifest cannot be signed or trusted")]
    Draft,
    #[error("the trust policy is not usable: {0}")]
    Policy(&'static str),
    #[error("{0} is not a valid Ed25519 public key")]
    PublicKey(String),
    #[error("the signature by {0} is not valid for this manifest")]
    Invalid(String),
    #[error("{0} has already signed this manifest")]
    AlreadySigned(String),
    #[error("{valid} trusted keys have signed, but {threshold} are needed")]
    Threshold { valid: usize, threshold: usize },
    #[error("the manifest is for {actual}, but this client expects {expected}")]
    WrongNetwork { expected: String, actual: String },
    #[error("the manifest has revision {actual}, but this client needs {minimum} or later")]
    OldRevision { minimum: u64, actual: u64 },
}

/// Returns the exact bytes to sign: a fixed prefix and the manifest in RFC 8785
/// canonical JSON. An HSM can sign these bytes with plain Ed25519.
pub fn signing_payload(manifest: &Value) -> Result<Vec<u8>, SignatureError> {
    if parse_manifest(&manifest.to_string())?.status == Status::Draft {
        return Err(SignatureError::Draft);
    }
    payload(manifest)
}

fn payload(manifest: &Value) -> Result<Vec<u8>, SignatureError> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend(serde_jcs::to_vec(manifest)?);
    Ok(bytes)
}

/// Adds a signature made with a key that is held in memory.
pub fn sign(signed: &mut SignedManifest, key: &SigningKey) -> Result<(), SignatureError> {
    let signature = key.sign(&signing_payload(&signed.manifest)?);
    attach_signature(
        signed,
        &hex::encode(key.verifying_key().as_bytes()),
        &hex::encode(signature.to_bytes()),
    )
}

/// Adds a signature that was made elsewhere, such as in an HSM, after checking it.
pub fn attach_signature(
    signed: &mut SignedManifest,
    public_key: &str,
    signature: &str,
) -> Result<(), SignatureError> {
    let key = parse_public_key(public_key)?;
    let public_key = hex::encode(key.as_bytes());
    verify(&key, &signing_payload(&signed.manifest)?, signature)?;
    if signed
        .signatures
        .iter()
        .any(|existing| existing.public_key.eq_ignore_ascii_case(&public_key))
    {
        return Err(SignatureError::AlreadySigned(public_key));
    }
    signed.signatures.push(Signature {
        algorithm: Algorithm::Ed25519,
        public_key,
        signature: signature.to_lowercase(),
    });
    Ok(())
}

/// Returns the manifest only if enough trusted keys signed it and it is the
/// valid, active and recent manifest of the expected network.
///
/// Signatures by unknown keys are ignored. An invalid signature by a trusted key
/// is an error, even if enough others are valid.
pub fn load_trusted(json: &str, policy: &TrustPolicy) -> Result<Manifest, SignatureError> {
    let trusted = policy_keys(policy)?;
    let signed: SignedManifest = serde_json::from_str(json)?;
    let bytes = payload(&signed.manifest)?;

    let mut valid = HashSet::new();
    for signature in &signed.signatures {
        let Ok(key) = parse_public_key(&signature.public_key) else {
            continue;
        };
        if trusted.contains(key.as_bytes()) {
            verify(&key, &bytes, &signature.signature)?;
            valid.insert(key.to_bytes());
        }
    }
    if valid.len() < policy.threshold {
        return Err(SignatureError::Threshold {
            valid: valid.len(),
            threshold: policy.threshold,
        });
    }

    // The signature covers the canonical form, so that form is what gets parsed.
    let manifest = parse_manifest(&signed.manifest.to_string())?;
    if manifest.status == Status::Draft {
        return Err(SignatureError::Draft);
    }
    if manifest.network_id != policy.network_id {
        return Err(SignatureError::WrongNetwork {
            expected: policy.network_id.clone(),
            actual: manifest.network_id,
        });
    }
    if manifest.revision < policy.minimum_revision {
        return Err(SignatureError::OldRevision {
            minimum: policy.minimum_revision,
            actual: manifest.revision,
        });
    }
    Ok(manifest)
}

fn policy_keys(policy: &TrustPolicy) -> Result<HashSet<[u8; 32]>, SignatureError> {
    if policy.threshold == 0 {
        return Err(SignatureError::Policy("the threshold must be at least 1"));
    }
    let mut keys = HashSet::new();
    for key in &policy.keys {
        if !keys.insert(parse_public_key(&key.public_key)?.to_bytes()) {
            return Err(SignatureError::Policy("a key is listed twice"));
        }
    }
    if keys.len() < policy.threshold {
        return Err(SignatureError::Policy(
            "it lists fewer keys than the threshold needs",
        ));
    }
    Ok(keys)
}

fn parse_public_key(public_key: &str) -> Result<VerifyingKey, SignatureError> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(public_key, &mut bytes)
        .ok()
        .and_then(|()| VerifyingKey::from_bytes(&bytes).ok())
        .ok_or_else(|| SignatureError::PublicKey(public_key.into()))
}

fn verify(key: &VerifyingKey, message: &[u8], signature: &str) -> Result<(), SignatureError> {
    let mut bytes = [0; 64];
    hex::decode_to_slice(signature, &mut bytes)
        .ok()
        .and_then(|()| {
            key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&bytes))
                .ok()
        })
        .ok_or_else(|| SignatureError::Invalid(hex::encode(key.as_bytes())))
}
