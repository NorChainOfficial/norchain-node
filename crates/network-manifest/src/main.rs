use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use norchain_network_manifest::{
    HttpRpc, SignedManifest, Status, TrustPolicy, attach_signature, check_network, load_trusted,
    parse_manifest, sign, signing_payload,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Validate, sign and check NorChain network manifests.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check unsigned manifests against the schema and the rules
    Validate {
        #[arg(required = true)]
        manifests: Vec<PathBuf>,
    },
    /// Write the exact bytes to sign to standard output, for an HSM
    Payload { manifest: PathBuf },
    /// Sign with a key file, and print the signed manifest
    Sign {
        /// An unsigned manifest, or a signed one to add a signature to
        manifest: PathBuf,
        /// File with the 32-byte Ed25519 secret key in hex
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Add a signature that was made elsewhere, and print the signed manifest
    Attach {
        /// An unsigned manifest, or a signed one to add a signature to
        manifest: PathBuf,
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        signature: String,
    },
    /// Check the signatures of a signed manifest
    Verify {
        manifest: PathBuf,
        #[arg(long)]
        trust: PathBuf,
    },
    /// Check the signatures, and that a node is on the network
    Check {
        manifest: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        rpc: String,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Validate { manifests } => {
            for path in manifests {
                let manifest = parse_manifest(&read(&path)?)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                let status = match manifest.status {
                    Status::Draft => "valid draft",
                    Status::Active => "valid",
                };
                println!("{}: {status}", path.display());
            }
        }
        Command::Payload { manifest } => {
            let bytes = signing_payload(&read_to_sign(&manifest)?.manifest)?;
            io::stdout().write_all(&bytes)?;
        }
        Command::Sign { manifest, key_file } => {
            let mut signed = read_to_sign(&manifest)?;
            let mut secret = [0; 32];
            hex::decode_to_slice(read(&key_file)?.trim(), &mut secret)
                .map_err(|_| "the key file must hold 32 bytes in hex")?;
            sign(&mut signed, &SigningKey::from_bytes(&secret))?;
            println!("{}", serde_json::to_string_pretty(&signed)?);
        }
        Command::Attach {
            manifest,
            public_key,
            signature,
        } => {
            let mut signed = read_to_sign(&manifest)?;
            attach_signature(&mut signed, &public_key, &signature)?;
            println!("{}", serde_json::to_string_pretty(&signed)?);
        }
        Command::Verify { manifest, trust } => {
            let manifest = load_trusted(&read(&manifest)?, &read_policy(&trust)?)?;
            println!(
                "{} revision {}: signatures are valid",
                manifest.network_id, manifest.revision
            );
        }
        Command::Check {
            manifest,
            trust,
            rpc,
        } => {
            let manifest = load_trusted(&read(&manifest)?, &read_policy(&trust)?)?;
            check_network(&manifest, &HttpRpc::new(rpc))?;
            println!("the node is on {}", manifest.network_id);
        }
    }
    Ok(())
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()).into())
}

fn read_policy(path: &Path) -> Result<TrustPolicy> {
    serde_json::from_str(&read(path)?)
        .map_err(|error| format!("{}: {error}", path.display()).into())
}

/// Reads a signed manifest, or wraps an unsigned one that has passed validation.
fn read_to_sign(path: &Path) -> Result<SignedManifest> {
    let json = read(path)?;
    if let Ok(signed) = serde_json::from_str(&json) {
        return Ok(signed);
    }
    parse_manifest(&json)?;
    Ok(SignedManifest {
        manifest: serde_json::from_str(&json)?,
        signatures: Vec::new(),
    })
}
