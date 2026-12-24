use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Command, Output},
    thread,
};

use ed25519_dalek::SigningKey;
use norchain_network_manifest::*;
use serde_json::{Value, json};

const SIGNED: &str = include_str!("fixtures/example.signed.json");
const TRUST: &str = include_str!("fixtures/example.trust.json");
const GENESIS: &str = "0xabababababababababababababababababababababababababababababababab";

fn envelope() -> SignedManifest {
    serde_json::from_str(SIGNED).unwrap()
}

fn policy() -> TrustPolicy {
    serde_json::from_str(TRUST).unwrap()
}

fn unsigned() -> Value {
    envelope().manifest
}

/// Changes one value of the example manifest and returns why it is refused.
fn refusal(pointer: &str, value: Value) -> String {
    let mut manifest = unsigned();
    *manifest.pointer_mut(pointer).unwrap() = value;
    parse_manifest(&manifest.to_string())
        .unwrap_err()
        .to_string()
}

fn load(signed: &SignedManifest, policy: &TrustPolicy) -> Result<Manifest, SignatureError> {
    load_trusted(&serde_json::to_string(signed).unwrap(), policy)
}

/// Signs the manifest with two throwaway keys and returns a policy that trusts them.
fn resign(manifest: Value) -> (SignedManifest, TrustPolicy) {
    let mut signed = SignedManifest {
        manifest,
        signatures: vec![],
    };
    let mut policy = policy();
    for (seed, trusted) in [1, 2].into_iter().zip(&mut policy.keys) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        sign(&mut signed, &key).unwrap();
        trusted.public_key = hex::encode(key.verifying_key().as_bytes());
    }
    (signed, policy)
}

#[test]
fn published_networks_are_valid() {
    for name in ["devnet", "testnet", "mainnet"] {
        let path = format!("{}/../../networks/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let manifest = parse_manifest(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(manifest.network_id, format!("norchain-{name}"));
    }
}

#[test]
fn schema_rejects_wrong_shapes() {
    assert!(refusal("/chainId", json!("424242")).contains("/chainId"));
    assert!(refusal("/chainId", json!(0)).contains("/chainId"));
    assert!(refusal("/genesisHash", json!("0xab")).contains("/genesisHash"));
    assert!(refusal("/feeModel", json!({"type": "auction"})).contains("/feeModel"));
    assert!(refusal("/schemaVersion", json!(2)).contains("/schemaVersion"));

    let mut manifest = unsigned();
    manifest["note"] = json!("extra");
    assert!(parse_manifest(&manifest.to_string()).is_err());
    manifest.as_object_mut().unwrap().remove("note");
    manifest.as_object_mut().unwrap().remove("chainId");
    assert!(parse_manifest(&manifest.to_string()).is_err());
}

#[test]
fn duplicate_keys_are_rejected() {
    let json = unsigned().to_string().replacen('{', r#"{"chainId":1,"#, 1);
    assert!(matches!(parse_manifest(&json), Err(ManifestError::Json(_))));
}

#[test]
fn active_manifests_have_no_undecided_values() {
    for field in [
        "nativeCurrency",
        "chainId",
        "genesisHash",
        "forks",
        "feeModel",
        "contracts",
        "endpoints",
    ] {
        let reason = refusal(&format!("/{field}"), Value::Null);
        assert!(reason.contains(&format!("{field} must be decided")));
    }
}

#[test]
fn legacy_chain_ids_are_rejected_even_in_drafts() {
    let ids: Vec<u64> = legacy_chain_ids().iter().map(|id| id.chain_id).collect();
    assert_eq!(ids, [8453, 84531, 65001, 7171, 885824]);
    for id in ids {
        let mut manifest = unsigned();
        manifest["status"] = json!("draft");
        manifest["chainId"] = json!(id);
        let error = parse_manifest(&manifest.to_string()).unwrap_err();
        assert!(error.to_string().contains("is a legacy ID"));
    }
}

#[test]
fn forks_must_be_in_order() {
    let london = json!({"name": "london", "activation": {"block": 5}});
    let berlin = json!({"name": "berlin", "activation": {"block": 5}});
    let late_berlin = json!({"name": "berlin", "activation": {"block": 6}});
    let timed_berlin = json!({"name": "berlin", "activation": {"timestamp": 0}});

    assert!(refusal("/forks", json!([london, berlin])).contains("must not come after"));
    assert!(refusal("/forks", json!([berlin, berlin, london])).contains("must not come after"));
    assert!(refusal("/forks", json!([late_berlin, london])).contains("activates before"));
    assert!(refusal("/forks", json!([timed_berlin, london])).contains("activates before"));
    assert!(refusal("/forks", json!([berlin])).contains("needs the london fork"));
}

#[test]
fn contracts_need_checksums_and_must_be_unique() {
    let lower = json!("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed");
    assert!(refusal("/contracts/0/address", lower).contains("EIP-55"));

    let contract = &unsigned()["contracts"][0];
    let reason = refusal("/contracts", json!([contract, contract]));
    assert!(reason.contains("contract example is listed twice"));
    assert!(reason.contains("address 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed is listed twice"));
}

#[test]
fn endpoints_must_be_secure_and_hold_no_secrets() {
    for url in [
        "http://rpc.example.org",
        "https://user:secret@rpc.example.org",
        "https://rpc.example.org/?key=secret",
        "rpc.example.org",
    ] {
        let reason = refusal("/endpoints/rpcHttp", json!([url]));
        assert!(reason.contains("an endpoint"));
        assert!(!reason.contains("secret"));
    }
    let mut manifest = unsigned();
    manifest["endpoints"]["rpcHttp"] = json!(["http://127.0.0.1:8545", "http://localhost:8545"]);
    parse_manifest(&manifest.to_string()).unwrap();
}

#[test]
fn trusted_signatures_are_accepted() {
    assert_eq!(
        load_trusted(SIGNED, &policy()).unwrap().chain_id,
        Some(424242)
    );
}

#[test]
fn signatures_do_not_depend_on_formatting() {
    let compact = serde_json::to_string(&envelope()).unwrap();
    assert_ne!(compact, SIGNED);
    load_trusted(&compact, &policy()).unwrap();
}

#[test]
fn changed_manifests_are_rejected() {
    let mut signed = envelope();
    signed.manifest["chainId"] = json!(424243);
    assert!(matches!(
        load(&signed, &policy()),
        Err(SignatureError::Invalid(_))
    ));
}

#[test]
fn the_threshold_counts_different_trusted_keys() {
    let mut signed = envelope();
    signed.signatures[1] = signed.signatures[0].clone();
    assert!(matches!(
        load(&signed, &policy()),
        Err(SignatureError::Threshold {
            valid: 1,
            threshold: 2
        })
    ));

    let (by_strangers, _) = resign(unsigned());
    assert!(matches!(
        load(&by_strangers, &policy()),
        Err(SignatureError::Threshold {
            valid: 0,
            threshold: 2
        })
    ));
}

#[test]
fn an_invalid_trusted_signature_is_an_error_beyond_the_threshold() {
    let mut signed = envelope();
    signed.signatures[1].signature = signed.signatures[0].signature.clone();
    let mut policy = policy();
    policy.threshold = 1;
    assert!(matches!(
        load(&signed, &policy),
        Err(SignatureError::Invalid(_))
    ));
}

#[test]
fn unusable_policies_are_rejected() {
    let mut none_needed = policy();
    none_needed.threshold = 0;
    let mut too_many_needed = policy();
    too_many_needed.threshold = 3;
    let mut repeated_key = policy();
    repeated_key.keys[1].public_key = repeated_key.keys[0].public_key.clone();
    for policy in [none_needed, too_many_needed, repeated_key] {
        assert!(matches!(
            load(&envelope(), &policy),
            Err(SignatureError::Policy(_))
        ));
    }
}

#[test]
fn other_networks_and_old_revisions_are_rejected() {
    let mut other = policy();
    other.network_id = "norchain-mainnet".into();
    assert!(matches!(
        load(&envelope(), &other),
        Err(SignatureError::WrongNetwork { .. })
    ));

    let mut newer = policy();
    newer.minimum_revision = 2;
    assert!(matches!(
        load(&envelope(), &newer),
        Err(SignatureError::OldRevision {
            minimum: 2,
            actual: 1
        })
    ));
}

#[test]
fn drafts_and_repeated_keys_cannot_sign() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let (mut signed, _) = resign(unsigned());
    assert!(matches!(
        sign(&mut signed, &key),
        Err(SignatureError::AlreadySigned(_))
    ));

    signed.manifest["status"] = json!("draft");
    assert!(matches!(
        sign(&mut signed, &SigningKey::from_bytes(&[3; 32])),
        Err(SignatureError::Draft)
    ));
}

#[test]
fn wrong_outside_signatures_are_not_attached() {
    let original = envelope();
    let mut signed = SignedManifest {
        manifest: original.manifest,
        signatures: vec![],
    };
    let [first, second] = &original.signatures[..] else {
        panic!("the example has two signatures")
    };
    assert!(attach_signature(&mut signed, &first.public_key, &second.signature).is_err());
    attach_signature(&mut signed, &first.public_key, &first.signature).unwrap();
    assert_eq!(signed.signatures, std::slice::from_ref(first));
}

/// A node with fixed answers. A method without an answer fails.
struct Node(HashMap<&'static str, Value>);

impl Node {
    fn matching() -> Self {
        Self(HashMap::from([
            ("eth_chainId", json!("0x67932")),
            ("eth_getBlockByNumber", json!({ "hash": GENESIS })),
            ("eth_getCode", json!("0x00")),
        ]))
    }

    fn with(mut self, method: &'static str, answer: Value) -> Self {
        self.0.insert(method, answer);
        self
    }
}

impl Rpc for Node {
    fn call(&self, method: &str, _: Value) -> Result<Value, RpcError> {
        self.0
            .get(method)
            .cloned()
            .ok_or_else(|| RpcError("no connection".into()))
    }
}

#[test]
fn clients_accept_only_the_network_in_the_manifest() {
    let manifest = load_trusted(SIGNED, &policy()).unwrap();
    check_network(&manifest, &Node::matching()).unwrap();

    for id in legacy_chain_ids() {
        let node = Node::matching().with("eth_chainId", json!(format!("{:#x}", id.chain_id)));
        assert!(matches!(
            check_network(&manifest, &node),
            Err(NetworkMismatch::ChainId { actual, .. }) if actual == id.chain_id
        ));
    }
    let other_genesis = json!({ "hash": GENESIS.replace("ab", "cd") });
    assert!(matches!(
        check_network(
            &manifest,
            &Node::matching().with("eth_getBlockByNumber", other_genesis)
        ),
        Err(NetworkMismatch::GenesisHash { .. })
    ));
    assert!(matches!(
        check_network(
            &manifest,
            &Node::matching().with("eth_getCode", json!("0x"))
        ),
        Err(NetworkMismatch::ContractCode { .. })
    ));
}

#[test]
fn clients_refuse_when_a_check_is_not_possible() {
    let manifest = load_trusted(SIGNED, &policy()).unwrap();
    for method in ["eth_chainId", "eth_getBlockByNumber", "eth_getCode"] {
        let mut silent = Node::matching();
        silent.0.remove(method);
        for node in [silent, Node::matching().with(method, Value::Null)] {
            assert!(matches!(
                check_network(&manifest, &node),
                Err(NetworkMismatch::Unverified { method: failed, .. }) if failed == method
            ));
        }
    }
}

/// Serves a node over HTTP on a free port and returns its URL.
fn serve(node: Node) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let answer = match node.call(request["method"].as_str().unwrap(), Value::Null) {
                Ok(result) => json!({"jsonrpc": "2.0", "id": 1, "result": result}),
                Err(error) => json!({"jsonrpc": "2.0", "id": 1, "error": {"message": error.0}}),
            }
            .to_string();
            write!(
                stream.get_mut(),
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
        }
    });
    url
}

fn check_over_http(node: Node) -> Output {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    Command::new(env!("CARGO_BIN_EXE_nor-manifest"))
        .args(["check", &format!("{fixtures}/example.signed.json")])
        .args(["--trust", &format!("{fixtures}/example.trust.json")])
        .args(["--rpc", &serve(node)])
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap()
}

#[test]
fn the_command_checks_a_node_over_http() {
    assert!(check_over_http(Node::matching()).status.success());

    let wrong = check_over_http(Node::matching().with("eth_chainId", json!("0x2105")));
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("chain ID 8453"));

    let mut failing = Node::matching();
    failing.0.remove("eth_getCode");
    assert!(!check_over_http(failing).status.success());
}
