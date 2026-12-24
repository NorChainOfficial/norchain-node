Core NorChain blockchain node software (consensus, networking, state).

## Network manifests

[`networks/`](networks) holds one manifest for each NorChain network. It is the
only place that defines the chain ID, genesis hash, native unit, fork schedule,
fee model, system contracts and public endpoints of a network.
[The schema](schema/network-manifest.schema.json) describes the format, and
[ADR 0001](docs/adr/0001-signed-network-manifest.md) explains the design.

All three manifests are drafts. A `null` value is not decided yet. A draft cannot
be signed, and clients refuse it.

The `nor-manifest` command works with manifests:

```bash
# Check manifests against the schema and the rules
cargo run --bin nor-manifest -- validate networks/{devnet,testnet,mainnet}.json

# Sign, once for each key
cargo run --bin nor-manifest -- sign manifest.json --key-file first.key > partial.json
cargo run --bin nor-manifest -- sign partial.json --key-file second.key > signed.json

# Check the signatures, and that a node is on the network
cargo run --bin nor-manifest -- check signed.json --trust trust.json --rpc http://127.0.0.1:8545
```

To keep a key in an HSM, sign the output of `nor-manifest payload` there with
Ed25519, and add the result with `nor-manifest attach`. Never commit a key file.

Rust clients use the `norchain-network-manifest` crate: `load_trusted` and then
`check_network`, before they read state or sign a transaction. The test fixtures
in [`crates/network-manifest/tests/fixtures`](crates/network-manifest/tests/fixtures)
are a signed example for clients in other languages. Their keys are the public
test keys of RFC 8032, so never trust them.

Do not use the chain IDs in older NorChain material. See
[the list of legacy chain IDs](docs/legacy-chain-ids.md).
