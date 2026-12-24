# ADR 0001: One signed manifest defines each network

Status: proposed

## Context

NorChain repositories disagree about the chain ID, and each application has its
own copy of the network settings. [Legacy chain IDs](../legacy-chain-ids.md) lists
the conflicts. A wallet with a wrong chain ID can produce signatures that are valid
on somebody else's network.

NorChain 2.0 starts fresh. It takes over no chain ID, coin, token or contract from
NorChain 1.0, whose code is kept for reference only.

The execution client and the consensus protocol are not chosen yet, so the
definition of a network must not depend on either.

## Decision

Each network has one JSON manifest in `networks/`. It holds the chain ID, genesis
hash, native unit, fork schedule, fee model, system contracts and public endpoints. Node
configuration and applications take these values from the manifest.

**Undecided values.** An undecided value is `null`, and only a manifest with the
status `draft` may contain one. Drafts cannot be signed or trusted.

**Signatures.** Signers use Ed25519 over the prefix
`norchain-network-manifest-v1\n`, followed by the manifest in RFC 8785 canonical
JSON. Formatting therefore does not matter, and any language can check it.

**Trust.** A client pins a trust policy: the network, the public keys, how many of
them must sign, and the lowest revision to accept. The policy must reach the client
separately from the manifest, such as in its release. This stops a manifest for
another network, a manifest with too few signers, and the replay of an old one.

**Mismatch.** Before a client reads state or signs, it compares the node's chain ID,
genesis hash and contract code with the manifest. It refuses the node if a value
differs or cannot be read.

**Legacy IDs.** Validation refuses the chain IDs in
`networks/legacy-chain-ids.json`, in drafts too.

## Consequences

- Changing a network takes a new revision and new signatures.
- The check runs when a client connects. A client that reconnects or switches
  endpoint must run it again.
- The check does not compare the fork schedule or fee model with the node. A genesis
  hash does not cover them, so the node's own configuration must be generated from
  the manifest or tested against it.
- An endpoint list is public. Private hosts do not belong in a manifest.
- New applications must take their network settings from the manifest. NorChain 1.0
  applications keep their own.

## Still to decide

- The chain ID of each network.
- The native unit. The EVM needs one to count fees, even on a network without a coin of
  value.
- The genesis, forks and fee model, which follow from the choice of execution client
  and consensus.
- Who holds the signing keys, how many must sign, and how keys are replaced. If their
  HSMs do not support Ed25519, the format needs a second algorithm.
