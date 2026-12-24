# Legacy chain IDs

Earlier NorChain material uses five chain IDs for what it calls NorChain. No new
manifest may use them. `networks/legacy-chain-ids.json` holds the same list, and
validation enforces it.

This is a record of what the repositories say, at norchain-sdk `3eefc6a` and
norchain-master `d45cdfa`. Nothing was changed on a running network, and no node was
queried, so it does not show which ID the original network really uses.

| Chain ID | Where it appears | Public registry | Decision |
| --- | --- | --- | --- |
| 8453 (`0x2105`) | norchain-master: README, agent settings, genesis, services and wallet-core specifications, as Mainnet | [Base](https://github.com/ethereum-lists/chains/blob/master/_data/chains/eip155-8453.json) | Never use |
| 84531 (`0x14a33`) | norchain-master: README and genesis specification, as Testnet | [Base Goerli Testnet](https://github.com/ethereum-lists/chains/blob/master/_data/chains/eip155-84531.json) | Never use |
| 65001 (`0xfde9`) | norchain-sdk: default in the API, explorer, exchange, NorStudio, landing page, wallets and Docker files | Not listed | Reserved for the original network |
| 7171 (`0x1c03`) | norchain-sdk: `backup/wallets/README.md` and `EXTRACTION_GUIDE.md` | [Bitrock Mainnet](https://github.com/ethereum-lists/chains/blob/master/_data/chains/eip155-7171.json) | Never use |
| 885824 (`0xd8440`) | norchain-sdk: explorer `lib/chain-config.ts`, stats route, token list and wallet configuration | Not listed | Never use |

The registry was read on 2026-12-24.

## What this means

- **8453 is the most serious conflict.** Base is a live network with real value. A
  transaction signed for chain ID 8453 is valid on Base as well.
- **65001 is the likely ID of the original network.** The explorer notes in
  `apps/explorer/docs/NEW_FEATURES_SUMMARY.md` record a move from 885824 to 65001.
  Recovering the original network must confirm this. If NorChain 2.0 continues that
  network, a reviewed change can remove 65001 from the list.
- **885824 belonged to BitcoinBR first**, according to the same notes. The explorer
  still mixes it with 65001.
- One backup test, `backup/api-modules/wallet-tests/sdk-compatibility.spec.ts`, writes
  65001 as `0xFE01`. That is 65025. The right value is `0xFDE9`.
- 31337 appears for local development. It is the usual default of Hardhat and Anvil and
  is not a NorChain ID.

## What applications should do

Applications must not carry their own chain ID. They should load the signed manifest and
refuse a node that does not match it. The applications above still have the old values,
and changing them is separate work.
