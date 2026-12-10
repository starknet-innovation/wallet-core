# wallet-core (`starknet-wallet-core`)

Generic Starknet wallet logic in plain Rust. Any Starknet wallet can build on it; Bramble does,
through [`bramble-core`](../bramble-core).

## What it is

- **Key custody over Krusty KMS** (`kms`): BIP-39 mnemonic generation and validation, Stark
  derivation at `m/44'/9004'/…`, Ready (Argent legacy) derivation, RFC-6979 Stark signing, STRK20
  viewing keys, OpenZeppelin account class hash and counterfactual address.
- **Accounts** (`accounts`): which key tree an index walks (`Ladder`), the account families, and
  the counterfactual address and constructor calldata of a key under a caller-given class and
  salt. Argent layouts are checked against Krusty's, and fail closed when they disagree. The
  sans-IO recovery scan (`accounts::scan`) walks a caller-given list of shapes over an index
  ladder, probes each address and keeps what has history; its advisory reads
  (`accounts::advisory`) say whether this wallet can sign for a deployed account and whether a
  privacy pool holds another wallet's viewing key for it. Argent Multisig 0.2 accounts
  (`accounts::multisig*`): signer GUIDs, the GUID-sorted configuration, constructor calldata and
  counterfactual address under a caller-given class and signer limit, the extension's stored
  record shape and its validation rules, and two sans-IO reads: the threshold and signers at one
  pinned block, and whether the class is declared.
- **Nostr coordination** (`nostr`): the wallet's BIP-340 key, NIP-59 gift wrap and open for
  application data, with bounds on event and data sizes; and around them, sans-IO, the relay-URL
  grammar (`nostr::relay_url`), relay selection, gift-wrap batch validation and acknowledgement
  counting (`nostr::relay`), the paged sync across relays (`nostr::sync`: unseen-first bounding,
  the `until` cursor, the page cap, candidates interleaved across relays) and the sync window
  (`nostr::sync_window`). The host keeps the WebSockets and the address book; relay counts, the
  page cap and the lookbacks are arguments.
- **The encrypted vault** (`envelope`, `container`): envelope v3 and the DEK container,
  byte-compatible with the extension's, over host storage and a clock (`host`).
- **Side files** (`side_file`): a small secret record kept beside the vault rather than in it,
  sealed under the vault's data key with AES-256-GCM and bound to the vault's lineage and a
  caller-named scope, so it can never be opened as the payload, a slot or another side file. A
  locked wallet can neither read nor write one.
- **Sans-IO JSON-RPC and sending** (`rpc`, `send`): builds every node request and judges every
  reply; the host carries the bytes. `send::plan::Plan` sequences an ERC-20 transfer, a
  single-signer call batch (`send::invoke`, with its review and risk flags), an account's own
  deployment and a proof-bearing STRK20 invoke (`send::proof_invoke`), over integer-exact fee
  bounds (`send::fees`) whose margin and headroom are the wallet's. Around it: Argent multisig
  deployment, proposals, signing intents, import and reconcile (`send::multisig_*`), a Ledger
  account's signatures on its device (`send::plan_device`), and removing a guardian or 2FA
  signer with the recovery phrase (`send::recovery`, `send::escape`). Hashing goes through
  Krusty.
- **Portfolio** (`portfolio`, `catalog`): fiat prices and 7-day charts with their
  last-known-good cache, saved balances, tracked tokens with the registry's spam rules, ERC-20
  metadata and balance reads, and the amount and fiat display rules, all sans-IO. Network and
  token catalogs (with the registry's aliases) are records the caller passes in, and so are the
  wallet's choices (`PortfolioPolicy`: the saved documents' schema tag, the price API, the one
  priced network).
- **Activity history** (`history`, `activity`): the Starkscan lane and the sans-IO RPC history
  scan, the history-read cadence, the activity row model and day groups, explorer links, and the
  wallet's one activity log (validated entries, status merge, the observation and retirement
  policy) stored through the host's `Storage`. The Starkscan API base and the copy that names the
  wallet come in as `HistoryPolicy`.
- **STRK20 privacy** (`privacy`): the private-balance read as a sans-IO plan (chain id,
  preflight, note discovery, pool fee) with byte-exact discovery bodies and judged replies, and
  the privacy gates for Home, Receive, token detail and the journey. STRK20 proofs (P15): the
  sans-IO port of the SDK's client (`privacy::job::ProofJob`: discovery walks, compile, the
  signed `CallSet`, the prover), wrapped by `privacy::prepare::ProofPreparation` (the maturity
  wait and readiness reads at the proving block), with shadow accounts and held multisig proofs.
  A judged proof is submitted only through the send plan (`send::proof_invoke`). The viewing key
  comes from the wallet through `PrivacyHost` when a body needs it and is never stored (a proof
  job holds it as a `SecretFelt` until it ends); routing and limits are records the caller
  passes in.
- **Gasless fees** (`gasless`): a public transaction whose network fee is paid in a token other
  than STRK through the wallet gateway's paymaster, sans-IO. The gateway's SNIP-9 v2 outside
  execution is checked before anything is signed, and the message hash is Krusty's. Sponsored
  account deployment is `gasless::sponsored_deploy`. The route, forwarder and every number come
  from the wallet's `GaslessPolicy`, never from a dapp or the gateway.
- **Swaps** (`swap`): AVNU quotes and builds as requests and strict reply judges. Every reply is
  hostile; a build must be exactly one approval to the router the wallet pinned plus one route
  that sells, buys and pays as reviewed, above the quote's floor. It never signs: a judged build
  is a reviewed `send::invoke::Invoke` for the plan. Deployments, slippage and limits are the
  wallet's `SwapPolicy`.
- **Native staking** (`staking`): delegation-pool reads pinned to one block, Starkscan's
  validator directory and positions as requests and judges, the rows a host shows, and an action
  built into a reviewed `send::invoke::Invoke`. A pool is trusted only once the staking contract
  lists it and a second source agrees; nothing Starkscan says is signed. The wallet's numbers are
  a `StakingPolicy`.
- **ERC-20 allowances** (`allowances`): the log of grants the wallet submitted over the host's
  `Storage` (records, retention, deltas), grants made elsewhere found and read on chain, their
  merge for the allowance manager, and the revoke and how it settles. Nothing here signs: a
  revoke leaves as a `send::invoke::Invoke` for the plan.
- **NFTs** (`nft`): discovery through an indexer or Starkscan, the gallery's merge with watched
  NFTs, the on-chain re-proof, metadata and token URIs, the transfers, and the watched list over
  the host's `Storage`, all sans-IO. The wallet's numbers are an `NftPolicy`.
- **Starknet ID names** (`stark_name`): a typed `name.stark` to the address the naming contract
  answers for it. The core builds the `domain_to_address` call and judges one endpoint's reply;
  the host checks each endpoint's chain id and fails over. The naming contract is catalog data the
  caller passes in.
- **Dapp requests** (`dapp`): the extension's provider rules, whatever carried the request: the
  hostile-JSON budget, method and param reading, which accounts a site may see, the approval
  queue, connecting, chain methods, the blocklist and phishing feed, and SNIP-12 typed data (the
  gate, the chain binding before Krusty hashes it, the card's rows, and an outside execution's
  calls reviewed by the invoke route). Budgets and advertised versions are passed in.
- **Ledger** (`ledger`): the device protocol as sans-IO APDU bytes: builders for the exact APDUs
  and readers that turn a reply into a typed value or a `LedgerRejection`, never a panic. One
  signature is verified through Krusty against the account's key before it can be used
  (`ledger::DeviceSigning`); also the key enumeration for an account picker, the OS gate and the
  Bluetooth framing. The transport's I/O is the host's; minimum versions are arguments.
- **Remote feature flags** (`flags`): one signed document, verified with Ed25519 over canonical
  JSON against public keys the wallet bundles, then evaluated over the wallet's catalog: it can
  kill or toggle a flag, never add one. The key is a publisher's public key, not wallet key
  material, and a flag never gates signing, keys, endpoints, addresses, fees or permissions.
- **The felt grammar** (`felt`): strict parsing, canonical lowercase hex and the private-key range.
  Everything else here goes through it.
- **JavaScript semantics** (`js`, `history::time`): `trim`, UTF-16 slices, `Number` and
  `toFixed` formatting, `BigInt` parsing, `JSON`, a step- and depth-budgeted regex matcher that
  fails closed, and `Intl`'s fixed-UTC dates, reproduced bit for bit so display output matches
  the extension's.
- **Mechanism, with decisions as arguments.** The account version, the salt, the network: the
  caller passes them in.
- **Secret-careful.** Private keys are `SecretFelt`, mnemonics and passphrases are `Zeroizing`
  where the API allows, and errors carry a fixed reason or operation name, never input text.

## What it is NOT

- **Not a cryptography library.** Krusty KMS owns signing, derivation and mnemonic checks. This
  crate wraps it and fails closed when Krusty can't do something; it never carries a fallback.
- **Not a product.** No Bramble policy, no constants like "the account version we deploy", no
  bundled catalogs (`catalog` holds their shapes only), no vault schema or migrations. A product choice is an argument here and a constant in
  the wallet's own crate.
- **Not an FFI crate.** No UniFFI, no wasm-bindgen, no `extern "C"`. A wallet exports what it
  needs from its own crate (Bramble's is `bramble-core`).
- **Not a configuration framework.** No traits or config objects for wallets that don't exist yet.
- **Not I/O.** No network, no files, no clock of its own; the host implements `Storage` and
  `Clock`.
- **No logging.** Library code prints nothing, and no secret reaches `Debug`, `Display` or an
  error message.

## Using it

Published to crates.io as `starknet-wallet-core` (lib `starknet_wallet_core`) with `bramble-core`,
from the same `v*` tag and at the same version.

```rust
use starknet_wallet_core::{derive_starknet_keypair, sign_stark_hash, Zeroizing};

let mnemonic = Zeroizing::new(phrase);
let pair = derive_starknet_keypair(&mnemonic, 0, 0, None)?;
let signature = sign_stark_hash(&pair.private_key, message_hash)?;
```

Checks run through `bash tools/check.sh` at the repo root; `AGENTS.md` has the rules for changing
this crate.
