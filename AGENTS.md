# Agent guide — wallet-core

Starknet wallet logic in Rust, shared by Bramble's browser extension (wasm32, npm
`@starknet-innovation/bramble-core`) and its iOS and Android apps (UniFFI). It holds key custody and
signs, so treat every change as security-sensitive. `docs/PLAN.md` owns what goes where and why;
this file is the operational guide.

## Start here

- `bash tools/check.sh quick` before editing, to see any existing drift.
- Read `docs/PLAN.md` and the affected crate's `Cargo.toml` and `src/lib.rs` before changing it.
- Enable the hooks once per clone: `git config core.hooksPath .githooks` (pre-commit: fmt +
  guardrails; pre-push: clippy + default-feature tests, skipped when a push touches no Rust; CI
  adds mobile's test targets). bramble-core's integration tests are one binary
  (`tests/integration.rs`): add a file there as `mod <file>;`, and run it with
  `cargo test -p bramble-core --test integration <file>::`.

## Commands

`tools/check.sh` is the only command surface; CI calls the same modes. Don't copy its cargo
sequences into workflows or docs.

```bash
bash tools/check.sh quick        # fmt + guardrails
bash tools/check.sh rust         # fmt + clippy (default, mobile, wasm32) + tests
bash tools/check.sh all          # everything CI runs; finish with this
cargo test -p bramble-core <name>   # narrow loop while iterating
```

- `wasm` mode needs `cargo install wasm-bindgen-cli --version 0.2.130 --locked`; the version must
  equal `wasm-bindgen` in `Cargo.lock` (a guardrail checks every place it is written).
- The toolchain is pinned in `rust-toolchain.toml` and repeated as `RUST_TOOLCHAIN` in each
  workflow; change them together (also checked).
- `push`, `rust` and `all` lint beside the tests, in `target/lint` so cargo's lock on `target/`
  does not serialise them: two lanes, each building with half the cores (`CARGO_BUILD_JOBS`
  overrides).
- `deny` needs network for the advisory DB. Offline, run the rest and say so.
- A fresh worktree starts with an empty `target/`. To reuse the main checkout's build, set
  `CARGO_TARGET_DIR=<main checkout>/target` for checks and pushes. Cargo locks the shared
  directory, so two sessions building at once wait on each other.
- `secrets` needs `gitleaks` (CI pins the version and sha256 in `ci.yml`). `.gitleaks.toml`
  exempts only the broad `generic-api-key` rule, only under `tests/fixtures/`; never widen it
  to `src/`, and never add a key there that is not derived from the published parity phrase.

## Layout

- `crates/wallet-core` (package `starknet-wallet-core`) — generic custody (Krusty KMS), Nostr
  coordination, and as the plan lands, vault, transactions and portfolio. Plain Rust: no FFI, no
  UniFFI, no Bramble policy.
- `crates/bramble-core` — Bramble's choices on top, exported through UniFFI. The only FFI crate.
- `crates/bramble-core/tests/fixtures` — golden fixtures written by the extension (see its
  README).
- `js/` — the npm package: ubrn-generated wasm bindings plus a thin TypeScript entry.

## Hard rules

- **Krusty KMS owns wallet crypto.** Never add fallback signing, key derivation or mnemonic
  validation; if Krusty can't do it, fail closed. `krusty-kms` stays pinned with `=` and is bumped
  deliberately, never in passing.
- **`starknet-types-core` follows Krusty** (`=0.2.4` today). Bump it only together with
  `krusty-kms`; `cargo tree -i starknet-types-core` must show one version.
- **Every dependency is pinned exactly** (`=x.y.z`), justified in the PR, and used immediately.
  Prefer none. Don't bump one unless a feature needs it or an advisory forces it; Dependabot
  opens no version-update PRs, and advisories reach us through security updates and
  `cargo deny`. Hashes are pinned by `Cargo.lock` (built `--locked`), `js/package-lock.json`
  (`npm ci`, install scripts off in `js/.npmrc`) and action commit SHAs.
- **No secret leaves through a side door.** Private keys, mnemonics, passphrases and viewing keys
  never reach logs, error messages, `Debug`/`Display` output or UniFFI error strings. Hold them in
  `Zeroizing` where the API allows. Library code has no print macros (checked).
- **The mobile build returns no raw key and takes exactly one.** Nothing on its surface returns a
  private key, a phrase-derived key, or anything a key can be recovered from. The one inbound
  exception is `WalletCore::import_private_key` (P3), which seals the pasted key into the
  unlocked vault and returns only the account's public record. Anything else that takes or
  returns a raw private key goes behind the `raw-keys` feature; `--no-default-features --features
  mobile` must stay clean (clippy checks it, and `tests/ffi_surface.rs` fails if any other mobile
  export takes a key or any returns one).
- **Fixtures are evidence, not inputs.** Never edit a file under `tests/fixtures/` to make a test
  pass. Regenerate it in Bramble, copy it unchanged, and update its sha256 row (and the Bramble
  commit line) in the fixtures README.
- **`wallet-core` takes no product policy.** If a rule is Bramble's choice, it lives in
  `bramble-core`.
- **Imports never loop across `wallet-core`'s top-level modules** (`send`, `history`, ...), so
  each can move into a crate of its own; `crates/wallet-core/tests/module_layers.rs` checks it.
- `#![forbid(unsafe_code)]` stays on both crates, and so does the deny on `unwrap`/`expect`:
  library code returns errors, it does not panic. Fix a lint rather than allow it; the one
  accepted `allow` is `too_many_arguments` on flat UniFFI exports. A panic on input the crate
  itself controls (a literal, a bundled catalog, a record validated on open) may take
  `#[expect(clippy::expect_used, reason = "...")]` naming why it cannot fail; never on input.
- Source files stay under 500 lines (checked); split by behaviour as you approach it.

## Reuse before writing

Bramble's worst consistency bugs came from one agent re-deriving what another had already written.
Grep first; extend in place rather than adding a sibling.

This is a map, not an inventory: the per-type detail lives in each module's `//!` doc, so grep the
area name. Paths are `crates/wallet-core/src/` unless they name `bramble-core`; Bramble's numbers
for an area (`*_POLICY`, limits, texts) are in the `bramble-core` file of the same name.

- **Felts.** Parsing, canonical hex and the private-key range: `felt.rs`.
- **JavaScript semantics.** `js/`: `trim`, UTF-16 lengths and `Number` formatting in `js::num`
  (`js_trim`; `send::calls` re-exports it), `BigInt` in `js::big`, `JSON` in `js::json`, the
  budgeted regex in `js::regex`, `new URL` in `js::url`, felt helpers (`lenient_hex_felt`) in
  `js::felt`. Fixed-UTC dates are `history::time`.
- **Address display.** Every address or hash shown is spelled by `js::felt::address_label`
  (`0x0208…98d9`, cut from the 64-digit padded spelling) or `address_text` (in full, padded):
  Bramble's `addressLabel` and `addressText`. A non-felt passes through unchanged. Never cut an
  address anywhere else.
- **Vault crypto.** `envelope.rs` and `container.rs`; host I/O goes through `host.rs`.
- **Vault records.** `bramble-core`'s `vault_wire.rs` (as written), `vault_rules.rs` (the
  extension's validator), `vault_budget.rs`, `vault_provenance.rs` (v14 `accountProvenance`),
  `vault_pq.rs` (v15 `pqSigners`, `pqPending`); a new vault's schema is
  `vault_v13::NEW_VAULT_SCHEMA`. What mobile does not operate is
  `VaultPayload::kept`, never `accounts`. Every account mobile adds goes through
  `account_store::push_active`, which records its origin. A vault's phrase is read only through
  `VaultPayload::phrase`, which refuses a wallet without one.
- **Krusty.** Only `wallet-core` depends on Krusty (`kms.rs`, `nostr.rs`, `accounts/`, `send/`);
  `bramble-core` goes through `wallet-core` and never names `krusty_kms`. Selectors
  (`kms::selector`) and Stark signature verification (`kms::stark_signature_is_valid`) come from
  Krusty through `kms.rs`, never a local copy. Tagged Poseidon and the viewing-key hashes are
  `kms/poseidon.rs`; `privacy::hashes` reaches them there, so `kms` imports nothing from `privacy`.
- **RPC and transactions.** Bodies and reply judging: `rpc.rs` (`rpc::{Request, Response}`) and
  `send/{rpc_bodies,judge}.rs`; the node's own reason for a refusal, the only node text the plan
  keeps, is `send::node_rejection`. v3 hashes are `send/sign.rs`, fee bounds `send/fees.rs`, u256
  `send/u256.rs`, selectors `send::plan_probe`.
- **The send plan.** `send::plan::Plan`; a wallet's session, keys and activity log reach it only
  through `PlanHost`, and its numbers through `Policy`. A single-signer batch is
  `send::invoke::Invoke`, its checks `invoke::check`; every `__execute__` calldata is
  `calls::execute_calldata`, and the ordinary-call review single-signer and multisig batches
  share is `multisig_review::summarise_calls`. The full review is `Invoke::reviewed`, the only
  constructor, over `invoke::verify_calls` and `invoke::batch_flags` (flags `send::review_flags`,
  over `send::call_decode`); the plan's card reads its flags through `Plan::risk_flags()`. A
  queued dapp card's review, with the lookalike flag the signing refuses, is
  `invoke::verify_calls_for_card` (never add that flag by hand). A batch's allowance changes
  reach the host through `PlanHost::record_allowances` once the write may be on chain. The
  approve call is `send::calls::erc20_approve`.
- **Gasless and sponsored deploy.** `gasless::sponsored_deploy` (audit A17), its attempt store and
  hold `gasless::sponsored_pending`; the deployment body is `gasless::request`'s, shared with the
  gasless deploy-and-invoke. A plan refuses its deploy routes during a hold through
  `PlanHost::deployment_held`. Bramble's side is `sponsored_deploy.rs` and
  `sponsored_deploy_submit.rs`. A gasless fee (a transfer, or a site's batch) starts only from
  `send::plan_gasless`'s `Plan::gasless_basis`, the reviewed calls; Bramble's offers and
  submission are `send/gasless*.rs`, and a site's page is answered from the plan's `GaslessRun`.
- **Starknet ID names.** `stark_name`; Bramble's contracts and exports are `stark_name.rs`.
- **Accounts.** Ladders, families, addresses and constructor calldata: `accounts/`; an account's
  key is `kms::account_key(.., ladder, index)`. The recovery scan is `accounts::scan::Scan` (its
  reads `accounts::advisory`, its post-quantum addresses `accounts::scan_pq`); Bramble's rows and session scan are `recovery.rs`,
  `recovery_scan.rs` and `own_accounts.rs`. Who controls a pasted address is
  `accounts::owner_read`; the two-source proof is `bramble-core`'s `address_import.rs`, driven by
  `address_lookup::AddressLookup`, whose finished proofs are the only way a pick by address is
  written (`address_import::proved`).
- **Guardian escape and recovery.** `send::escape`; Home's verdict is
  `accounts::signability::SignabilityRead`. Removing the guardian or the 2FA signer is
  `send::recovery`: `Invoke::recovery` is the only builder of a batch that calls its own account
  (never relax `invoke::check` for one); the plan's reads are `send::plan_probe_recovery`.
- **Argent multisig.** Accounts are `accounts::multisig*` (config and address, records,
  authority read, declared read, `multisig_signers`, signer changes in `multisig_change`);
  transactions `send::multisig_*` (`deploy`, `invoke`, `invoke_plan`, `intent`,
  `import::import_intent`, `reconcile`, and `review` for a batch's safety rule); refresh is
  `bramble-core`'s `WalletCore::refresh_multisig`.
- **Ledger.** `ledger/`. One signature, verified against the account's key before it can be used,
  is `ledger::DeviceSigning`; a plan signs a Ledger account through it (`Plan::with_device`,
  `send::plan_device`), never through `PlanHost::sign`. A vault's Ledger record is
  `KeySource::Ledger`, admitted when its stored key places it, and reaches a plan only through
  `ledger::record_device` (`signing_key` refuses it). Adding a Ledger account is `bramble-core`'s
  `ledger_wallet.rs` (a Braavos one only once `accounts::activity` reads its address in use).
  `ledger::ble` only carries bytes, and the apps' Bluetooth shims hold no protocol logic of their
  own.
- **Proof-bearing INVOKE (SNIP-36) and maturity.** `send::proof_invoke`, carried by
  `Invoke::with_proof` and waited for in `send::plan_proof`. The STRK20 maturity store is
  `send::maturity`, `maturity_store` and `maturity_resolve`; the proving-block wait is
  `send::maturity_wait::MaturityWait`, shared by `plan_proof` and `privacy::prepare`; never drive
  `Resolver` and `ProvingWait` by hand.
- **Privacy and STRK20 proofs.** `privacy/`. The read plan is `plan::PrivacyReadPlan`, whose
  viewing key reaches it only through `PrivacyHost`; `bodies.rs` is the only writer of the key.
  `privacy::json` is stricter than `js::json` (the cursor echo needs it). Proofs are prepared by
  `prepare::ProofPreparation`; a flow wraps it, never a bare job. A proof is `job::ProofJob`; a
  multisig job short of its threshold ends `ProofStep::Held` with a `held::HeldProof`, redacted
  and restored only at the key slot. A judged proof is submitted through the send plan
  (`send::proof_invoke`), never a second submit path. The activity row of a registration, shield,
  private send, unshield or dapp private invoke is `privacy::activity`; never spell one inline.
  Mobile's sessions are `bramble-core`'s `privacy/` (`proof_open`, `Strk20SpendSession`,
  `callsets`); shield reuses `privacy::shield`'s registration, fee and balance checks. A
  multisig's proof is relayed by `callsets::relay_submit` through the same `PendingRelay` journal
  and `spend::settle_relay` a single signer's uses, never a second path. The paymaster's
  typed-data relay is `send::proof_relay_typed` (binding, recomputed-hash signature); a
  co-owner's invite is `callsets::relay_invite`, its review `typed_review`, its round
  `relay_round`.
- **Dapp requests (P16).** `dapp/`: budget, error codes, request reading, grants, the approval
  queue, connect (in the extension's gate order: blocklist, lock, grant), blocklist and phishing
  feed, chain methods. SNIP-12 typed data is `typed_data`; `message_hash_for_chain` is the only
  hash a dapp request gets, through Krusty. A SNIP-9 outside execution
  (`outside_execution::review_outside_execution`, at `Stage::Queue` and again at `Stage::Sign`)
  is reviewed by the invoke route's review
  (`send::invoke::verify_calls`, `multisig_review::refuse_poisoned`), never a second one, with
  the invoke route's inputs read before the session hold. The apps reach all of it through
  `bramble-core`'s `dapp_session::DappSession`; grants are written to the vault's
  `kept.origin_grants` through `WalletCore::commit`; its handlers are the `dapp_*.rs` files. A
  presented multisig's grants are `dapp_multisig.rs`, one side file sealed by `side_file`, never
  the vault. A Ledger account's approved sign card signs the hash computed under the session
  hold on its device (`dapp_sign_device.rs`); the host passes APDU replies, never a hash. A
  site's NFT, once proved, is saved through `WatchedNfts::watch_from_site`.
- **NFTs (P17).** `nft/`: discovery, the gallery (`gallery::GalleryRun`) and watched NFTs
  (`nft::watched`, over `host::Storage`, never the vault). Mobile's gallery is
  `ffi_nft_gallery.rs`, never a merge in the apps; `watch_nft` takes a finished
  `NftOwnershipRead`, never an `owned` flag. Images only: the HTML animation never crosses. Any
  Starkscan GET is `history::starkscan::{starkscan_get, starkscan_json}`.
- **Swaps.** `swap/` (quote, build, policy, preparation).
- **Staking.** `staking/`; the prepared action is built through `send::invoke::Invoke::reviewed`.
- **Catalogs.** Network and token records are `catalog.rs`; the core bundles none, the wallet
  passes its own in. Bramble's are `bramble-core`'s `catalogs/` (embedded from `generated/`), and
  tests load them from there rather than rebuilding records from fixture JSON. The RPC override is
  `networks::with_rpc_override` and `rpc_override.rs`.
- **Portfolio.** `portfolio/` (prices, snapshots, tracked tokens, registry, token reads, fiat).
  Which tracked tokens a review trusts is `TokenPreferences::trusted`, never `tracked` filtered
  by hand. Account ids and explorer links are `history::explorer`.
- **Allowances.** `allowances/`. A submitted batch's approvals reach the log only through
  `allowances::calls::record_changes`, from `PlanHost::record_allowances` once the write may be
  on chain (never for a node's refusal), or `record_submitted` for calls no plan carried.
- **Activity and history.** `history/` (Starkscan lane, RPC scan, cadence, presentation, filter)
  and `activity/`: the one log is `activity::ActivityLog` over `host::Storage`, its keep rules
  `activity::retention`; a Starkscan row dated past `history::starkscan::MAX_FUTURE_SKEW_MS` is
  never kept; a receipt's fee is `send::judge::receipt_fee`, and from the same receipt a gasless
  row's charged fee is `activity::charged_fee` over `send::receipt_events`. Outside executions
  signed for relay are `activity::relay_signatures` (its own file, never the activity log): a
  site's is recorded best effort, a gasless send's is required before its execute
  (`send::gasless_sign`).
- **Feature flags.** `flags/`; `flags::verify` is the only use of `ed25519-dalek`, public keys
  only. A flag never gates signing, keys, endpoints, addresses, fees or permissions.
- **Nostr.** `nostr/` (the relay-URL grammar, which a custom RPC URL shares as
  `is_custom_rpc_url`; relays; sync). Whether a relay's wrap is authentic is `nostr::verify_event`;
  nothing is recorded against a wrap's id until it passes. Who a share goes to is `bramble-core`'s
  `coordination::share`; publishing goes through `ffi_coordination::NostrPublishPlan`, so the
  host never counts relay OKs.

## Commits and PRs

- Imperative summary, optional scope (`ci:`, `kms:`), body says why. One concept per commit.
- Fill in the PR template. A behaviour change comes with a test; a parity change with fixtures.

## Releases

- Both crates share the workspace version. The tag `v<x.y.z>` must equal it and
  `js/package.json`; `release.yml` (npm) and `publish-crates.yml` (crates.io) refuse otherwise.
- While `js/package.json` is `private` (until Phase 3.1), `release.yml` makes a GitHub release
  only; the crates still go to crates.io from the same tag, and mobile pins `wallet-core` by that
  tag.
- npm publishes from `release.yml`'s `publish` job behind the `npm` environment, which (like
  `crates-io`) needs a required reviewer, self-review prevented, no admin bypass and a `v*`-tag
  policy before the package leaves `private` (`tools/require-environment.sh` checks).
- npm and crates.io publish through OIDC trusted publishing only. Never add a registry token or
  publish locally. crates.io publishing also waits on a reviewer in the `crates-io` environment,
  which admins cannot bypass.
- The one exception: crates.io attaches trusted publishing only to a crate that exists, so a new
  crate name's first version is published once by a maintainer, with a token scoped to that
  crate and revoked straight after, from a clean checkout of the commit that will be tagged
  (`publish-crate.sh` fails the release unless the version on crates.io is that commit's
  package). Then add the trusted publisher (this repo, `publish-crates.yml`, environment
  `crates-io`) before the next tag.
- A version on crates.io can be yanked but never replaced or deleted: bump, don't retag.
- Only a maintainer tags, and only a merged `main` commit. Never move or recreate a tag.
