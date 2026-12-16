# wallet-core plan

This file is the design: what goes where, why, and every recorded departure from the extension.
What is done, what is owed and the release record are in [STATUS.md](STATUS.md). On 2026-12-10
the work log this file had grown (per-PR notes, dated amendment chains, the 2026-12-04 audit's
full entries, superseded spike plans) was cut; it is in git history (`git log -p docs/PLAN.md`).

One Rust core for Bramble, consumed by the browser extension as a wasm32 module and by the iOS and
Android apps through UniFFI. It replaces two implementations of the same wallet logic: the
extension's TypeScript (`packages/*` in `starknet-innovation/mc-wallet`) and the mobile Rust crate
(`mobile/core`, `bramble-core`). The wallet logic itself is kept generic, so another Starknet
wallet can build on it without inheriting Bramble's choices.

Decisions (2026-11-09 unless dated):

- Mobile migrates first, because it is still being built: every module it moves here stops being
  written twice. The extension follows once the core covers what it needs.
- Parity before the extension (2026-11-20): mobile and the core first reach feature parity with
  the extension wallet ([Parity](#parity)); Phase 3, the extension adopting the core, waits for it,
  so the extension swaps onto a core that already does everything it does.
- The extension is the oracle. Its real code paths generate golden fixtures, and every module
  ported here lands with them; nothing is ported on hand-written expectations (see Golden tests).
- Fresh crates here; modules were copied from `mobile/core` as each phase ported them. No history
  move.
- Two crates, one repo: `wallet-core` (generic) and `bramble-core` (Bramble). See
  [Generic and Bramble](#generic-and-bramble).
- UniFFI for every binding, including JavaScript through `uniffi-bindgen-react-native`'s `wasm2`
  flavour. That tool is pre-production; the Rust surface does not depend on it, so the JS layer can
  move to wasm-bindgen directly (or whatever UniFFI's own JS backend becomes) without touching Rust.
- Krusty KMS is compiled in (`krusty-kms =4.2.0`, bumped for `verify_nostr_event`, #337). The extension drops
  `@starknetfoundation/krusty-kms-wasm`; one Krusty, one pin, checked by `core_info()`.
- `starknet-types-core` stays at `=0.2.4`, the version Krusty builds on. `Felt` crosses the
  Krusty boundary, so a second copy in the lockfile would be a second, incompatible `Felt`. It
  moves only in the same change as a deliberate Krusty bump, never on its own.
- The vault format is the extension's current schema (v13, and v14 since v0.10.11; v15 is read
  and kept at 15, never written new, #353). Mobile switched to it rather than migrating, since no
  mobile vault held funds (2026-11-13; the first draft migrated mobile's payload into v12). See [Vault switch](#vault-switch).
- The extension consumes a published npm package at an exact pin with a digest check, the way it
  pins Krusty today. Mobile pins this repo by git tag.
- Host I/O is one key/value storage trait plus a clock, both host-provided (files on mobile,
  `chrome.storage` in the extension). RPC is sans-IO: the core builds bodies and judges replies,
  the host moves bytes.
- The core is the source of truth for the network, account-class, token-registry and privacy
  catalogs. Design tokens stay in the extension's `ui-kit`.
- Everything the extension ships is in scope (Ledger, dapp provider and permissions, STRK20
  submission, swap, gasless, NFTs, allowances), as parity steps P1–P19.

## Generic and Bramble

`wallet-core` holds mechanism; `bramble-core` holds Bramble's choices and the FFI. The rule: a
product decision is an **argument** in `wallet-core` and a **constant** in `bramble-core`. No
traits or config objects for wallets that do not exist yet.

| `wallet-core` (plain Rust, no FFI) | `bramble-core` (UniFFI, ships to npm, Swift, Kotlin) |
| --- | --- |
| felt grammar; mnemonic generation and validation | `OZ_ACCOUNT_VERSION = "3.0.0"`; `oz_account_class_hash(network)` passes it in |
| Stark and Ready (Argent legacy) derivation, signing, STRK20 viewing key | which of those cross the FFI (`raw-keys`) |
| OZ address derivation with a **required** salt | `KmsPort`'s optional salt (omitted = public key, Krusty's default); OZ accounts pass `0x0` from `account-contract.ts` |
| OZ class hash at a caller-given manifest version | `CoreError`, `core_info()`, remote exports of `wallet-core`'s records |
| Nostr key derivation, NIP-59 wrap/open, event grammar and resource bounds | parity fixtures and tests against the extension |
| vault container (envelope v3), storage and clock traits, sans-IO RPC, transaction hashing, transfer planning, portfolio/history/privacy logic, Nostr relay paging and gift-wrap batch checks | the extension's vault schema (v13/v14), UniFFI foreign traits adapting to `wallet-core`'s, catalogs, multisig coordination policy (identifier, relays, sync window, who counts as a co-signer), iOS/extension-only assets |

The resource bounds (mnemonic, passphrase, Nostr event and data sizes) are Bramble's numbers, kept in
`wallet-core` because they protect against oversized input rather than express product taste.
So are `container.rs`'s `bramble.mobile.*` format and scope strings: they are bytes on disk, bound
into every sealed slot, and changing them orphans every mobile vault. A second wallet wanting its
own would make them arguments then.

`bramble-core` keeps the crate, lib and UniFFI module names mobile already used (`bramble_core`,
`BrambleCore`, `org.bramble.core`), so the last mobile step (2.7) swapped the dependency without
touching Swift or Kotlin imports. A second wallet would add its own `<wallet>-core` crate the same
way, or use `wallet-core` from Rust directly.

## Layout

```
Cargo.toml                 workspace; release profile (lto, panic=abort, strip)
rust-toolchain.toml        pinned channel, wasm32-unknown-unknown target
.cargo/config.toml         getrandom backend cfg for wasm32
deny.toml                  licences, advisories, sources
.gitattributes             golden fixtures checked out byte-for-byte
AGENTS.md                  contributor and agent rules (CLAUDE.md points to it)
tools/check.sh             the one check entrypoint: CI, hooks and agents run its modes
.githooks/                 pre-commit (quick), pre-push (lint + test)
crates/wallet-core/        generic: package starknet-wallet-core, lib starknet_wallet_core
  src/lib.rs               Error, KRUSTY_VERSION, re-exports
  src/felt.rs              strict lowercase-hex felt grammar
  src/kms.rs               key custody over Krusty, account keys per ladder
  src/accounts/            ladders, account families, family addresses and constructor calldata
  src/nostr.rs             coordination identity, NIP-59 wrap/open
  src/envelope.rs          the extension's EncryptedEnvelope v3 (PBKDF2-SHA-256, AES-256-GCM)
  src/container.rs         vault container: DEK, passphrase and biometric slots, sealed payload
  src/host.rs              host-provided Storage and Clock traits, ClockReading
  src/rpc.rs               sans-IO JSON-RPC: envelope, chain id, balanceOf, amounts, u256 text
  src/send/                transfers: calls, fees, judge, rpc_bodies, sign (v3 hashes), u256, and
                           the sans-IO Plan with its PlanHost
  tests/vault_*transitions.rs  vault transitions from the Quint vault spec
crates/bramble-core/       Bramble: lib bramble_core, the cdylib/staticlib/wasm32 module
  src/lib.rs               UniFFI scaffolding, CoreError, core_info(), Bramble constants, exports
  src/bin/uniffi-bindgen.rs  Swift/Kotlin generator (`bindgen` feature)
  uniffi.toml              Swift/Kotlin module names, as mobile's
  tests/parity.rs          extension fixtures and known-answer vectors
  tests/vault_parity.rs    envelope and DEK slot the extension sealed
  tests/accounts_parity.rs  every family, ladder and class the extension derives
  tests/transactions_*_parity.rs  send rules; every body, hash and signing; the plan over every capture
  tests/fixtures.rs        holds tests/fixtures/ to its README manifest (sha256 per file)
  tests/fixtures/          copied from Bramble; README is the manifest
js/                        npm package @starknet-innovation/bramble-core: ubrn config,
                           entrypoint, smoke test over the built wasm
.github/workflows/         ci.yml (rust + wasm jobs), release.yml (tag → npm, with provenance),
                           publish-crates.yml (tag → crates.io, starknet-wallet-core then
                           bramble-core),
                           advisories.yml (weekly `cargo deny check advisories` on main)
quint-specs/               Quint models: vault, send, the bramble-core FFI
```

`AGENTS.md`'s "Reuse before writing" is the module map past this outline.

Features (on `bramble-core`): `raw-keys` (default) exports the functions that take or return a raw
Stark private key, which the extension's vault needs until Phase 3.2; `extension` (default,
implied by `raw-keys`) exports the extension's other KMS and Nostr functions, several of which take
or return a recovery phrase; mobile builds `--no-default-features --features mobile`, so neither
reaches its bindings. `mobile` adds the mobile wallet's surface (2.7), and
`testing` (implies `mobile`) its integration-test hooks. `bindgen` adds the Swift/Kotlin generator
binary. `wallet-core` has no features.

## Phases

Each phase names the crate a module lands in; the table above decides anything not named.
Phases 0–2 are done; [STATUS.md](STATUS.md) has their PRs.

0. **Scaffold** (done): the layout above, KMS and Nostr ported, native and wasm32 builds, parity
   tests in Rust and through the built wasm under Node, CI and release workflows.
1. **Golden suite** (done): every fixture the extension generates for mobile, copied into
   `crates/bramble-core/tests/fixtures/` under the manifest described in Golden tests and
   hash-checked by `crates/bramble-core/tests/fixtures.rs`. Bramble writes them with
   `bun run mobile:parity`. Fixtures Bramble holds that are *not* extension output (vaults and
   migrations written by earlier mobile cores, `ui-coordination.json` for the iOS UI suite,
   `rust-gift-wrap.json`, which Rust writes and the extension opens) are not golden and moved with
   their modules as ordinary regression fixtures. A golden fixture for a module not yet ported
   sits here unused until its phase; where the extension has behaviour mobile ports but no
   generator covers it, the generator is added in Bramble first.
2. **Mobile adoption** (done). Each step moved a module's mechanism from `mobile/core` into
   `wallet-core` per the Generic and Bramble table, and its parity test into
   `crates/bramble-core/tests/`, reading the Phase 1 copies; mobile took the tag, deleted its copy
   and kept Bramble's constants and exports. From then on, work on that mechanism is a PR here.
   Since M14, `mobile/core` is a shell that builds this repo's `bramble-core` with
   `features = ["mobile"]`. What each step settled:
   1. **KMS, Nostr, felt.** `wallet-core` borrows secrets (`&str`) and returns them zeroizing:
      phrases as `Zeroizing<String>`, private and viewing keys as Krusty's `SecretFelt`
      (redacted `Debug`); `bramble-core` converts to `String` only at the FFI, behind `raw-keys`.
      Where mobile differed from the extension it took the core's behaviour: the passphrase bound
      is the extension's 1,024 UTF-16 units, and `oz_class_hash` uses `OZ_ACCOUNT_VERSION`
      (3.0.0), never Krusty's `latest`, so a Krusty bump cannot move addresses. If a golden
      fixture fails after a Krusty bump, Krusty changed behaviour: stop and report it upstream;
      never edit the fixture.
   2. **Vault and accounts.** `envelope.rs`, `container.rs` and `host.rs` (`Storage`, `Clock`,
      `ClockReading`) are `wallet-core`'s; the vault version and the passphrase rule are
      arguments (`SealingKey::create` does not check the passphrase; mobile's `create_vault`
      does, so no caller can skip it). Accounts split by the argument-or-constant rule:

      | Into `wallet-core` (`src/accounts/`) | Bramble's (`bramble-core`) |
      | --- | --- |
      | `Ladder` (`Account`, `Address`, `ArgentX`); `kms::account_key(phrase, passphrase, ladder, index)` | `Ladder`'s serde names (the vault spells them) and UniFFI derive, through `#[uniffi::remote]` |
      | `AccountFamily` with the extension's wire spelling | `accountFamilyName` ("Bramble", "Ready", "Braavos") |
      | `family_address(..)` and `constructor_calldata(..)`: class and salt **required**; an Argent class Krusty lists must have the layout the caller names, one it does not list is refused unless passed as `Unlisted(shape)` | `resolve_class` (OZ at `OZ_ACCOUNT_VERSION`, `argent_default`), salt `0x0` for OZ and the public key otherwise; Xverse as the one `Unlisted` class |
      | `accounts::scan::Scan` per (fingerprint, network), `MAX_CANDIDATES` | `ScanConfig`'s contents: shapes and `creatable` flags, `RECOVERY_SCAN_LIMITS`, funded tokens, the privacy pool per network |
      | `accounts::advisory`: reads a live class needs, `Restriction`, `registered_elsewhere` | `RESTRICTION_COPY`, the privacy-pool note, scan status lines |
      | `rpc::Request` and `rpc::Response` | their UniFFI records, through `#[uniffi::remote]`; `RecoveryCandidate` and its wording, `derive_selections`, `account_store.rs` |

      The scan stores no secret: `submit` takes the phrase, passphrase and config again and
      refuses another phrase or network. A Ready shape under a BIP-39 passphrase fails the batch
      closed. The core places a Braavos class only if Krusty lists it as a deployment class, an
      Argent class only on a layout that agrees with Krusty's. *Departure*: a pool key spelled with
      more than 64 hex digits, which the extension reads (`BigInt`), counts as no answer here.
   3. **Sans-IO transactions.** `rpc.rs` and `send/*` (`u256`, `fees`, `judge`, `rpc_bodies`,
      `sign`, `calls`). The state machine is `send::plan::Plan`, `&mut self`; what tied it to
      mobile's `WalletCore` comes in from outside: `PlanHost` (lent to each `advance`) owns the
      session check, signing, the activity log and explorer URLs; Bramble's account catalog rides
      in `Authorization`; its numbers are a `Policy` (`SEND_POLICY`: `FEE_MARGIN_PERCENT` 50,
      `REVIEWED_FEE_HEADROOM` 3/2, `CONFIRMATION_DELAYS_MS`). What the plan signs it derives
      itself: `Transfer::new` validates the request and builds calldata, summary and verifier
      flags; `Plan::new` drops a deployment that does not reproduce the account's address; a
      zero headroom denominator fails closed; a signed write's record is never dropped, whatever
      the node answers. `TransferPlan` is a UniFFI object around `Mutex<Plan>` holding
      `Weak<WalletCore>` and the session generation, and refuses to sign once the generation moved.
   4. **Portfolio, history, privacy reads** (2.4a–d). The `js/*` JavaScript-semantics shims;
      `catalog.rs`'s `NetworkInfo`, `TokenInfo`, `TokenRegistry` and `Catalogs`, plain records with
      no serde (Bramble parses its own JSON); `PriceBook`, `BalanceSnapshots`, `TokenPreferences`,
      `ActivityBook` and `HistoryScan` as plain values. The activity log is `ActivityLog` over
      `host::Storage`, which gained `rename` to set an unreadable file aside; its size bound is
      checked on the bytes read, and a read that errors is set aside like a corrupt file.
      `PrivacyReadPlan` is lent a `PrivacyHost` whose one method returns the scoped viewing key as
      a `SecretFelt`; the key is written into one zeroizing body that stays zeroizing until the
      host takes it. The core enforces two route rules itself: no OHTTP route, and the discovery
      URL must be an `https` service URL. `privacy::json` is stricter than `js::json` (duplicate
      keys and non-safe integers refused).
   5. **Multisig coordination** (2.5a, 2.5b). Sans-IO: the host keeps the WebSockets and the
      address book and passes in what it read. The extension's TypeScript is the oracle *and* the
      shape: functions keep its names and arguments (snake-cased), so its swap (3.4) replaces
      bodies, not call sites. 2.5a, the multisig account: `accounts::{multisig, multisig_read,
      multisig_declared, multisig_records}`, the pinned class and its signer limit travelling
      together as `ArgentMultisigClass`. **2.5b, the coordination**: `wallet-core` holds the
      relay-URL grammar, gift-wrap batch validation, sync paging (unseen-first bounding, the
      `until` cursor, page cap, per-page subscription ids), the sync window and acknowledgement
      counting, with the page cap and relay count as `RelayLimits` and the lookbacks as
      `SyncLookbacks`; `bramble-core`'s `coordination` holds the `bramble.multisig` identifier,
      default relays ("one custom relay replaces the defaults"), `MAX_SYNC_PAGES`, the 30-day and
      3-day lookbacks, recipient selection and the sender rule (a saved contact on the network
      whose Stark key's Argent signer GUID is in the signer set).
   6. **Catalogs.** `generated/{networks,token-registry,accounts,multisig}.json` are Bramble's
      assets in `bramble-core` (`catalogs::*`); `wallet-core` takes catalogs as arguments. Its
      remaining Bramble strings became `PortfolioPolicy`, `HistoryPolicy` and
      `TokenRegistry::aliases` (Bramble's `PORTFOLIO_POLICY`, `HISTORY_POLICY`,
      `LEGITIMATE_ALIASES`). Left in `wallet-core`: `container.rs`'s format strings and the
      extension's own copy the fixtures check.
   7. **Swap.** Everything left in `mobile/core` that is Bramble's moved into this repo's
      `bramble-core` behind the `mobile` feature, its modules keeping their crate-root names
      (`src/mobile.rs`, included by `lib.rs`); `security.rs`, `biometric.rs`, `backup.rs` and
      `public_store.rs` came too. Merged rather than copied: `CoreError` (the union, the
      extension's variants first), `core_info`, `StarkSignature`, the catalogs, `coordination`.
      The extension's phrase-handling exports sit behind the default `extension` feature so they
      never reach mobile's bindings. `mobile/core` keeps its manifest, lockfile, bindgen binary,
      `generated/` and `tests/fixtures/`, and a test there holds `generated/` to
      `catalogs::GENERATED`. Swift and Kotlin regenerated on UniFFI 0.31.2 with no app code change.
      Mobile's regression fixtures are in `crates/bramble-core/tests/regression/`.

   <a id="vault-switch"></a>**Vault switch** (decided 2026-11-13). Mobile wrote its own vault
   (version 5, a v1 → v5 chain inside the DEK container) while the extension writes schema v13
   inside a bare v3 envelope. No mobile vault held funds, so mobile switched format rather than
   migrating:
   - `bramble-core` writes the extension's payload, unchanged in shape and validated by a port of
     its rules (`packages/platform/vault/src/schema/`), inside mobile's existing DEK container.
     The container stays (its biometric slot is mobile's); which container the extension uses is
     a separate Open question.
   - The v1 → v5 chain is gone. A container whose payload is not v13 or v14 fails closed, after
     its password is proven, with an error telling the user to reset the wallet; there is no
     converter. Builds 1 to 5 were developer builds holding no funds. `delete_wallet` proves the
     password without reading the payload, so such a vault can still be deleted.
   - Mobile's records map onto the extension's: `id` (`<network>:<address>`), `address`,
     `class_hash` keep their values; `public_key` → `publicKeyX` (plus `publicKeyY` for
     `starknet-bip44`); `family` → `accountContractType`; `deployment_salt` → `deploymentSalt`
     (required for Argent and Braavos, forbidden for OpenZeppelin); `Account` is `starknet-bip44`
     at `{accountIndex: i, addressIndex: 0}`, `Address` (Braavos's) at `{accountIndex: 0,
     addressIndex: i}`, `ArgentX` is `argentx-bip44` at `{addressIndex: i}`.
   - Every account's derived private key is sealed in `signingKeys`, as the extension's
     validator requires. The keys stay inside Rust and never cross the FFI outward; it is a custody
  change. Signing derives each
     phrase account's key per call, so its sealed key is checked, never used (except a pre-fix
     Ready key, P7). Since P3 one key crosses inward (`import_private_key`).
   - Mobile's BIP39 passphrase is dropped: v13 has no field for it, and the extension's recovery
     refuses one. Internal `passphrase` parameters stay and are passed `None`.
   - Labels, groups and `backupPending` live in `public_store`'s `preferences.json`, as the
     extension keeps them in preferences; `recoveryPending` is `accounts.is_empty()`. Each
     mutation writes either the vault or the preferences, so every write is one atomic file; a
     label or group member naming an account the vault lacks is dropped on load.
   - When the extension's schema moves, mobile follows in a release of this crate, until Phase
     3.2 makes the core the one writer. What the reader accepts beyond what mobile writes is P7.

   Mobile-only platform glue with no extension counterpart (biometric slots, file storage, app
   UI state) stays in the app, or in `bramble-core` behind mobile's build, unless the extension
   gains it.
3. **Extension adoption** (Bramble PRs to `main`), after [Parity](#parity), against a
   `bramble-core` that by then covers everything the extension does. Before it starts, the
   extension must be on Krusty 3 or later with its key migration (it is: Krusty 4.1.0, with the
   ready-key drift check, checked 2026-12-14).
   1. **KMS swap**: pin the npm package; a thin `packages/platform/kms-bramble-core/` adapter maps
      the generated API onto `KmsPort` (snake to camel case is already done by the bindings;
      `CoreError` becomes `WalletError`); delete `packages/platform/kms-krusty` and the Krusty npm
      dependency; `scripts/check-bramble-core.ts` replaces `check-krusty-adapter.ts` (package
      fields, sha256 of `bramble_core.wasm` and `bramble_core_bg.js`, the same known-answer
      vectors); `uniffiInitAsync` runs in `apps/extension/src/background/index.ts` before
      `createWalletVaultService`; `build.ts` copies the wasm and glue; `PINNED_RUNTIME_FILES` and
      `EXPECTED_DEPENDENCIES` in `scripts/config-standards-policy.ts`, `ALLOWED_EDGES` in
      `check-workspace-architecture.ts`, and `packages/testing/testkit/src/fake-kms.ts` follow.
      `getOzAccountClassHash` in `vault/src/accounts/account-contract.ts` calls
      `ozAccountClassHash(network)` and keeps its devnet constant. `wrapNostrApplicationData`
      gains a `createdAt` argument supplied from `Date.now()`. Three behaviours the adapter must
      keep in mind:
      - `validateMnemonic` returns `false` for any text; the old adapter threw on blank or
        oversized text. Keep that `isMnemonicText` throw in the TypeScript adapter.
      - `ozAccountClassHash` resolves Krusty's manifest at the pinned `OZ_ACCOUNT_VERSION`
        (3.0.0), never `latest`. OpenZeppelin addresses still use salt `0x0`, which
        `account-contract.ts` passes explicitly; the adapter forwards an omitted salt as omitted
        (`bramble-core` then uses the public key, as Krusty does).
      - `deriveStrk20ViewingKey` refuses non-canonical scopes (`0x0123`), as Krusty 0.11 does.
   2. **Vault**: `encrypted-store.ts` becomes a shim over the core, with a write-through mirror
      over `chrome.storage`. Keys stop leaving Rust and `raw-keys` leaves the extension build.
      Migrations from schemas before v13 stay in TypeScript. See [Key exposure](#key-exposure).
   3. **Transactions, then reads**: `@bramble/transactions` drives the `TransferPlan` step loop;
      portfolio, history and privacy follow. Bramble's `scripts/mobile-assets.ts` renderers
      invert so TypeScript reads catalogs from the npm package.
   4. **Multisig coordination**: `multisig-coordination-ops.ts`, `multisig-nostr-publish.ts` and
      `multisig-sync-window.ts` call the core's functions from 2.5 under the same names;
      `nostr-relay.ts` keeps its sockets and loses its paging. Nostr keys still come from the
      vault (index `0, 0`, recovery-phrase wallets only), as today.

   The extension's TypeScript is the oracle until it is replaced, so each swap is proved by the
   golden suite passing through the extension's own conformance tests before the TypeScript goes.
4. **Later**: nothing left. What this phase once listed moved into [Parity](#parity), ahead of
   Phase 3.

## Parity

Parity means every row of Bramble #990's table that the extension ships is shipped by both apps,
with its logic here and proved against the extension by its generator. Each step lands in this
order: a generator in Bramble writes golden fixtures from the extension's own code; the mechanism
lands in `wallet-core`, Bramble's choices and the export in `bramble-core`; a tag; then one Bramble
PR takes the tag and adds the screens to both apps. A step is done when that last PR merges. The
core stays at most one step ahead of mobile (Process). Which steps are done, their PRs and what is
owed are in [STATUS.md](STATUS.md).

A parity audit (2026-12-04, the extension's `main` at `eb7c649db` against this repo at `8bf6d68`)
read every rule, validator, state machine, stored shape, request body, reply judge and sentence
the extension owns, area by area, and found A1–A20, now all merged; each entry and what it left is
in STATUS.md, and its departures are recorded under the P-step below that owns it or in Decisions. A second audit
(2026-12-09) found M1–M3 and a set of low findings, released in `v0.17.0`.

A sweep (2026-12-11) read every extension change from `eb7c649db` to Bramble `main` at
`074424ed6` (47 merges). Nearly all of it is post-quantum accounts (Bramble #1140: #1142, #1143,
#1176, #1179, #1181, #1193, #1200, #1201), which becomes P18 below. Outside it: the gasless
charged fee (A21) is ported, and the row's new field (A22) is read and kept, though the core
does not copy the extension's slow pass storing the relayer's receipt fee as `feePaid` on a
gasless row it backfills for the charge (the extension owes that fix); #1176's
deployment journal already matches (the core files its pending row before the broadcast and drops
it on a refusal); the Ledger fixes (#1154, #1161, #1177, #1185) are WebHID and side-panel behaviour with
nothing to port, though #1185's first-run batch is worth checking against mobile's Ledger
picker. Open items are in STATUS.md.

Departures from the extension recorded here are decisions. Where the extension has a bug the
core does not copy, the entry says so, and the extension owes the fix.

### Transports and clients (D1–D3)

- **D1 Ledger transport** (P8; decided 2026-11-23, amended 2026-11-26, product owner). Bluetooth
  first on both apps (Nano X, Stax, Flex); Android USB (Nano S Plus) later, since iOS cannot reach
  a Ledger over USB; Ledger-only wallets (no phrase) at full parity. The core owns Ledger's
  Bluetooth framing (`ledger::ble`, exported as `LedgerBleExchange` and `ledger_ble_link`) and
  each app keeps only a thin CoreBluetooth or `BluetoothGatt` shim, in place of Ledger's mobile
  SDK: that SDK publishes binaries whose source is not public, forced minSdk 30, compileSdk 37 and
  Kotlin 2.4 with 133 modules (about 11 MB of debug dex) and Ledger's servers compiled in, and on
  iOS needs a Kotlin/Native toolchain. Whatever carries the APDUs sees every blind-signed hash, so
  it stays small and reviewed from source.
- **D2 Dapp transport** (P16; decided 2026-11-25). An in-app browser that injects the extension's
  provider (see "P16 spike findings"), since every Starknet dapp already speaks to an injected
  wallet through `get-starknet` and the extension's provider and approval rules carry over
  unchanged. WalletConnect comes later, for a desktop dapp signing with a phone; the core half is
  the same for both. The host contract is `docs/dapp-host.md`.
- **D3 STRK20 client** (P15; decided 2026-11-23, amended 2026-11-26 on #182, confirmed
  2026-11-27). No phone makes a proof: StarkWare's proving service does
  (`starknet_proveTransaction`), as for the extension. The SDK's client is ported to Rust (see
  "P15 port"), which removes a WebView runtime on both apps, the viewing key's crossing to a
  foreign engine and the hostile-engine boundary. Its standing cost is following upstream: the
  port is pinned to the extension's SDK pin and re-reviewed on every bump.

<a id="mobile-parity"></a>
### Mobile parity (P1–P6)

From Bramble #990 (2026-11-20, the extension at `a01b240c`): the gaps that need this repo.

- **P1 Multisig transactions.** Deploy (`send::multisig_deploy`, under
  `Authorization::ArgentMultisig`), propose and submit (`send::multisig_invoke`,
  `multisig_invoke_plan`: `ProposePlan` and `SubmitPlan` neither sign nor hold a key), the signing
  intent (`send::multisig_intent`), change signers (`accounts::multisig_change`) and the review of
  any batch (`send::multisig_review`). Selectors and signature checks come from Krusty; the core
  adds no crypto. Every import goes through `send::multisig_import::import_intent`, which takes the
  authority and nonce the host read, replaces the remote summary with the wallet's own review and
  drops a remote's lifecycle claims. An explicit `null` in an optional key fails to parse.
  Still the wallet's: the session check, active network, store capacity, reading the nonce of the
  record's own address, showing the fee before co-signing (`PreparedInvoke::fee()`), the
  class-declared read before a deployment, endpoint failover and the extension's operation
  bookkeeping. *Departures*: the record must be the
  frozen transaction's account by address and network as well as id (`UnknownAccount`); an
  authority read of another address, network or class is `ReadForAnotherAccount`; a read other
  than `Available` is `AuthorityUnavailable` (the extension's fixed fallback sentence); a
  non-member deployer is refused before any read; a write answered with another hash is
  `HashMismatch`; a submission's write is judged as a single signer's (A3): HTTP 429 is
  `NodeError`, the gateway's coded refusal `GatewayRefused { code }` with nothing filed and the
  claim released; `merge_imported` refuses another intent (it stops at the threshold, as the
  extension does since Bramble #1003);
  `SubmitPlan` verifies the `SigningIntent` rather than loose signatures; the deployment review
  refuses an address running another class (`AccountClassUnrecognised`) where the extension says
  "already deployed"; `ProposePlan` applies `require_safe_calls` itself. A stored intent with
  another snapshot merges as the extension's does, every signature checked against the stored
  snapshot. Audit: sharing an intent over Nostr (A6) is `WalletCore::share_multisig_intent` →
  `NostrPublishPlan`, *departing* in that wraps are all or nothing, a session that ends while the
  host publishes still gets its outcome (the plan holds only ciphertext), and a phrase-less wallet
  is refused with `VaultPayload::phrase`'s text. Renaming (A7): `is_name` (UTF-16 length,
  JavaScript `trim`), and setup refuses an empty or untrimmed name rather than trimming (the apps
  trim); the extension's "switch to the multisig network first" is not ported, since the core has
  no active network and the id names its network. Refresh (A8, A20) runs the reconcile, the
  enrich, stale-intent recovery, `settle` and stale marking in the extension's order; the
  `SignerLinked` read is bounded (three re-pins, 64 bisection probes, 256 pages of 100, 256 KiB a
  reply) and any failure finds nothing; no key crosses the FFI. *Departures (A20)*: a rejected
  hash is judged on the refresh read's nonce, where the extension reads again; the host reads the
  authority twice. As the extension's, a proof-bearing version the refresh finds accepted or
  reverted is journaled in the maturity store first (`observe_held`), a failure there never
  stopping the rest.
- **P2 Activity fee and value when sent.** `ActivityEntry` carries `fee_paid` (from the receipt),
  `submitted_price` and `origin`, with the rules in `activity::detail`. As the extension does, the
  price is recorded at submit time for a public send this wallet made (`TransferPlan::price_with`
  before Confirm) and the fee read from the receipt only for the wallet's own rows. The core
  follows `readReceiptFee` over the node's JSON; the extension's, through starknet.js 10, refuses
  every receipt. Audit A2: a row turns `rejected` after three not-found answers only if the chain
  ever showed it (`seenOnChain`), never once accepted; a preconfirmed or accepted row that turns
  rejected or reverted owes the extension's failure notice (`owesNotice`). A13: the slow pass's fee backfill
  (`ActivityLog::fee_backfill`) reads the status before the receipt (one read more; same result);
  retention keeps owed rows, then the newest, at most 50 scopes. *Departures (A13)*: the byte
  budget is the core's own (`retention::fitted` sheds oldest settled rows first, never the row
  just recorded); `record` keeps a stored row whose hash it holds (`recordIfAbsent`), since the
  plan may record a hash twice and replacing would reset an observed status; history reads return
  a `PendingMerge` that reads each new outgoing accepted leg's status first, one round trip more.
  *Departure (audit M1, extension owes the same fix)*: a scope keeps the wallet's own rows
  (`origin: "wallet"`) before discovered ones, and the Starkscan lane drops a row dated more than
  an hour past the host's clock (`MAX_FUTURE_SKEW_MS`), so an unauthenticated feed cannot shed the
  wallet's own rows.
- **P3 Private-key import** (product decision behind #80). `WalletCore::import_private_key` is
  the extension's `wallet.importAccount` for an OpenZeppelin account: the key is read as
  `normalizeFeltInput` then `isStarkPrivateKey`, the account sits at Bramble's OZ class with no
  salt, and the key is sealed in `signingKeys` under an `imported-raw-key` record; mobile's
  stronger rule is that its public key and address are what its sealed key derives. It is the one
  inbound key on the mobile surface (`AGENTS.md`). Every send, signature, viewing key and network
  projection takes the key from `VaultPayload::signing_key`; adding an account skips an index held
  as an imported key. *Deliberately not done*: Argent import (releases picked after discovery, or
  a pasted address re-proved on chain), a deployment salt, a wallet made from a key alone, revealing
  the key, and removal (the extension has none either; hiding works). A raw-key record at a
  picked address is kept, not operated.
- **P4 Custom RPC.** One override per network in preferences, not the vault (`rpcOverrides`,
  `rpc_override.rs`), tried before the bundled endpoints, which stay as failover; it defines no
  network and saving probes no chain (the host's per-endpoint chain check and the plan's probe
  catch a wrong chain). Grammar: the relay one over `https` (`is_custom_rpc_url`). A stored
  override the rule refuses is dropped on load with that network's explorer fallback kept off; one
  on an unknown network fails closed. `WalletCore::networks` puts the override first (the host
  takes endpoints from it, not `supported_networks()`, and never logs a `NetworkInfo`);
  `explorer_fallback_allowed` reads it itself (false while locked; off with an override and no
  stored choice, the extension's `explorerFallbackAllowed`). Every transport and RPC failure
  text passes `redact_endpoints` before it is shown, logged or reported; `NetworkInfo`'s `Debug`
  leaves out `rpc_urls`. *Departures*: no `http` on loopback (cleartext is blocked on both
  platforms), and a URL the parser would respell (case, default port, dot segments) is refused
  rather than rewritten. Mobile has no explorer-fallback toggle, so a network pinned off by a
  dropped override stays off.
- **P5 Stark names.** Name → address only (`wallet_core::stark_name`, the extension's
  `resolveStarkName`); address → name has no oracle. The naming contracts are `bramble-core`
  constants. *Departures*: the chain-id check and failover stay with the host (it reads each
  endpoint's chain id with `rpc_verify_chain_id`, never sends the call to another chain's
  endpoint, and must fail closed when none matches, as the extension does); the network picks the
  contract; the judge fails over on a reply to another id, a non-array result or a non-string
  entry, which starknet.js would read. A resolved address is dropped if the network changed while
  the read was in flight.
- **P6 Hidden accounts.** `hiddenAccountIds` in preferences (`public_store.rs`), not the vault:
  hiding an unknown account or the last one a network shows is refused, the active account moves
  off first; a hidden account can still be selected. Hiding keeps its dapp grants. *Departure*:
  the extension's `decideAccountHide` counts every vault record toward the last visible account;
  mobile counts only the accounts it operates, since a `VaultPayload::kept` record is in none of
  its lists and cannot be made active. Counting one would let the last operated account on a
  network be hidden and could pick a kept record as the new active account. So mobile refuses
  that hide, and a kept record cannot be hidden here (`vault_v13_kept.rs`).

### Parity steps (P7–P19)

- **P7 Vault: all of v13, then v14 and v15.** The reader accepts every vault the extension's
  validator accepts (`vault_wire.rs` the records, `vault_rules.rs` the `isVaultV13` rules,
  `vault_budget.rs` the JSON budget, `vault_provenance.rs` v14's `accountProvenance`,
  `vault_pq.rs` v15's `pqSigners` and `pqPending`), and runs them on every open
  and every write, so mobile neither opens nor writes a vault the extension refuses. Matched to the
  extension (product owner, 2026-11-22): mobile opens every vault the extension opens; its
  stronger rules decide which records mobile *operates*, never whether the vault opens. It operates
  its phrase's `starknet-bip44` and `argentx-bip44` records and `imported-raw-key` ones on Mainnet
  and Sepolia, Ledger records whose stored key places the address (P8), and phrase accounts found
  by address (A15c), each re-derived; every other record (an imported phrase's, `SN_DEVNET`, one
  that does not re-derive, one past `MAX_ACCOUNT_RECORDS` = 128) and its sealed key is
  `VaultPayload::kept`, listed by `unusable_accounts` with its `UnusableReason`, unreachable by any
  list, signature, send or read, and written back in place, equal as JSON. A kept record's public
  address still counts as the person's own for the poisoning check. A Ready record whose sealed key
  an earlier Krusty derived (`ready-key-drift.ts`, about 1 phrase in 256) is operated with that
  sealed key, as v0.10.11 does, and flagged `pre_fix_ready_key`. A vault whose active account is
  kept opens with no active account; one holding a phrase and only kept records opens as waiting
  for discovery (both kept by the product owner, 2026-11-22). At v14, new vaults are written at
  `NEW_VAULT_SCHEMA` (14), a v13 vault is raised on unlock, and mobile records `created` and
  `imported` origins as the extension's service does. A v15 vault (Bramble #1143) opens and stays at
  15, never raised to it: every account its post-quantum maps name is kept
  (`UnusableReason::QuantumProtected`), since it refuses a Stark-only signature on chain and
  mobile does not sign the post-quantum one yet (P18). *Stricter than the extension*: an origin is
  held to the shared endpoint grammar (letters, digits, `-`, `_`; at most 2,048 characters), a
  number to a plain integer literal, and serde refuses repeated keys and lone surrogates; one gap
  the other way, an `xn--` label that is not valid punycode passes. The provenance map is bounded
  by the budget's array length (4,096), not 128. Adding accounts after
  onboarding (A15; decided 2026-12-08): an own-phrase addition is recorded `imported` (D1); a second
  phrase's records stay kept, since operating them is a key-custody change (D2); the address route
  is built (D3); the owner proof's witness is the Foundation-direct node per network (D4); the host
  calls `recovery_scan_reset` on entering the screen, a small departure from Sherlock 218 (D5).
  A15a marks rows the vault holds `already_added`; mobile refuses this import while the first scan
  is still finding accounts (the extension has no such state). A15b is the lookup
  (`accounts::owner_read`, `address_import.rs`, `AddressLookup`): *departures*, `params: []` where
  starknet.js omits them, advisory reads through the primary endpoints only, Argent owner types
  compared as felts, `Locked` on a lock. A15c is the write, which **reverses three recorded
  choices** (that the host supplies coordinates, never an address; that every operated record
  re-derives its address; and, for the phrase's own accounts only, P3's "pasted address re-proved,
  not done"): `RecoverySelection.address` is accepted only against a proof the session holds from
  an `AddressLookup` finished within `PROOF_FRESH_MS` (60 s, our choice, since a sans-IO core
  cannot re-read inside the write); the record keeps the pasted address and id, its key, class and
  salt the phrase's; `Plan::new` makes deployment safe by construction. *Departures*: an
  OpenZeppelin or padded address pick is "invalid recovery account selection"; the 60 s trust.
  Key-custody sign-off recorded 2026-12-09.
- **P8 Ledger.** The device protocol and session as sans-IO APDU exchanges; one signature is
  verified through Krusty before it can be used (`ledger::DeviceSigning`: the app version, the key
  at the path against the account's, then `signHash`), and every Ledger signature goes through
  `ledger::HashSigning`. A plan signs through `Plan::with_device`, never `PlanHost::sign`; a
  refusal parks at `DeviceRetry`; a lock stops the device before it asks. A vault with no phrase
  opens; everything needing a phrase fails closed through `VaultPayload::phrase`. Co-signing a
  multisig intent names an intent, never a hash, and the intent is re-read before the device is
  asked, before a retry and before storing. A Braavos Ledger account (decided 2026-11-27, parity)
  is added only once its address is deployed or holds a known token, and deploys with both device
  signatures (`SignFor::BraavosParams`). The OS gate (`LedgerOsGate`) runs at the start of connect.
  *Departures*: the app version is read on every signature; a Ledger deployer signs an Argent
  multisig's deployment on its device. Refused as the extension refuses them: a Ledger account's
  private balances, and Nostr coordination for a wallet with no phrase. As in the extension,
  nothing stops two gasless submissions started before either journals from both signing.
- **P9 Call batches.** `Kind::Invoke` rides the transfer's steps unchanged, since the extension
  has one submission path; `calls::execute_calldata` is the one encoder. `Invoke::reviewed` is the
  only constructor: a non-empty batch, `refuseOnPoisonedRecipient`, the self-call refusal and
  `INVOKE_LIMITS`' bounds and grammar, then the per-call review (`decode_call`, `RiskFlag`s with
  the extension's sentences) and allowance changes seeded from the wallet's own log for a trusted
  token only. The plan re-applies the context-free rules at start. Approvals are filed once, under
  the signed hash, for any answer but a node's refusal. A write error with no numeric code is
  `Indeterminate` (the write may have gone). The wallet gateway's documented pre-forward refusals
  (A3) are `SendFailureCode::GatewayRefused` and drop the pending record; the host must pass
  `status` and `url` on every write or it never sees one. The node's own reason (A12) is kept only
  when it names a limit or fee, from `message` only, never logged, and never chooses a dapp's
  error code (the core keeps UNKNOWN_ERROR where the extension's `errorForMessage` may pick
  another). A dapp's invoke the node refuses (`Plan::failure` is `NodeError`), its estimate at
  submit before anything is signed included, answers UNKNOWN_ERROR as the extension does; only a
  plan closed with no failure and nothing signed is the person's USER_REFUSED. *Departures*: the self-call refusal, bounds and grammar apply to every batch, not only
  a dapp's; a poisoned payee refuses at `Invoke::reviewed` (a dapp's card only flags it, P16); each
  flag is attached to its call; the trusted set is fixed when the batch is built; standing totals
  are filtered in the core; an empty activity text keeps the review line. Not ported: fee
  affordability with an amount, the `fast` speed (Open questions).
- **P10 Activity filter and CSV export.** `activity::csv` is `activityToCsv` cell for cell
  (formula guard of MCW-V09-123 on every cell); `history::filter` and `history::party` read the
  facts the extension writes onto DOM nodes off `ActivityEntry`. A row's tracked token needs its
  address to match, not only its symbol (Sherlock 249). *Departures*: an axis's `all` is `None`;
  the explorer link comes from the caller's catalog. Left to the host: `activityContacts`, the
  export toast.
- **P11 Token swap.** `crates/wallet-core/src/swap/`: the quote is a bound value; the build is
  judged against `buildPolicy` (one exact `approve` to the pinned router, no direct transfer, one
  `multi_route_swap` whose decoded route sells, buys, pays and floors exactly as reviewed, an
  integrator fee of at most 100 bps), then `Invoke::reviewed` with the router pinned.
  *Departures*: preparation takes no quote id or buy amount from the screen; malformed felts in a
  build refuse as "invalid swap call"; amounts of 2^256 and above refuse at input; no fee at
  preparation; no preparation store, digest or expiry; the poisoned-payee refusal runs when the
  build is judged. Not ported: `listTokens`. Not checked against live AVNU replies.
- **P12 Allowances.** `crates/wallet-core/src/allowances/`, the log in the extension's shape in
  plain local storage (never the vault or backup). The extension revokes ERC-20 allowances only;
  operator and NFT approvals are refused. *Departures*: amounts are `U256` (a stored amount above
  2^256 − 1 is dropped); a devnet record is dropped; an event without `keys` or `data`, or a
  continuation token over 4 KiB, fails over; a tracked pair that is not a non-zero felt is skipped;
  a stored value that is not JSON reads as empty; refusals are checked again at build time; a
  record whose network disagrees with its account is refused. The listing's orchestration stays
  the wallet's.
- **P13 Staking.** `crates/wallet-core/src/staking/`: reads pinned to one accepted block, a
  reading bound to its account and network, Starkscan's directory and positions as strict judges,
  `verify_staking_pool` before anything is built. Bramble's policy is Mainnet only. *Departures*:
  a claim's row names the reading's rewards token where the extension hard-codes STRK; a stake
  needs a second reading from the bundled endpoints (never the RPC override) naming the same pool,
  where the extension trusts one node; preparation ids are a counter; the website hostname is
  hand-parsed (display only); amounts are exact integers.
- **P14 Gasless and sponsored transactions.** A SNIP-9 v2 outside execution the gateway builds and
  the wallet checks before signing (calls, fee transfer, ceiling, window); SNIP-12 hashing is
  Krusty's. Sponsored account deployment (A17; decided 2026-12-08, both networks on) is
  `gasless::sponsored_deploy` and its hold `gasless::sponsored_pending`. *Departures (A17)*: the
  hold runs on the monotonic clock and its boot, so a reboot ends it, while refusal windows use
  wall time; an unreadable store is not read as empty and never written; `SN_DEVNET` entries are
  dropped; addresses and hashes are canonical (a relay's padded hash comes back canonical); the
  plan checks the hold after its own deployment read, before anything is signed; the offer reads
  the reviewed Deploy plan's verdict and fee, and the host passes the STRK balance; the hold blocks
  only the deploy routes, never gasless deploy-and-invoke; a submission follows an `Available`
  offer, with the session generation checked at the offer, at Confirm and before handing out the
  broadcast; a Ledger account is eligible. Relay rows (A18; decided 2026-12-08) are their own log,
  `relay-signatures.v1.json`, public, under its own lock: a site's signature records best effort; a
  gasless send writes the relay row then its journal row, and either failure is
  `INVOKE_NOT_JOURNALED` with nothing posted. *Departures (A18)*: a site's row is stamped with the
  approval's `now_ms`; a nonce spelled `true` has no terms here; a failed POST of the block read
  ends the refresh with nothing read; mobile's journal row (the activity row under the message
  hash) is kept.
- **P15 STRK20 submission.** See "P15 port" below. A Ledger account is refused throughout, as the
  extension refuses it. Audit A1: a site's private invoke judges a shadow invoke's calls with
  `refuse_poisoned` and probes each concrete felt of a flat `invoke` as a payee; a placeholder is
  not probed (the pool and note id are not the site's to choose). A5: another wallet's pool key
  ends a read `OtherWallet` before any body carries the viewing key; an unreadable key ends
  `RegistrationUnchecked`. In the read plan only, a key that matched is kept in memory and not
  re-read (the extension's `poolKeyCache`; `accounts::advisory` and the shield and proof
  preparation still read it each time); unlike the extension, another wallet's key is not kept.
- **P16 Dapp connect, approvals and anti-phishing.** See "P16 spike findings" below; the core's
  half is `dapp::*` in `wallet-core` and `DappSession` in `bramble-core`, the host contract
  `docs/dapp-host.md`. Decided 2026-11-26: `wallet_addDeclareTransaction` stays refused (163) on
  mobile: a developer workflow no mobile dapp needs, which would take a declare kind and Sierra
  class hashing Krusty does not have; requiring `class_hash` would avoid the hashing if product
  asks. Signing happens only at approval, inside the core: `ffi_surface.rs` holds that no export
  signs without a queued card the person approved. A site's watched token is never trusted by a
  review unless it is exactly a curated one; added tokens stop at 50 per network for the person
  and sites alike. *Mobile divergences*: `withdraw` drops a gone page's requests and any card no page waits
  on, so a late approval cannot grant or sign for it; `is_blocked_site` lets the browser refuse to
  load a listed site; a typed-data document whose rows cannot be placed is refused (114) where the
  extension shows the card and withholds Sign; the typed-data live read also checks a Ready
  account's owner and guardian and a failed read refuses (163) rather than trying the next
  endpoint; an invoke's fee is estimated after approval, in the plan; `wallet_deploymentData`
  answers 116 for a class this wallet does not deploy, where the extension tries more classes; a connect card survives a
  lock, and so do typed-data cards, as in the extension. Connected sites (A9) list entries rather
  than id lists, the vault written first. A switch to the network the site's account is already on
  (A10) answers `true` with no card; "active" is the active account's network. STRK20 requests
  (A19): the extension's batch rule with its seven refusals answered 114, then 163 for a batch it
  accepts and the core does not serve; a deposit beside an invoke is 163 where the extension's is
  120; the close-only notice is a departure recorded in `docs/dapp-host.md`. A presented Argent
  multisig's selection and grants are one side file sealed under the vault's data key, never the
  vault; above threshold 1 its invoke becomes a stored intent, broadcasting nothing. A higher
  threshold's typed data, a missing signer, an invoke over the intent budget, deployment data and
  STRK20 are refused before any card.
- **P17 NFTs.** `crates/wallet-core/src/nft/`: discovery through Starkscan or the person's
  indexer, every candidate re-proven through `owner_of` before the gallery shows it, metadata
  normalised and bounded, both transfers through `TransferPlan` under P9's review, watched NFTs in
  the host's preferences store, the gallery merge in the core (`GalleryRun`, at most five
  re-proofs at once). A watch or a send needs the core's own ownership read; the watched-list
  exports refuse while locked; a metadata fetch is `https` only. Images only: no
  animation crosses to mobile, which has no sandbox to run an HTML document in. Matched by
  decision: the send names its recipient by its short label (the extension's spelling since
  Bramble #1037; decimal before, which the core mirrored from 2026-11-27), and art URLs are read
  and shown as `new URL` reads them. *Departures, all failing closed*: an NFT whose only art is an HTML
  animation shows "art unavailable"; an IDNA-only host is dropped; a metadata URI normalising to an
  image `data:` URI is no metadata. Not yet ported: discovery for a watched multisig.
- **P18 Post-quantum accounts** ("Quantum protection", Bramble #1140; found by the 2026-12-11
  sweep; the v15 reader is in, #353). The extension ships it behind `pq.accounts`, bundled off
  with a remote `toggle` (#1200); the flag gates only the Settings screen and the create switch, never signing
  or restore. The contract (#1142, audit #1141 not finished) is one class
  (`0xa60c75061c9650d7f15e11e1bb687917da5bddf23a36eeddee24b2611d6754` on Mainnet and Sepolia; `LEGACY_SEPOLIA_PQ_CLASS` still discovered and signed
  for), schemes 1 SLH-DSA-BLAKE2s-128s and 2 Falcon-512, modes hybrid and PQ-only; a signature is
  `[1, scheme, (r, s if hybrid), ...pq]` at fixed per-scheme lengths. Krusty already has the
  signers (`pq_account`, `krusty-kms =4.2.0`; Falcon needs its `pq-falcon` feature, whose `fn-dsa`
  crates are new dependencies to justify). Proposed split, in landing order:
  - *Vault v15, first and on its own (done, #353).* The extension now writes `schemaVersion` 15 (optional
    `pqSigners` and `pqPending` maps keyed by account id, public data only, accepted only on the
    vault's own `starknet-bip44` OpenZeppelin accounts). P7's rule says mobile opens what the
    extension opens, and every regenerated vault fixture is now v15 (#1174), so the reader takes
    15 before any PQ feature. An account with a signer or a pending turn-on is kept
    (`VaultPayload::kept`, listed, never operated), since a Stark-only signature for it is
    refused on chain; both maps are written back unchanged. New mobile vaults stay at 14 until
    mobile can sign for a protected account.
  - *Recovery.* The scan reads each index's protected addresses after its plain shapes (#1193's
    pacing, lock checked between the halves) at both schemes, and on Sepolia at the legacy class
    too, whatever the flag says, so a protected account is never restored as plain. A pick is
    re-read on chain at one pinned block (class, scheme, mode, key) and refused unless the
    phrase's key matches; the signer is recorded in the same write as the account. *Mobile, until
    it signs for a protected account (decided 2026-12-14):* no signer is ever written. A
    candidate the scan finds protected (a created protected address, or an own account whose
    live class is a post-quantum one) is listed, not selectable, and refused at restore
    (`recovery::is_quantum_protected`), so the vault stays below 15. The check is scan-only: a
    restore refuses only addresses the session's live scan on that network read as protected.
    A pick the scan never read (no scan, another network, a second `import_own_accounts` after
    the first cleared the scan, "Regular account" landing on an upgraded own account) and an
    account protected after the scan are not caught there; they are the signing chokepoint's to
    refuse.
  - *Signing chokepoint.* One Stark signer in the core refuses any account with a recorded
    signer or a pending turn-on (in: `wallet_accounts::sign_for`, every lane that holds a key; a
    Ledger account signs on its device and never carries a PQ signer; an account protected on
    chain with no vault record is still refused only by the chain); a protected account signs the
    composite on the lanes that carry it (invoke, transfer, SNIP-12, SNIP-9, gasless with the
    raised cap) and is refused on the rest (declare, multisig co-signing). Estimates add the validation gas floor (36M SLH, 34M
    Falcon, #1181); only a node answer classified as `__validate__` refusing reconciles.
  - *Turn on, create, deploy.* `[upgrade, initialize_pq]` alone in its batch, its fee frozen
    and single-use, a per-account generation bumped; settled only on chain evidence. A created
    account deploys before its first send (the Braavos refusal), with the L1 data floor.
  - *Keys.* The PQ secret key is derived inside Krusty from the phrase and never crosses the FFI;
    the surface returns public keys only (Key exposure; `ffi_surface` grows a case).
- **P19 Starknet L1** (#373; Bramble #1230; Krusty #319). Starknet L1 is a separate
  proof-of-work chain for STRK, with no contracts, whose transactions carry an SLH-DSA signature
  the network checks itself. The reference is `starkware-libs/starknet-l1` (read at `669b40a`);
  its README says the protocol and formats will change. Nothing lands here until a Krusty release
  has the L1 code (Krusty #325) and the reference settles its transaction format and account
  model (Krusty #320–#322). The extension ships it first, behind a flag that is off; mobile
  follows its generator, as for every step. Proposed split:
  - *Keys and signing (`wallet-core`, through `kms.rs`).* Wrappers over Krusty's `l1_account`:
    the key of a scheme and account index from the phrase, its address, the authorization of a
    transaction hash. All four schemes: SHA2 and BLAKE2s, each at 128s (on Krusty's `main`) and
    128f (Krusty #311, #312). The transaction's bytes and hash are Krusty's (Krusty #316,
    #317), never encoded here. The phrase reaches signing only through `VaultPayload::phrase`;
    the surface returns public keys and addresses only (Key exposure). Signing time is
    unmeasured (Krusty #326) and decides whether a send needs a progress state.
  - *Node (`wallet-core`).* Sans-IO bodies and reply judges for the node's `spq_*` methods over
    `rpc::{Request, Response}`; the node's own reason for a refusal is kept as
    `send::node_rejection` keeps it. Before signing, the plan reads `spq_getNetwork` and refuses
    unless the network id, genesis hash and scheme match the catalog's record.
  - *Send (`wallet-core`).* An account has one live transaction, so a send is refused while one
    waits. A transfer is refused while a config change is pending (the reference's
    `ACCOUNT_TX_DESIGN.md` §3.5). The price comes from `spq_getTip`. There is no estimate method
    and gas is a protocol rule, so it is asked for upstream (in Krusty or the node) rather than
    copied here. A transaction is followed through `spq_getTransactionStatus`; the depth that
    counts as final is Bramble's number.
  - *Protection.* Owner keys, an optional guardian (itself an account, signing under its own
    config), delays and watchtower alerts, all changed by a config change. A config change also
    cancels the account's pending transfers, which is how a send is cancelled. A guardian's
    signature from another device travels through `coordination::share` and
    `NostrPublishPlan`, as a multisig co-signer's does. Default delays and watchtowers are
    Bramble's (`bramble-core`).
  - *Recovery.* The scan reads each index's address with `spq_getAccount`. The address is the
    hash of the account's first key and survives a key change, so a found account is signable
    only while its config in force names the phrase's key (as `accounts::owner_read` decides
    for Starknet).
  - *Addresses.* An L1 address is `0x` and 64 hex digits with no checksum, spelled as a padded
    Starknet address is. About 1 in 32 L1 addresses is below 2^251 and every Starknet address
    is, so a format check cannot tell them apart. L1 addresses get their own label
    (`js::felt::address_label` passes a non-felt through whole). An L1 send to a value below
    2^251 is warned, and refused if Starknet has a class deployed there. A prefix or checksum is
    asked for upstream.
  - *Vault.* L1 accounts are stored as the extension's vault stores them; no format is invented
    here.
  - *Not planned:* Ledger (there is no L1 app), dapp connections (no contracts), and the STRK
    bridge until the reference specifies it.
- **QR scan for recipients (mobile only).** No client scans a QR code, the extension included,
  and it stays without one. A scanned value (a bare address or a Bramble wallet card) goes
  through exactly the checks a pasted one does, fills the recipient field and stops at review; it
  never skips the poisoned-recipient refusal. Nothing needed here. iOS: VisionKit's
  `DataScannerViewController`. Android: Play services' code scanner is a new pinned dependency
  that works only where Play services runs; CameraX with a decoder is the alternative.

**P15 port.** A proof is `privacy::job::ProofJob`, a sans-IO plan like `PrivacyReadPlan` whose
host relays bytes and never picks a URL, prepared by `privacy::prepare::ProofPreparation` and
submitted through the send plan (`send::proof_invoke`), never a second path.
- *Secrets.* The account key never leaves Rust: the one signature is over the `CallSet` digest the
  core recomputes (Poseidon here; selectors from Krusty) after decoding the pool's one
  `compile_actions` call and binding it to the reviewed actions (`pool_actions`). The viewing key
  leaves the device in any design: it is in discovery bodies and in `compile_actions` calldata to
  the prover, so service bodies are opaque transport bytes that can contain it. The API exposes
  neither a key accessor nor a signing callback. The viewing-key hashes live in `kms`, over
  `kms::poseidon`, so the key is never copied to an unwiped buffer.
- *Proof checks.* `ProofJob` checks the `proof_facts` header and proving block and binds the
  pool's single zero-destination message to the facts before `Finished`, for fresh and resumed
  jobs. Checking `proof_facts` against the proof bytes is separate (STATUS.md).
- *Maturity.* The extension's rows and conditional writes over `host::Storage`, a 300 s budget on
  the host's monotonic clock, the plan's journal before the write, one send per scope, "Unlock
  anyway". *Departures*: a malformed row closes its scope instead of reading clean; a second send
  on a live scope is refused instead of queued; no unsigned claim is written before the journal.
- *Preparation.* Waits budgeted on the monotonic clock (maturity 300 s, request 120 s, proving
  180 s), up to three rounds when a round ends throttled. *Departures*: a node's HTTP 429 is not
  retried, since the host reports a transport failure without its status; the round pause is
  always `attempt × 1 s`; a throttled read inside the flow's gate is the flow's to retry (Open
  questions, STRK20 retries).
- *Shield.* The self-paid shield's STRK approval covers exactly the pool fee plus any STRK
  deposit; a non-STRK deposit has its own approval. A sponsored shield binds the verified quote's
  deposit approval, caller and SNIP-9 window; an unavailable or invalid quote leaves the self-paid
  route, and a reply without a usable hash leaves the maturity scope guarded for chain recovery.
- *Relayed spends.* Private send and unshield use the paymaster's `apply_action` route without
  SNIP-9 typed data (the typed-data route fails closed, decided 2026-12-02). Rust checks the proved
  public withdrawals against the review, rechecks the pool fee and proof window, and persists the
  exact call commitment and its `WriteOnce` slots before one write; a lost or uncorrelated answer
  leaves the claim guarded by L1-finalized slot reads, and an error with no usable hash is an
  unknown outcome. Single-signer software accounts on mainnet only; a converted fee uses fresh
  independent prices, falling back to STRK; the review is consumed once. *Departure*: a shortfall
  counts the relay fee too (`InsufficientFunds { token_symbol }`), since the relay takes it from
  the same balance.
- *Multisig.* A shared viewing key per multisig, chain and pool (existing vault records; the
  existing key is kept on conflict); a job short of its threshold is held (`HeldProof`, redacted
  and restored only at the key slot) and resumed under a new scope claim, with a changed signer
  set or an expired proof window or quote requiring a fresh review; register and shield through a
  proof-bearing multisig INVOKE, one intent per proof, an expired one marking that intent stale
  for the proof (`retireIntent`); relayed spends freeze their fee before collection; a CallSet
  can be discarded on this device (mobile-only) unless its intent is live. Sharing with
  at least one co-owner is required when co-owners exist, and the key, `CallSet` and relay shares
  publish through `NostrPublishPlan` as an intent share does (A6): the plan's outcome records the
  key shared once a relay accepted a wrap, as the extension's `markKeyShared` does, but only for
  the key it carried and in the unlock session that shared it. A lock while the host publishes
  records nothing, as in the extension; *departing*, so does a key forgotten and replaced
  meanwhile, which the extension would mark shared. The local proof is made durable before
  the intent is shared; authority, nonce, fee bounds and proof window are rechecked and the write
  journaled before broadcast; co-owner pool writes seen in signed intents hold a later proof
  until their state matures. Only the wallet holding the matching local proof bytes can submit;
  proof bytes never leave the device, and the shared viewing scalar stays in Rust apart from the
  privacy service requests (`ffi_surface` keeps both off the surface).
- *Dapp requests.* A balance disclosure begins after consent and returns only the approved token
  scope; a shadow scope's use is recorded in the vault before disclosure or relay handoff.
- *Shadow accounts view.* The balance read (`readShadowAccounts`) is a sans-IO machine in
  `privacy/shadow_balances.rs`: the viewing key is used once, in Rust, for the partial
  commitment; the host posts each step's requests together (the extension's batches of four
  `balanceOf`) and returns every reply. Refusals keep the extension's text. The sweep (C2,
  `privacy/shadow_sweep.rs`) reads at exactly the swept nonce through `shadow_target`, builds the
  extension's batch (an `OPEN` transfer to the account per held tracked token, then a call-less
  `shadow_account_invoke` collecting `all`), and runs it as a `PrivateInvoke` marked the
  wallet's own (no site grant rechecked; the origin only binds `dapp_name`). Before the review
  it checks the quoted relay fee against the private balance and records a scan-window nonce,
  fail closed. *Departures*: the registration check follows the shadow read instead of
  preceding it, so a refusal that needs no private read (no tracked token, a batch rule) never
  sends a discovery body; the private balance is read before the quote, since the core quotes
  without the privacy service.
- *Following upstream.* The port moves only when the extension's SDK pin does; every bump diffs
  the ported files in `sdk/src`, regenerates the fixtures and ports the diff, and an unchanged
  fixture over a changed SDK is still a review item. A known trap: the SDK's randomness depends on
  `@noble/curves` 1.7.0 reading 48 bytes little-endian in `mapHashToField` (`privacy::entropy`).
- *Live smoke.* `strk20_live_smoke.rs` is ignored by default and refused under CI; it submits only
  with `STRK20_SMOKE_SUBMIT` and a fee cap, from a dev wallet whose owner confirms each transaction.
- *Capabilities.* `privacy::CAPABILITIES` stays false until the app journeys and a
  maintainer-authorized mainnet smoke of each submitted action (explicit amount and fee caps) pass.
  bramble-core enforces it at every write entry, not only through the apps (`privacy::Strk20Write`):
  register, its proof session and the dapp's register, and the multisig's key creation and share
  need `can_register`; a shield and a multisig relay invite (the pool's deposit approval) need
  `can_shield` (a first shield, which registers too, `can_register` as well); a CallSet (prepare, resume, sign, share, propose, submit) and a spend review need
  their kind's field; a dapp private invoke needs every carried action's (a withdrawal
  `can_unshield`, notes and invokes `can_send_privately`). Reads, the dapp's balance disclosure
  and shadow commitment (no write; the invoke that uses a commitment is gated), refresh, forget
  and "Unlock anyway" stay ungated. Tests switch them per core (`testing::privacy::set_capabilities`).
  The apps' DEBUG capability switch calls `WalletCore::debug_set_privacy_capabilities`, which a
  core built without `debug_assertions` (mobile's `--release`) refuses, so a release build cannot
  enable a write; screens gate on the per-core `WalletCore::strk20_capabilities`.

**P16 spike findings** (2026-11-25, D2's basis).
- *What the extension injects.* One MV3 content script at `document_start`, top frame only,
  defining frozen `window.bramble` and `window.starknet_bramble` (`id: "bramble"`, wallet API
  `0.10.5`, JSON-RPC `0.10.0`) and firing `starknet#initialized`; events are `accountsChanged` and
  `networkChanged`, for a granted origin only. No wallet-standard registration.
- *Discovery.* get-starknet and starknet-react scan `window` for `starknet*` keys; starknetkit
  detects Argent's in-app browser by `starknet_argentX.isInAppBrowser` and lists no wallets, and
  Braavos's and Keplr's by user agent. So the app injects `starknet_bramble` at document start,
  never aliases `starknet_argentX`, keeps `braavos` out of its user agent, and carries a
  `provider` key (starknet-react 5's `isWalletObject` requires it; the extension added it in #1065).
- *Gate order.* Parse under the JSON budget (1 MiB, depth 32), origin check, blocklist, admission
  (100 in flight per page, queue 50 global and 5 per origin, 5-minute TTL, connect, switch-chain
  and watch-asset deduped per origin), lock, grant (a page sees at most the active account),
  review, queue. A poisoned payee is flagged at queue time and refused only at execution, so the
  answer cannot leak the address book (Sherlock 140). The phishing feed is MetaMask's
  `eth-phishing-detect` (6 h TTL, stale after 24 h, at most 150k domains); lookalike and first-seen
  checks only warn.
- *The bridge.* iOS: `WKWebView`, the same `inpage.js` as a main-frame `WKUserScript` in `.page`,
  requests over `WKScriptMessageHandlerWithReply`, admitted only if from the main frame, `https`
  and equal to the committed URL's origin, with an epoch per navigation (replies to an older epoch
  dropped, a subframe's message refused). Android: platform `WebView` plus `androidx.webkit`
  (`addWebMessageListener`, `addDocumentStartJavaScript`), failing closed where either is missing;
  `addJavascriptInterface` is refused (every frame gets it, with no origin). Both: a
  non-persistent website data store, the platform's own warnings on, the blocklist also gating
  top-level navigation, no App-Bound Domains.
- *Lock.* Both apps lock and zeroize on leaving the foreground; while locked, passive reads answer
  as unconnected. The browser keeps the session where WalletConnect's app switch would lock it.
- *Store policy* (to confirm with legal before release). Apple 4.7 removed earlier wallets' dapp
  browsers; proposed: URL entry and the person's own history only, no curated list. 3.1.1 applies
  to NFTs. `eth-phishing-detect` is under the DBAD licence; legal reviews it once for both clients.
- *Unknowns.* Whether `WKScriptMessage.frameInfo` reflects send or delivery time across a
  navigation (the epoch covers either); the minimum Android WebView for `DOCUMENT_START_SCRIPT`;
  Apple's review. The extension's switch-chain comment says no grant is needed but its code
  requires one; the code is what is ported.

### Not parity

- QR scanning (no client has it); mobile adds it on its own (above).
- Devnet (`SN_DEVNET`) and the custom chains a dapp once added (nothing adds one now). P4's RPC
  override is the extension's whole custom-RPC feature.
- Mobile's stricter relay rule (no `ws:` on loopback) is deliberate and stays. Its backup order
  (the wallet is saved before the backup check, where the extension checks first) is Bramble's to
  settle.
- Decided as the extension does: a Braavos or Ledger account's key is a multisig signer and
  deployer like any other; the class check before a multisig is created re-hashes the declared
  CASM against the pinned compiled class hash (`accounts::multisig_declared`); adding a co-signer
  by account address is `accounts::signer_account`.
- The extension's Ledger WebHID lookup budget and popup notice (#1154, #1161, #1177): browser
  transport and surface, with no mobile counterpart.
- Bramble's alone: Android's token management, its multisig stepper, participant picker and
  shared-account home, analytics consent and diagnostics, and screens for what the core has.

## Key exposure

How far raw private keys, the mnemonic and the vault passphrase travel outside Rust, today and
after Phase 3.2.

**Today (Bramble `main`, `a01b240c`, v0.10.10).** Krusty's wasm is stateless: keys cross it as
hex strings in both directions. The v13 vault holds the mnemonic (recovery-phrase wallets), each
account's derived key (`signingKeys[].privateKey`), optional account secrets and multisig STRK20
viewing keys under AES-256-GCM.
- **Every signature decrypts the whole vault.** `signHash` (`vault/src/service/service.ts`) reads
  and decrypts the full vault into JavaScript objects, then passes one key string to
  `kms.signStarkHash`. Each signature puts the mnemonic, every account's key and the other vault
  secrets into the JS heap as immutable strings that cannot be zeroed; GC frees them later but never erases them.
- **The passphrase is held for the whole unlock.** The background worker's unlock session
  (`apps/extension/src/background/runtime/session.ts`) keeps the plaintext passphrase in memory on
  a rolling inactivity window (30 minutes by default, 8 hours at most) and mirrors it to
  `chrome.storage.session` under `bramble:session` (`runtime/unlock-session-boot.ts`), so an MV3
  worker restart does not lock the wallet. Lock or expiry erases the mirror or overwrites it with
  a revocation marker that a restarted worker refuses. The grant cache
  (`vault/src/service/grant-cache.ts`) keeps the passphrase as its entry key beside public account
  records only.
- **PBKDF2 runs once per unlock.** `encrypted-store.ts` memoises the derived AES key (at most 8,
  keyed by a passphrase fingerprint, salt and iterations) as a non-extractable WebCrypto key and
  drops it on lock. Non-extractable stops export, not use, and the plaintext passphrase sits beside
  it, so it protects little against code running in the worker.
- What limits it: everything runs in the background service worker; `storage.session` is
  in-memory, cleared when the browser exits, set to trusted contexts on Chromium
  (`apps/extension/src/browser-storage.ts`) and unreachable from content scripts by default
  elsewhere. Other extensions cannot reach the worker's memory or storage.

**`raw-keys` reproduces this model**, no worse and no better. Adopting the core with it on keeps
today's exposure; it is a bridge, not the target.

**Target (3.2, a precondition for dropping `raw-keys`, not a follow-up).**
- The core unlocks the vault and holds it: `unlock(vault_bytes, passphrase) → VaultSession`,
  with signing and derivation as session methods. Keys live in wasm linear memory as `Zeroizing`
  values; only UniFFI object handles reach JavaScript.
- Unavoidable JS exposure is limited to what the UI must touch: the passphrase on unlock, and a
  mnemonic typed on import or shown on backup. Each goes straight into the core and is dropped.
  That holds only if the extension stops holding and mirroring the passphrase (see the restart
  question below); keeping today's unlock session keeps the passphrase in JavaScript.
- Then the extension builds `--no-default-features` like mobile, and `raw-keys` is deleted.
- Not a hard boundary: wasm memory is readable by any script in the extension's context, so code
  execution there can still sign or read it. What this removes is accidental exposure (logs,
  error strings, serialisation, GC copies) and unreliable erasure.
- Locking wipes what the core holds. Neither RustCrypto nor Krusty wipes stack temporaries
  (`RustCrypto/meta#38`), so every function that takes or makes a secret runs its body through
  `scrub::scrubbed`, which overwrites 128 KiB of stack afterwards: the vault's KDF and AES-GCM
  calls, phrase generation and checks, every key derivation, Stark signing and public keys, the
  STRK20 viewing key, and Nostr's key, wrap and open. A phrase derivation, the deepest, uses about
  67 KiB; a test keeps every such call within the scrubbed size. Not covered: a secret a function
  returns by value (moving it out copies it into the caller's frames, so the extension's raw-key
  exports leave one copy); registers; on wasm32, values the engine keeps in wasm locals, on its
  native stack outside linear memory; and a memory read while unlocked or during an unlock.

Two things the target does not yet answer (both in Open questions, both to settle before 3.2 is
designed; only the first is measured):
- **The passphrase key loses non-extractability.** Today PBKDF2 runs in WebCrypto and yields a
  non-extractable key. In the core it runs as Rust compiled to wasm, and the derived key is bytes
  in linear memory: zeroized on lock, but readable while unlocked. This costs little while the
  plaintext passphrase is held beside it, as it is today. PBKDF2 runs once per unlock (and once
  per restored session), so its speed at 600,000 iterations in wasm matters there: about 155 ms,
  3.6 times WebCrypto's (Open questions).
- **A session in wasm memory ends when the service worker does.** An MV3 worker is stopped when
  idle. Today a restart restores the unlock from the plaintext passphrase in `storage.session`.
  3.2 picks one: keep that mirror (same as today, and the passphrase stays in JavaScript), or
  require unlocking again after a restart (the passphrase crosses once, at the cost of more
  unlocks).

**Interim, extension only, independent of this repo**: decrypt only the signing account's key
rather than the whole vault, narrowing each signature's exposure from the mnemonic and every
account's key to one key.

## Golden tests

The extension's TypeScript is the reference implementation. Its generators in Bramble (behind
`bun run mobile:parity`, plus one generator per parity step) run the real code paths (Krusty,
`encryptJson`, account discovery, transfer planning, portfolio rendering, the dapp gates) and
write JSON fixtures. Re-running them leaves no diff; seals with fresh randomness are kept while the
extension still opens them.

- **Here**: the fixtures live in `crates/bramble-core/tests/fixtures/`, with `README.md` as the
  manifest: the Bramble commit, and per file the generator and the sha256. A test checks the
  hashes, so a hand-edited fixture fails. Bramble stays the source: syncing is re-running the
  generator there and copying the files, never editing them here. A re-copied fixture that fails
  means the core is behind the extension, and the core is fixed, never the fixture.
- **Three harnesses, one set of vectors**: the Rust tests (`crates/bramble-core/tests/*.rs`,
  which exercise `wallet-core` through Bramble's constants), the built wasm under Node
  (`js/test/smoke.test.mjs`, so the shipped artifact is what is tested), and mobile's own tests.
  `wallet-core`'s unit tests cover its grammar and bounds without Bramble's fixtures.
- **Drift**: `bun run check` in Bramble (the `tests/conformance/mobile-*.test.ts` suites) fails
  when a committed fixture no longer matches what the extension produces, so an extension change
  that alters behaviour forces a re-generate, and the re-copied fixture then fails here until the
  core matches. After Phase 3 those same conformance tests run the extension through the core,
  proving each swap changed nothing. Generators run by hand (the Ledger Speculos transcripts) have
  no drift check.
- **Gaps**: mobile-only behaviour (biometric, file storage) has ordinary Rust tests; it has no
  oracle. Extension behaviour without a generator gets one in Bramble before its module is ported;
  where a rule landed on unit tests ported from the extension's own cases, the generator is owed
  (STATUS.md lists them). Scripted service replies (discovery, prover, relay) are the generator's,
  not recorded from a live service.
- **The wasm harness covers only what is exported.** `smoke.test.mjs` replays the KMS and Nostr
  vectors. The vault and send modules are not exported through the extension's surface yet, so on
  wasm32 they are linted and never run. That is acceptable until 3.2 and 3.3 export them, and those
  steps extend the smoke test with the vault and transaction fixtures.
- `krusty_version_matches_the_lockfile` (in `wallet-core`) keeps the Krusty version `core_info()`
  reports honest.

## Build notes

- wasm32 needs `wasm-bindgen-cli` at the exact version in `Cargo.lock` (getrandom's wasm backend
  reaches wasm-bindgen); `ubrn` runs it and writes `bramble_core_bg.js`, which ships beside the wasm.
- `wallet-core`'s records cross the FFI as `#[uniffi::remote(Record)]` / `remote(Enum)` declarations
  in `bramble-core`; their fields are repeated there and must match (the compiler checks). Under
  wasm2 they generate the same TypeScript as local records.
- Generated TypeScript uses extensionless relative imports; `js/scripts/node-esm-imports.mjs` adds
  `.js` so the package resolves under Node ESM as well as bundlers.
- Under a CSP without `unsafe-eval` (the extension's) the wasm2 player falls back to an interpreted
  dispatcher. `'wasm-unsafe-eval'` is all the manifest needs, and it already has it.
- `strip = "symbols"` drops the `target_features` section; wasm-bindgen warns but the module is
  correct. Switch to `strip = "debuginfo"` plus `wasm-opt` if the warning ever matters.
- A stale extracted copy of a published crate in `~/.cargo/registry/src` can fail `check.sh`'s
  `package` step locally while CI passes; retry with a clean `CARGO_HOME`.

## Process

Items marked *proposed* are not agreed.

- **Adoption keeps pace with porting.** The core stays at most one step ahead of mobile. A module
  in both repos is written twice, which is what this repo exists to stop.
- **Each feature goes in order**: generator, mechanism, export and tag, then the mobile PR.
- **Key-custody code gets a recorded second review** before it merges (`envelope.rs`,
  `container.rs`, `send/sign.rs`, `send/plan*.rs`, and any change that reverses a recorded
  custody rule, as A14b and A15c did). *Proposed*: the `main` ruleset requires one approval.
- **[STATUS.md](STATUS.md) is updated in the PR that changes it**, in either repo's half; a
  design change updates this file in the same PR.
- **Tags are signed** (`git tag -s`); `v0.1.0` is unsigned and, since a tag is never moved, stays so.
- *Proposed*: **mobile may pin a `rev` between tags.** `Cargo.lock` records the commit either
  way; `AGENTS.md` says mobile pins a tag, so change both together if agreed.

## Open questions

- Which vault container the extension uses after 3.2. `container.rs` is mobile's (a DEK, a
  passphrase slot, a biometric slot). The extension stores a bare v3 envelope under
  `bramble:encrypted-store:<key>`, with a freshness check on its lineage in `chrome.storage` that
  the core has no notion of. Either the extension migrates to the container or the core opens
  bare envelopes, and one of them owns the freshness check.
- What a `VaultSession` does when the MV3 service worker restarts: keep the extension's
  plaintext passphrase mirror in `storage.session`, or unlock again (see Key exposure).
- PBKDF2 in wasm: whether its unlock cost and losing WebCrypto's non-extractable key are
  accepted. Measured 2026-11-20 (Apple M5, Node 24.18, rustc 1.97.1): `envelope::open` at 600,000
  iterations takes 155 ms median in the release wasm (n = 30, 152–171), against 43 ms for
  WebCrypto `deriveKey` and 28 ms for native Rust: 3.6 times WebCrypto. Under load the medians
  swung to 250–1,000 ms. Not measured: Chrome's service worker, slower laptops and phones, wasm
  `simd128`. The wasm call also blocks the worker, where WebCrypto runs off-thread.
- Whether `security.rs` (wrong-passphrase backoff) is mechanism for `wallet-core` or mobile-only
  glue; it depends on whether the extension has, or wants, the same rule. Provisionally in
  `bramble-core` under `mobile`.
- npm scope: `@starknet-innovation` (matches the GitHub org) or `@starknetfoundation` (matches
  Krusty). Settle before the first npm publish (Phase 3.1), since the extension's pin fixes the name.
- The JS binding generator for the extension (ubrn `wasm2`, pre-production, or wasm-bindgen
  directly), decided at Phase 3.1. `HostStorage` is synchronous and `chrome.storage` is not; the
  extension side needs a write-through mirror (the pattern `encrypted-store.ts` already uses).
- Which `starknet-types-core` the sequencer runs (0.2.4 is reported but unconfirmed). It matters only
  if this repo starts sharing types with sequencer or node crates.
- Whether the devnet OZ class hash moves into the core or stays a TypeScript constant.
- When a second wallet wants `wallet-core`: whether it ships its own UniFFI feature or each wallet
  keeps exporting from its own crate (today's answer).
- Whether an unreadable `preferences.json` should be kept and refused rather than read as the
  defaults and replaced on the next write (raised by A11a; all of the file, not A11's).
- Parity decisions not yet recorded (from the 2026-12-04 audit; settle each in its P-step):
  - **Fee speed (P9).** The extension's Send offers `fast` (each resource bound × 3/2); not ported,
    with no reason recorded.
  - **Review size (P16).** The side panel refuses a request whose review would not fit ("Request
    too large to review"; about 47 to 55 realistic calls fit), so it stops some batches the core
    accepts. Does a mobile card need a bound, or is 56 calls the only one?
  - **The bridge's caps (P16).** At most 100 unresolved requests per page and a duplicate id
    refused; `docs/dapp-host.md` should give them to the host.
  - **NFT snapshots (P17).** The extension caches (at most 100, 2 min, coverage kept); write in P17
    that caching is the host's and must never replay a cached `incomplete` as `complete`.
  - **STRK20 routing per network (P15).** The extension lets the person set pool, discovery and
    prover per network, Sepolia included; the core has no such override (a debug build may replace
    a routed network's discovery URL only) and Sepolia is not routed.
  - **"Back up key" on the Ready notice (P7).** The extension's notice reveals the affected key;
    mobile returns no key and the phrase does not recover such an account. What does mobile offer
    beyond "Move funds"?
  - **Localised sentences.** The extension's review, site-insight and STRK20 lines carry a message
    key and facts (#930–#946); the core returns English.
  - **Provenance in analytics (issue 948).** The extension's gateway calls carry a hashed account
    and `created`/`imported`/`unknown`; `AccountRecord` has no provenance field.
  - **STRK20 retries (P15).** The reasons for not retrying a 429 and the fixed pause (no status,
    no `Retry-After`) go if the host passes a read's status too, as it does a write's since A3;
    the extension's reads honour `Retry-After` since #1130.
  - **Multisig recovery's maturity record (P15).** The extension's in-operation recovery journals
    the pool write; the core's `multisig_guard::apply` files the row and allowances only. Probably
    only a co-owner's stale version found by recovery rather than import; confirm.
  - **Post-quantum accounts on mobile (P18).** Whether mobile ships Quantum protection at all
    before the contract audit (#1141) and the legal wording (#1178) clear, or only the v15
    reader and the recovery and signing refusals that keep a protected account safe.
    `pq.accounts` is mirrored (see Decisions).
  - **Ledger's own stale handle (P8).** Since #994 the extension maps its stale handle errors to
    `replug`; the core's `TransportFailure` has no kind that maps to `RejectionCode::Replug`, and
    its doc cites `THROWN_SIGNATURES`, which the extension no longer has.

## Decisions

Questions this plan once held open, now settled.

- **Mobile or extension first?** Mobile (2026-11-09; the first draft had the extension first).
  Then parity before the extension (2026-11-20). See the intro.
- **Migrate mobile's vault to v12, or switch?** Switch to the extension's current schema, no
  migration (2026-11-13). See [Vault switch](#vault-switch).
- **Does mobile open a vault holding records it cannot operate?** Yes, every vault the extension
  opens; the records are kept (2026-11-22). See P7.
- **How does a phone reach a Ledger?** Bluetooth first, the core's framing and a thin shim per
  app; Android USB later; Ledger-only wallets supported (2026-11-23, amended 2026-11-26). D1.
- **What carries a dapp's requests on mobile?** An in-app browser; WalletConnect later
  (2026-11-25). D2.
- **What makes a STRK20 proof on a phone?** Nothing on the phone; the SDK's client is ported to
  Rust and proving is remote (2026-11-23, amended 2026-11-26). D3.
- **`wallet_addDeclareTransaction` on mobile?** Refused (163), a deliberate divergence
  (2026-11-26). See P16.
- **`ws:` relays on loopback?** The core accepts them, as the extension does; mobile refuses every
  `ws:` relay as a platform rule (App Transport Security, `usesCleartextTraffic=false`) on top of
  the core's grammar (2.5b, M11). Revisit if a mobile build needs a local relay.
- **Coordination sync and junk wraps** (audit M2, 2026-12-09). Mobile drops a wrap whose id or
  signature does not verify (`nostr::verify_event`) unreceipted, receipts an authentic wrap that
  does not open under the coordination key, without counting it as received, and drops wraps dated more than
  `NOSTR_WRAP_FUTURE_SKEW_SECONDS` (one hour) past the sync's clock; a page of them still counts as
  full, and the next page starts at that bound. The extension skips such a wrap unreceipted and
  keeps any date, so fifty of them can fill its candidates every sync; it owes the same fix (#339).
- **Mobile's coordination sync paging?** As the extension's: `RelayStep::NextPage { close_frame,
  request }` at `RELAY_LIMITS` (`MAX_SYNC_PAGES`, 4). On `NextPage` the host sends `close_frame`
  then `request` on the same socket, restarts the per-page timeout and keeps reading.
- **What changes in Swift and Kotlin with UniFFI 0.29.5 → 0.31.2?** No exported name, argument,
  field or case of mobile's; `CoreError`'s cases are reordered (the extension's first), which
  changes their wire numbers; the rest is generator code (2.7).
- **Where are `rust-gift-wrap.json` and `ui-coordination.json` written after 2.7?** Rust writes them
  into `crates/bramble-core/tests/regression/` (`BRAMBLE_WRITE_FIXTURES=1`) and Bramble copies them
  out. The extension's generators keep writing Bramble's `mobile/core/tests/fixtures/`, which M13
  kept, and this repo copies from it (provisional).
- **Remote feature flags and a new Ed25519 dependency?** Built (2026-12-08): `ed25519-dalek
  =3.0.0`, default features off, verifying a publisher's public document against bundled public
  keys; it never signs, derives or holds a wallet key, so it is outside "Krusty owns wallet
  crypto". A flag never gates signing, keys, endpoints, addresses, fees or permissions; a kill
  hides the journey's entry and the core refuses nothing. *Departures (A16)*: a request is
  outstanding until answered or `HTTP_DEADLINE_MS`; 64 failed bucket draws give no bucket; JSON
  nested past 128 levels is `malformed` before the key id is read; a lone surrogate reads as
  U+FFFD, so such a document is `bad-signature` where the extension says `malformed`; mobile
  passes no version, so a version-gated rule never turns a flag on; local overrides are not ported.
- **Removing tokens and tracking held ones** (A11, 2026-12-08). Ported. *Departures*: a removal also
  drops the id from `dappTokenIds`; the probe's candidates get a balance read of their own; mobile
  does not seed USDC and ETH and STRK keep no `removable` field; native USDC never counts against
  the added-token cap (`cap_exempt_tokens`), other curated tokens do.
- **Guardian and 2FA removal** (A14, 2026-12-08). Ported for exactly three fixed self-calls, through
  `Invoke::recovery` (never by relaxing `invoke::check`), with the key-custody review. The host
  picks the Ready step from Home's verdict; the plan refuses "The recovery step changed" if the
  live step differs at review or submit, and submit refuses if the escape's kind or `ready_at`
  moved; the review shows `min(floor(spend × 3/2), cap)` (5 and 100 STRK caps) and submit is held
  to it; one `SendFailureCode::RecoveryRefused` with a closed reason id; Ledger refused before any
  read; undeployed Braavos included in Home's verdict. *Departures*:
  Confirm is the acknowledgement of the reviewed escape; an undeployed account has nothing to
  remove; a 12-hour-limit revert ends as the node's error; the backup guardian is read once; the
  plan neither waits for the transaction nor re-reads the escape after it.
- **`pq.accounts` on mobile** (P18, 2026-12-14). Mirrored in `BUNDLED_FLAGS` as the extension
  bundles it, off with a remote `toggle`, so one publisher document drives both. A flag gates no
  signing or restore, so the core refuses nothing by it; mobile has no create or signing path
  for a protected account yet (recovery refuses one), and an app reads the flag as "on" only once
  it ships one.
