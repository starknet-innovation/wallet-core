# wallet-core status

What is done, what is owed, and the release record. The design, and every departure from the
extension, is [PLAN.md](PLAN.md). Done items are one line each; the PR, its description and
`git log -p docs/PLAN.md` (before 2026-12-10, when this file was split out) hold the detail.
Update this file in the PR that changes it.

Written 2026-12-08, last updated 2026-12-11 (extension sweep to Bramble `074424ed6`).

## Status

| Step | Here | Mobile (Bramble) |
| --- | --- | --- |
| Phases 0–2 and the vault switch | done | done (G1–G4, M1–M14) |
| [Mobile parity](PLAN.md#mobile-parity) P1–P6 | done and exported | shipped (M15, M16, M18) |
| [Parity](PLAN.md#parity) P7–P14 | done and exported | shipped (P7's kept accounts, P10, the screens for P11–P14) |
| P8 Ledger | done and exported, no core follow-up left | shipped (#1072, #1101) |
| P15 STRK20 | the SDK's client ported to Rust and every extension action exported; 4c's typed-data relay mechanism in (#340; no flow requests it yet); left: `CAPABILITIES`, a deposit-bearing private invoke to request it, the authorized live relay smoke | journeys merged (#1121–#1123) |
| P16 Dapp connect | core done; the STRK20 methods are A19 | browser, connect, sign, invoke, switch-chain and watch-asset cards merged |
| P17 NFTs | done and exported | debug preview (#1100) until legal clears 3.1.1 |
| P18 Post-quantum accounts | not started (2026-12-11 sweep); vault v15 reader first | not started |
| [Parity audit](#parity-audit-2026-12-04) | A1–A20 done | adopts each with its pin bump |
| 3 Extension | not started, and waits for parity; `js/package.json` is private | n/a |

Parity means every row of #990's table on both apps, each proved by its generator. Phase 3 starts
after that, and needs Extension Krusty 3 first. As of 2026-12-08 the pace is set by P15's
`CAPABILITIES` and the NFT legal review (3.1.1).

## Releases

Every tag is a GitHub release; tags after `v0.1.0` are signed. The latest is `v0.19.0` (2026-12-11,
#329, #335–#349: Krusty 4.2.0, wrap verification, 4c's typed-data relay, A3's multisig submit, A6's
STRK20 shares and A12's estimate code); `v0.18.0` (2026-12-09) carried #312 and #328 (A15c and
A11c); `v0.17.0` (2026-12-09) carried #311, #315, #316, #318, #320–#326 (the 2026-12-09 audit's
M1–M3 and L3–L6, L8–L14, L17, L18, and A15b); `v0.16.0` (2026-12-09) carried #293–#310, #313, #314
(A11, A13b–c, A14, A15a and A16–A20). From `v0.10.0` on, each release's notes list what the apps
change when they bump to it. Mobile pins `v0.13.0` (Bramble #1128).

crates.io holds only `0.2.2` of both crates: the `publish-crates.yml` runs for `v0.4.0` through
`v0.18.0` are waiting for the `crates-io` environment's reviewer (checked 2026-12-11), and the
runs for `v0.3.0` and `v0.9.0` were cancelled. **GitHub drops a waiting run after 30 days, so
`v0.4.0`'s (2026-11-19) lapses about 2026-12-19.** Mobile pins a git tag, so it does not depend on
crates.io.

Breaking changes mobile took without a migration, because it had no users yet: `v0.4.0`'s v13
vault (older vaults are refused), no BIP-39 passphrase, and Ready (Argent X) legacy keys changing
for about 0.4% of phrases under Krusty 3 (#58, #59).

## Next

Generators (G*) and adoption work (M*) are Bramble PRs (`starknet-innovation/bramble`) against
`main`, which `feature/mobile-wallet` merged into on 2026-12-07 (Bramble #450); the rest are PRs
here. Mentions of `feature/mobile-wallet` in older entries are historical.

- **Mobile adopts `v0.16.0` to `v0.19.0`** (Bramble): `scan_apply` and `starkscan_apply` return an
  `ActivityMerge` (`finish(responses)` gives the view); `SendFailureCode` gains
  `deploymentInProgress` and `recoveryRefused`; the screens for A14 (guardian and 2FA removal),
  A15a–c, A16, A17, A18 and A11 follow. `v0.18.0`: `prepare_privacy_read` and
  `prepare_multisig_privacy_read` take the `TokenPreferences` (A11c; the host saves `persisted()`
  after a read), and a pick found by address carries `RecoverySelection.address`, written after a
  fresh `AddressLookup` (A15c). Run sponsored deployment once on Sepolia before enabling it, as the
  extension asks. Pass `status` and `url` on every write's `StepReply::Rpc` (A3), or the gateway's
  refusal is never seen; that includes a multisig submission's write, which may now end
  `MultisigTxStep::GatewayRefused { code }` (show `gateway_refusal_message(code)`).
  `v0.19.0`: `share_multisig_strk20_key` and `share_multisig_strk20_callset` return a
  `NostrPublishPlan`, driven as the intent share's is, and its relays must be `wss:`;
  `confirm_multisig_strk20_key_shared` and `MultisigStrk20KeyShare` are gone (a key share's
  `outcome()` records it). The co-owner side of 4c's relay invites is new
  (`multisig_strk20_relay_invites`, `sign_multisig_strk20_relay`, and
  `share_multisig_strk20_relay`, which returns a `NostrPublishPlan` too).
- **Extension sweep, 2026-12-11** ([PLAN.md](PLAN.md#parity); Bramble `eb7c649db..074424ed6`):
  - **Vault v15 reader** (P18's first step): the extension writes `schemaVersion` 15
    (`pqSigners`, `pqPending`); `READABLE_SCHEMAS` is `[13, 14]`, so the regenerated fixtures
    below cannot be copied until it reads 15.
  - **Fixtures to recopy** (each with its sha256 row and Bramble commit line):
    `extension-address-import.jsonl` (`87697b118`, now v15 with empty `pqSigners`),
    `extension-own-accounts.jsonl` (`0116ea3ac`, the same), `extension-flags.jsonl`
    (`d98a0175a`, adds `pq.accounts` `{ enabled: false, remote: "toggle" }`; `BUNDLED_FLAGS`
    follows, or records why mobile leaves it out).
  - **A21 Gasless charged fee** (Bramble #1143 `7bae61cde`, every gasless send, not only PQ): on
    acceptance the activity row's fee becomes (account → forwarder) − (forwarder → account) in
    the gas token's Transfer events against the pinned forwarder, only when the account sent
    exactly the signed cap and 0 < charged ≤ cap, from a receipt whose hash is the requested
    one; otherwise the cap stays. Generator owed (`gasless-charged-activity.ts`,
    `tx-reconcile.ts`).
  - **A22 Activity row shape**: entries gain `chargedFeeRead: true` (and an outcome's
    `chargedFee`); `ActivityLog`'s validator must accept the field before Phase 3 reads an
    extension log.
  - **P18 Post-quantum accounts**: the rest, in PLAN.md's order, after the open question on
    whether mobile ships it.
  - Seven fixtures differ from Bramble's `mobile/core/tests/fixtures` copies in all; the other
    four (`extension-dapp`, `-gasless`, `-nfts`, `-settings-parity`) changed there before
    2026-12-04 and are not from this sweep; confirm the README's pinned commits explain them.
- **M1–M3 follow-ups** (the 2026-12-09 audit's medium findings, #315, #316, #318):
  - The extension owes the M1 and M2 fixes (Bramble): a scope keeps the wallet's own rows before
    discovered ones and drops Starkscan rows dated more than an hour ahead, and a sync receipts
    authentic wraps that never open, drops forged ones unreceipted, and drops wraps dated more
    than an hour ahead. Its receipting must verify each wrap first (Krusty's
    `verify_nostr_event`), or a relay can poison a real share's id.
  - Done: M2's known limit (#339, over Krusty 4.2.0, krusty-kms#295). `coordination_sync_open`
    drops a wrap whose id or signature does not verify (`nostr::verify_event`) without
    receipting it; only an authentic wrap that does not open is receipted.
- **P15**: turn `CAPABILITIES` on (its own change, after the journeys and a maintainer-authorized
  mainnet smoke of each submitted action, sponsored route included, with explicit amount and fee
  caps); a flow that requests the typed-data relay (4c's mechanism is in, below); the authorized
  live relay smoke.
- **`MultisigTxFailure` text** (from M18): five variants are still hand-copied in the apps'
  `MultisigTxText.failure`. They belong in Bramble's generator (`scripts/mobile-send-copy.ts`,
  from `review-steps-multisig.ts` and `friendly-error-copy-multisig.ts`). The core keeps a code,
  as `SendFailureCode` does. `.locked` there reads "The wallet is locked", not the extension's "The
  wallet is locked or unavailable. Unlock it and try again."
- **M-QR**: scanning a QR code to fill the recipient, on both apps ([PLAN.md](PLAN.md), "QR scan
  for recipients"). Nothing needed here; unblocked.
- **Extension Krusty 3** (Bramble `main`, before Phase 3): `main` pins
  `@starknetfoundation/krusty-kms-wasm` `3.1.0` (checked 2026-11-25). Before Phase 3, confirm it
  shipped the [migration](https://github.com/starknet-innovation/krusty-kms/blob/v3.0.0/docs/migration-3.0.md)
  that keeps the old key for any existing account whose public key differs. Its users have funds,
  and Krusty 0.11's derivation differs from 3.x for affected phrases.
- **crates.io publish runs** await the `crates-io` reviewer (see Releases); `v0.4.0`'s lapses about
  2026-12-19.
- **Mobile's coordination sync paging** (Bramble): `RelayTransport.swift` and
  `CoordinationTransport.kt` must handle `RelayStep::NextPage` (send `close_frame` then `request`,
  restart the per-page timeout); a host that checks only for `Finish` times out and loses the
  relay's first page. Owed in the same PR as the bump that brought it.

### Owed generators and smaller follow-ups

Rules that landed on unit tests ported from the extension's own cases, waiting on a Bramble
generator (a fixture is never written by hand):

- P1: the call-summary decoders other than ERC-20 transfer, the poisoned-recipient refusal, and
  `import_intent`'s rules (G5 recorded no import case).
- P3: a v13 vault sealed by the extension's own store holding one imported OpenZeppelin key (an
  imported Argent one too, ideally) beside G4's accounts, at a v13 Bramble commit; **needed before
  a mobile release ships the import**.
- P4 (custom RPC) and P5 (Stark names: normalisation, calldata, judging).
- P9: a multicall and a refused batch through `submitInvokeTransaction`.
- P16: every PR here rests on unit tests ported from the extension's own.
- A8: the `SignerLinked` read against `getArgentMultisigSignerPublicKeys` (the request sequence,
  the decoded keys and unsupported signers over a page set with a Stark key, a `webauthn` signer,
  an outsider GUID and a second page, and its refusals).
- Multisig class check: Bramble's catalog to carry `ARGENT_MULTISIG_CONTRACT.compiledClassHash`;
  until then `class_declared.rs`'s literal is the pin.
- A10: a `connect` line in `scripts/mobile-parity-dapp/` (a switch to the active network answers
  `true`, to another queues a card), routed through `chain::switch_chain` in
  `dapp_connect_parity.rs`.

Smaller follow-ups here:

- A4 (known limit): with no confirmation read at queue time, a zero `approve` to a lookalike on an
  untracked token is flagged on the card although signing would let it through.
- A5: no pool-key cache (an optimisation).
- P16 typed data: Krusty's felts (krusty-kms #280) for a merkle field's root row and a revision 1
  `string`'s ByteArray felt in `sign_rows`; then the `ponytail:` note in `sign_rows.rs` goes and
  `dapp_typed_data_parity.rs`'s two deviations flip. Krusty also refuses some domain shapes
  starknet.js signs (fails closed).
- P8: when the extension defines its Ledger viewing-key ceremony (`ledger-strk20-typed-data-v1`),
  port it, Krusty deriving the key, before P15 runs on a Ledger account. Android USB later.
- Process: the key-custody second review of #13, #19, #20, #22, #25 and #31 (`envelope.rs`,
  `container.rs`, `send/sign.rs`, `send/plan*.rs`) was recorded as not done on 2026-11-10; nothing
  since records it.

## Parity audit, 2026-12-04

Scope and departures: [PLAN.md](PLAN.md#parity). Fix first (A1–A5) and missing features
(A6–A20), all merged; open remnants are under "Next" above.

- A1 Lookalike spender in a STRK20 private invoke (P15, security): #274 (rows Bramble #1146).
- A2 A never-seen transaction is not "rejected": #277 (Bramble #1147).
- A3 A broadcast the wallet gateway refused: #280 (Bramble #1148); multisig submit #349
  (`MultisigTxStep::GatewayRefused`, read against the same fixture; no multisig generator owed).
- A4 #1038's spender flag on a queued card: #273 (Bramble #1149); known limit above.
- A5 Privacy set up by another wallet: #275 (Bramble #1150).
- A6 Sharing an intent over Nostr: #281; the STRK20 key, `CallSet` and relay shares: #347.
- A7 Renaming a multisig: #276.
- A8 Multisig refresh's next configuration: #278, `SignerLinked` read #283; generator owed.
- A9 Connected sites: #282.
- A10 Switching to the current network: #279; generator owed.
- A11 Removing tokens and tracking held ones: A11a #301, A11b #302, A11c #328.
- A12 The node's reason for a refusal: #288 (Bramble #1151); a refused dapp estimate's code #348.
- A13 Activity upkeep: A13a fee backfill #289 (Bramble #1152), A13b reverted legs #294, A13c
  retention #293 (Bramble #1155).
- A14 Removing a guardian or 2FA: A14a #308, A14b #309.
- A15 Adding accounts after onboarding: A15a #310, A15b #311, A15c #312 (fixture Bramble #1167;
  key-custody sign-off 2026-12-09).
- A16 Remote feature flags: A16a #313, A16b #314.
- A17 Sponsored account deployment: #305–#307.
- A18 Relay rows for a site's outside execution: #303, #304 (fixture Bramble #1163, `0e9c04682`).
- A19 STRK20 requests from a site: #297, #298 (Bramble #1158).
- A20 A refresh looks up stale signed intents: #296 (Bramble #1157).

The audit's open decisions are in [PLAN.md](PLAN.md)'s Open questions.

## Parity steps

- P1 Multisig transactions: G5 (Bramble #998), X1 #111, K2 #105; M18 (Bramble #1049). Audit A6–A8,
  A20.
- P2 Activity fee and value: G6 (Bramble #999), #68; extension's receipt-fee bug Bramble #1002
  (closed 2026-11-22; G7a regenerated). Audit A2, A13.
- P3 Private-key import (#80): done; generator owed before a mobile release ships it.
- P4 Custom RPC, P5 Stark names, P6 Hidden accounts: done; P4 and P5 generators owed.
- P7 Vault: v13 (G7b Bramble #1033), v14 #92, raised to 14 on unlock #116 (`v0.8.0`); A15.
- P8 Ledger: `v0.9.0` (#101, #123, #126, #132, #135, #138), OS gate #199 (`v0.11.0`), golden
  transcripts #162 (Bramble #1061), multisig co-signing #163, gasless on device #164, Braavos
  Ledger (Bramble #1079); screens Bramble #1072, #1101.
- P9 Call batches: #91, #96, #285, exported X2+X3 #106; A3, A12. Generator owed.
- P10 Activity filter and CSV: #109, G7a (Bramble #1013, #1016).
- P11 Swap: #90, X4 #107, G7f; screens M20.
- P12 Allowances: #89, X3 #106, G7e; screens M19.
- P13 Staking: #93, X5 #110, G7g; screens M21.
- P14 Gasless and sponsored: A17 (#305–#307), A18 (#303, #304).
- P15 STRK20: below.
- P16 Dapp: below.
- P17 NFTs: G-NFT (Bramble #1077); fixtures #213, core #214–#217, export #218; gallery
  (`WalletCore::nft_gallery`); screens Bramble #1100 as a debug preview. **M-NFT waits on legal
  (3.1.1).** Not yet ported: discovery for a watched multisig.
- P18 Post-quantum accounts: found 2026-12-11; nothing landed.

### P15 STRK20

- Port: S1 hashes and encoding #187, S2 discovery walks #184, S3 compiler and simulator #192, S4
  invocation and prover #189, S5 `ProofJob` #195, S6 invoke phase and shadow accounts #201, S7
  multisig held proofs #205; hardening after an independent secret-handling audit, a fidelity
  review and mutation testing #204; on `main` through #186. Fixtures #194 (Bramble #1075).
- Submission: `send::proof_invoke` #223, Argent and Braavos #228 (Bramble #1084, #1088); the
  maturity store #229; preparation (`extension-strk20-prepare.jsonl`); spend progress #266; dapp
  balances, shadow commitment, invoke and `register` #240–#242.
- Live smoke (#208, #226): Stage A passed on mainnet 2026-11-27 (`register`, `register-deposit`),
  Stage B 2026-11-30 (a 0.1 STRK `register-deposit`, block 18770633; network fee 2.67 STRK, pool
  fee 4.5 STRK flat). The relayed private send and unshield and the sponsored shield still need a
  maintainer-authorized mainnet smoke.
- Multisig: steps 1–3 (shared key, held `CallSet`, register and shield) #243–#246; 4a, 4b and step
  5's exports by `v0.14.0` (#251, #252, #254, #256). 4c, the typed-data relay authorization,
  #340 (fixture Bramble #1186), mechanism only: the quote judge takes `invoke_and_apply_action` +
  `typed_data` when the batch carries approvals, rebinding the typed data to the calls (V1/V2, a
  non-zero caller that is the fee recipient, a 30 s window) and hashing through `dapp::typed_data`;
  `SignedInvoke::sign` signs only the hash recomputed under the hold with 10 s of window left. A
  co-owner imports `kind: "relay"` invites from saved co-signers, binds them to the live signer
  set, reviews them (`typed-review.ts`), merges distinct verified fragments, and signs and shares
  (`multisig_strk20_relay_invites`, `sign_` and `share_multisig_strk20_relay`). Its store
  (`strk20-relay-invites.v1.json`, eight per multisig) never grows past its read cap, drops an
  unreadable file rather than block a multisig's removal, and, unlike the extension's
  `store.ts`, evicts an invite whose window has closed. **Left**: nothing requests a typed relay
  yet (single signer waits for a deposit-bearing private invoke; the extension's own `proveRelay`
  never quotes one, so the multisig originating side is not built); the app journeys, including a 2-of-2 between the extension and
  each app and reopening while waiting; then a maintainer-authorized smoke (a 2-of-2 the
  maintainer deploys, explicit caps, each transaction confirmed).
- Follow-ups: site-prepared proofs (`wallet_strk20PrepareInvoke` and a proof-bearing
  `wallet_addInvokeTransaction` answer 163 until then), deposit-bearing invoke batches, shadow
  account sweeps (C2, stacked on the read), and the mobile dapp journeys. The Shadow accounts
  view's balance read is ported (C1, `prepare_strk20_shadow_balances` →
  `Strk20ShadowBalanceRead`, `privacy/shadow_balances.rs`): every `read` line of
  `extension-strk20-shadow-ops.jsonl` replays, request for request; no app screen calls it yet.
- **Left, outside the core's journeys**: a Sepolia smoke needs its own pool, discovery and prover
  routing, and the extension ships none (`DEFAULT_STRK20_NETWORKS` is `SN_MAIN` only; #951 made
  Sepolia's no-pool state quiet on purpose). Never pin hand-written Sepolia values here.
  Unblocking takes, in order: a deployed Sepolia pool with discovery and prover behind the
  gateway; Bramble adding `SN_SEPOLIA` to `DEFAULT_STRK20_NETWORKS`; Bramble's privacy generator
  emitting `proverUrl` (today `bramble-core` uses `strk20::MAINNET_PROVER` for every network,
  `privacy/proof_host.rs`); then the regenerated `privacy.json` copied unchanged and the prover
  read per network. Pool and discovery then route with no Rust change (`privacy/config.rs`
  already maps `SN_SEPOLIA`). Shadow invokes stay mainnet-only (#335, checked 2026-12-10). Checking `proof_facts` against the proof bytes (#182 decision 3) needs an approved
  capture and a verifier: for Stage B's `PROOF2`, the sequencer's
  [recursive verifier path](https://github.com/starkware-libs/sequencer/blob/312f7f6ca120d9db3ca775ed70166a09d4cc04b1/crates/starknet_proof_verifier/src/proof_verifier.rs);
  the crates.io `stwo-privacy-circuit-verify` 1.3.1 uses a different proof header and output
  digest; a wallet integration needs the matching release, bounded parsing of untrusted proofs and
  verification on native and wasm32.
- **Licence (legal, open)**: the SDK pin `b40bf109c8e5b97d9d6e8ec6db48b16b9d10a106`
  (`0.14.3-rc.8`) has an Apache-2.0 root `LICENSE`, an ISC `sdk/package.json` and no `NOTICE`; the
  workspace and npm package declare MIT. The port entered public `main` in #186 and is in the
  [v0.12.0 source release](https://github.com/starknet-innovation/wallet-core/releases/tag/v0.12.0).
  Legal resolves the terms for the port and fixtures, attribution, modification notices and
  package metadata, and whether earlier distributions need corrections; check the crate archives,
  WASM package, iOS and Android libraries and app notices for what actually shipped. Review
  inventory (upstream `sdk/src` → port): `utils/{crypto,hashes}.ts` → `kms`,
  `privacy/{entropy,hashes}`; `internal/{client-actions,serialization,proof-invocation-factory}.ts`
  → `privacy/{client_actions,invocation}`; `internal/{indexer-discovery,channel}.ts`,
  `interfaces.ts` → `privacy/{discovery,outgoing,incoming}`; `internal/{compiler,pool-simulator}.ts`
  → `privacy/{compiler,simulator}`; `internal/{private-transfers,proving-service,
  proving-service-provider,screening-calldata}.ts` → `privacy::{job,prover}`;
  `internal/{shadow-account-address,shadow-accounts}.ts` → `privacy::shadow`; the Cairo pool's
  `validate_proof` → `privacy::proof_facts`. Fixture provenance is in the
  [fixtures README](../crates/bramble-core/tests/fixtures/README.md).

### P16 Dapp

- Core: request reading, budgets and error codes #122; invoke calls #128; declare #129; add-chain
  and watch-asset #130; grants #134; the queue #136; connect #139 and its export #140; blocklist,
  feed and warnings #141, wired #152; typed data and its signing #156, #158, #160, #161; `withdraw`
  #166; `is_blocked_site` #170; chain methods #176; `wallet_watchAsset` #179; invoke #181; sign
  rows #183 (for #180; golden rows Bramble #1078); live class read #188; Ledger typed data #200;
  the full export #202; a presented Argent multisig (`dapp_multisig*.rs`). Audit A4, A9, A10,
  A18, A19.
- Bramble: in-app browser and connect #1064, dapp generator #1066, sign card and blocked-site
  check #1069, #1070, invoke, switch-chain and watch-asset cards #1091.
- **Owed outside this repo**: P16's generator coverage (above); a `provider` key on the app's
  `starknet_bramble` (the extension's since #1065; without it starknet-react 5 lists no Bramble
  wallet); Bramble's threat-model update for an in-app web view (mobile's threat model says links
  open in the system browser, never an in-app web view; `mobile/docs/privacy.md` §9 still says
  STRK20 writes wait on a Rust client); legal and store-policy review (Apple 2.5.6 and 4.7, 3.1.1,
  `eth-phishing-detect`'s DBAD licence).

## Phase 2 record

Ports #13–#59. Bramble: G1 viewing public key (Bramble #919; F1 #42), G2 coordination (Bramble
#920; F2), G3 recovery scan and F3 (`accounts.json`), G4 v13 vault (Bramble #947); 2.1 Krusty bump
and core takeover (M2 at `v0.1.0`, `35abc8b`); 2.2 vault (M3) and accounts A1, A2 (M5); 2.3
transactions (M4 at `v0.2.1`; #25); 2.4a #43 (M6, Bramble #922), 2.4b #44 (M7), 2.4c #45, 2.4d #46;
2.5a #47, 2.5b #48 (M11, Bramble #927); 2.6 #49 (M12); 2.7 #50 (M13, Bramble #929); the vault
switch V1 (`v0.4.0`; M14, Bramble #980).
