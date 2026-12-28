# wallet-core status

What is done, what is owed, and the release record. The design, and every departure from the
extension, is [PLAN.md](PLAN.md). Done items are one line each; the PR, its description and
`git log -p docs/PLAN.md` (before 2026-12-10, when this file was split out) hold the detail.
Update this file in the PR that changes it.

Written 2026-12-08, last updated 2026-12-28 (last extension sweep: Bramble `2410fa05b`; nothing in
`cb33b7230..2410fa05b` changes the extension's behaviour, only mobile, its generators, CI and
dependency pins).

## Status

| Step | Here | Mobile (Bramble) |
| --- | --- | --- |
| Phases 0–2 and the vault switch | done | done (G1–G4, M1–M14) |
| [Mobile parity](PLAN.md#mobile-parity) P1–P6 | done and exported | shipped (M15, M16, M18) |
| [Parity](PLAN.md#parity) P7–P14 | done and exported | shipped (P7's kept accounts, P10, the screens for P11–P14) |
| P8 Ledger | done and exported, no core follow-up left | shipped (#1072, #1101) |
| P15 STRK20 | the SDK's client ported to Rust and every extension action exported; 4c's typed-data relay mechanism in (#340; no flow requests it yet); left: `CAPABILITIES`, a deposit-bearing private invoke to request it, the authorized live relay smoke | journeys merged (#1121–#1123) |
| P16 Dapp connect | core done; the STRK20 methods are A19 | browser, connect, sign, invoke, switch-chain and watch-asset cards merged; a saved multisig can be presented (#1254) |
| P17 NFTs | done and exported | gallery and send in release builds while pre-launch (#1245); no management screens ([Next](#next)); launch waits on legal (3.1.1) |
| P18 Post-quantum accounts | vault v15 reader (#353, #354), recovery's refusal (#355–#357) and the Stark signer's refusal (#371) in; ships behind `pq.accounts` (decided 2026-12-16); composite signing is draft #381 (its replay #405, stacked on it), held for a Krusty release that signs Falcon-512 from crates.io | not started |
| [Parity audit](#parity-audit-2026-12-04) | A1–A20 done | adopts each with its pin bump |
| 3 Extension | not started, and waits for parity; `js/package.json` is private | n/a |

Parity means every row of #990's table on both apps, each proved by its generator. Phase 3 starts
after that; the extension is already on Krusty 4.1.0 with its key migration. As of 2026-12-08 the pace is set by P15's
`CAPABILITIES` and the NFT legal review (3.1.1).

## Releases

Every tag is a GitHub release; tags after `v0.1.0` are signed. The latest is `v0.23.0` (2026-12-28,
#408–#422, #424, #425: Krusty 4.3.0 with the merkle roots and string hashes on the sign card, and
fixes for resends, duplicate transactions, relay writes, saves whose sync failed, the phishing
cache and a multisig's viewing key at removal); `v0.22.0` (2026-12-22) carried #378, #396–#404,
#406 (the 2026-12-21 gap audit's multisig removal guards, contact keys, paid recipients, account
class check, gasless site invokes and grant re-check, a saved multisig's NFT gallery, and the A10
and v15 vault replays); `v0.21.0` (2026-12-16) carried #370–#372, #375–#377,
#379, #380, #394 (P18's Stark-signer refusal, A8's `SignerLinked` replay, A5's pool-key cache,
fixture recopies and typed STRK20 prior-write refusals); `v0.20.0`
(2026-12-15) carried #351–#368 (the vault v15 reader, P18's recovery refusal, A21–A22's gasless
charged fee, the STRK20 capability gate, the Shadow accounts reads and sweep, shadow-invoke review
facts and the multisig STRK20 CallSet lifecycle); `v0.19.0` (2026-12-11) carried #329, #335–#349 (Krusty 4.2.0, wrap
verification, 4c's typed-data relay, A3's multisig submit, A6's STRK20 shares and A12's estimate
code); `v0.18.0` (2026-12-09) carried #312 and #328 (A15c and
A11c); `v0.17.0` (2026-12-09) carried #311, #315, #316, #318, #320–#326 (the 2026-12-09 audit's
M1–M3 and L3–L6, L8–L14, L17, L18, and A15b); `v0.16.0` (2026-12-09) carried #293–#310, #313, #314
(A11, A13b–c, A14, A15a and A16–A20). From `v0.10.0` on, each release's notes list what the apps
change when they bump to it. Mobile pins `v0.21.0` (Bramble #1253).

crates.io holds `0.2.2` and `0.19.0` of both crates (`0.19.0` published 2026-12-14 through
trusted publishing). The runs for `v0.3.0` through `v0.18.0` were cancelled (the last 14 on
2026-12-14), since crates.io needs no intermediate version. Each tag's `publish-crates.yml` run
waits for a `crates-io` reviewer who did not push the tag (self-review is prevented): today
Ryun1, adrienlacombe and derek-flossman. Mobile pins a git tag, so it does not depend on
crates.io.

Breaking changes mobile took without a migration, because it had no users yet: `v0.4.0`'s v13
vault (older vaults are refused), no BIP-39 passphrase, and Ready (Argent X) legacy keys changing
for about 0.4% of phrases under Krusty 3 (#58, #59).

## Next

Generators (G*) and adoption work (M*) are Bramble PRs (`starknet-innovation/bramble`) against
`main`, which `feature/mobile-wallet` merged into on 2026-12-07 (Bramble #450); the rest are PRs
here. Mentions of `feature/mobile-wallet` in older entries are historical.

- **Mobile's screens for `v0.16.0` to `v0.21.0`** (Bramble): mobile pins `v0.21.0` and took every
  shape change (Bramble #1172, #1199, #1226, #1253), gating STRK20 writes on
  `strk20Capabilities()`. Done: A6's Nostr share (#1208), A7, A8 and A20 (#1207), A9 (#1197), A11a
  (#1194), A11b (#1204), A14 (#1211), A15a (#1209), A15b–c (#1210), A16 (#1195), A17 with a live
  Sepolia run (#1205), A18 (#1203), the multisig STRK20 screens (#1220), its share APIs and 4c's
  relay invites (#1225), the Shadow accounts balance and sweep (#1226), the typed STRK20
  prior-write refusals (#1253), and A11c's private held tokens (both apps pass their token
  preferences to the private reads since #1172). Nothing left.
- **Extension features with no mobile path** (2026-12-28, Bramble #990 item 10). Both apps' source
  was searched for the extension's methods and settings and for a caller of each export here; the
  apps were not run. Neither app has:
  - NFT management: watch by contract, remove, hide or unhide, "Show NFTs on Home", custom indexer.
    Nothing needed here: `watch_nft`, `remove_nft`, `set_nft_spam`, `set_nfts_shown` and
    `set_nft_indexer_url` are exported, but only the apps' host tests call any of them. Screens
    only; first in line.
  - Settings backup (export and restore of settings and folders). Not exported here; whether it is
    in scope for launch is undecided.
  - Simplified Chinese. The core returns English sentences (PLAN.md, Open questions, "Localised
    sentences"); scope undecided.
  - Advanced endpoints: the explorer fallback switch, the explorer data API and the STRK20
    services. The core honours a stored `explorer_fallback_off` but exports no setter; scope
    undecided.
  - The Ready key notice's "Back up key" (PLAN.md, Open questions) and its per-account Hide.
  - The Starknet VIP notice (Bramble #839). App only.
  - Experimental features (per-user flag overrides). Not exported; can wait for P18's screens.
- **Multisig intent settled by a co-signer's broadcast** (Bramble #1227, open): the extension's
  refresh will compare an open (`collecting` or `ready`) intent with the account nonce and read its
  prepared hash: seen, it is recorded `submitted`; definitively missed, rejected or reverted, it is
  stale with reason `nonce`. It regenerates `extension-multisig-refresh.jsonl` and
  `extension-multisig-transactions-refusals.json`. Ported as draft #374; once #1227 merges,
  recopy the fixtures from its merge commit and mark #374 ready.
- **A site's grant is checked again before its invoke signs** (2026-12-21 gap audit): as the
  extension's `executeInvokeApproval` (`resolveOriginAccount`), a vault account's dapp plan
  (`TransferPlan::for_site`) now re-checks the grant at every session check and signature, as
  the multisig's already did; a grant revoked between approval and Confirm signs nothing and the
  page gets UNKNOWN_ERROR (163), not USER_REFUSED_OP, whether Confirm's check or the signature's
  own hold catches it. No FFI change. *Departure*: `dapp_multisig::still_granted` refuses every
  vault account while a multisig is presented, so presenting one after approving a vault card
  voids that card (163); the extension's `presentedMultisigBlocksSingleSigner` blocks a pinned
  approval only when it names the presented multisig, so it would still sign. Fails closed; the
  same rule already governs the vault's STRK20 and typed-data paths.
- **Mobile adopts `v0.22.0`** (Bramble #1260, open: takes the bump, the removal guards and the contact
  key refusal, not the three under "New to wire"):
  - Breaking: `remove_multisig(id, confirm_history_removal)` now refuses with `InvalidInput`
    "Argent multisig has a pending or unresolved operation" (open intent, submission under way,
    live STRK20 relay), and with the new `CoreError::MultisigRemovalUnconfirmed` ("confirm removal
    of an undeployed Argent multisig", then "... of terminal Argent multisig history"). On the
    latter, ask the person and call again with `true`; add a describe arm in the same PR. Mirrors
    the extension's `removeMultisig`.
  - Show the `Contact keys changed` refusal and offer remove-then-add (below).
  - New to wire: the receive screen's alert (`verify_account_class`, below); fee offers on a
    site's invoke card (`plan.gasless_offers`, [dapp-host.md](dapp-host.md)); a saved multisig's
    NFT gallery (`nft_gallery` with its id).
- **Mobile adopts `v0.23.0`** (Bramble, after #1260). No FFI signature change:
  - Removing a multisig asks before deleting its viewing key, which can never be derived again:
    `remove_multisig` without confirmation refuses while the vault holds one, with three new
    `MultisigRemovalUnconfirmed` reasons that also name an undeployed setup or history. Show the
    reason through `friendlyError` (Bramble #1268 adds the three sentences), then call again with
    `true`.
  - Re-read state after a `Storage` error: a save whose file landed but whose sync failed is now in
    force at once, not from the next restart.
  - Always pass a STRK20 relay write's answer to `advance_strk20`, even after a withdrawal, a lock
    or a revoked grant ([dapp-host.md](dapp-host.md)).
  - A resend refused by the gateway, or a node's DUPLICATE_TX (59), ends outcome-unknown and names
    the hash: show it as pending, not as not sent.
- **Extension sweep, 2026-12-11** ([PLAN.md](PLAN.md#parity); Bramble `eb7c649db..074424ed6`):
  - Done: **Vault v15 reader** (P18's first step, #353): a v15 vault opens and stays at 15, its
    post-quantum accounts kept.
  - **Fixtures recopied**: `extension-address-import.jsonl` (`87697b118`) and
    `extension-own-accounts.jsonl` (`0116ea3ac`), now v15 with empty `pqSigners` (#354);
    `extension-flags.jsonl` (`d98a0175a`), which adds `pq.accounts`
    `{ enabled: false, remote: "toggle" }`, mirrored in `BUNDLED_FLAGS` (PLAN Decisions).
  - Done: **A22 Activity row shape**. Both validators accept `chargedFeeRead: true` (and refuse
    any other value) and the log keeps it on rewrite; the outcome's `chargedFee` is A21's.
  - Done: **A21 Gasless charged fee**. An accepted gasless row's receipt is read once (the same
    read as the receipt fee) and a proven charge replaces its `userFee.amount` and summary
    (`activity::charged_fee`, `send::receipt_events`), parity with `extension-gasless-charged.jsonl`
    (Bramble #1217). Not copied: the extension's slow pass also stores the relayer's receipt fee
    as `feePaid` on a row it backfills for its charge; the extension owes the fix.
  - Done: **P18 signing chokepoint, refusal half** (#371). `wallet_accounts::sign_for` refuses an
    account v15's `pqSigners` or `pqPending` names. Not covered: an account protected on chain
    after recovery's scan with no vault record; only the chain refuses it (a live class read at
    signing time would catch it locally).
  - **P18 Post-quantum accounts**: the rest, in PLAN.md's order; mobile ships it behind
    `pq.accounts` (PLAN Decisions, 2026-12-16). Composite signing and the validation gas floor are
    draft #381, held until a Krusty release signs Falcon-512 from crates.io (`pq-falcon`
    still needs Krusty's own `fn-dsa-sign` patch in 4.3.0, whose `pq-falcon-keys` derives the
    public keys alone); then recovery records the signer, then turn on and
    create.
  - Done: the fixture drift check. At Bramble `cb33b7230` (2026-12-17) every fixture here is
    byte-identical to Bramble's copy but `extension-dapp.jsonl`, which the fixtures README
    explains (now copied from #1229's merge, later than that check).
  - Done: **Contact keys stay put** (Sherlock 258). Re-saving a contact with a different
    `publicKeyX` (as felts) or `nostrPublicKey` (any case) is refused, `Contact keys changed`;
    relabelling, an omitted key or a key the contact lacked still saves. Apps: show the refusal and offer
    remove-then-add, since a re-save can no longer update a key.
  - Done: **Paid recipients in the poisoning check** (audit #163). `trusted_recipients` adds the
    newest 50 distinct counterparties of wallet-origin activity rows on the network
    (`activity::paid_recipients`); an unreadable log adds nothing, as in the extension.
- **Account class check** (the extension's `wallet.verifyClassHash`, PLAN.md, Parity): new
  export `WalletCore::verify_account_class(account_id)` → `AccountClassVerify` (`next_calls`,
  `accept`, `restart` on the next endpoint, `finish` → `ClassVerification`). Mobile owes the
  receive screen's alert on `Mismatch` (Bramble).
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
  - Done: bramble-core enforces `CAPABILITIES` itself (2026-12-14). Every STRK20 write entry,
    single-signer, multisig and dapp, refuses while its capability is off, behind the apps' gating
    (PLAN.md, P15 port, *Capabilities*).
- Done: **`MultisigTxFailure` text** (from M18). The apps' last hand-copied variants come from
  Bramble's generator (Bramble #1228).
- **M-QR**: scanning a QR code to fill the recipient, on both apps ([PLAN.md](PLAN.md), "QR scan
  for recipients"). Nothing needed here; unblocked.

### Owed generators and smaller follow-ups

Rules that landed on unit tests ported from the extension's own cases, waiting on a Bramble
generator (a fixture is never written by hand):

- P16: every PR here rests on unit tests ported from the extension's own.
- Multisig class check: Bramble's catalog to carry `ARGENT_MULTISIG_CONTRACT.compiledClassHash`;
  until then `class_declared.rs`'s literal is the pin.
- A10: done. The generator is Bramble #1229 (merged as `a13f314af`; the `connect` block's switch
  lines); `dapp_connect_parity.rs` replays them through `chain::switch_chain`.

Smaller follow-ups here:

- A4 (known limit): with no confirmation read at queue time, a zero `approve` to a lookalike on an
  untracked token is flagged on the card although signing would let it through.
- P16 typed data: the card reads at most 16 merkle roots a document and refuses more, because each
  asks Krusty to encode the whole document again. An undeclared message key is still refused where
  starknet.js signs (fails closed, on purpose).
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
- A8 Multisig refresh's next configuration: #278, `SignerLinked` read #283 (replayed by
  `multisig_signers_read_parity.rs`).
- A9 Connected sites: #282.
- A10 Switching to the current network: #279; generator Bramble #1229, replayed by `dapp_connect_parity.rs`.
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
- P3 Private-key import (#80): done; G7 `vault_v13_imported.rs` (OpenZeppelin and Argent raw
  keys).
- P4 Custom RPC, P5 Stark names, P6 Hidden accounts: done; `settings_parity.rs`,
  `stark_name_parity.rs`.
- P7 Vault: v13 (G7b Bramble #1033), v14 #92, raised to 14 on unlock #116 (`v0.8.0`); A15.
  G7b at 15 (Bramble `29ab4afcd`, `asV14` retired): `vault-v15.json`, `vault-v13-to-v15.json`
  and P18's `vault-v15-pq.json` replace the v14 pair; mobile still raises v13 to 14.
- P8 Ledger: `v0.9.0` (#101, #123, #126, #132, #135, #138), OS gate #199 (`v0.11.0`), golden
  transcripts #162 (Bramble #1061), multisig co-signing #163, gasless on device #164, Braavos
  Ledger (Bramble #1079); screens Bramble #1072, #1101.
- P9 Call batches: #91, #96, #285, exported X2+X3 #106; A3, A12. `calls_review_parity.rs`
  (`submit`, `refusal`).
- P10 Activity filter and CSV: #109, G7a (Bramble #1013, #1016).
- P11 Swap: #90, X4 #107, G7f; screens M20.
- P12 Allowances: #89, X3 #106, G7e; screens M19.
- P13 Staking: #93, X5 #110, G7g; screens M21.
- P14 Gasless and sponsored: A17 (#305–#307), A18 (#303, #304).
- P15 STRK20: below.
- P16 Dapp: below.
- P17 NFTs: G-NFT (Bramble #1077); fixtures #213, core #214–#217, export #218; gallery
  (`WalletCore::nft_gallery`); screens Bramble #1100, shown in release builds while pre-launch
  (#1245). **Launch waits on legal (3.1.1).** A saved multisig's gallery is
  `nft_gallery` under its id.
- P18 Post-quantum accounts: found 2026-12-11; v15 reader #353, fixtures #354; the account
  model, scan and restore refusal #355–#357; the Stark signer's refusal #371.

### P15 STRK20

- Port: S1 hashes and encoding #187, S2 discovery walks #184, S3 compiler and simulator #192, S4
  invocation and prover #189, S5 `ProofJob` #195, S6 invoke phase and shadow accounts #201, S7
  multisig held proofs #205; hardening after an independent secret-handling audit, a fidelity
  review and mutation testing #204; on `main` through #186. Fixtures #194 (Bramble #1075).
- Submission: `send::proof_invoke` #223, Argent and Braavos #228 (Bramble #1084, #1088); the
  maturity store #229; preparation (`extension-strk20-prepare.jsonl`); spend progress #266; dapp
  balances, shadow commitment, invoke and `register` #240–#242. A shadow invoke card's structured
  facts (`Strk20ShadowInvokeReview`) and the no-anonymizer and record-limit close-only notice
  (`DappCard::Strk20Notice`), for Bramble #1219 (C3).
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
  CallSet lifecycle (C4): a proof is proposed as one intent (`proposed_intent_id` on the card;
  a repeat propose is refused while that intent is collecting, ready or submitted);
  `refresh_multisig_strk20` also takes an account action's CallSet or intent id and, once the
  pool's proof window closed, marks the intent stale (`StaleReason::Proof`) and drops the proof,
  so the action is prepared afresh; `discard_multisig_strk20_callset` (mobile-only) forgets an
  abandoned CallSet and its proof unless its intent is live or its relay was accepted.
- Follow-ups: site-prepared proofs (`wallet_strk20PrepareInvoke` and a proof-bearing
  `wallet_addInvokeTransaction` answer 163 until then), deposit-bearing invoke batches, and the
  mobile dapp journeys. The Shadow accounts view's balance read is ported (C1,
  `prepare_strk20_shadow_balances` → `Strk20ShadowBalanceRead`, `privacy/shadow_balances.rs`):
  every `read` line of `extension-strk20-shadow-ops.jsonl` replays, request for request. So is
  its sweep (C2, `prepare_strk20_shadow_sweep` → `Strk20ShadowSweep`, `privacy/shadow_sweep.rs`),
  run through the dapp private invoke's relay path as the wallet's own invoke: every `sweep` line
  replays (read and batch exactly; review facts, scopes, bound batch, execute and activity row
  end to end), gated as a private send (`Strk20Write::SendPrivately`). Mobile lists the
  Shadow accounts (Bramble #1221) and shows their balances and sweep (#1226).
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
  the full export #202; a presented Argent multisig (`dapp_multisig*.rs`), whose side file is one
  `Storage` state whether it cannot be opened or does not validate (Bramble #1254's review). Audit
  A4, A9, A10, A18, A19.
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
