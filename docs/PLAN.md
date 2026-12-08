# wallet-core plan

One Rust core for Bramble, consumed by the browser extension as a wasm32 module and by the iOS and
Android apps through UniFFI. It replaces two implementations of the same wallet logic: the
extension's TypeScript (`packages/*` in `starknet-innovation/mc-wallet`) and the mobile Rust crate
(`mobile/core`, `bramble-core`, on `feature/mobile-wallet`). The wallet logic itself is kept
generic, so another Starknet wallet can build on it without inheriting Bramble's choices.

Decisions, 2026-11-09:

- Mobile migrates first, because it is still being built: every module it moves here stops being
  written twice. The extension follows once the core covers what it needs (revised 2026-11-09;
  the first draft had the extension first).
- The extension is the oracle. Its real code paths generate golden fixtures, and every module
  ported here lands with them; nothing is ported on hand-written expectations (see Golden tests).
- Fresh crates here; modules are copied from `mobile/core` as each phase ports them. No history move.
- Two crates, one repo: `wallet-core` (generic) and `bramble-core` (Bramble). See
  [Generic and Bramble](#generic-and-bramble).
- UniFFI for every binding, including JavaScript through `uniffi-bindgen-react-native`'s `wasm2`
  flavour. That tool is pre-production; the Rust surface does not depend on it, so the JS layer can
  move to wasm-bindgen directly (or whatever UniFFI's own JS backend becomes) without touching Rust.
- Krusty KMS is compiled in (`krusty-kms =3.1.0`; `=3.2.0` since K2, #105). The extension drops
  `@starknetfoundation/krusty-kms-wasm`; one Krusty, one pin, checked by `core_info()`.
- `starknet-types-core` stays at `=0.2.4`, the version Krusty 3.1.0 and 3.2.0 build on. `Felt` crosses the
  Krusty boundary, so a second copy in the lockfile would be a second, incompatible `Felt`. It moves
  to 1.x only in the same change as a deliberate Krusty bump, never on its own.
- The extension's vault schema (v12) is the target. Mobile's own vault payload migrates into it.
  (Revised 2026-11-13: the target is the extension's current schema, v13, and mobile switches to
  it rather than migrating, since no mobile vault holds funds yet. See [Vault switch](#vault-switch).)
- The extension consumes a published npm package at an exact pin with a digest check, the way it
  pins Krusty today. Extension PRs go to `main`; mobile adopts the crate on `feature/mobile-wallet`.
- Host I/O is one key/value storage trait plus a clock, both host-provided (files on mobile,
  `chrome.storage` in the extension). Sans-IO RPC stays as the mobile core has it.
- The core becomes the source of truth for the network, account-class, token-registry and privacy
  catalogs. Design tokens stay in the extension's `ui-kit`.
- Everything is in scope long term (Ledger, dapp provider and permissions, STRK20 submission, swap,
  gasless, NFTs, allowances) but not in v1.
- Parity before the extension (2026-11-20). Next, mobile and the core reach feature parity with
  the extension wallet; Phase 3, the extension adopting the core, waits for it. What Phase 4
  listed that the extension already ships moves into [Parity](#parity), so the extension later
  swaps onto a core that already does everything it does.

## Status

Every Phase 2 step has two halves: the mechanism lands here, then mobile deletes its copy and
depends on this one. A step is done when both halves are.
Phase 2 is done: as of 2026-11-20 both halves of every step are merged. Every port here is merged
(#39–#50, with #51 and #52) and `0.3.0` carries them. In Bramble, G1–G3 (#918–#920) and
M5–M13 (#921–#929) are merged into `feature/mobile-wallet`, whose `mobile/core` is now a shell
that builds this crate's `bramble-core` at `tag = "v0.3.0"` with `features = ["mobile"]`. M7–M13
merged into each other's stacked branches and reached `feature/mobile-wallet` through M6's merge.
`0.4.0` adds #54 (stack scrub after Krusty and Nostr secret calls), #55 (mobile tests without
default features), V1 (#58, the core half of the [vault switch](#vault-switch)) and K1 (#59,
Krusty 3.1.0). M13 merged before the vault step that 2.7 placed ahead of it, so mobile at
`v0.3.0` still wrote its own vault version 5; M14 (Bramble #980) moved it to `v0.4.0` and the
v13 payload.

| Step | Here | Mobile (`mc-wallet`, `feature/mobile-wallet`) |
| --- | --- | --- |
| 0 Scaffold, 1 Golden suite | done | n/a |
| 2.1 KMS, Nostr, felt | done (#13, #20) | done (Bramble #907, #909) |
| 2.2 Vault | done (#19) | done (Bramble #911); the payload switch to v13 is the [vault switch](#vault-switch) |
| 2.2 Accounts | done (A1 #39, F3 #40, A2 #41) | done (G3 Bramble #918, M5 #921) |
| 2.3 Transactions | done (#22, #25, #31) | done (Bramble #916) |
| 2.4a Shims | done (#43) | done (M6, Bramble #922) |
| 2.4b Portfolio | done (#44) | done (M7, Bramble #923) |
| 2.4c History and activity | done (#45) | done (M8, Bramble #924) |
| 2.4d Privacy | done (#46) | done (G1 Bramble #919, M9 #925) |
| 2.5a Multisig account | done (#47) | done (M10, Bramble #926) |
| 2.5b Multisig coordination | done (#48) | done (G2 Bramble #920, M11 #927) |
| 2.6 Catalogs | done (#49) | done (M12, Bramble #928) |
| 2.7 Swap | done (#50), behind the `mobile` feature | done (M13, Bramble #929), at `v0.3.0`: `mobile/core` is a shell over this crate |
| Vault switch | done (V1 #58) | G4 done (Bramble #947); M14 done (Bramble #980): mobile pins `v0.4.0` |
| [Mobile parity](#mobile-parity) | P6 done (#65), P2 done (#68); P1 done (P1a #70, P1b #71, P1c #72) and exported (X1 #111); P3 done (#80), P4 done (#78), P5 done (#83), each with its fixture copied (G7, #109) | M15 (Bramble #1007–#1010) took `v0.6.0` and shipped P2, P4–P6 and P10; M16 (#1019) shipped P3's screens. M18 (#1049) shipped P1's screens |
| [Parity](#parity) P7–P16 | P7 done for reading (#87, #92): every v13 and v14 collection is read, every vault the extension opens opens here, and what mobile does not operate is kept unused and listed; new vaults are written at 14 and a v13 vault is raised on unlock (#116, `v0.8.0`). P9 done (#84, #91, #104) and exported with P12's revoke (X2+X3 #106). P10 done (#86). P11 exported (X4 #107), P13 exported (X5 #110). P14 done and exported (#108, #117, `v0.8.0`). Fixtures for P3–P5, P7 and P9–P14 copied (G7, #109, #117). P8's core done and exported (#101, #123, #126, #132, #135, #138, `v0.9.0`); its Bluetooth framing (#159), golden transcripts (#162), multisig co-signing and gasless on the device (#163, #164) merged since; P15 spiked (#102), and PR 1's engine slice merged unexported (#168); D3 amended 2026-11-26 to port the SDK's client to Rust (#182), (S1–S7, the fixtures and a hardening pass: #184, #187, #189, #192, #194, #195, #201, #204, #205, merged through #186) with the engine slice deleted (#195), a proof submitted through the send plan as a SNIP-36 invoke (#223), and pre-proof preparation (#232); P16's core done (host contract in `docs/dapp-host.md`): D2 settled 2026-11-25 (an in-app browser); request reading, add-chain and watch-asset, grants, the queue, connecting a site and its export (`DappSession`), the blocklist, phishing feed and site warnings merged (#122, #128, #129, #130, #134, #136, #139, #140, #141), then typed-data review and signing (#156, #158, #160, #161), withdrawing a gone page's cards (#166) and the browser's site check (#170), then the chain methods, `wallet_watchAsset`, `wallet_addInvokeTransaction`, the sign card's decoded rows, the live class read before signing typed data and Ledger typed data (#176, #179, #181, #183, #188, #200); see "P16 progress" under P16 in [Parity](#parity) and [Road to parity](#road-to-parity). P8's Braavos Ledger account merged (#212, #221). P17's core and export merged (#213–#218, #222), then the gallery merge (#231) and the NFT `wallet_watchAsset` approval (#234). P15's mobile exports followed: registration and self-paid shield (#233, #235), private send and unshield (#237), proof facts bound to the pool (#238), STRK20 dapp approvals, sponsored shields, shadow accounts and private invokes (#240–#242), Argent multisig STRK20 (#243–#258), the activate/shield entry and registration fee (#264), the STRK20 activity rows (#267, #269, #271) and a spend's progress (#270). Tagged `v0.12.0` (2026-11-30), `v0.13.0` and `v0.14.0` (2026-12-02), `v0.15.0` (2026-12-07) | Mobile pins `v0.13.0` (Bramble #1128, after #1100 `v0.12.0`, #1032 `v0.7.0`, #1048 `v0.9.0`, #1056 and #1068 `v0.10.0`, #1074 `v0.11.0`). P7's kept accounts (#1009) and P10 (#1008) shipped; so did the screens for P12 (M19, #1050), P11 (M20, #1051), P13 (M21, #1052) and P14 (#1053), and P16's in-app browser with connect, the typed-data sign card and the blocked-site check (#1064, #1069, #1070). P8's screens merged (#1072, on `v0.10.0`: connect, pick and sign over Bluetooth), then the OS check and Braavos Ledger import (#1101, on `v0.12.0`). P16's invoke, switch-chain and watch-asset cards merged (#1091, on `v0.11.0`). P17's screens merged as a debug preview pending 3.1.1 (#1100). P15: the multisig create flow and intent card (#1115, #1117) and the relay fixtures (#1092, #1118) merged; the STRK20 journeys merged (#1121–#1123, 2026-12-04), and mobile took `v0.13.0` (#1128) |
| 3 Extension | not started, and waits for parity; `js/package.json` is private | n/a |

`v0.1.0` is tagged at `35abc8b` (GitHub release only) and was what M2 and M3 pinned. `v0.2.0`
renamed the package to `starknet-wallet-core` and carries #25, which removed
`PlanHost::discard`. `v0.2.1` was what mobile pinned through M4: it makes `send::plan_probe`'s
selectors, `selector` and `braavos_signers` public, which mobile's `recovery_advisory.rs` used.
`v0.2.2` is the first crates.io publish (#38, #27) and adds, since `v0.2.1`, the vault's refusal
of a DEK the file's slots do not wrap (#36) and vault transition tests from the Quint specs (#34,
#35). Mobile went from `v0.2.1` to `v0.3.0` at M5; M5–M13 each merged pinned to that tag.
`v0.3.0` is a GitHub release only: its crates.io run was cancelled before approval, so crates.io
goes from `0.2.2` to `0.4.0`. `v0.4.0` breaks three things, none migrated because mobile has no
users: the vault is the extension's v13 payload and older vaults are refused (#58),
`importWallet` takes no BIP-39 passphrase (#58), and Ready (Argent X) legacy keys change for about
0.4% of phrases (#59; 3,949 of 1,000,000 random phrases measured).
`v0.5.0` carries #61–#96 (#74 was closed unmerged): Mobile parity P2–P6, and the core halves
of P1, P7 and P9–P13, which are not exported; new vaults are still schema 13. Mobile adopts
three changes with the bump: `RelayStep` gains `NextPage` (#77), which each app's relay loop
must handle; `explorerFallbackAllowed` moves from `TokenPreferences` to the wallet and takes the
preferences (#78), so an RPC override turns the fallback off; and `AccountRecord` gains
`hidden` and `imported` (#65, #80) with no defaults. `ActivityEntry`'s new fields default to
nil.
`v0.6.0` carries #98: mobile opens every vault the extension opens (P7). It only adds to the
bindings (`unusableAccounts`, `UnusableAccount`, `UnusableReason`, and
`AccountRecord.preFixReadyKey`, false by default), but the new public field breaks a Rust struct
literal, hence the minor bump. `starknet-wallet-core` is unchanged since `0.5.0`.
`v0.7.0` carries #100–#113: Krusty 3.2.0, whose selector and signature check replace the
stand-in `StarkPrimitives` (K2, #105); the exports X1 (multisig transactions, #111), X2+X3 (the
call batch, the revoke and the allowance listing, #106), X4 (swap, #107) and X5 (staking, #110);
P9's fee affordability (#104), P14's gasless core, not exported (#108), and P8's device protocol
(#101); the G7 fixtures (#109); and what mobile needs to take Bramble `main` at v0.10.11 (#112,
#113). Mobile adopts, with the bump: `DetailSummary::NotOnThisNetwork` in each app's exhaustive
switch, `homePrivateRow` for Home's retry row, and addresses spelled as the extension's
`addressLabel` (padded, then 6…4), so `TransferReview.recipient` and `accountPreviewLabel` change.
Invokes are capped at 56 calls.
`v0.8.0` carries #115–#119: X1's settle (`refresh_activity`, `activity` and
`take_activity_notices` accept a multisig id, #115), P7's migration (new vaults at 14, a v13
vault raised to 14 on unlock, #116; the extension reads 14 since v0.10.11, released 2026-11-24)
and P14's export (`TransferPlan::gasless_offers`, `GaslessFee`, the sponsored and gasless rows,
#117). It only adds to the bindings: `ActivityEntry`'s `feePayer`, `relay` and `userFee` default
to nil. One behaviour change: the first unlock of a v13 vault rewrites it at 14.
`v0.9.0` carries #122–#154: P8's core and exports (device signing for sends and deploys, Ledger
records, a vault with no phrase and Ledger-only wallets, the key picker, a Ledger deployer for an
Argent multisig: #123, #124, #126, #132, #135, #138, and the review fixes in #148), P16's request
reading, origin grants, approval queue, the connect slice exported as `DappSession` and its
follow-ups (#122, #128–#130, #134, #136, #139, #140, #144), the blocklist, phishing feed and site
warnings, checked by `DappSession` with the feed's refresh exported (#141, #152), the multisig
intent card's review for co-signing (`WalletCore::multisig_intent_review`, `MultisigIntent.sender`,
#146), the revoke refusal text, `AllowanceView.unlimited` and `allowance_entries_per_scope()`
(#143), no explorer link on a relay row before it has a transaction (#145), a lookalike spender
refused as a payee is (#147), a stake's pool named by a second source (#131), and an unlock that
never installs a stale vault over newer state (#125). Mobile adopts, with the bump:
`sign_hash_for_account` is gone from the FFI (#127; Bramble #1045 drops the bridge tests' calls),
and `SendStep::Device` and `DeviceRetry` join each app's exhaustive switch before any Ledger screen
exists. `LedgerKey` carries its scheme and `ledger_account_candidates` takes none (#148), and
`DappSession::approve_connect` no longer takes a network (#144), and `pending_approvals`,
`approve_connect` and `deny_connect` take `now_ms` (#152); nothing in the apps calls any of them
yet. `AllowanceView`'s initialiser gains `unlimited`, and the apps' hand-copied revoke sentences,
unlimited floor and retention cap give way to the core's (#143). A browser on `v0.9.0` must call
`refresh_phishing_feed` at start and on a timer; until then only the bundled list blocks.
`v0.10.0` carries #155–#171: P8's Bluetooth framing (`LedgerBleExchange`, `ledger_ble_link`,
#159), golden transcripts (#162), a Ledger co-signer signing a multisig intent on its device
(`WalletCore::sign_multisig_intent_on_device`, `MultisigDeviceSigning`, #163) and gasless on the
device (#164); P16's SNIP-12 typed data reviewed and signed at approval, a SNIP-9 outside
execution in it reviewed as an invoke's calls are (`approve_sign_typed_data`, `DappCard`, #156,
#158, #160, #161), `withdraw` for a gone page's cards (#166) and `is_blocked_site` for the
browser's navigation (#170); P15's engine slice, not exported (#168); and the coordination sync
importing every trusted package (#167, #171). Mobile adopts, with the bump: the sync is a
multi-step plan, `coordination_sync_open(plan, tokens)` then `coordination_sync_import(plan,
read)` while it answers `CoordinationSyncStep::Read`, in place of `coordination_sync_finish`, and
`CoordinationSyncOutcome` drops `trusted` and `held` and gains `intent_ids`;
`DappSession::new` takes `TokenPreferences`, `deny_connect` becomes `deny` (any card), and
`DappApproval` gains `card`; `GaslessSubmitStep::Device` and `DeviceRetry`, and
`RiskFlagCode::AddressPoisoning`, join each app's exhaustive switch.
`v0.11.0` carries #172–#202: the rest of P16's core (add-chain, switch-chain and deployment data,
#176; watch-asset and `dappTokenIds`, #179; a site's call batch through a confirmed plan, #181;
the sign card's decoded rows, #183; the live class read before typed data, so Ready and Braavos
accounts sign, #188; Ledger typed data on the device, #200; the host contract,
`docs/dapp-host.md`, #202), P8's device OS gate (`LedgerOsGate`, #199), the M18 follow-ups (an
intent's signer change, #172; re-proposing a stale intent, #177; removing one, #190; importing a
co-signer's signature, #193), and the module-layer guardrail (#196, #197). Mobile adopts, with the
bump: `approve_sign_typed_data` returns a `DappSignStep` (`Read`, `Device`, `DeviceRetry`,
`Settled`) in place of `[DappSettled]`; `DappCard::SignTypedData` gains `domain`, `message` and
`outside_execution`; and `DappCard`'s `Invoke`, `SwitchChain` and `WatchAsset` and
`DappReply::Read` join each app's exhaustive switch. Nothing in the apps calls `DappSession`'s
review cards yet. `MultisigIntent` gains `change` and `next_config`.

### Next PRs

Generators (G*) and adoption work (M*) are PRs in Bramble (`starknet-innovation/mc-wallet`)
against `feature/mobile-wallet`, where `mobile/core` and the generators live (`main` has neither).
The rest are PRs here. Phase 2's PRs (M1–M14, G1–G4, A1, A2, F1–F3, V1, K1 and the ports) are
all merged; each is described under its step in [Phases](#phases).

#83–#87 and #89–#93 (2026-11-21) landed the core halves of P5, P7 and P9–P13 at the product
owner's request: several steps ahead of mobile, where [Process](#process) says one, each on unit
tests ported from the extension's own, with its generator owed. M15 (Bramble #1007–#1010,
2026-11-22) takes `v0.6.0` and ships P2, P4–P6 and P10 on both apps; P3's screens were left out,
then shipped as M16 (Bramble #1019). Since `v0.7.0`, `main` adds X1's settle (#115), P7's
migration (#116) and P14's export (#117), all in `v0.8.0`. Since `v0.8.0`, `main` adds P8's core
and exports (#123, #126, #132, #135, #138), and P16's connect slice and blocklist (#139, #140,
#141). Since `v0.9.0`, `main` adds P8's Bluetooth framing and device follow-ups (#159, #162–#164),
P16's typed-data signing, `withdraw` and the browser's site check (#156, #158, #160, #161, #166,
#170), P15's engine slice, unexported (#168), and the coordination sync's import (#167, #171), all
in `v0.10.0`. Since `v0.10.0`, `main` adds the rest of P16's core: the chain methods,
watch-asset, invoke, sign rows, the live class read, Ledger typed data and the host contract
(#176, #179, #181, #183, #188, #200, #202, with fixtures in #175); P8's device OS gate (#199); the
M18 follow-ups (#172, #177, #190, #193); and the module-layer guardrail (#196, #197); see P8, P15
and P16 in [Parity](#parity). Since `v0.11.0`, `main` adds P15's Rust port of the SDK's client (D3,
amended 2026-11-26: S1–S7, their fixtures and a hardening pass, #184, #187, #189, #192, #194,
#195, #201, #204, #205, merged through #186; the live smoke harness, #208, with Stage B submitting through the plan, #226) and a proof submitted
through the send plan as a SNIP-36 invoke (#223), followed by pre-proof preparation (#232); a Braavos Ledger account
(#212, with its Speculos transcript, #221); P17's core and export (#213–#218, #222); G7c's
multisig import cases (#219); and the sign card's rows compared to the extension's (#220).
`v0.12.0` (2026-11-30, through #236) carries them, with the STRK20 maturity store (#229), the NFT
gallery and watch approval (#227, #230, #231, #234), and mobile's STRK20 registration and
self-paid shield (#233, #235). `v0.13.0` (2026-12-02, #237–#246) adds private send and unshield
(#237), proof facts bound to the pool (#238), Ledger signing details and cancellation (#239),
STRK20 dapp approvals, sponsored shields, shadow accounts and private invokes (#240–#242), and
Argent multisig STRK20 keys, CallSets, resume and SNIP-36 submission (#243–#246). `v0.14.0`
(2026-12-02, #248–#259) adds multisig STRK20 private send and unshield with the relay fee frozen,
relay, refresh and recovery (#251, #252, #254, #256), the multisig parity fixes and dapp lane
(#249, #250, #255), hostile co-owner tests (#257) and the relay fixture (#258). Each tag's
GitHub release notes list what the apps change on the bump. Mobile is on `v0.13.0` (Bramble
#1128). `v0.15.0` (2026-12-07, #264–#289) adds #264: `PrivacyEntry` gains `Activate` and
`Shield`, returned once `CAPABILITIES` allows them, and `Strk20ProofStep::Review` gains
`pool_fee_fri`, the fee the registration approves (#260, #261); the STRK20 activity rows the
extension writes, for the wallet's own operations (#267) and a dapp's private invoke (#269),
replayed against Bramble #1137's fixture (#271), where a relayed private send, unshield or dapp
invoke stops naming the sponsor as fee payer, as in the extension; a spend's progress and
shortfall token (#270); the audit's fixes A1–A5 (#273–#275, #277, #280, fixtures Bramble
#1146–#1150) and features A6–A10 (#276, #278, #279, #281–#283); approvals filed only once their
write is accepted (#284); a JSON-RPC error with no numeric code read as indeterminate (#285);
the node's own reason for a refusal (A12, #288); and a settled row's receipt fee backfilled on
the slow pass (A13a, #289). For the record, `v0.12.0`'s bump asked:
`create_ledger_wallet` and `add_ledger_account` take `activity`, the replies to `ledger_account_activity_requests`, read
only for a Braavos account (an empty list otherwise); `ledger_account_candidates` places a
Braavos key at Ready's scheme and Braavos's deployment class; and a Ledger account's private
balances are refused as "Private balances are not available for Ledger accounts". The NFT
exports only add.

#### Road to parity

Written 2026-11-23, against #990's table; updated 2026-12-03. With M15–M21 and gasless merged
(Bramble #1049–#1053), mobile shipped 24 of the extension's 29 user-facing rows on 2026-11-27.
Of the 5 left then:

- screens merged on `feature/mobile-wallet`: Ledger (P8: screens #1072, then the OS check and
  Braavos Ledger import #1101 on `v0.12.0`; no core follow-up left, see P8 in
  [Parity](#parity)), and dapp connect and anti-phishing (P16: the browser, connect and sign
  card #1064, #1069, #1070, then the invoke, switch-chain and watch-asset cards #1091; the host
  contract is `docs/dapp-host.md`);
- core exported, app journeys in progress: STRK20 (P15). The Rust port of the SDK's client (D3,
  amended 2026-11-26, #182) and every action the extension has are exported through `v0.15.0`:
  registration, self-paid and sponsored shield, private send and unshield, dapp approvals,
  shadow accounts and private invokes, and Argent multisig STRK20 (#233–#258), with the
  activate/shield entry and registration fee after it (#264), the spend's progress and shortfall
  token (#270), and the extension's STRK20 activity rows, replayed against Bramble #1137's
  fixture (#262: #267, #269, #271). The apps' journeys merged (Bramble #1121–#1123,
  2026-12-04); `CAPABILITIES` is still false here, and turning it on is its own change. Left in the core: the typed-data relay route
  (refused for now) and the authorized live relay smoke;
- screens as a debug preview, waiting on legal (3.1.1): NFTs (P17, added 2026-11-26: the
  extension shipped them in v0.10.10, so #990's "parked" row was wrong; core and export
  #213–#218, #222, the gallery #231 and the watch approval #234; G-NFT merged as Bramble #1077;
  screens Bramble #1100). See P17 in [Parity](#parity).

The porting is mostly done, but the audit of 2026-12-04 found five gaps to fix first and fourteen
missing features (see [Parity audit, 2026-12-04](#parity-audit-2026-12-04)); beyond them, what
decides the pace is P15's app journeys and the NFT legal review:

- **krusty-kms#257** (a selector from an entrypoint name and Stark signature verification).
  Closed: Krusty 3.2.0 shipped it and K2 (#105) took it, which unblocked P1, P9 and every
  feature that submits calls.
- **D1 Ledger transport** (P8). *Decided* 2026-11-23 (product owner): Bluetooth first on both
  apps (Nano X, Stax, Flex), Android USB (Nano S Plus) as a follow-up, since iOS cannot reach a
  Ledger over USB at all; Ledger-only wallets (no phrase) at full parity. *Amended* 2026-11-26
  (product owner, after a spike): the core owns Ledger's Bluetooth framing from the start
  (`ledger::ble`, exported as `LedgerBleExchange` and `ledger_ble_link`) and each app keeps only a thin CoreBluetooth or
  `BluetoothGatt` shim, in place of Ledger's mobile SDK. That SDK (Device Management Kit 1.0.0,
  its BLE kit 0.1.0) publishes binaries whose source repository is not public; on Android it
  forced minSdk 30, compileSdk 37 and Kotlin 2.4 and added 133 modules (about 11 MB of debug dex)
  with Ledger's servers compiled in, and on iOS it needs a Kotlin/Native toolchain. Whatever
  carries the APDUs sees every blind-signed hash, so it stays small and reviewed from source.
- **D2 Dapp transport** (P16): an in-app browser that injects the extension's provider, or
  WalletConnect, or both. *Decided* 2026-11-25: an in-app browser, as the P16 spike recommends
  (see "P16 spike findings" under P16 in [Parity](#parity)), since every Starknet dapp already speaks
  to an injected wallet through `get-starknet` and the extension's provider and approval rules
  carry over unchanged; WalletConnect later, for a desktop dapp signing with a phone, once it is
  known which Starknet dapps would find Bramble through it. The core half is the same for both.
- **D3 STRK20 client** (P15). No phone makes a proof: the SDK the extension vendors
  (`starkware-libs/starknet-privacy`, TypeScript over starknet.js, `ohttp-ts` and zod, no
  WebAssembly, about 340 KB of source, still at `PRIVACY-0.14.3` release candidates) sends the
  actions to StarkWare's proving service (`starknet_proveTransaction`, optionally through an
  OHTTP relay), and the extension proves remotely too. The question was how mobile runs the
  SDK's client side, which holds keys. *Decided* 2026-11-23 (product owner): embed the pinned SDK
  for now, port it to Rust later. *Amended* 2026-11-26 (product owner, on #182): port the SDK's
  client to Rust now. The one blocker the spike left open, whether the client path needs
  Stark-curve ECDH (which Krusty does not export), does not apply: ECDH is used only by on-chain
  discovery and the SDK's test pool, and Bramble discovers through the indexer. The port removes
  the WebView runtime on both apps, the FFI exception for the viewing key (it never crosses
  UniFFI to a foreign engine) and the hostile-engine boundary. Its standing cost is following
  upstream: the port is pinned to the extension's SDK pin and re-reviewed on every bump. See
  "P15 port" under P15 in [Parity](#parity). Confirmed 2026-11-27 (product owner).

Generators (G*) and adoption (M*) are Bramble PRs against `feature/mobile-wallet`; X* are export
PRs here, each tagged before its M*. Each feature follows the usual order: generator, mechanism,
export and tag, then the mobile PR. Numbers after G7 and M16 are placeholders, assigned when a
step starts.

**Wave 0: unblocked now.**

| PR | Repo | Needs | What it is |
| --- | --- | --- | --- |
| M15d | Bramble | — | done (#1010): custom RPC screens, Starknet names, the last of M15 |
| G7a | Bramble | — | done (Bramble #1013, #1016; copied in #109): fixtures for what mobile already ships on unit tests alone: an imported-key v13 vault (P3), the RPC override rules (P4), Stark-name normalisation, calldata and judging (P5), and the CSV, filter and counterparty summary over one feed (P10). Also regenerates G6's `extension-activity-detail.jsonl` now that Bramble #1002 is closed (the extension stores a receipt fee; `throughProvider` should stop showing the gap), and adds G5's import over a partial intent now that #1003 is closed |
| G7b | Bramble | — | done (#1033, as G7i; copied in #116): G4 at v13 with every collection filled, and at v14 with an `accountProvenance`, sealed by the extension's own store (P7) |
| M16 | Bramble | G7a | done (#1019): P3's screens (private-key import) |
| M17 | Bramble | — | done (#1027): analytics consent and diagnostics screens; nothing here |
| Extension Krusty 3 | Bramble, `main` | — | `main` pins `@starknetfoundation/krusty-kms-wasm` `3.1.0` (checked 2026-11-25); confirm the migration below shipped with it before Phase 3. It had pinned `@starknetfoundation/krusty-kms-wasm` `0.11.0`, which predates the fix (Krusty 3.0 changed the derivation; 2.0.0 and earlier kept the leading zero bytes), so its keys and mobile's parted for affected phrases. Its users have funds, so it follows Krusty's [migration guide](https://github.com/starknet-innovation/krusty-kms/blob/v3.0.0/docs/migration-3.0.md): keep the old key for any existing account whose public key differs. Needed before Phase 3, where the extension takes this crate's Krusty |
| P7 migrate | here | v0.10.11 on the extension's `main`, G7b | done (#116, `v0.8.0`): `NEW_VAULT_SCHEMA` to 14 and raising a v13 vault on unlock, as the extension's migration does. v0.10.11, which reads 14, was released 2026-11-24 |
| D2 | — | — | done: decided 2026-11-25, an in-app browser. Spiked 2026-11-25 (see "P16 spike findings" under P16 in [Parity](#parity)): an in-app browser on `WKWebView` and Android `WebView` with `androidx.webkit`, injecting the extension's `starknet_bramble` at document start in the main frame only, each request bound natively to the main frame's committed `https` origin; the core takes the extension's gate order, queue, grants and blocklist sans-IO |
| M-QR | Bramble | — | QR scan for recipients on both apps (see "QR scan for recipients" under [Parity](#parity)): VisionKit on iOS, Play services' code scanner on Android; a scan fills the recipient and stops at review. Nothing here |
| P15 spike | here | — | done 2026-11-23: see "P15 spike findings" under P15 in [Parity](#parity). The account key stays in Rust (the SDK only asks for a `CallSet` signature the core can compute and sign); the viewing key crosses into the runtime and on to StarkWare's prover and discovery service, as in the extension; a hidden WebView on both apps runs the pinned bundle unchanged behind a native fetch bridge; no StarkWare Rust client exists or is announced; the core's first P15 PR (the `PrivacyEngine` trait, `CallSet` signing, result judging) can start now. Its runtime and trait are superseded by D3's amendment (2026-11-26): the SDK's client is ported to Rust (#182), and the trait is deleted (#195) |

**Wave 1: krusty-kms#257 shipped (Krusty 3.2.0).** In order; each export is one PR here and one tag.

| PR | Repo | Needs | What it is |
| --- | --- | --- | --- |
| K2 | here | — | done (#105): Krusty 3.2.0; its selector and Stark signature verification replace `StarkPrimitives` |
| G7c | Bramble | — | done (Bramble #1035, `mobile/g7g-multisig-import`, which Bramble calls G7g): the call summaries beyond an ERC-20 transfer (`extension-call-review.jsonl`'s `decode` block, copied in #109) and the multisig import cases (`extension-multisig-import.jsonl`, copied later and read by `multisig_import_parity.rs`, its departures listed there) |
| X1 P1 | here | — | done (#111, `v0.7.0`): deploy, propose, co-sign, submit, change signers and import, with the extension's stale-intent and resend guards; settling a submitted intent through `refresh_activity` by multisig id followed (#115) |
| M18 | Bramble | X1 | done (#1049, through the `v0.9.0` bump #1048): multisig transaction screens on both apps: propose, sign, submit, change signers; its core gaps are under "Mobile follow-ups" below |
| P9 rest | here | — | done (#104) |
| G7d | Bramble | — | done (copied in #109): a multicall and the refused batches through `submitInvokeTransaction`, and `verifyCalls` over batches that raise each flag (P9): `extension-call-review.jsonl`'s `submit`, `refusal` and `flags` blocks, read by `calls_review_parity.rs` |
| X2 P9 | here | — | done with X3 (#106, `v0.7.0`): no UniFFI call signs arbitrary calls on its own; `ffi_surface.rs` fails if any export takes a call |
| G7e, X3, M19 | both | — | G7e and X3 done (#106, #109); M19, the allowance manager and revoke screens, done (Bramble #1050) |
| G7f, X4, M20 | both | — | G7f and X4 done (#107, #109); M20, the swap screens, done (Bramble #1051) |
| G7g, X5, M21 | both | — | X5 done (#110, Mainnet only, `STAKING_POLICY`); M21, the staking screens, done (Bramble #1052); G7g done (`extension-staking.jsonl`, copied in #109, read by `staking_parity.rs` and `staking_action_parity.rs`) |
| P14 | here, then both | — | done (#108, #117, `v0.8.0`): the gateway's outside execution checked against the reviewed calls (Krusty's SNIP-12 hash agrees with starknet.js), the paymaster's bodies and judges, the ceiling's fee-to-token conversion (`GASLESS_POLICY`), `TransferPlan::gasless_offers`, and the sponsored and gasless rows; fixtures from G7h (Bramble #1034); the screens shipped (Bramble #1053) |

**Mobile follow-ups from M18–M21 and gasless.** Written 2026-11-25. Building the screens on
`v0.8.0` (Bramble #1047–#1053, drafts stacked into `feature/mobile-wallet`), the apps worked
around gaps in the core. The next mobile PR (the pin bump past `v0.8.0`) deletes the workarounds
these close. All of it is merged: #1048 pinned `v0.9.0` (carrying #143, #145 and #147), #1056
took up what `v0.9.0` adds, then #1068 and #1074 moved mobile to `v0.10.0` and `v0.11.0`.

| Gap | From | State | What it is |
| --- | --- | --- | --- |
| Revoke refusal text | M19 (#1050) | done (#143) | `RevokeError` exports `Display` (Swift `description`, Kotlin `toString()`), so every refusal carries its own sentence; the apps drop `RevokeFlowModel.refusal` |
| `MultisigTxFailure` text | M18 (#1049) | kept as a code | Like `SendFailureCode`, a code the host maps to copy generated from the extension (`SendCopy`). Six variants already map to `SendCopy`; the other five are hand-copied in `MultisigTxText.failure` and belong in Bramble's generator (`scripts/mobile-send-copy.ts`), from `review-steps-multisig.ts` and `friendly-error-copy-multisig.ts`. `.locked` there reads "The wallet is locked", not the extension's "The wallet is locked or unavailable. Unlock it and try again." |
| Unlimited and the retention cap | M19 (#1050) | done (#143) | `AllowanceView.unlimited` (the core's `is_unlimited`) and `allowance_entries_per_scope()`; the apps drop `AllowanceCopy.isUnlimited`, `unlimitedFloor` and `entriesPerScope` |
| Lookalike spender | Bramble #1038 | done (#147, `v0.9.0`), ahead of #1038 | `refuse_poisoned` refuses a grant whose spender or operator mimics a trusted address (`CallReviewError::PoisonedSpender`, `review.flag.spenderPoisoning` verbatim), not a revoke. Merged ahead of #1038, which merged 2026-12-01 (`c5aef7424`) with a reworded sentence ("The approved address closely mimics…") and a queue-time card flag; both are in #273 (A4 in [Parity audit, 2026-12-04](#parity-audit-2026-12-04)). `v0.8.0` refused no spender at all, so a lookalike's revoke was never refused |
| Relay row link | gasless (#1053) | done (#145) | a row signed for the relay (`relay` set) has no `explorer_url` until the relay answers with a transaction hash (`relay-rows.ts`) |
| Gasless selector felt | Bramble #1039 | done before (`v0.8.0`) | the rebuild already takes a felt entrypoint as its own selector (`gasless::typed_data::selector_of`, test `a_felt_entrypoint_is_its_own_selector_in_the_rebuild`). Nothing to port; #1039 merged 2026-11-27, so G7h owes a felt-entrypoint line |
| Intent signer change | M18 (#1049) | done (#172) | `MultisigIntent.change` and `next_config` port `configReviewFor` (`multisig-intent-review.ts`): when the intent is exactly one call and the record's stored config (`held_config`: `currentConfig`, else `deployment`) is its snapshot (threshold and signer GUIDs in order), `review_config_change` over that config gives the change and the next config; otherwise none. `multisig_intent_review`'s pin reads the same helper. The apps drop any local decode of a stored intent's call |
| Update network fee | M18 (#1049) | done (#177) | `MultisigProposalRequest::Repropose { intent_id }` proposes a stale intent's own stored calls again (`openUpdatedIntent`) through `propose_multisig_transaction`: the host names the intent, never calls; the calls are normalised and reviewed afresh, and the resend guard (`AlreadySent`, `ResendUnconfirmed`) applies as to any proposal. `multisig_fee_replacement` ports `feeReplacementIntentFor` (same multisig, snapshot, nonce and calls; collecting or ready; most signatures) for the card's "Continue" label and to open the existing version instead of proposing twice (`multisig_tx_refresh.rs`) |
| Import a co-signer's signature | M18 (#1049) | done (#193) | `import_multisig_signature` ports `importSignature`: a pasted signature (`public_key`, `r`, `s`, canonical felts) joins a collecting intent once the chain still holds its snapshot and nonce. `SigningIntent::with_signature` (`persistSignature`: a snapshot member's signature over the recomputed hash, a signer once, below the threshold) is now the one rule a local, Ledger or pasted signature passes before the store validates again. It touches the signing path, so it had an independent review: no high or medium findings; its low notes are fixed (tests, the `ffi_surface` signature allowlist) or are behaviour that already existed (the lock check is not tied to the session, and stale-marking comes before the lock check, as in `sign_multisig_intent`) |
| Sync imports packages | M18 (#1049) | done (#167, #171) | Not intended: `CoordinationSyncOutcome.imported` is still 0 at `v0.8.0` ("until intent import lands"), but import landed with X1. The extension's sync imports every trusted package it opens (`importSharedIntent` in `multisig-coordination-ops.ts`: STRK20 key and authorization first, removed intents kept out, `FINAL_IMPORT_REFUSALS`, one wrap never stopping the sync), so co-signers need not paste to receive; sending is `share_multisig_intent` (A6 in [Parity audit, 2026-12-04](#parity-audit-2026-12-04)), with the paste kept for an intent over 32 KiB, as the extension offers. Each import needs a fresh `MultisigStateRead`, so the sync becomes a multi-step plan |
| Remove an intent | M18 (#1049) | done (#190) | `remove_multisig_intent(intent_id)` ports `removeIntent` (the intent card's "Delete", `wallet.removeArgentMultisigIntent`): it records the removal in `coordination.json` first (`removedIntents`, `recordRemovedIntent`: 100 ids per multisig, 20 multisigs, newest first), then drops the intent, so a coordination sync keeps a removed intent out whatever event id a relay serves it under (`isRemovedIntent`). Unlike the extension, an intent whose submission is under way is refused, since the submission would store it again |

**Wave 2: when its decision is made.** Each can run beside Wave 1.

| PR | Repo | Needs | What it is |
| --- | --- | --- | --- |
| P8 Ledger | here, then both | D1 (settled) | as the extension's v1: blind signing only. The Starknet app's version, public-key and `signHash` commands with the extension's minimum app version and its status-word catalogue (`ledger-protocol/`, 1,096; `background/ledger/`, 847), as sans-IO APDU bytes here; a signing step in `Plan` that hands the hash to the host's device and takes a signature back, verified against the record's stored `publicKeyX` before anything is broadcast, and never falls back to a key (`account-hash-signer.ts`); Ledger records made operable; and a vault with no phrase opened and created, for Ledger-only onboarding. The apps link to the device over Bluetooth with the core's framing (`ledger::ble`: the GATT identifiers per model, the MTU handshake, frames out and the reply in, refusing a wrong tag, a sequence gap or an overrun) and a thin CoreBluetooth or `BluetoothGatt` shim each that only scans, pairs, writes and listens (D1, amended 2026-11-26). Bluetooth first; Android USB a follow-up. The generator records APDU transcripts against the Starknet Ledger app under Ledger's Speculos emulator (Bramble #1061, copied in #162), so no test needs a device. Core done in `v0.9.0`, the OS gate in `v0.11.0` (#199); then a Braavos Ledger account (#212, #221); no core follow-up left (see P8 in [Parity](#parity)). Screens: Bramble #1072, merged on `v0.10.0`; the OS check and Braavos import, #1101, on `v0.12.0` |
| P16 Dapp connect | here, then both | D2 (settled), X2 | core done here, the STRK20 methods waiting on P15 and a declare refused by decision; in Bramble the browser, bridge, connect and sign card are merged (#1064, #1069, #1070), then the invoke, switch-chain and watch-asset cards (#1091) (see "P16 progress" under P16 in [Parity](#parity), and [`docs/dapp-host.md`](dapp-host.md) for the host contract). request validation, grants (the vault's `originGrants`, and the per-account revocation P7 left, `withoutOriginAccess`), the approval queue and its review budget, typed-data review and signing (SNIP-12), add-chain and watch-asset, the blocklist and phishing feed as a sans-IO body and judge (`background/provider/`, 2,453; `background/approvals/`, 4,169; `permissions/`, 905). The core takes a request (origin, method, params) and returns a review, a grant or a refusal, whatever carried it. Mobile builds the transport: for a browser, a WebView whose bridge binds every request to the top frame's origin as the platform reports it and refuses frames it cannot attribute. P9's poisoned-payee refusal must not reach the site before the person acts |
| P15 STRK20 | here, then both | D3 (amended 2026-11-26), the P15 spike | The Rust SDK client (`ProofJob`, S1–S7 through #186), SNIP-36 submission (#223), and pre-proof preparation (#232) are in place. Mobile exports registration, self-paid and sponsored shield, private send and unshield, dapp approvals, shadow accounts and private invokes (#233–#242), and Argent multisig STRK20 (#243–#258, `v0.14.0`) through `bramble-core`; `privacy_entry` tells activation from shield and the registration review carries its fee (#264). The activity rows match the extension's fixture (#262). The app journeys merged (Bramble #1121–#1123); `CAPABILITIES` and the deployed relay smoke remain. See "P15 port" under P15 in [Parity](#parity). |
| P17 NFTs | here, then both | legal on 3.1.1 before the screens ship | Discovery, ownership, metadata, transfers, watched NFTs and the gallery are merged (#213–#218, #222, #230, #231). NFT `wallet_watchAsset` is implemented in `DappSession` (#234). `v0.12.0` carries it; the screens are a debug preview (Bramble #1100) until legal clears 3.1.1. See P17 in [Parity](#parity). |

Done means #990's every shipped row on both apps, each proved against the extension by its
generator. Phase 3 (the extension takes this crate) starts after that, and needs Extension Krusty
3 first.

#### Parity audit, 2026-12-04

**Scope and method.** The extension's `main` at `eb7c649db` (v0.10.12, unreleased) was read
against this repository's `main` at `8bf6d68`, area by area: vault, onboarding, accounts and
settings; transactions and activity; portfolio, NFTs, staking, allowances and swap; the dapp
provider and approvals; multisig and Nostr coordination; STRK20; Ledger, the RPC layer and the
catalogs. For every rule, validator, state machine, stored shape, request body, reply judge and
sentence the extension's TypeScript owns, the question was whether the core has it, and whether
any difference is listed here as a departure. Screens are out of scope unless they need a rule
from the core. Every entry below was confirmed by reading the code on both sides at those
commits, then checked again by independent reviewers who tried to refute each sentence (their
corrections are folded in); nothing was run, so each PR starts by writing the test that fails
today.

**Found current**, needing nothing: the Ledger protocol (APDUs, status words, the 27 rejection
codes, app and OS floors, path schemes, the picker's paging, the OS gate); the generated
catalogs (networks, the ten tokens, account and multisig classes, relay defaults, KDF
iterations; the extension's sources unchanged since 2026-11-25); the service-URL grammar,
including #1036's empty `#`; Stark names; the vault's v13 and v14 reading, provenance and the
pre-fix Ready key detection; labels, hidden accounts, groups, P3's key import, Ledger-only
wallets, the phrase scan, auto-lock (30 min) and passphrase rules; NFTs (#901, #902, #969,
#1071); swap; staking; allowances and the revoke; prices and fiat; the dapp method table,
`wallet_supportedWalletApi` (#913), the 56-call dapp cap and multisig's 16 (#974), the queue,
typed data, the phishing feed and STRK20 `register` from a site (#905); addresses in hex on the
review (#1037); the gasless felt selector (#1039); multisig propose, sign, submit, change, import,
removal, fee replacement, sync and Ledger co-signing; STRK20 registration, both shields, private
send, unshield, the maturity store, the Sepolia no-pool row (#951), the redacted multisig key
(#1073) and a transfer after a deposit (#988). Host-only, nothing here: the version stamped for
dapps (#914), reopening the connect popup (#973), the Forgot-password guide, the language
setting itself.

Each finding below gives the extension's behaviour (the oracle), what the core does, the port
(where it lands, by `AGENTS.md`'s map), its evidence, and any decision owed. A1–A5 came first
(the core either let through what the extension refuses, or told the person something false)
and are done: each records what landed and what it left.
A6–A20 are features the extension ships and the core lacks; each needs a port or a departure
written into its P-step. The decisions at the end are differences that may be right for mobile
but are recorded nowhere.

##### Fix first (done 2026-12)

- **A1 Lookalike spender in a STRK20 private invoke (P15, security).**
  *Extension.* `strk20PolicyCalls` (`background/privacy/strk20-recipient-policy.ts:66-91`) turns
  a site's actions into calls and judges them with `verifyCalls`; any `address-poisoning` flag
  (which `verify.ts:411-415` raises for a spender too) flags the card at request time, Deny-only
  (`poisonedStrk20ActionFlags`, `:121-135`; Sherlock 140: an instant refusal would tell the site
  whom the person trusts), and refuses at execution (`strk20-approval-execution.ts`,
  `strk20-ops.ts`): a `shadow_account_invoke` contributes its real calls, so a payee, a
  grant's spender or an operator that mimics a trusted address is refused; a flat `invoke`
  contributes one recipient probe per calldata felt; a transfer, a withdrawal, or a deposit
  that names one, its recipient.
  *Done* in #274 (rows: Bramble #1146). `private_invoke::poisoned` (now
  `privacy/private_invoke_policy.rs`) judges a shadow invoke's calls with `refuse_poisoned`,
  now `pub`: payee, then a grant's spender or operator, with a revoke on a tracked token exempt.
  Each concrete felt of a flat `invoke` is probed as a `transfer` payee. A placeholder is not
  probed: `PoolAddress` is the wallet's pinned pool and `OpenNoteId` an id the pool assigns, so
  a site chooses neither. The card flag and the gate before the proof share it.
  `strk20_invoke_parity` checks the five `poisoning` rows (`poisonedStrk20ActionFlags`,
  `refusePoisonedStrk20Actions`); the core agrees on all five. No refusal sentence reaches the
  host on this route, as before. A deposit's recipient waits for A19.

- **A2 A transaction the chain never showed is not "rejected" (activity).**
  *Extension.* `disappearedOutcome` (`background/transactions/tx-observation.ts:143-168`) moves a
  row to `rejected` after `NOT_FOUND_FAILURE_THRESHOLD` (3) not-found answers only when the
  wallet saw it on chain (`wasSeenOnChain`: a stored `seenOnChain`, or a status of
  `preconfirmed`/`accepted`) and it is not `accepted`. A never-seen row stays pending and retires
  with "could not confirm" (audit #247); an accepted one is never declared gone (Sherlock 212):
  a later not-found is a lagging failover node. `seen` comes from the status read
  (`starknet/src/rpc/transaction-status.ts:27-46`: `CANDIDATE`/`RECEIVED` and better).
  *Done* in #277 (rows: Bramble #1147). `judge::status` reports `seen`
  (`RECEIVED`/`CANDIDATE` and on, or a revert). The stored row and `ActivityEntry` carry an
  optional `seenOnChain` (mobile's record gains `seen_on_chain`, defaulted). `observe_entry`
  applies both guards, and owes the extension's failure notice (`owesNotice`) when a
  preconfirmed or accepted row turns rejected or reverted. `transactions_not_found_parity`
  checks 29 `reconciledOutcome` steps: status, `notFoundCount`, `seenOnChain` and
  `failureNotice`.

- **A3 A broadcast the wallet gateway refused (#910/#961; transactions, deploy).**
  *Extension.* `gatewayBroadcastRefusal` (`starknet/src/rpc/rpc-gateway-refusal.ts`) reads a
  write's reply, from the wallet gateway's endpoint only (by host,
  `wallet.nodes.starknet.org`: `rpc-transport.ts:157,166`), as "nothing was submitted" when the
  body is exactly `{"error":code}` (code `[a-z0-9_]{1,64}`, body at most 256 bytes) and the code
  and HTTP status are one of the documented pre-forward pairs: `transaction_rejected` and
  `invalid_screening_transaction` at 400, `address_not_allowed` and `screening_denied` at 403,
  `screening_pending` and `screening_unavailable` at 503. Anything else, including a known code
  at another status or from another endpoint, stays outcome-unknown. Each code has its sentence
  ("This account's check is still pending. Nothing was submitted — try again shortly.", ...);
  the endpoint is healthy, so it is neither failed over nor cooled down, and no pending row is
  kept. HTTP 429 and JSON-RPC -32005 are `RpcRefusedError` with `Retry-After`
  (`rpc-transport.ts:101-133`).
  *Done* in #280 (rows: Bramble #1148). `judge::write_refusal` ports `gatewayBroadcastRefusal`:
  a host on `Policy::gateway_hosts` (Bramble's `WALLET_GATEWAY_HOSTS`), read by hostname for
  `http` or `https` as `rpcEndpointClass` does, plus the body and code@status rules. Such a write
  fails `SendFailureCode::GatewayRefused`, with the sentence from `gateway_refusal_message`, and
  the plan drops its pending record (`PlanHost::drop_pending`, `ActivityLog::forget`). A 429 on a
  write is a refusal (`NodeError`), as `runRpcBroadcast` keeps `RpcRefusedError`. The host
  passes `status` and `url` on `StepReply::Rpc`, defaulted. Until an app does so on every write,
  it never sees the refusal. `gateway_refusal_parity` checks 32 rows, through `withRpcWrite`'s
  final text. *Left.* The Argent multisig submit plan (`multisig_invoke_plan`) still reads the
  refusal as indeterminate. Since #284 the refusal files no allowance changes, as for any node
  refusal (`record_write`).

- **A4 #1038's flag on a queued card (P16).**
  *Extension.* `verifyCalls` (`transactions/src/routing/verify.ts:321-339,411-416`) raises
  `address-poisoning` with `review.flag.spenderPoisoning` when a grant's spender or operator
  mimics a trusted address, so the card is Deny-only from the start; for a dapp invoke, an
  outside execution and a presented multisig's invoke alike. #1038 merged on 2026-12-01
  (`c5aef7424`) and reworded the sentence to "The approved address closely mimics…"
  (`review-messages.ts`).
  *Done* in #273 (rows: Bramble #1149). `verify_calls_for_card` applies `refuse_poisoned` a
  call at a time and raises `RiskFlag::AddressPoisoning` for a payee or `SpenderPoisoning` for
  a grant's spender or operator. Both have the code `address-poisoning`; the spender flag
  carries the key `review.flag.spenderPoisoning`. This covers a dapp invoke, an outside
  execution and a presented multisig's invoke. `PoisonedSpender` carries #1038's sentence.
  `calls_review_parity` checks the card's flags on every `flags` row. The regenerated
  multisig-import fixture drops the #1038 divergence. *Left.* With no confirmation read at queue
  time, a zero `approve` to a lookalike on an untracked token is flagged on the card even though
  signing would let it through.

- **A5 Privacy set up by another wallet (#755; P15).**
  *Extension.* `privacy-blocker.ts` has an `other-wallet` kind: when the pool's registered key
  for the account is non-zero and not this wallet's (`strk20-registration-owner.ts:46-60`, read
  at the point of use in `strk20-op-context.ts:257-265`), every private action ends with
  "Another wallet set up privacy…", a final answer with no retry.
  *Done* in #275 (rows: Bramble #1150). One rule, `accounts::advisory::foreign_registration`
  (`isForeignStrk20Registration`), shared with the recovery scan. The read plan reads the pool's
  `get_public_key` between Chain and Preflight (`Read::PoolKey`). Another wallet's key ends the
  read `PrivacyFailure::OtherWallet` before any body carries the viewing key. An unreadable
  key, or an own key that can't be derived, is retried and then ends `RegistrationUnchecked`
  ("Couldn't check this account's privacy setup. Try again."). Private send and unshield,
  activation, shield and CallSet preparation refuse with `Strk20ProofError::OtherWallet`
  (renamed from `ForeignShieldRegistration`) or `RegistrationUnchecked`. `PrivacyBlocker`,
  `ShieldTile`, `PrivateLine`, `DetailSummary` and `PrivacyStatus` gain `OtherWallet`.
  `privacy_gates_parity` and `wallet_privacy_parity` check the gate rows and the
  `strk20RegistrationBlock` table. *Left.* No pool-key cache (an optimisation). A dapp's
  request waits for A19.

##### Missing features

- **A6 Sharing an intent over Nostr (P1).** *Done* (#281).
  *Extension.* `wallet.shareArgentMultisigIntent` (`multisig-coordination-ops.ts:322-374`,
  `multisig-nostr-publish.ts:59-147`): recipients are saved contacts on the record's network
  with a `publicKeyX` whose signer GUID is in the intent's own `configSnapshot` (not the
  record's current config), one per Nostr key, the wallet's own key excluded; the package must fit 32 KiB ("…too large for secure relay
  sharing. Copy the intent package instead"), checked after the recipients; one gift wrap per
  recipient; publish to the coordination relays, returning once every wrap has one relay copy
  (`returnWhenDurable`, `nostr-relay.ts:125-127`), and count acknowledgements
  (`{ recipients, relays, totalRecipients }`); "Save a co-signer wallet card…" when none
  qualifies, "Secure co-signer sharing is unavailable. Try again shortly" when wrapping or
  publishing fails.
  *Landed.* `WalletCore::share_multisig_intent(intent_id, now)` (`ffi_coordination.rs`) returns
  a `NostrPublishPlan`: the host sends its frames and passes replies back, `durable()` is
  `PublishMany::durable`, and `outcome()` is the extension's counts (`NostrShareOutcome`), so the
  host never counts OKs. The recipient rule and wraps moved from `privacy::multisig_key` to
  `coordination::share` (`cosigner_recipients`, `cosigner_wraps`), with the refusal in the
  extension's casing; `nostr_relay::publish_many` is no longer test-only.
  *Deliberate differences.* Wraps are all or nothing: one failed wrap fails the share as
  unavailable, where the extension skips that recipient (`multisig-nostr-publish.ts:119-121`);
  recipients are checked keys, so only a KMS fault fails a wrap. A session that ends while the
  host publishes still gets its outcome, where the extension answers "wallet locked"
  (`:139`): the plan holds only public ciphertext. A wallet with no phrase is refused with
  `VaultPayload::phrase`'s text, not "Secure co-signer coordination is unavailable for this
  wallet", as the STRK20 shares are.
  *Next.* The STRK20 key, CallSet and relay shares still return events for the host to publish
  and count; they move onto `NostrPublishPlan` next. With them goes
  `confirm_multisig_strk20_key_shared`: the host confirms a key share today, where the extension
  marks it shared itself once a relay accepted a wrap (`multisig-strk20-key-ops.ts:260-262`).

- **A7 Renaming a multisig (#1093; P1).**
  *Extension.* `wallet.renameMultisig` (`background/multisig/multisig-name.ts`,
  `multisig/src/repository-mutations.ts:198-235`): only `name` changes; absent clears it (the
  card then shows "Multisig account"); `isMultisigName` refuses an empty, untrimmed or
  over-long name (`MULTISIG_LIMITS.nameLength`); a later enrich or re-add keeps the name
  (`a38dbcc09`, `b465482c4`).
  *Here.* Names are written only by `save_multisig_setup` (`multisig_store::upsert_setup`);
  `upsert_joined` already keeps a stored name. The setup trims a typed name and turns an
  empty one into none, where the extension refuses both.
  *Port.* `rename_multisig(multisig_id, name: Option<String>)` over `multisig_store` with
  `isMultisigName`'s rule, and the same rule for setup.
  *Done* (#276). `WalletCore::rename_multisig` over `multisig_store::rename`, with the rule as
  `accounts::multisig_records::is_name` (UTF-16 length, JavaScript `trim`) and the extension's
  texts ("invalid Argent multisig rename request", "Argent multisig not found"); the write runs
  under the session, so a lock cannot land mid-write. `save_multisig_setup` now refuses an
  empty or untrimmed name ("invalid Argent multisig deployment review request") instead of
  trimming it: the extension's background refuses both and its form trims first
  (`multisig-deploy-ui.ts:81`, rename `multisig-runtime.ts:249`), so the apps trim and send
  none for an empty field. A re-add (`upsert_joined`) and a nameless re-save keep a rename; a
  named re-save replaces it, as `upsertMultisig` does; deployment never rewrites the record.
  Not ported: the extension refuses a rename of a multisig on another network than the active
  one ("switch to the multisig network first", `multisig-context.ts:31-33`); the core has no
  active network, and the id names its network.

- **A8 Multisig refresh: the next configuration (P1).** *Done in the core (the reconcile and
  stale marking, `WalletCore::refresh_multisig`, #278; the `SignerLinked` read,
  `MultisigSignerRead`, #283); the Bramble generator line below is owed.*
  *Extension.* Refresh (`refreshMultisig`, `multisig-ops.ts:405-470`) runs, in order,
  `reconcileArgentCurrentConfig` (`multisig-config-reconcile.ts:204-264`),
  `enrichArgentAddressOnlyWatch` (`:122-170`), `recoverStaleIntentsFor` (A20),
  `markObservedArgentIntentOutcomes` and `markChangedIntentsStale` (`:51-66`); a read with no
  configuration writes nothing (`:423-442`). Listing (`freshMultisigView`, `:307-323`) does the
  same only for a record without `currentConfig` (`reconciledMultisigView`, `:274-305`); a
  configured one is listed as stored (`:314-317`). The reconcile starts from
  `currentConfig ?? deployment`; its candidates are the record's single-call signer-change
  intents that are `submitted` or `accepted`, carry a `broadcastTransactionHash`, and match an
  accepted Activity row for the record's account and network (`:211-243`); sorted by nonce,
  two sharing one change nothing (`:244-251`); the next configuration is the *shortest* suffix,
  the newest change first, whose result equals the chain's authority, a suffix that no longer
  applies being skipped (`matchingCandidateSuffix`, `:178-198`). It is stored by compare-and-set
  (`updateCurrentConfig`, `:255`) and each applied `submitted` intent moves to `accepted`
  (`:258-262`). `markChangedIntentsStale` marks the account's collecting or ready intents stale
  (`config`) when the threshold or ordered GUIDs differ from the read. `discoverArgentSigners`
  reads keys from `SignerLinked` events, but for a record that already has a config it only
  reports `unsupported-signers` and keeps the old config (`:156-158`); it adopts discovered keys
  only for an address-only watch or on add (`multisig-ops.ts:151`).
  *Here.* `WalletCore::refresh_multisig` (`ffi_nostr_multisig.rs`) runs the reconcile
  (`send::multisig_reconcile::reconcile`, wired by `multisig_guard::reconcile` over the activity
  log and `multisig_store::advance_config`), the enrich (a matching deployment becomes
  `currentConfig`; an address-only record resolves as `add_multisig` does), `settle`, and
  `markChangedIntentsStale` (`stale_on_config`, `multisig_guard::mark_config_stale`); a read
  that is not `Available` writes nothing. The `SignerLinked` read is
  `accounts::multisig_signers::SignerLinkedRead` (exported as `MultisigSignerRead`, started
  from a finished `Available` authority read): chain id, the latest block pinned (re-pinned at
  most three times on "Block not found"), the class at the pin, the deployment block by
  bisecting `starknet_getClassHashAt` (at most 64 probes), then `starknet_getEvents` pages of
  100 from it to the pin (at most 256 pages, each reply at most 256 KiB), each event checked
  (a Stark key derives to its GUID, a scheme is one of `0x1`–`0x4`, two events for a GUID
  agree). Any failure finds nothing, as `discoverArgentSigners`. `add_multisig` and
  `refresh_multisig` take it as `signers`: its linked keys come first when resolving an
  account with no keys, and its `unsupported_signers()` (only the list; the status enum is
  unchanged) is the extension's `unsupported-signers`. No key crosses the FFI.
  *Owed.* A Bramble generator line pinning the read against the extension's
  `getArgentMultisigSignerPublicKeys` (`packages/features/multisig/src/chain.ts:322-353`): the
  request sequence (pin, class, bisection probes, `getEvents` filters with continuation
  tokens) and the decoded keys and unsupported signers for a page set with a Stark key, a
  `webauthn` signer, an outsider GUID and a second page; plus its refusals (a key not deriving
  to its GUID, conflicting events, an unknown scheme). Today's tests reuse
  `chain-reads.test.ts:298-420`'s values by hand.

- **A9 Connected sites (#972/#987; P16).**
  *Extension.* Settings lists each site and the accounts it can see, and disconnects one
  account or the whole site. The vault half is `packages/platform/vault/src/service/service.ts:350-365`
  (`revokeOrigin`). The handler, `apps/extension/src/background/settings/origins-ops.ts:22-57`,
  also revokes the same id from the multisig grant ledger and merges the two lists
  (`provider/multisig-grants.ts:261-298`). Then `accountsChanged` is broadcast
  (`background/runtime/events.ts:93`), and each tab's bridge re-reads its origin's accounts.
  *Done* (#282): `DappSession::connected_sites()` and `revoke_origin(origin, account_id)`
  (`dapp_grants.rs`), over `without_origin_access`, with the side file through
  `dapp_multisig::revoke`. Each site lists entries (id, address, multisig) rather
  than the extension's id lists. As in the extension, the vault is written first, so a side file that
  cannot be opened refuses only its own half. `docs/dapp-host.md`
  gives the host every `accountsChanged` trigger. Hiding an account keeps its grants and removing
  a multisig drops them, in both (`account-visibility-ops.ts:118-140`,
  `multisig-account-ops.ts:186-190`; `account_visibility.rs`, `dapp_multisig::forget`). Neither
  wallet removes a vault account.

- **A10 Switching to the network the wallet is on (#1041/#1046; P16).**
  *Extension.* `chain-ops.ts:347-356`: when the requested network is the active one and the
  account the site sees (at most one, the active account its grant covers,
  `vault/src/service/origin-grants.ts:29-39`) is a vault account on it,
  `wallet_switchStarknetChain` answers at once (`{chainId, ok: true}`, which the page sees as
  `true`, `results.ts:402-404`) with no card; a presented multisig keeps the card, since the
  switch could reselect the vault account behind it.
  *Done* (#279): `dapp::chain::switch_chain` returns `Switch::Current` and `dapp_chain.rs`
  answers `true` with no card; "active" is the active account's network (mobile has no separate
  network preference) and the multisig case is `dapp_multisig::presented`. An open switch card
  for the same network is left alone, as in the extension. Owed: a Bramble generator line
  (`scripts/mobile-parity-dapp/`, `connect` block: a switch to the active network answers
  `true`, to another queues a card), routed through `chain::switch_chain` in
  `dapp_connect_parity.rs` when copied.

- **A11 Removing tokens and tracking held ones (#663; portfolio).**
  *Extension.* `withoutToken` (`settings/src/preferences-tokens.ts:27-85,122-125`, wired as
  `wallet.removeToken`): a built-in token is refused ("Built-in tokens can't be removed"); a
  removed token's key joins `removedTokens` (at most 64), which a later add clears. Held curated
  tokens are tracked on their own (`background/portfolio/held-tokens.ts:41-166`): curated tokens
  join the public and private balance reads, and one held with a non-zero balance is tracked
  unless removed, spam or failing the symbol grammar; probes are throttled per scope (10 min,
  1 min when forced, 64 scopes).
  *Here.* `portfolio::tokens::TokenPreferences` adds and hides only, and its persisted
  document (`tokens.rs`) has no `removedTokens`. `untrackedCuratedTokens` is already
  `TokenPreferences::discovery_candidates` (the same filter as "Find held tokens", exported in
  `bramble-core/src/portfolio/tokens.rs`).
  *Port.* `TokenPreferences::remove` with `removedTokens` in the extension's shape, then the
  held-token rules (`trackHeldCuratedTokens`, `curatedProbe`, `trackPrivatelyHeldTokens`) over
  `discovery_candidates`, never a sibling filter; curated tokens join the public read only when
  the probe is due (`portfolio-balances.ts:86-87`).
  *Decided* 2026-12-08 (product owner). Two PRs: A11a, `TokenPreferences::remove` and
  `removedTokens` (`portfolio::token_removal`, the built-in rule shared with `require_room`);
  A11b, the held-token rules and the probe (`portfolio::held_tokens`, the probe in memory as
  the extension keeps it). Departures: a removal also drops the id from `dappTokenIds`, since a
  site's re-add would otherwise write it twice and the stored document would be refused on
  load; the probe's candidates get a balance read of their own, since the core's balance judge
  fails the whole read on one token; privately held tokens (`trackPrivatelyHeldTokens`) wait,
  since the private read takes catalog tokens only and widening it changes the bindings.
  Mobile does not seed USDC (a held one is tracked by the probe), and ETH and STRK keep no
  `removable` field: the core's refusal is the only rule.

- **A12 The node's reason for a refusal (#974/#975; P9).**
  *Extension.* `nodeRejectionReason` (`starknet/src/rpc/node-rejection.ts`) keeps the node's
  own `baseError.message` when it names a limit or fee (`calldata length exceeded`, `l2 gas`,
  `resource bounds`, `insufficient (account) balance`, `invalid transaction nonce`, `fee below
  minimum`, `exceeded the maximum data length`, `max data length`, `replacement transaction
  underpriced`), whitespace collapsed, is at most 300 characters with the prefix, and carries no URL, `RPC:` or "with params";
  contract-written `data` is never read. It is shown as "The network rejected this transaction:
  …" at fee review and at submit, and handed to a dapp's reply (which `errorForMessage` maps).
  It landed with #974 (`f12ec69d2`).
  *Done* (#288): `send::node_rejection` (`node_rejection_reason` over the JSON-RPC error's
  `message` only, read into `judge::Answer::Error`'s `reason` when the reply is parsed;
  `network_rejection_message`, exported by `bramble-core`). The review's fee estimate keeps it as
  `TransferReview::fee_rejection`; a refused estimate at confirm and a refused write keep it as a
  `NodeError` failure's `detail` (a code-less error stays `SubmissionIndeterminate`, with none).
  `send/types.rs` states the narrowed invariant: node text, not a secret, shown and never
  logged. Pinned by Bramble #1151 (`extension-node-rejection.jsonl`, `node_rejection_parity.rs`).
  A dapp never sees the sentence in either wallet: the extension's `errorForMessage` maps it to
  UNKNOWN_ERROR, except that a reason containing one of its patterns ("already deployed",
  "unsupported chain") picks that code; the core keeps UNKNOWN_ERROR there on purpose (node text
  never chooses a dapp's error code).
  *Owed.* A dapp invoke whose estimate the node refuses at submit, before anything is signed,
  answers USER_REFUSED here (`dapp_invoke::settle_invoke`, `signatures_made() == 0`) where the
  extension answers UNKNOWN_ERROR; telling a refusal from a cancel needs the plan's failure,
  and `send/plan.rs` is at its 500-line limit.

- **A13 Activity upkeep (P2, P10).**
  *Extension.* `tx-reconcile.ts:127-146`: each slow pass reads the receipt fee for up to
  `TRANSACTION_STATUS_CONCURRENCY` wallet rows that are final or reverted, have a receipt, no
  `feePaid`, no `userFee`, are not sponsor-paid, and are under 7 days old (`L1_FINALITY_WINDOW_MS`), and not already due a status read, since such a row is
  never observed again and one failed read would lose its fee. `withRevertedChainLegs`
  (`:271-301`, #656) reads, once, each new outgoing chain-only leg's status before storing it and
  stores a reverted one as reverted. `activity-retention.ts` keeps owed rows first (a pending
  notice, or still observed), then the newest by `submittedAt` (Sherlock 203; #677 made a delivered notice no longer owed), and at most 50 scopes,
  ranked by unresolved then most recent (`MAX_ACTIVITY_SCOPES`, Sherlock 158).
  *Here.* The fee is read only with a status read (`activity_needs_observation` never asks for
  a settled row); history rows merge as accepted (`activity/feed.rs`,
  `history/activity_book.rs`); `record` and `merge` drop by position and the log has no scope
  cap (only a 4 MB file bound).
  *Done* (A13a, the fee backfill, #289): `ActivityLog::fee_backfill` (`activity/detail.rs`, over
  `wants_fee`, `observation::is_observed` and `L1_FINALITY_WINDOW_MS`, at most
  `FEE_BACKFILL_LIMIT`, newest first), exported as `WalletCore::activity_fee_backfill`; the host
  runs `refresh_activity` for each hash on its slow pass. That plan reads the status before the
  receipt, one read more than the extension's receipt-only backfill; the log never moves a
  status backwards, so the result is the same. Pinned by Bramble #1152
  (`extension-activity-backfill.jsonl`, `activity_backfill_parity.rs`).
  *Done* (A13c, retention): `activity::retention` (`is_owed`, `keep_best`, `within_scope_limit`,
  `MAX_ACTIVITY_SCOPES`): `record` keeps the scope's best 199 other rows and the new one,
  `merge` stores the scope's best 200 (still returning every merged row, as the extension does),
  and both drop whole scopes past 50. The byte budget is the core's own: a save that would
  outgrow `MAX_FILE_BYTES`, which a load refuses and sets aside, sheds the oldest settled rows
  first, owed ones last and never the row just recorded (`retention::fitted`), as the
  extension's `withinByteBudget` does in its own bytes. `record` keeps a stored row whose hash
  it already holds, the extension's `recordIfAbsent`, never `record`'s replacement (a
  deliberate departure: the plan may record a hash twice, and replacing would reset an
  observed status). Pinned by Bramble #1155 (`extension-activity-upkeep.jsonl`,
  `activity_upkeep_parity.rs`, its `record` block and the `merge` cases that read no status).
  *Done* (A13b, reverted chain legs): `ActivityBook::starkscan_apply` and `scan_apply` return a
  `PendingMerge` (decided 2026-12-07) instead of merging: its `requests` are one
  `starknet_getTransactionStatus` per outgoing accepted row whose hash the scope does not hold,
  once each; `finish` stores every row of a hash its reply shows reverted as reverted, then
  merges and marks the scope synced, and a failed, missing or foreign reply changes nothing.
  `bramble-core` exports it as `ActivityMerge` (`requests`, `finish`). The apps now make one
  round trip more on each history read, none when no leg is new. Replayed against the
  fixture's `merge` block in `activity_upkeep_parity.rs`.

- **A14 Removing a guardian or 2FA (accounts).**
  *Extension.* `background/accounts/account-recovery.ts` with
  `starknet/src/transactions/argent-recovery.ts` (`trigger_escape_guardian`, then
  `escape_guardian` once `argent-escape-state.ts`'s window opens) for a Ready account with a
  guardian, and `braavos-recovery.ts:123-267` (`deferred_remove_signers`) for Braavos 2FA; each
  reviewed, then submitted bound to what was reviewed and journaled to Activity. Home shows a
  read-only flag with the escape's unlock time (`account-signability.ts:55-120`, issue 545).
  *Here.* `accounts::advisory` reads the restriction, including the Braavos 2FA removal state
  (`get_deferred_remove_signers` and its `expire_at`, `advisory.rs`, `send/plan_probe.rs`), and
  the send plan refuses (`AccountGuardianUnsupported`); the recovery scan shows the restriction
  (`bramble-core/src/recovery.rs`). Nothing removes it, Argent's escape state is not read, and
  Home has no passive signability read.
  *Port.* Two `Plan` kinds through `send::invoke::Invoke::reviewed` (escape trigger and finish,
  2FA removal), Argent's escape state read beside `advisory`'s 2FA read, and a signability read
  for Home; or a departure if mobile only refuses.

- **A15 Adding accounts after onboarding (accounts).**
  *Extension.* (1) An account the phrase alone does not reproduce (a guardian, another salt, a
  rotated owner; issue 398) is found by pasted address and admitted after a two-source owner
  proof (`background/onboarding/address-import.ts:135,205`, `account-owner-proof.ts`,
  `starknet/src/transactions/account-owner.ts`); the extension's comment puts it at about half
  of real Ready and Braavos accounts. (2) `discoverOwnAccounts`/`importOwnAccounts` scan for
  more of the wallet's own accounts at any time. (3) `importSeedAccounts` adds a second
  phrase's accounts with provenance `imported` (`vault/src/service/recovery.ts:150-180`).
  *Here.* `recovery.rs` takes coordinates only, never an address; `recovery_scan_next` refuses
  unless no account exists (`recovery_pending`); a second phrase's records are read and kept
  unoperated (`VaultPayload::kept`).
  `add_regular_account` already adds the next OpenZeppelin account after onboarding; what is
  missing is the scan (2), the address route (1) and the second phrase (3).
  *Port.* The scan on an unlocked wallet that already has accounts, adding rather than
  replacing; a decision on operating a second phrase; and, only by a product decision, the
  owner proof as an address lookup re-proved before writing. That last one reverses two recorded
  choices: P3's "a pasted address re-proved on chain" (deliberately not done; the same proof
  serves the extension's raw-key import, issue 779, `account-owner-proof.ts:2-4`) and
  `recovery.rs`'s rule that the host supplies coordinates, never an address.

- **A16 Remote feature flags (#953).**
  *Extension.* `features/flags/src/` and `background/flags/`: every ~30 minutes, one fixed
  document (`https://flags.bramble.fi/v1/production.json`, no cookies, no account data),
  Ed25519-signed over canonical JSON by a trusted key id, schema version and rollback checked;
  each known flag is `kill-only` (remote may only turn it off) or `toggle`, with a rollout over
  an install bucket (FNV-1a per flag, 10,000 buckets); local overrides in Settings →
  Experimental features where a flag allows (none does today); a remote kill always wins. The
  one flag today is `swap.enabled`, bundled on, kill-only, and nothing reads it outside the
  catalog and the UI lab: the swap journey never checks it, so the extension cannot yet kill
  swap either. Flags never gate signing, keys, endpoints, addresses, fee ceilings, permissions
  or pool parameters.
  *Here.* None: mobile has no flag client. Low priority while the one flag gates nothing; it
  matters once the extension wires a flag to a feature mobile ships.
  *Port.* Verify and evaluate as sans-IO in `wallet-core` (the document is a body and a judge
  like the phishing feed), Bramble's keys, URL and catalog in `bramble-core`. Ed25519 is not in
  the lockfile today: a new pinned dependency needs its justification, or Krusty has to offer it.

- **A17 Sponsored account deployment (issues 431/706, PRs #768/#806; P14).**
  *Extension.* `background/accounts/sponsored-deployment.ts`: the foundation pays a new
  account's deploy fee; offered only when the account's exact class and constructor are
  sponsorable, it is not deployed, its STRK balance is known short of the deploy fee and the
  gateway quotes it; each attempt holds `pending-deployments` so no route deploys twice, and is
  never offered again once accepted or lost. Nothing is signed; no fee is recorded as the
  person's.
  Both networks are on in the extension (`privacy/src/sponsored-deploy.ts:109-112`).
  *Here.* Gasless deploy-and-invoke only (P14); the sponsored row shape is already read
  (`FeePayer::Sponsor`, `history/activity_rules.rs`). The sponsor quote of the sponsored shield
  (`sponsored_shield.rs`) and the paymaster bodies in `gasless/` are the nearest reuse.
  *Port.* The offer rule, quote, hold and the deployment row, or a departure in P14.

- **A18 Relay rows for a site's outside execution (#766; P16).**
  *Extension.* When `wallet_signTypedData` signs a SNIP-9 outside execution
  (`chain-ops.ts:179-187`), it records a "signed" relay row (`relay-record.ts`,
  `transactions/src/activity/relay-signatures.ts`), never a transaction, in its own log
  (`bramble:relay-signatures`, kept apart from the transaction log; gasless rows go there too),
  with statuses `signed`, `nonce-used` and `expired`, the origin and call count. Only
  well-formed SNIP-9 typed data is recorded, and only Argent and OpenZeppelin rows are settled
  (Braavos and multisig rows are recorded, never read; `relay-record.ts:19-26,62-66`).
  `relay-status.ts` reads `is_valid_outside_execution_nonce` at a block, and the row is
  `expired` when that block's timestamp is past `executeBefore` and the nonce is still unused;
  the local clock only decides when the block read is worth making (`:54-56,86-95`).
  *Here.* `dapp_sign.rs` records nothing. The core's only relay record is the `relay` field on
  activity rows (`activity/relay.rs`, `history/activity_rules.rs`), with none of those statuses
  or fields.
  *Port.* A relay-signature log of its own over `host::Storage` with the read and settle rule,
  or a departure.

- **A19 STRK20 requests from a site (P15, P16).**
  *Extension.* `wallet-protocol/src/privacy/strk20.ts:316-336` and `strk20-batch.ts:85-108`
  accept any batch `strk20BatchRefusal` passes (`transfer`, `withdraw`, `deposit`, with or
  without one invoke; it refuses several invokes, an open transfer with no invoke or after it,
  a repeated open token, a deposit beside a shadow invoke, and selector entry points). A spec
  `register` on a registered account (or one another wallet registered) answers "invalid strk20
  registration request: account already registered", 114 under Wallet API 0.10.5
  (`strk20-registration.ts:23`, `strk20-register-ops.ts:120-128,174-181`). A request that cannot
  be served is held on a close-only notice with the reason (Ledger, no pool, another wallet, the
  record limit, already registered, a failed check), answered when the person closes it
  (`strk20-notice.ts:34-58`).
  *Here.* `strk20_invoke_request.rs` drops `deposit` and requires exactly one invoke or shadow
  invoke, so other valid batches are answered 114 at once; a lone `register` is treated as
  `mc_strk20Register`, every failure 163 (`dapp_strk20.rs`); an unservable request shows the
  ordinary card and is refused after approval.
  *Port.* Until the batches are ported, answer them as unsupported (163), not invalid; spec
  `register` kept apart with its 114; a `Strk20Notice` card with the extension's reasons, or a
  departure recorded in `docs/dapp-host.md`.
  *Decided* 2026-12-08 (product owner). Three PRs, all in `bramble-core`: the extension's batch
  rule (`strk20_batch.rs`: its seven refusals in its order, 114 with the reason as `data`)
  after a parse as lenient as its schema, then 163 with no `data` for a batch it accepts and
  the core does not serve (a deposit, no invoke, a zero amount or one above u128, an open note
  index past the open transfers); the spec `register` kept apart from `mc_strk20Register`, its
  "already registered" (or another wallet's) answered 114; and the notice recorded as a
  departure in `docs/dapp-host.md`: no site learns the person's setup before they act, which
  the core already keeps by answering only on approval, denial or expiry.
  *Done* (the batch rule): `strk20_batch` reads the batch as the extension's schema does (any
  felt amount, a deposit, hex in either case, a `0x` entry point), then `strk20BatchRefusal`'s
  seven rules, answered 114 with the rule's text as `data`, and `assertNoPrivacyLeak` over the
  batch (a token deposited and withdrawn), answered 120; only then the core's own reader, whose
  refusals are now 163. A deposit beside an invoke is 163 here where the extension's is 120: its
  leak there is the relay fee's withdrawal in the deposited token, known only from a relay quote
  the core does not make for a batch it does not serve. Pinned by Bramble #1158
  (`extension-strk20-requests.jsonl`'s `read` block, `strk20_requests_parity.rs`).
  *Done* (the spec `register`): `PageRequest::Strk20Register { spec }` tells a
  `wallet_strk20InvokeTransaction` of one `register` action from `mc_strk20Register`; the spec
  one on an account already registered, here or by another wallet, is answered 114 with no
  `data` (`STRK20_ALREADY_REGISTERED`), where `mc_strk20Register` keeps 163 for another wallet's
  registration. Its card is the ordinary register card, the answer coming after approval (the
  notice's departure below). Pinned by `dapp_strk20.rs` over the `register` block's answers.
  *Departure* (the notice): recorded in `docs/dapp-host.md`'s "What is not here". The extension
  holds an unservable request on a close-only notice and answers its refusal when it is closed
  (113 on expiry); the core shows the ordinary card and answers the refusal's code after
  approval, without the `data` the extension gives services that are not set up. Either way no
  site learns the person's setup before they act. The `notice` block is not replayed.

- **A20 A refresh looks up stale signed intents (P1).**
  *Extension.* Every refresh runs `recoverStaleIntentsFor` (`multisig-ops.ts:452`,
  `multisig-stale-intents.ts:158-165`): each of the account's stale intents with every signature
  (`staleSignedIntents`, `:135-141`) has its signed hash looked up
  (`recoverStaleArgentIntent`, `multisig-operation-recovery.ts:271`), so a version a co-signer
  or a refusing endpoint sent anyway moves to `submitted` (journaled) and a rejected or reverted
  one records its outcome, before anyone acts on the account.
  *Here.* The same recovery (`send::multisig_stale::{needs_lookup, recover_stale}`,
  `multisig_guard::apply`) runs only inside propose, sign and submit (`multisig_guard.rs`,
  `stale_resend` and `require_chain`), over the hashes those reads look up; `refresh_multisig`
  takes an authority read only, so a stale version sent elsewhere shows as stale until the next
  operation on the same calls.
  *Port.* A refresh read that also looks up `needs_lookup`'s hashes (as `MultisigStateRead`
  does for one intent), and `apply` for each in `refresh_multisig`.
  *Decided* 2026-12-08 (product owner). `multisig_refresh_read` starts a `MultisigStateRead`
  for a refresh (no prepared nonce, never good for signing), and `refresh_multisig` takes it as
  an optional last argument, applied after the reconcile and before `settle`, as the
  extension's order; the host reads the authority twice. A rejected hash is judged on that
  read's nonce, and a reverted proof-bearing intent's pool write is journaled, as the
  extension does.

##### Decisions to record

Each may be right for mobile; none is written down. Settle each in its P-step.

- **Fee speed (P9).** The extension's Send offers `fast`, scaling each resource bound by 3/2, the
  reviewed figure and ceiling over the scaled bounds (`starknet/src/rpc/fee-bounds.ts:143-162,
  280-316`). P9 lists it as not ported, with no reason.
- **Review size (P16).** The side panel refuses a request whose review would not fit
  (`approval-review-size.ts`, "Request too large to review"); P9 lists "the approval queue's
  review budget" as not ported but gives no reason. "About 47 to 55" realistic calls fit
  (`invoke-limits.ts:12-16`), so it stops some 48–56-call batches the core accepts. Say whether a mobile card needs a bound, or whether 56
  calls is the only one.
- **The bridge's caps (P16).** At most 100 unresolved requests per page, and a duplicate id
  refused (`wallet-protocol/src/provider/bridge.ts:53,155-158`,
  `content/provider-request-admission.ts`). `docs/dapp-host.md` should give them to the host.
- **NFT snapshots (P17).** `nft-snapshots.ts` (at most 100, three lanes) and
  `nft-snapshot-cache.ts` (2 min, 60 s retry backoff, coverage kept so a partial index is never
  replayed as complete). `nft/watched.rs` already assumes the cache is the host's; write in P17
  that caching is the host's and must never replay a cached `incomplete` as
  `complete`.
- **STRK20 routing per network (P15).** The person may set pool, discovery and prover per
  network, Sepolia included (`settings/preference-ops.ts:142`). The core has no override set by
  the person: a debug build may replace a routed network's discovery URL only, a release build
  refuses it (`privacy/config.rs`), and Sepolia is not routed.
- **"Back up key" on the Ready notice (P7).** The extension's notice reveals the affected
  account's key (`wallet-ui/.../ready-key-notice.ts:24-37`); mobile returns no key, and the
  phrase does not recover such an account. The no-raw-key rule in `AGENTS.md` already rules out
  the same button; say what mobile offers beyond "Move funds".
- **Localised sentences.** Since #930–#946 the extension's review, site-insight and STRK20
  lines carry a message key and facts, with English as the fallback (`core/src/i18n.ts`); the
  core returns English. Decide whether the core's sentences carry a key.
- **Provenance in analytics (issue 948).** The extension's gateway calls carry a hash of
  `mc-account:v1:<network>:<address>` and `created`/`imported`/`unknown`
  (`background/analytics/account-analytics.ts:106-123`). `AccountRecord` has no provenance
  field (`imported` there means a raw-key import, not provenance); add it if mobile's gateway
  calls are to match.
- **STRK20 retries (P15).** P15 says the core does not retry a node's 429 because the host
  reports a transport failure without its status, and pauses `attempt × 1 s` between rounds
  because no reply carries `Retry-After`. Since #1130 the extension's reads retry a refusal and
  honour `Retry-After` (`privacy/src/sdk/official-sdk-errors.ts:106,199`); the host passes a
  write's status since A3 (#280); passing it on reads too would remove both reasons.
- **Multisig recovery's maturity record (P15).** The extension's recovery journals the pool
  write (`multisig-operation-recovery.ts:49,180`, `journalPoolWrite`); the core's
  (`multisig_guard::apply`) files the row and allowances only. Probably only a co-owner's
  stale version found by recovery rather than import; confirm.
- **Ledger's own stale handle (P8).** Since #994 the extension maps its own stale handle
  ("already open", "has not been claimed", "already pending", "state is in progress", "device
  is busy (lock", "transportracecondition") to `replug` and only "unable to claim interface" to
  busy (`ledger-protocol/src/transport-error.ts:33-73`). `RejectionCode::Replug` exists; the
  core's `TransportFailure` has no kind that maps to it, and its doc cites `THROWN_SIGNATURES`,
  which the extension no longer has.
- **Housekeeping.** `bramble-core` doc comments cite `docs/nostr-multisig.md`, which is
  Bramble's (`mobile/docs/` on `feature/mobile-wallet`); the hide rule counts only operated accounts toward the last
  visible one, where the extension counts every account; P8's sizes quote `ledger-protocol` at
  1,096 lines (now 1,323).

**Order.** A1–A5 done (#273, #274, #275, #277, #280); A6–A10, the features the apps' current
screens already need, merged 2026-12-07 (#281, #276, #278 with #283, #282, #279) and are
recorded in their entries separately; A12 and A13a merged 2026-12-07 (#288, #289), A13b and A13c the same day (#294, #293); next
A20, A19 and A11 (decided 2026-12-08, in that order), and the rest as product decides;
A16 waits until a flag gates something mobile ships.
Each gets its generator line before the export, as Process asks.

### Mobile parity

From Bramble #990 (2026-11-20), a read-through comparison of the extension (`main` at
`a01b240c`) and the mobile apps (`feature/mobile-wallet` at `008f2968`). Most of its gaps are
mobile screens and stay in Bramble. These are the ones that need this repo. Each lands like a
Phase 2 step: golden fixtures from an extension generator first, the mechanism in `wallet-core`,
Bramble's choices in `bramble-core`, then a mobile PR that takes the tag.

Needed now:

- **P1 Multisig transactions.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A6 (share an intent over Nostr, done), A7 (rename, done), A8 (refresh's next configuration, stale marking and the `SignerLinked` read; a generator line owed), A20 (a refresh's stale-intent lookups).* Deploy, propose (calls, nonce, transaction hash), collect
  co-signer signatures, check the threshold, build the execute transaction, and change signers.
  It builds on `accounts::multisig*`, 2.5b's coordination and `send/sign.rs`. Its fixtures are
  G5's (Bramble #998, `extension-multisig-transactions*.json`).
  P1a (deploy, propose, co-sign, submit) is in `send::multisig_deploy` (the plan's standalone
  deployment under `Authorization::ArgentMultisig`), `send::multisig_invoke` and
  `multisig_invoke_plan` (`ProposePlan`, `SubmitPlan`: neither signs nor holds a key) and
  `send::multisig_intent` (the signing intent, its package, merge and validator); Bramble's fee
  overhead for a transaction that waits on co-signers is `MULTISIG_FEE_OVERHEAD`. Exported by
  X1 (#111). The selector (`starknet_keccak` of an entrypoint name) and Stark signature
  verification come from Krusty 3.2.0 through `kms::selector` and
  `kms::stark_signature_is_valid` (K2, #105); the core adds no crypto of its own. Left to the wallet: the class-declared
  read before a deployment, endpoint failover, and the extension's operation bookkeeping.
  P1b (change signers, and the review of any call batch) is in `accounts::multisig_change`
  (the change, its self-call, the strict parser and the next configuration) and
  `send::multisig_review` (`requireSafeArgentMultisigCalls`, `reviewArgentMultisigCalls`), whose
  ordinary-call line is the extension's `decodeCall` in `send::call_decode` and
  `send::avnu_route`; the wallet's tokens, watched collections, trusted addresses and summary
  length are arguments, and refusals are typed with the extension's sentences. Only the ERC-20
  transfer line and the signer-change paths have golden fixtures: the other call-summary
  decoders and the poisoned-recipient refusal have unit tests only, and need a Bramble
  generator.
  P1c replays G5's refusals (`-refusals.json`, all but call review) against those modules: every
  input the extension refuses is refused, each with the typed variant that carries its sentence.
  The replays found no wrong accept; the gap was `canReplaceArgentMultisigSigningIntent`, never
  ported, now `SigningIntent::can_replace`. A review of the import path then found one: an
  explicit `null` in an intent's or record's optional key read as absent and passed the validator,
  and now fails to parse; the package envelope is checked (`IntentPackage::parse`) and a remote's
  lifecycle claims are dropped before the merge (`SigningIntent::locally_derived_imported`).
  The rest of the extension's `importIntent` is `send::multisig_import::import_intent`: given
  the authority and nonce the host read, it refuses unless they equal the intent's snapshot and
  prepared nonce, replaces the remote summary with the wallet's own call review (refusing when
  the review refuses), refuses a stored intent under the id that froze another transaction,
  merges, and returns only what the validator and replacement rule accept. These rules have
  mechanism tests only (G5 recorded no import case) and need a Bramble generator. Still the
  wallet's: the session check, the active network and the store's capacity; reading the nonce
  of the record's own address (`import_intent` takes a bare felt, as the extension's unpinned
  read does, so nothing in the core binds it to an address); and showing the fee before
  co-signing (the extension's import also returns `feeReview`; the core returns only the
  intent, whose `PreparedInvoke::fee()` the wallet shows). The mobile export must route every
  import through `import_intent`. The import departs from the extension in three ways: the
  record must be the frozen transaction's account by address and network as well as by id
  (`UnknownAccount`; the extension's lookup cannot miss); an authority read of another address,
  network or class is `ReadForAnotherAccount` (no counterpart: the extension builds its read
  from the record); and a read that ends other than `Available` is `AuthorityUnavailable`, the
  extension's fixed fallback sentence, where the extension shows whatever its read threw. A
  stored intent with another snapshot merges as the extension's does: the stored snapshot,
  summary and signatures stay, and every merged signature is checked against that snapshot
  (`Invalid` for a signer outside it), in an import and in a coordination sync alike. Two refusals deliberately differ: a
  non-member deployer is
  refused before any read, and a write answered with another hash is `HashMismatch`. The merge
  and submit deliberately differ too, closing gaps the extension has: `merge_imported` refuses
  another intent (by id, account or prepared transaction) and stops at the threshold (as the
  extension now does, since Bramble #1003), and `SubmitPlan` takes the `SigningIntent` and verifies it rather than trusting loose
  signatures. So does the deployment review, which refuses an address running another class
  (`AccountClassUnrecognised`) where the extension reports it as already deployed; and
  `ProposePlan` applies `require_safe_calls` itself rather than relying on the host's review.
  Both apps deploy, propose, sign, submit and change signers since M18 (Bramble #1049).
- **P2 Activity fee and value when sent.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A2 (a never-seen transaction is not rejected, done #277), A13 (fee backfill, reverted legs, retention).* `ActivityEntry` gains the fee (from the receipt) and
  the value when sent. It already has `network` and `token_address`, which mobile can show
  without a release. The oracle is the extension's `activity-detail.ts`. `PriceBook` has no
  historical price, so the value is either a historical read or recorded at submit time for this
  wallet's own sends; follow whichever the extension does.
  Done: G6 (Bramble #999: `extension-activity-detail.jsonl`, `scripts/mobile-parity-activity/`)
  and the core half (#68); mobile still calls `price_with` before Confirm and renders the texts. The extension records the price at submit time (`activity-valuation.ts`: a fresh
  cached price, only for a public send this wallet made) and reads the fee from the receipt
  during reconciliation, only for its own rows (`origin: "wallet"`). So `ActivityEntry` gains
  `fee_paid`, `submitted_price` and `origin`; the plan reads a settled record's receipt in the
  same pass as its status (`PlanHost::wants_fee`, `record_fee`); `TransferPlan::price_with`
  prices the record from a `PriceBook`; `activity::detail` holds the rules and the row text.
  Found on the way: through starknet.js 10 the extension's `readReceiptFee` refuses every
  receipt (a `ReceiptTx` is not a plain object), so its rows never store a fee; the core follows
  `readReceiptFee` over the node's JSON, and the fixture's `throughProvider` shows the gap until
  Bramble fixes it (#1002, closed 2026-11-22; G7a regenerates the fixture). Sponsored (`feePayer`) and gasless (`userFee`) rows came with P14; the slow-pass fee
  backfill is `ActivityLog::fee_backfill` (A13 in [Parity audit, 2026-12-04](#parity-audit-2026-12-04)).

Wanted (2026-11-20: P3 and P4 by name, P5 with the parity decision):

- **P3 Private-key import.** Wanted: the product decision behind #80. An inbound-only export that seals the key into the vault and never
  returns it. That amends the hard rule that the mobile build exports no raw keys, so the rule
  in `AGENTS.md` changes in the same PR. V1's reader requires the collection the extension seals
  imported keys into to be empty, so it lifts that for this one collection.
  As built: `WalletCore::import_private_key(network, private_key)` (`key_import.rs`) is the
  extension's `wallet.importAccount` for an OpenZeppelin account: the text is read as
  `normalizeFeltInput` then `isStarkPrivateKey` read it (`felt::parse_private_key_input`), Krusty
  gives the public key, the account sits at Bramble's OZ class with no salt, an id the wallet
  holds is refused, and the account becomes active with its key sealed. The extension does not
  keep the key in one of the six unused collections, as assumed above: it seals it in
  `signingKeys`, under an account whose derivation is `imported-raw-key` (no `publicKeyY`), which
  V1 refused by its kind. So the reader accepts that kind, every unused collection stays
  required empty, and mobile's stronger rule for such a record is that its public key and address
  are what its sealed key derives. The session holds imported keys
  (`VaultPayload::imported_keys`); sends, signatures, the privacy viewing key and the network
  projection all take an account's key from `VaultPayload::signing_key`, and adding an account
  skips an index already held as an imported key (the extension's Sherlock 226). Deliberately
  not done: Argent import (releases picked after discovery, or a pasted address re-proved on
  chain), a deployment salt, a wallet made from a key alone (`createKeyVault`), revealing the key
  (the extension's reveal shows it; mobile returns no key), and removal, which the extension has
  for no single account either (hiding works). A vault holding an address-picked import, whose
  address is not what its key derives, is refused like any record that does not re-derive. The
  record's parity has unit tests only: G4 holds no imported key, and a fixture is never written
  by hand. Before a mobile release ships the import, Bramble needs a generator that seals, with
  the extension's own store, a v13 vault holding one imported OpenZeppelin key (an imported Argent
  one too, ideally) beside G4's accounts, for a test that opens it and writes it back unchanged. It must run at a v13 Bramble commit:
  (mobile's reader has opened schema 14 since P7, #116).
- **P5 Stark names.** A sans-IO body and reply judge for name → address and address → name,
  beside `rpc.rs`; the naming contracts are Bramble's catalog data.
  As built: name → address only, the extension's `resolveStarkName`
  (`packages/platform/starknet/src/rpc/stark-name.ts`); address → name has no oracle and is not
  built. `wallet_core::stark_name` holds `normalize` (`normalizeStarkName`: JavaScript `trim`
  and `toLowerCase`, then starknet.js 10.8.0's `isStarkDomain`), `address_request` (the
  `domain_to_address` `starknet_call` at `latest`, calldata the label count, each label's
  `useEncoded` felt and an empty hint, against a contract the caller passes) and `judge_address`
  (`StarkNameAnswer`: a nonzero felt resolves; zero, negative or past the prime is `NotFound`, as
  `canonicalFelt` then `isNonZeroStarkFieldElement` read it; JSON-RPC 20 or "contract not found"
  is `UnsupportedNetwork`; an unreadable or non-felt answer, or an error with no numeric code,
  is `TryNextEndpoint`, the extension's failover; any other node error is `Failed`, where the
  extension throws). `address_request` also refuses what the extension refuses before the call:
  typed text past 128 UTF-16 units (`readStarkNameInput`) and a 48-character label whose
  encoding passes the prime (`CallData.compile` throws). The encoder uses `js::big`; no new
  crypto. `bramble-core` (`stark_name.rs`) holds the mainnet and Sepolia naming contracts as
  constants (starknet.js's `StarknetIdContract`; the generated catalogs do not carry them) and
  exports `stark_name_normalize`, `stark_name_address_request` and `stark_name_judge_address`.
  Departures: the chain-id check and failover stay with the host, as for every sans-IO read
  (mobile reads each endpoint's chain id with `rpc_verify_chain_id` first and never sends the
  call to another chain's endpoint; the extension fails closed when none matches, rather than
  answering unreachable, and mobile should too); the network picks the contract, where the
  extension picks it from the chain id the endpoint reports, which is the same once that check
  passes, and both of Bramble's networks have one, so `UnsupportedNetwork` comes only from the
  node; and the judge is stricter than starknet.js, failing over on a reply to another id, a
  result that is not an array, or an entry that is not a string, which starknet.js would read.
  The extension's own test cases are ported as unit tests (`stark_name_tests.rs`, each citing
  `stark-name.test.ts` by line), with one per refusal branch; no fixture yet, and a Bramble
  generator should write the normalisation, calldata and judging cases from the extension's code.
  Mobile has none yet: its send form asks `stark_name_normalize` whether the recipient is a name,
  and a resolved address must be dropped if the network changed while the read was in flight,
  as the extension's panel does.

Checked:

- **P4 Custom RPC.** Wanted (product owner, 2026-11-20). The extension (`main` at `a01b240c`) keeps
  one override per network in its preferences, not the vault: `rpcOverrides`, network id to URL
  (`isRpcOverrides`, `wallet-model/preferences/preferences.ts`), set and cleared by `setRpcOverride`
  (`settings/src/preferences.ts`: trimmed, empty clears, else `isCustomRpcUrl`, which is
  `isServiceUrl` in `core/service-url.ts`). It defines no network: `networkRpcUrls`
  (`runtime/runtime-state.ts`) tries the override before the bundled endpoints, which stay as
  transport failover. It probes no chain id on save; writes probe every endpoint before signing
  (`withRpcWrite`). With an override and no stored choice, `explorerFallbackAllowed` is off; a
  preferences restore never applies `rpcOverrides`. So the URL grammar is the relay one over
  `https`/`http` (`nostr::relay_url::is_custom_rpc_url`), and `bramble-core` stores `rpcOverrides`
  in `public_store`'s preferences (`rpc_override.rs`), narrowed to `https` as relays are to `wss`.
  A stored override the rule refuses (after a tightened grammar) is dropped on load, as
  `withCanonicalEndpoints` drops one, with that network's explorer fallback kept off
  (`explorerFallbackOff`, the extension's pin of `explorerFallback`); one on an unknown network
  fails closed. `WalletCore::networks` hands the host the bundled records with the override first
  (`networks::with_rpc_override`); chain ids, tokens and explorers never change, and the send
  plan's chain probes still check Krusty's chain id. As in the extension, saving probes no chain:
  a Sepolia URL saved for Mainnet is caught by the host's per-endpoint chain check or, for a
  send, by the plan's probe. `WalletCore::explorer_fallback_allowed` reads the override itself
  (false while locked), so the host cannot pass the wrong answer. The extension's `redactEndpoints`
  is `relay_url::redact_endpoints`, exported to mobile; `NetworkInfo`'s `Debug` leaves out
  `rpc_urls`. Deliberately different: no `http` on loopback (cleartext is blocked on both
  platforms), and a typed URL the parser would respell (case, a default port, dot segments) is
  refused rather than rewritten, since the core has no URL parser. The rules have unit tests only
  and need a Bramble generator. Mobile has none yet. Mobile adoption: endpoints from
  `wallet.networks()`, not `supported_networks()`; keep the per-endpoint chain check; the explorer
  lane asks `wallet.explorer_fallback_allowed(network, preferences)`; pass every transport and RPC
  failure text through `redact_endpoints` before it is shown, logged or reported, and never log a
  `NetworkInfo`; add the settings field. Mobile has no explorer-fallback toggle, so a network
  pinned off by a dropped override stays off.
- **P6 Hidden accounts.** The extension (`main` at `a01b240c`) keeps them in its preferences,
  not the vault: `hiddenAccountIds`, unique canonical account ids, default `[]`
  (`packages/features/settings/src/preferences-accounts.ts`, `isHiddenAccountIds` in
  `packages/foundation/wallet-model/src/preferences/preferences.ts`). Its background
  (`apps/extension/src/background/accounts/account-visibility-ops.ts`) refuses hiding an unknown
  account or the last one a network still shows, and moves off the active account before
  recording the hide; reveal takes any id. Selection prefers a visible account
  (`accountForNetwork`, `runtime/runtime-state.ts`); a hidden one can still be selected. A
  preferences restore leaves the list alone, which mobile, with no preferences restore, has no
  counterpart for. So it lands in `public_store.rs`, and V1's reader is unchanged (G4's
  `vault-v13.json` carries no flag). Mobile has none yet.

Covered already: the vault format (V1, in `v0.4.0`; mobile took it at M14, so a
backup moves between mobile and the extension, unless it holds something V1 refuses: see P7).
Not covered, though this paragraph once said so: token swap. Step 2.7 "Swap" swapped mobile's
dependency; the core has no swap beyond the AVNU route layout `send::call_decode` reads. It is
P11. #990's other gaps are [Parity](#parity), below.

### Parity

Decided 2026-11-20: this comes next, before Phase 3. Parity means every row of #990's table the
extension ships is shipped by both apps, with its logic here and proved against the extension.
The oracle is the extension's `main` at `a01b240c` (v0.10.10, still its head on 2026-11-20).
v0.10.11 is on its release branch and will move the oracle when it merges.

Each step lands as P1–P6 did, in this order: a generator in Bramble writes golden fixtures from
the extension's own code; the mechanism lands in `wallet-core` and Bramble's choices and the
export in `bramble-core`; a tag; then one Bramble PR takes the tag and adds the screens to both
apps. A step is done when that last PR merges. The core stays at most one step ahead of mobile
(Process), so two steps are in flight at most. Sizes are the extension's TypeScript without
tests, as a guide to the oracle, not to the port. Placements are proposals, confirmed when a
step starts.

Foundations, which the features need, and Ledger, which needs only the first:

- **P7 Vault: all of v13, then v14.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A15 (adding accounts after onboarding), and the Ready notice's "Back up key" under its decisions.* V1 reads only what mobile writes and refuses a vault
  holding anything else, so a backup from an extension with a dapp grant, a Ledger account, a
  shadow account or a multisig viewing key does not open on mobile, and P8, P15 and P16 have
  nowhere to store. Port the rest of the extension's validators
  (`packages/platform/vault/src/schema/`, 1,106 lines), so the reader accepts every v13 vault
  the extension accepts and writes back unchanged what it does not use. Then follow v0.10.11's
  schema 14. #990 says that step changes only the number; it does not: on `release/v0.10.11`
  it adds account provenance (`schema-provenance.ts`, with a migration). Oracle: G4 extended to
  a vault with every collection filled, then the same at 14.
  As built, first half (v13; its stronger rules no longer refuse a vault but keep a record, see
  "Matched to the extension" below): the reader accepts the vaults the extension's v13 validator
  accepts, except those it refuses whole for one of mobile's stronger rules: a vault with no
  phrase (`mnemonic: null`: a Ledger-only or key-only wallet; mobile has no phrase-less wallet);
  a phrase record off mobile's three ladders (both index fields stepped), past a `u32` index or at
  the reserved agent index; an OpenZeppelin record at a class other than Bramble's; any record of
  a kind mobile operates that does not re-derive from its key, including an `imported-raw-key`
  record whose address is not what its key derives (the extension's Argent import at a picked
  address, see P3); more than 128 records; and the grammar cases below (origins, number literals,
  repeated keys, lone surrogates). `vault_wire.rs` is the schema's records as serde types
  (unknown keys refused; an optional key absent or set, never `null`, which V1 let through for
  `deploymentSalt` and `publicKeyY`; `activeAccountId` and `mnemonic` present), `vault_rules.rs`
  is `isVaultV13` rule for rule (every account kind, Ledger paths, the signing-key bindings with
  keyless Ledger records, origin grants, imported phrases and their bindings, Ledger viewing keys,
  shadow-account scopes, multisig viewing keys and conflict marks, the extension's devnet), and
  `vault_budget.rs` is `isJson`'s provider budget as `isVaultV11` applies it. Both run on every
  open and every write, so mobile neither opens nor writes a vault the extension refuses; a write
  past the budget fails with the extension's `vault storage limit reached`. Mobile operates only
  the records it holds keys for, its phrase's `starknet-bip44` and `argentx-bip44` records and
  `imported-raw-key` ones on Mainnet and Sepolia, under the stronger rules above (every record,
  y-coordinate and sealed key re-derived). Every other record (a Ledger account, one derived from
  an imported phrase, one on `SN_DEVNET`), its sealed key and the six collections are
  `VaultPayload::kept`, outside `accounts`, so no list, selection, signature, send or privacy read
  reaches them, and every write puts them back where they were (records at their positions,
  signing keys in the vault's order); a new record never takes a kept record's id, and the
  address-poisoning check trusts a kept record's public address on its network as the person's
  own, as the extension's `ownAccounts` does (`VaultPayload::own_addresses`). "Unchanged" means
  equal as JSON, as G4's test already compared V1's records: object key order (alphabetical here,
  insertion order in the extension) and string escapes may differ, nothing else. Where the port's
  grammar is stricter than the extension's: an origin is held to the shared endpoint grammar (no
  IDN or other host the WHATWG parser accepts beyond letters, digits, `-` and `_`; at most 2,048
  characters), a number to a plain integer literal (`1.0` and `1e0` are refused), and serde
  refuses repeated keys and lone surrogates that `JSON.parse` takes. One gap the other way: an
  origin with an `xn--` label that is not valid punycode passes the hand grammar where the
  extension's URL parser refuses it. A vault whose active account is a kept one opens with no
  active account until one is picked or the network switch picks one, and a vault holding a
  phrase and only kept records opens as waiting for discovery ("Find your accounts"); the product
  owner kept both (2026-11-22). Unit-tested only
  (`tests/vault_v13_kept.rs`, `vault_v13_rules.rs`, `vault_v13_accounts.rs`,
  `vault_v13_poisoning.rs`: the extension's own validator cases, moved onto G4's payload in test
  code): G4 holds none of these. G7b (Bramble #1033) extended it with every collection filled,
  sealed by the extension's own store at a v13 commit (`vault-v13-full.json`), and
  `vault_migration.rs` opens it and writes it back unchanged (#116).
  As built, second half (v14, #92): the reader accepts the extension's schema 14
  (`release/v0.10.11` at `62db6fc10`) beside 13. `isVaultV14` is v13's rules over the rest and
  `validAccountProvenance` over the new optional `accountProvenance` (`vault_provenance.rs`):
  absent or an object, keyed only by ids of accounts the vault holds, operated or kept, each
  `created` or `imported`; `null`, an array, another origin, and the key in a v13 vault are
  refused. As in the extension the map is outside the JSON budget; its parse stops past mobile's
  128-record cap, and a repeated key is refused where `JSON.parse` keeps the last. There is no
  migration while the released extension (v0.10.10) reads only 13: a vault is written back at
  the schema it was read at, in a container of that version (the payload's schema must equal
  the container's), and a new one at `NEW_VAULT_SCHEMA`, 13. Done since #116 (`v0.8.0`), once
  v0.10.11 shipped: the constant is 14 and a v13
  vault opened is raised to 14 with no provenance and written back on unlock, as the
  extension's migration does. At 14, mobile records origins as the extension's service does:
  `created` for `add_regular_account` (and a new wallet's first account), `imported` for
  `import_private_key`, the source's origin (or none) for the network switch's projection, none
  for a restore from the phrase; every other entry, a kept record's included, is written back
  unchanged, and a failed write rolls the map back. Unit-tested only (`tests/vault_v14.rs`,
  `vault_v14_writes.rs`), over G4's payload in test code; G7b's v14 G4, sealed by the extension's own store
  (`vault-v14.json`), is read by `vault_migration.rs` (#116). Left for P16: per-account origin revocation
  (`withoutOriginAccess`).
  Matched to the extension (product owner, 2026-11-22: mobile opens every vault the extension
  opens): mobile's stronger rules decide which records mobile operates, never whether the vault
  opens. `vault_admit` re-derives each record mobile could operate; one that does not re-derive
  (a picked address, a key or y-coordinate that does not match, a coordinate, class or index
  mobile does not derive) or that comes past `MAX_ACCOUNT_RECORDS` (128, the bound on unlock
  work; the extension's only bound is its budget) is kept, as a Ledger record is, and
  `unusable_accounts` lists every kept record with its reason (`UnusableReason`: Ledger, an
  imported phrase, another network, not derived here), so the host shows it as not usable on
  this device rather than missing. The provenance map is bounded by the budget's array length
  (4,096) instead of 128. A Ready record whose sealed key an earlier Krusty derived
  (`ready-key-drift.ts`: Krusty 2.0 and earlier kept the ETH key's leading zero bytes, about 1
  phrase in 256) is operated with that sealed key, as v0.10.11 keeps signing with it, when the
  record is what the key places; the key is held in the session beside imported keys
  (`VaultPayload::held_keys`), the network switch seals a copy under the projection as
  `deriveNetworkAccount` does, and `AccountRecord::pre_fix_ready_key` tells the host to warn as
  the extension does. Only Ready's records are held this way; any other record whose sealed key
  is not the phrase's is kept. A vault with no phrase opens since P8 (#132). Still
  refused: the stricter grammar above. Unit-tested (`tests/vault_match.rs`), over vaults built in test code.
- **P8 Ledger.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: current; one decision (the extension's own stale transport handle, #994).* Straight after the vault step: the extension ships it to every user (#990's
  "trusted testers" is wrong), so a Ledger user cannot use mobile at all until this lands. The
  device protocol and session as sans-IO APDU exchanges: `packages/platform/ledger-protocol/`
  (1,096) and `background/ledger/` (847). The transport is the app's (the extension's is
  `ledger-browser`: Web Bluetooth, WebUSB, WebHID), and how a phone reaches the device is an
  Open question to answer while P7 is in flight. Needs P7, for the vault's Ledger accounts; its
  golden transcripts come from Ledger's Speculos emulator, so no test needs a device.
  As built (`v0.9.0`):
  - the device protocol (#101), and one signature verified through Krusty before it can be used
    (`ledger::DeviceSigning`, #123): the app version, then the key at the path against the
    account's (`wrong-device` before the person confirms), then `signHash`;
  - signing inside `Plan` (#123): `Plan::with_device` hands the invoke's and the deployment's
    hash to the device as `SendStep::Device` APDUs; a refusal parks the plan at `DeviceRetry` as
    the extension's panel parks a request, a lock stops the device before it asks the person,
    and `PlanHost::sign` is refused for a device account;
  - Ledger records operated (#126): `KeySource::Ledger` when the stored key places the address,
    flagged `AccountRecord.ledger`, carried across a network switch with no key;
  - a vault with no phrase opened, a Ledger-only wallet created and a Ledger account added
    (#132: `create_ledger_wallet`, `add_ledger_account`, `has_recovery_phrase`); everything that
    needs a phrase fails closed through `VaultPayload::phrase`;
  - the key picker (#135): `LedgerKeyReader` reads a page of up to five keys and
    `ledger_account_candidates` places their addresses.
  - the device OS gate (#199, `v0.11.0`): `LedgerOsGate` (over `wallet_core::ledger::OsGate`) runs the
    extension's `readLedgerOsAndRestoreStarknet` and `assertLedgerFirmwareReady` as one
    sans-IO sequence the apps call at the start of the connect flow. It reads the open app,
    closes it if it is not the dashboard, reads the OS, reopens Starknet, and checks the model
    and version against `LEDGER_OS_MIN`. After each close or open, the host reconnects to the same
    device when the step asks it to.
  Deliberate departures from the extension: the app version is read on every signature. A
  Ledger deployer signs an Argent multisig's deployment on its device (#138).
  Refused as the extension refuses them (read 2026-11-27 at Bramble `release/v0.10.12`,
  `c29b13d`, and `main`): a Ledger account's private balances (`PrivacyError::LedgerAccount`;
  the extension's `strk20-op-context.ts` answers "Private balances are not available for Ledger
  accounts", and its vault reads a cached `ledgerStrk20ViewingKeys` entry, scheme
  `ledger-strk20-typed-data-v1`, that nothing but its tests writes: the device ceremony that
  would derive one is a TODO there, with no typed data defined), and Nostr coordination for a
  wallet with no phrase (`vault/src/service/nostr.ts`: "Nostr coordination requires a
  recovery-phrase wallet").
  Merged since `v0.9.0` (2026-11-26):
  - golden transcripts (#162, from Bramble #1061): `extension-ledger.jsonl`, the extension's
    client against app-starknet 2.4.3 under the digest-pinned Speculos image, seeded with the
    parity phrase, replayed by `ledger_parity.rs` through the version gate, keys at both schemes,
    `DeviceSigning` (approved, rejected, wrong device), `KeyEnumeration`, the picker, and a
    Ledger transfer and deployment in `Plan`. Manual (`bun run mobile:ledger`: Docker and the
    vendored app), so nothing checks it for drift; the plan signatures are over the core's own
    hashes, and the below-minimum version reply is written by the generator. Bramble #1061
    merged it unchanged (`cd1a18a`);
  - one device-signing machine for every Ledger signature (`ledger::HashSigning`, #163), which
    `plan_device` now drives, and co-signing a multisig intent on the device (#163:
    `WalletCore::sign_multisig_intent_on_device`, `MultisigDeviceSigning`). The host names an
    intent, never a hash; the extension's per-signer claim (`claimOperation("sign", ..)`,
    `OperationClaim`) is ported, released once stored rather than kept; the intent is read again
    before the device is asked, before a retry and before storing. Proposing signs nothing;
  - gasless on the device (#164, stacked on #163): `Plan::sign_relay` signs only a
    `CheckedQuote`'s hash, `GaslessFee::advance_device` drives it, and the relay row is journaled
    before the execute as for a software account. As in the extension, nothing stops two gasless
    submissions started before either journals from both signing; mobile's `relay_pending` is
    read only when offers are made.
  - a Braavos Ledger account (decided 2026-11-27, product owner: parity): added at Ready's
    scheme and Braavos's deployment class only once its address is deployed or holds a known
    token (`ledgerStoreRefusal`: `wallet_core::accounts::activity`, the host's reads from
    `ledger_account_activity_requests`, passed to `create_ledger_wallet` and
    `add_ledger_account`), and deployed with its extended authorization signed on the device,
    the parameters' hash then the transaction's, for both estimates and the write
    (`SignFor::BraavosParams`), as `braavosDeploySignature` asks the device. Tested against the
    extension's Braavos deployment capture with a scripted device, and against a golden device
    transcript: `extension-ledger.jsonl`'s `braavosDeploy` line (Bramble #1079), the extension's
    own deployment with every hash signed on Speculos, replayed by `ledger_parity.rs`.
  Left here: nothing to port for a Ledger account's private balances or a Ledger-only
  wallet's Nostr coordination; the extension refuses both (above), so mobile refuses them too
  until the extension ships them. The P8 asks of 2026-11-27 assumed the extension signs the
  viewing key on the device and might coordinate without a phrase; it does neither. When the
  extension defines its viewing-key ceremony (`ledger-strk20-typed-data-v1`: the typed data
  bound to account, chain and pool), port it here, Krusty deriving the key, before P15 can run
  on a Ledger account. Ledger's Bluetooth framing is in the core
  (`ledger::ble`, D1 amended); later, not needed for parity: Android USB. In Bramble: the
  screens (connect over each app's Bluetooth shim and the core's framing, pick, sign) are
  #1072, merged, built on `v0.10.0`; the OS gate (#199) and Braavos import followed in #1101 on
  `v0.12.0`.
- **P9 Call batches.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A3 (the gateway's refusal of a broadcast, done #280), A12 (the node's reason); the `fast` fee speed under its decisions.* `send::Kind` is a transfer, a deployment or a refresh; a single-signer
  account cannot submit arbitrary calls. Swap, staking, a revoke and a dapp's invoke all do. Add
  an invoke kind to `send::plan::Plan` whose review is the one multisig already has
  (`send::multisig_review`, `send::call_decode`). The oracle is the extension's submission
  (`packages/platform/starknet/src/rpc/rpc-submit.ts`) and its call checks
  (`packages/features/transactions/src/routing/verify*.ts`); neither has been read for this
  plan, so the step starts by reading them.
  A broadcast error with no numeric code is `WriteAnswer::Indeterminate` (`judge::write`, #285),
  as `isTransportRpcError` reads it in `runRpcBroadcast`: only a node that answered gives a code,
  so the write may have gone. A multisig write reads its fee-expiry text only on a coded error.
  As built (exported with X2+X3, #106): the extension has one submission path. Its ERC-20
  send is `submitInvokeTransaction` with one call (`submitErc20Transfer`, `rpc/rpc.ts`), and
  every family is a starknet.js `Account` with `cairoVersion: "1"` (`krustyAccount`), so a batch
  is the transfer path with N calls in the same `__execute__` encoding. `Kind::Invoke` therefore
  rides the transfer's steps unchanged (probe, review estimate, submit re-estimate under the
  reviewed ceiling, automatic deployment, sign, write, hash check, record), reading its calldata
  from `Plan::invoke_calldata`; `calls::execute_calldata` is the one encoder for the transfer,
  the batch and a multisig proposal. Before it signs a batch the extension checks, besides what
  the transfer path already does: a non-empty batch ("No calls to submit", `rpc-submit.ts`);
  `refuseOnPoisonedRecipient` (`verify.ts`), which every caller applies (swap, staking, NFT,
  transfer, STRK20, dapp); and, for a dapp's invoke only, `refuseOnAccountSelfCall` ("Dapps
  cannot call the wallet account contract itself") and `readProviderInvokeCall`'s bounds and
  grammar (`INVOKE_LIMITS`: 16 calls, 4,096 felts a call, entrypoints
  `^[A-Za-z_][A-Za-z0-9_]*$` of at most 64). `send::invoke::Invoke::reviewed` is the only way to
  build a batch: it applies all of them to every batch (the core cannot tell who built one),
  reviews it with `multisig_review::summarise_calls` (the ordinary-call half of the multisig
  review, now shared), and compiles the calldata; refusals are `InvokeRefusal`, with the
  extension's sentences where it has them. The plan re-applies the context-free rules at start
  (`invoke::check` against its own account and `Policy`, and the batch's sender and network), so
  a batch reviewed for another account or network, or a looser policy, fails
  `PreparationUnavailable` before any request. The two counts are Bramble's (`MAX_INVOKE_CALLS`,
  `MAX_CALL_CALLDATA_FELTS` in `SEND_POLICY`); the fee margin and headroom are the transfer's.
  A pending record is
  `PendingKind::Invoke`, mobile's row `ActivityKind::Invoke`, summarised as the review is.
  Departures: the self-call refusal, the bounds and the grammar apply to every batch, not only a
  dapp's; a poisoned payee refuses at `Invoke::reviewed`, where the dapp path lets the flag ride the
  approval card and refuses at execution (Sherlock 140: an instant refusal tells the site whom
  the person trusts), so P16 must not relay that refusal to the site before the person acts; the
  trusted set is fixed when the batch is built, where the extension re-reads it at execution
  (as for the transfer kind).
  The review keeps every call (#91): `Invoke::calls` is each call's `decodeCall` kind and
  summary (`call_decode::decode_call`, `CallKind`) and the annotation flags `verifyCalls` raises
  on it (`send::review_flags`: `unknown-contract`, `unlimited-approval`, `operator-approval`,
  `self-transfer`, `token-contract-recipient`, `foreign-beneficiary`, `undecoded-swap`, as
  `RiskFlag` with the extension's sentences); `Invoke::flags` is the card's deduplicated list,
  and `Invoke::summary` stays the multisig review's line. The approval rules run over the whole
  batch, `approve` replacing a pair's running total, an increase adding, a decrease subtracting
  (clamped at zero, never a grant), seeded from the wallet's own allowance log for the acting
  account on its network and a trusted token only. `Invoke::reviewed` takes the whole
  `ReviewContext` (trusted tokens and collections, the trusted set, pinned contracts such as a
  router or pool, the token contracts, Bramble's `known_token_addresses`, and the allowance
  log). It is the only constructor (#96 removed `Invoke::new`, which under-warned), and the
  review card reads the signed batch's flags from `Plan::risk_flags()`. `reviewed` also reads
  the batch's allowance changes (`allowanceChangesFromCalls`, with the lists the review read,
  `Invoke::allowance_changes`); the plan's pending record carries the amount and token a
  builder named for the row (`ActivityAsset`, `PendingKind::Invoke`): the extension files a
  batch's approvals and then its row for any hash that may be on chain. The row is written
  before the write leaves; the approvals wait for its answer and are filed once, under the
  signed hash, for any answer but a node's refusal (accepted, a different hash, or lost:
  `PlanHost::record_allowances`), and the host files them with
  `allowances::calls::record_changes`; only a transfer's row has a direction. The builder names the activity row (`with_activity_summary`, clamped
  as `clampActivitySummary`; `with_dapp_origin`, "<origin> submitted N call(s)" from the
  batch's own count and `activityOrigin`), falling back to the review line; it rides on the
  `Invoke` the plan already binds to its account and network. Departures: each flag is attached
  to its call; `address-poisoning` refuses instead of flagging; the standing totals are filtered
  in the core rather than by the caller; an empty activity text keeps the review line. Not
  ported: fee affordability with an amount (the invoke kind reads no STRK balance) and the
  approval queue's summary bound (P16). `RiskFlag` is not the transfer's `ReviewFlag`; the two
  meet at export. Not ported, as
  for the transfer: the `fast` speed, a SNIP-36 proof (P15) and the approval queue's review
  budget (P16). Selectors come from Krusty (`kms::selector`, K2). Evidence: every transfer capture
  (OpenZeppelin, Ready, Braavos) driven as a one-call batch puts the same requests on the wire
  and signs the same hashes (`transactions_invoke.rs`); the multicall, its refusals and failure
  paths, and the extension's `verify*` and submit cases, have unit tests only and need a Bramble
  generator (a multicall and a refused batch through `submitInvokeTransaction`). No UniFFI
  export signs arbitrary calls: it arrives with its first reviewed consumer (P11–P13, P16).

Features, smallest and least dependent first:

- **P10 Activity filter and CSV export.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A13 (activity upkeep).* `transactions/src/activity/activity-csv.ts`, and the
  filter in `wallet-ui`'s `portfolio/activity-filter.ts`. Small, and no longer left to the apps:
  two apps would write it twice.
  As built (core half, against Bramble `a01b240c`): `activity::csv::activity_to_csv` is
  `activityToCsv` cell for cell (the header, every cell quoted, the formula guard of
  MCW-V09-123 on every cell, the rebuilt transfer summary, `\n` between rows and none after);
  the value column shares `activity::detail::submitted_value` with the expanded row, so the two
  price the same rows. `history::filter` is the feed's filter, amount sort and stale-axis
  reset (`ActivityFilter`, `activityFilterOptions`, `activityTokenKey`, `activitySearchIndex`,
  `activityRowMatches`, `activityAmountComparator`, `reconcileActivityFilter`), and
  `history::party` the summary above a search that names one counterparty
  (`activityPartySummary`, `activityPartySummaryParts`, with unbounded `bigint` totals): the
  extension writes each row's facts onto its DOM node and filters and summarises the nodes,
  the core reads the same facts off the `ActivityEntry` through `activity_row_model`.
  `bramble-core` exports `activity_csv` (the text; the host writes and shares the file),
  `activity_csv_file_name` (`bramble-activity.csv`, Bramble's), `activity_filter_options`,
  `reconcile_activity_filter`, `filter_activity`, `activity_party_summary` (none while the
  search is blank, as in `activity-ui.ts`) and `activity_party_summary_parts`.
  Found on the way: `activity_row_model` resolved a row's tracked token by symbol alone, where
  `activityTrackedToken` also requires the recorded token address to be that token's
  (Sherlock 249); `activity_tracked_token` now follows it, so a spam contract recorded under a
  tracked symbol no longer takes the tracked token's logo or decimals. The golden row fixture
  passes unchanged. Departures: an axis's `all` is `None`; the explorer link comes from the
  caller's network catalog. Left out: `activityContacts` (it reads preferences; the host
  passes the contacts a search resolves) and `activityExportToast` (screen copy). The
  extension's export is one account's whole feed, unfiltered. Tested: the
  extension's own cases for these files are ported with their expected strings, plus the
  branches they leave out; G7a's `extension-activity-feed.jsonl` (Bramble #1013, #1016) holds
  the CSV, the filtered rows and the summary over one feed, read by `activity_feed_parity.rs`
  (#109).
- **P11 Token swap.** The AVNU quote and build as sans-IO bodies and reply judges, like the price
  book's: `transactions/src/swap/` (420), `wallet-model/src/swap/` (319) and the background's
  `transactions/swap-{inputs,preparations,build-policy,value-check,ops}.ts`. Needs P9.
  As built (#90; exported by X4, #107, fixtures G7f; screens M20): `crates/wallet-core/src/swap/`.
  `PendingQuote::new` applies `readSwapQuoteInput` and `swapPair`'s rules and builds
  `getQuote`'s GET (the query in the extension's order, the `swap` body cap and the 15 s
  deadline); `judge` is `readQuote`: the first quote, every field in its grammar, pinned to the
  requested pair and amount. `SwapQuote::prepare` applies `readSwapPrepareInput`'s quote id and
  slippage rules and `reviewedMinBuyAmount` (exact over u256), and builds `buildCalls`' POST;
  `PendingBuild::judge` checks the envelope (this network's chain id, 1–4 calls, counted before
  any is read) and `readCall`, then `buildPolicy` (one exact `approve` of the sell token to the
  router the wallet pinned, no direct transfer, one `multi_route_swap` on that router whose
  route, decoded by `send::avnu_route`, sells, buys, pays and floors exactly as reviewed, with
  an integrator fee of at most 100 bps), then `Invoke::reviewed` with that router the one
  pinned contract (#96). `SwapPreparation` carries the per-call review lines (the route's
  is wallet-authored: "Swap … for at least …, paid to …"), the review's flags and the route's
  minimum, and `into_invoke` releases the batch only to the account and network it was
  prepared for, consuming it (the store's one-time claim). The batch names its own activity
  row ("Swap … for ~… via avnu", the amount sold and the sold token) and carries the router
  approval for the allowance log.
  `SwapQuote::value_delta_percent` is `walletSwapValueDelta` over the price book's view. Every
  number and pin is `SwapPolicy`, Bramble's in `bramble-core`'s `swap::SWAP_POLICY`.
  Departures: a quote is a bound value, so preparation takes no quote id or buy amount from the
  screen; malformed felts in a build refuse as "invalid swap call" where the extension's
  harness reached the policy; amounts of 2^256 and above refuse at the input; no fee is
  estimated at preparation (the plan's review does it); no preparation store or digest (the
  host holds the value), and no expiry, as in the extension; the poisoned-payee refusal runs
  when the build is judged, not again at execute (the policy already refuses every transfer
  and any payee but the account). Not ported: `listTokens`. Tested with the
  extension's cases and sentences, and not checked against live AVNU replies; G7f's
  `extension-swap.jsonl` drives the extension's real handler for the quotes, builds and refused
  builds, read by `swap_parity.rs` (#109).
- **P12 Allowances.** Discovery, scan, records, retention and the revoke call:
  `transactions/src/allowances/` (1,916). The revoke needs P9.
  As built, the read side (exported by X3, #106; fixtures G7e, `extension-allowances.jsonl`): `crates/wallet-core/src/
  allowances/`. `record` is the record, its id and scope, `isAllowanceRecord`'s rules on load
  and the unlimited cut-off (2^128 - 1); `retention` is `keepLargest` and `trimToTotal`, ranked
  across tokens by the decimals of a caller's trusted `RankToken`s; `store::AllowanceLog` is the
  log over `host::Storage` (`record`, `apply_delta`, `remove`, `settle_revocations` with revoke
  outcomes, `list` newest first), the extension's array of records under the policy's key. The
  log is plain local storage in the extension (`bramble:allowances`, `docs/WALLET_STORE.md`),
  neither vault nor backup, so no record crosses between mobile and the extension; the shape
  matches so the extension's own value reads unchanged in Phase 3. `discovery` is
  `decodeApprovalEvent`, `parseAllowanceAmount`, `mergeAllowanceViews` and the background's
  `outstandingAllowances` and `listingNotices`; `scan::ExternalAllowanceScan` is
  `collectExternalAllowances` and `tracked::TrackedAllowanceRead` is `collectTrackedAllowances`
  (with `tracked_pairs`, `readTrackedAmounts`' lower-bounds-first order), both one call at a
  time as the extension awaits them, under `HistoryScan`'s `next_calls`/`accept`/`restart`/
  `finish` contract and `ScanStep`, judged by `portfolio::wire::classify`. Every bound, cap and
  the storage key are `AllowancePolicy`, set in `bramble-core`'s `ALLOWANCE_POLICY`; the
  extension has no known-spender labels. Departures: amounts are `U256`, so a stored amount
  above 2^256 - 1 is dropped on load (the extension's 78-digit rule keeps it; no extension
  writer produces one); a record on devnet is dropped (`NetworkId` has none); an event without
  a `keys` or `data` array, or a continuation token over `HistoryScan`'s 4 KiB, fails over
  where the extension's handling varies by shape; a tracked pair whose token or spender is not
  a non-zero felt is skipped rather than sent; a stored value that is not JSON reads as empty,
  as a non-array does; the mutation queue is `&mut self`. The listing's orchestration stays the
  wallet's, as in `allowance-ops.ts`: which scopes (the account and the multisigs it signs
  for), dropping watched NFT contracts, reading revoke outcomes before readings, settling, then
  merging.
  The revoke and the write side followed (#89; exported by X3, #106; screens M19):
  `allowances::calls` is `allowances.ts` and the background's `allowance-recording.ts`
  (`decode_allowance_call`, `approved_asset_kind`, `allowance_changes`, `record_submitted`
  and `record_changes` under an `AllowanceOwner` that names the network, best effort per
  change, and `standing_allowance_totals`, the one copy the reviewer's unlimited-approval
  rule reads, #96: fungible contracts only, the account id compared canonically); `allowances::revoke`
  is `allowanceTarget` and `handleRevokeAllowance`'s rules: `RevokeTarget::resolve` (the id
  grammar and 240-character cap, a record this account owns on this network or an id naming
  its own pair, the watched-collection refusal), `confirmation_pair` (`isRevokableErc20`'s
  `allowance(owner, spender)` read, handed to the host as one `TrackedAllowancePair`), and
  `invoke`, which holds the account to the binding it was resolved for, checks collection and
  fungibility again, and hands `approve(spender, 0)` to `send::invoke::Invoke::reviewed` with
  no pinned contract, as `verifyCalls([call], trusted)` (so a token known only from the read
  still warns as an unknown contract); the activity line is the review's summary, and the
  zero approve reaches the log once the write may be on chain (`PlanHost::record_allowances`),
  which marks the grant `revoking`. `revoke_outcomes` is the background's `revokeOutcomes`
  over `ActivityEntry` rows (this wallet's own rows in the revoking scope and network,
  canonical hash). The extension revokes ERC-20 allowances only; operator and NFT approvals are
  refused, not revoked. `settle_revocations` now indexes readings and outcomes once. Departures:
  the refusals are checked again at build time; a stored record whose network disagrees with
  its account is refused; message parsing, the fee round trip and the lost-reply rows stay the
  wallet's and the plan's. The export and the generator that this paragraph once listed as
  remaining are done (X3 #106, G7e, `allowances_*parity.rs`).
- **P13 Staking.** Positions, the validator directory, calls and their review:
  `transactions/src/staking/` (1,062) and `background/staking/` (1,150). Needs P9.
  As built (#93; exported by X5, #110; fixtures G7g, `extension-staking.jsonl`; screens M21):
  `crates/wallet-core/src/staking/`. `decode` is `staking-decode.ts`: the staking contract's
  and a pool's replies, `None` for any shape off the layout, and `verify_staking_pool` (the
  staking contract lists the pool for the staker and token, and the pool's own parameters name
  the same staker, contract and token). `read::StakingRead` is `staking-reads.ts` over
  `readAtPinnedBlock`: the facts (active tokens, exit window, rewards in STRK), then each
  pair's staker and pool reads, all pinned to one accepted block, re-pinned on "Block not
  found" at most three times and replayed per endpoint, under `HistoryScan`'s contract. The
  `StakingReading` it yields is bound to its account and network, and every consumer refuses
  another's. `coverage`, `directory` and `positions` are Starkscan's coverage rule, validator
  directory and positions as requests and strict judges: body cap before parse, every array
  bounded before it is walked, malformed answers refused whole, the directory's own order
  kept. `view` is the overview and "Your stakes" rows (`staking-row-view.ts`), incomplete
  whenever a candidate is untracked, inactive, unverifiable or over the read cap. `calls` and
  `review` are `staking-calls.ts` and `staking-review.ts`. `prepare` is the rule half of
  `staking-action.ts`, `-inputs.ts` and `-preparations.ts`: input rules, then calls built from
  a verified reading and reviewed by `send::invoke::Invoke::reviewed` with the verified pool
  the one pinned contract (#96), frozen in
  `StakingPreparations` for one claim bound to the account and network and refused once
  staking is off. Bramble's choices are `bramble-core`'s `staking::STAKING_POLICY` (Mainnet
  only). The batch names its own activity row (`stakingActivitySummary`, the amount entered,
  and the rewards token for a claim or the staked one otherwise) and a stake carries its
  exact-amount approval of the pool for the allowance log. Departures: fee freezing
  and the execute-time trusted-set re-check are the plan's (as P9); a claim's row names the
  reading's rewards token where the extension hard-codes STRK; a stake also needs a second
  reading from the bundled endpoints (never the RPC override) naming the same pool
  (`PrepareContext::check`, `StakingPreparation::check_next_calls`), where the extension trusts
  one node to choose the contract the stake is approved to; preparation ids are a counter and there is no time expiry
  (the extension has none); the website hostname is hand-parsed and stricter than WHATWG
  (display only); amounts are exact integers; a staker is read once per pinned read. Not
  ported: message envelopes, the shared Starkscan cooldown (`history::starkscan::cooldown_ms`
  serves). The generator, export and screens once owed here are done (G7g, X5 #110, M21).
- **P14 Gasless and sponsored transactions.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A17 (sponsored account deployment), A18 (a site's outside execution as a relay row).* `transactions/src/gasless/` (1,818) and
  `routing/{outside-execution-*,paymaster-http}.ts`: a SNIP-9 v2 outside execution the gateway
  builds and the wallet checks before signing (its calls, the fee transfer, the ceiling, the
  window), and the paymaster's bodies and replies. The extension checks the hash with
  starknet.js; Krusty 3.1.0 hashes SNIP-12 messages (`compute_typed_data_message_hash`), and
  whether the two agree on this message is for the fixture to show. The core adds no hashing of
  its own. Adds the sponsored and gasless activity rows P2 left out.
- **P15 STRK20 submission.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A1 (lookalike spender in a private invoke, done #274), A5 (privacy set up by another wallet, done #275), A19 (a site's STRK20 requests); routing per network, 429 retries and multisig recovery's maturity record under its decisions.* Activate, shield, unshield and private send; then shadow accounts
  and multisig STRK20. The largest step: `packages/features/privacy/` (9,279) and
  `background/privacy/` (5,872), over the read plan 2.4d ported. The extension proves through a
  vendored JavaScript SDK (`scripts/vendor-privacy-sdk.ts`); D3 settled on 2026-11-23 that mobile
  embeds the same pinned SDK (Road to parity), and the spike below says how. D3's amendment
  (2026-11-26, #182) ports the SDK's client to Rust instead: see "P15 port" below.
  A Ledger account is refused throughout, as the extension refuses it (`strk20-op-context.ts`,
  `strk20-register-ops.ts`, `strk20-approval-staging.ts`: "Private balances are not available
  for Ledger accounts"); see P8.

  **P15 spike findings (2026-11-23).** Read from Bramble `main` (`a01b240c`) and
  `starkware-libs/starknet-privacy` at the extension's pin (`b40bf109`); nothing was built or run.
  Superseded in part by D3's amendment (2026-11-26): the runtime recommendation, the trait, the
  PR plan and PR 1's engine slice; what they say of the SDK itself (secrets, surface, network,
  licence and pin) still describes what the port follows.
  Paths are Bramble's (`privacy/src/` is `packages/features/privacy/src/`, `background/` is
  `apps/extension/src/background/`) unless they start `sdk/` (upstream) or `crates/` (here).
  - *Secrets.* The account private key never reaches the SDK. The SDK's one signing call is
    `signer.signTransaction([{pool, "compile_actions", calldata}], ..)` while it builds the proof
    invocation (`sdk/src/internal/proof-invocation-factory.ts:148-161`), and the extension's signer
    ignores the transaction details and signs the SNIP-12 `CallSet` digest it recomputes itself from
    the calls, chain and account (Poseidon over fixed type hashes;
    `privacy/src/policy/call-set-signer.ts:41-91`; every other signer method throws, :93-107)
    through the vault's Krusty boundary or, for a multisig, the threshold aggregate `signCallSet`
    (`privacy/src/sdk/official-sdk-transfers.ts:17-49`). That is the "protected signing": the key
    stays behind `signHash`. The STRK20 viewing key does reach the SDK, as hex, through
    `viewingKeyProvider.getViewingKey` (Krusty's `deriveScopedStrk20ViewingKey`, derived lazily with
    the unlock checked before and after, `background/privacy/strk20-account-context.ts:94-124`); the
    SDK holds it as a `bigint` it cannot zero and sends it in plaintext to the discovery service
    (`viewing_key` in `/v1/sync/*` bodies, `sdk/src/internal/indexer-discovery.ts:162-378`) and to
    the prover inside `compile_actions` calldata `[user, viewing_key, actions]`
    (`sdk/src/internal/proof-invocation-factory.ts:132-136`), which the extension accepts
    (`privacy/src/sdk/official-sdk-preparation.ts:128-134`). OHTTP hides it from the relay, not from
    the gateway. Note randomness and salts are made inside the SDK (`sdk/src/utils/crypto.ts:80-94`,
    `getRandomValues`); channel keys and nullifiers are Poseidon of the viewing key
    (`sdk/src/utils/hashes.ts`). The extension's boundary
    (`background/privacy/strk20-approval-execution.ts:5-8`: "No SDK private-state operation,
    protected signing, or proving happens before this boundary") re-resolves the account, grant and
    network after consent, refuses Ledger accounts
    (`background/privacy/strk20-op-context.ts:247-256`) and hands the side panel neither key nor
    proof. On a phone, then: the account key and the signature stay in Rust; the viewing key, the
    actions and the SDK's note set cross into the runtime, and the viewing key leaves the device in
    any design.
  - *SDK surface.* The extension calls `createPrivateTransfers({account: {address, signer},
    viewingKeyProvider, discoveryProvider, provingProvider: {url, chainId, nodeUrl,
    requestTimeoutMs, retry, ohttp?}, poolContractAddress, shadowAccountAnonymizerAddress?})`
    (`privacy/src/sdk/official-sdk-transfers.ts:63-85`), and on its result `discoverNotes`,
    `discoverRequirement` (`SetupRequirement`: Register, SetupChannel, SetupToken, Ready, of which
    it reads only Register), `build({autoDiscover: refresh, autoSetup: true, autoSelectNotes:
    "naive", ..})` with `register`, `with(token).deposit|transfer|withdraw`, `surplusTo`, `invoke`,
    `shadowAccounts(scope).{partialCommitment, commitment, invoke}`, then
    `createProofInvocation({provingBlockId})` and `executeWithInvocation`, which returns
    `{callAndProof: {call: apply_actions, proof: {data, output, proofFacts}}, warnings}`
    (`privacy/src/sdk/official-sdk-builder.ts`, `official-sdk-preparation.ts:101-164`). `Open` is an
    amount symbol. `simulate` is never called (it would post the key-bearing `compile_actions` to
    the user's node). The SDK submits nothing: the wallet sends `[approve(pool fee), apply_actions]`
    from the account, or relays it through the paymaster. Two callbacks only: the signer and the
    viewing key; `fetch`, the provider and storage are not injectable.
  - *Network.* The SDK fetches by itself: the discovery service (also during `build`, for note
    selection), the prover (`starknet_proveTransaction`,
    `sdk/src/internal/proving-service.ts:210-290`), the RPC at `nodeUrl` for the pool's nonce
    (`sdk/src/internal/proving-service-provider.ts:89-114`), and with OHTTP on, `GET
    {gateway}/ohttp-keys` (trust on first use unless pinned) and the relay
    (`sdk/src/internal/ohttp-client.ts:89-149`). OHTTP is off in production
    (`privacy/src/config.ts:109-114`), and discovery, prover and paymaster all sit behind the
    wallet's gateway `https://wallet.nodes.starknet.org/api/strk20/*`
    (`privacy/src/config.ts:111-123`). The extension contacts itself: maturity and readiness reads,
    the pool fee, registration and public key, `get_shadow_accounts`, the submission, and the
    paymaster (quote, relay, sponsored shield and deploy, its SNIP-9 message signed by the wallet,
    never the SDK signer). It cannot fence the SDK's own fetches beyond a global wrapper and its CSP
    (`background/index.ts:230-234`). On mobile the wallet's half becomes sans-IO requests in the
    core, as `Plan` already is, and the SDK's half stays in the runtime but goes out through a
    native fetch bridge that admits only the route's discovery and prover origins and the network's
    RPC: a fence the extension lacks.
  - *Runtime.* The bundle is one ESM file (esbuild `es2020`, browser, starknet.js inside,
    `sdk/scripts/build-browser.ts:25-36`), checked by sha256 `b3d4c41a…c9c5` and its source map by
    `d89b6eeb…5e57` (`scripts/check-privacy-sdk.ts:34-42`), loaded statically by the MV3 worker
    (`background/index.ts:30`). It needs `fetch`, `AbortSignal.timeout`, `setTimeout`,
    `crypto.getRandomValues` and `BigInt`; no WebAssembly, workers or storage. With OHTTP on it also
    needs `DecompressionStream` and WebCrypto X25519, HKDF and HMAC-SHA256 and AES-128-GCM
    (`hpke@1.0.6` and `ohttp-ts@0.3.0` are pure WebCrypto; upstream's non-WebCrypto PRs #759 and
    #767 closed unmerged). Bundle size is not recorded (source 344 KB before starknet.js).
    *Recommended* (superseded 2026-11-26: with the port, no app runs the SDK): a hidden WebView
    on both apps (`WKWebView` with a non-persistent data store; Android `WebView` through `WebViewAssetLoader`), loading the same digest-checked file from the
    app's resources, never the network; a page whose CSP is `default-src 'none'` with only that
    script; navigation refused; `fetch` replaced by the bridge above before the module loads;
    requests and the viewing key passed over `WKScriptMessageHandlerWithReply` and `WebMessagePort`.
    Reasons: the bundle runs as the extension runs it, OHTTP included, with no polyfill; iOS runs it
    out of process (Android's renderer is sandboxed too), so the SDK's heap is never the app's;
    nothing ships beyond the system engine. JavaScriptCore or a bundled Hermes or QuickJS would need
    `fetch`, `AbortSignal` and `DecompressionStream` shims, and for OHTTP an X25519 HPKE in
    JavaScript: wallet crypto outside Krusty, which this repo refuses. Costs: Android's WebView
    updates apart from the app, so the app re-runs the extension's export-shape check
    (`check-privacy-sdk.ts:156-213`) at start and fails closed; which OS versions give WebCrypto
    X25519 is unconfirmed (it matters only once OHTTP is on). Bundled, never downloaded, code is
    what App Store guideline 2.5.2 and Play's device-abuse policy ask (to confirm at review).
  - *Overlap.* The core's read plan (`crates/wallet-core/src/privacy/`) already sends the SDK's
    preflight and incoming discovery bodies byte for byte (`bodies.rs`) and folds its note
    accumulation into totals (`notes.rs`), with the pool fee; it refuses OHTTP routes (`config.rs`).
    Mobile keeps the core's read for balances and registration: it is ported, proved and bounded,
    and holds no note. The SDK's own discovery stays inside `build`, which selects notes from it.
    When OHTTP turns on, the core's read cannot follow without an OHTTP client of its own, so
    balances would move into the engine; not needed while it is off.
  - *Rust path.* No StarkWare Rust client: `crates/discovery-core` (hashes, note decryption, storage
    slots) and `crates/discovery-service` (the axum indexer) are the server's; no roadmap, changelog
    or issue mentions one (#956, a third party's Dart client asking for prover access, is
    unanswered). A port needs Poseidon (here already, through `starknet-types-core`), the selector
    (krusty-kms#257), Pedersen contract addresses for shadow accounts (Krusty's
    `calculate_contract_address`), and for discovery decryption and the simulator Stark-curve ECDH
    with point-from-x, which Krusty does not export; whether the client path needs ECDH at all is
    unconfirmed (note encryption appears to run in Cairo, in `compile_actions`). OHTTP would need
    HPKE X25519, also not in Krusty. Plus the action compiler and invocation builder, the bulk of
    the port. (Answered by #182: the client path needs no ECDH, since note and channel
    encryption run in Cairo and Bramble discovers through the indexer, not on chain.)
  - *Licence and pin.* The repository is Apache-2.0 with no NOTICE; `sdk/package.json` says ISC (a
    PR to align it, #933, closed unmerged). The bundle also carries MIT code (starknet.js, noble,
    scure, hpke, ohttp-ts, zod), whose notices the apps must ship. To be confirmed by legal before
    release. The pin is the version-bump commit after tag `PRIVACY-0.14.3-RC.8` (`fcc7c90`);
    upstream is at `PRIVACY-0.14.4-RC.2` (2026-11-17, `f7fb72a`, 7 files in `sdk/src`), which moves
    zod to 4 for an advisory 3.x has no fix for (unverified here). Mobile takes the extension's pin
    and digests unchanged and moves only when the extension does.
  - *The trait.* `wallet-core`'s `privacy::engine`, implemented by each app over its WebView; plain
    records only, one job per proof: `fn invocation(&self, job: EngineJob) -> Result<SignRequest,
    EngineError>` and `fn prove(&self, job: JobId, signature: Vec<Felt>) -> Result<EngineProof,
    EngineError>`, plus `fn shadow_commitment(&self, scope, nonce: Option<Felt>) -> Result<Felt,
    EngineError>` and `fn cancel(&self, job: JobId)`. `EngineJob` is the chain, pool, account, the
    reviewed actions (`Register`, `Deposit`, `Transfer` with an amount or `Open`, `Withdraw`,
    `SurplusTo`, `Invoke`, shadow `Invoke`), the proving block, the route's URLs, and the viewing
    key in a zeroizing buffer, its one crossing. `SignRequest` is the calls the SDK asked to sign;
    the core checks they are the pool's one `compile_actions`, recomputes the `CallSet` digest
    (Poseidon here; the selector from Krusty) and signs with Krusty or gathers the
    multisig aggregate, so no signing callback reaches the runtime (the app holds the SDK's signer
    promise open between the two calls). `EngineProof` is the `apply_actions` call, `{data, output,
    proof_facts}` and the warnings, which the core judges as `official-sdk-results.ts` does
    (`USER_LINKAGE` a privacy leak, any other warning refused, bounds from `STRK20_LIMITS`). The
    engine holds the viewing key and notes; the core holds the account key, the policy, the review,
    the batch and its submission.
  - *PRs.* Six, after a generator for each (CallSet digests, result judging, each action's batch):
    (1) core: the trait, records and a test engine, the digest and signing, result judging, the
    extension's rules around the SDK (re-resolve after consent, Ledger refused, foreign
    registration, recipient policy, maturity, wait budgets), with Bramble's runtime host (WebView,
    bridge, vendored bundle and its digests) beside it; (2) activate and (3) shield, whose
    `[approve, apply_actions]` batch goes through `Plan` and so waits on X2; (4) private send and
    unshield, relayed through the paymaster and its SNIP-9 message, so after P14; (5) shadow
    accounts, whose scope is a dapp's origin, after P16; (6) multisig STRK20, after X1. Unknown
    until built: the bundle's size, its cold start in a WebView, and whether proving's 180 s budget
    survives an app in the background. Superseded by the port's order under "P15 port" below;
    the runtime host and its unknowns are dropped.
  - *Progress.* PR 1's core slice is merged, unexported (#168):
    `privacy::engine` (the trait as above, without `shadow_commitment`, which waits for PR 5;
    actions `Register`, `Deposit`, `Transfer` with a fixed amount, `Withdraw`; open notes wait for
    their flow), `privacy::call_set` (the digest against the protocol's golden vector, and the
    wallet's signature checked against the account's key before it reaches the engine),
    `privacy::pool_actions` (before anything is signed, the one `compile_actions` call is decoded
    with the extension's `pool-call-decode.ts` layout, its user and key slot must be this account
    and this viewing key, and the value it moves must be exactly the job's actions, allowing spent
    notes, channels to the account or a reviewed note recipient, and notes back to the account; an
    empty review, or a span that moves nothing, is refused) and `privacy::engine_judge`
    (`official-sdk-results.ts`; the `apply_actions` calldata is not compared with what was signed,
    as in the extension). The discovery and prover URL check guards against a misconfigured route,
    not a hostile engine, which only the native fetch bridge's allowlist can fence; the node URL is
    not checked. A refused job is cancelled on every early return, and on a panic only in builds
    that unwind (release builds abort). Left of PR 1: the extension's rules around the SDK,
    Bramble's limits (clamped here to `ProofLimits::CEILING`) and its runtime host. Superseded:
    #195 deleted `privacy::engine`, its test engine and `engine_judge`; `call_set` and
    `pool_actions` stay, now checking the core's own output, and the result judge and
    `ProofLimits` are `privacy::proof`.

  **P15 port (2026-11-26).** D3 amended (see [Road to parity](#road-to-parity)): the SDK's client
  is ported to Rust, as #182 plans, and a proof is `privacy::job::ProofJob`, a sans-IO plan like
  `PrivacyReadPlan`, whose host relays bytes and never picks a URL.
  - *Built*, each PR merged into `strk20/integration` (`main` took them through #186): S1 the
    SDK's domain-tagged hashes, the `ClientAction` encoding and its randomness (#187); S2 the
    discovery walks, outgoing channels and incoming notes with their witnesses (#184); S3 the
    compiler and pool simulator (#192); S4 the proof invocation, the pool's nonce and the
    prover's bodies, judge and retry rule (#189); S5 `ProofJob` over them with `CallSet`
    signing, deleting the `PrivacyEngine` trait and its test engine (#195); S6 the invoke phase
    and shadow accounts (#201); S7 multisig: the threshold `CallSet` aggregate, a job short of
    its threshold held (`held::HeldProof`) and resumed (#205). Then a hardening pass after an
    independent secret-handling audit, a fidelity review against the SDK and mutation testing
    (#204). The mobile registration and self-paid shield exports are described below.
    `privacy::CAPABILITIES` stays false until the app journeys are ready.
  - *Parity.* Golden fixtures recorded from the extension's pinned SDK
    (`extension-strk20-primitives.json`, `extension-strk20-shadow.json`,
    `extension-strk20-jobs.jsonl`; #194, and grown inside #201 and #205), replayed byte for byte:
    every request body, the `CallSet` digest, the SDK's random reads, and the call and proof. The
    generator is Bramble #1075 (merged); the pin and commits are in the fixtures README. The
    discovery, nonce and prover replies in the jobs are scripted by the generator, not recorded
    from a live service, so no fixture shows the live services answering that way.
  - *#182's decisions.* (1) D3: approved, 2026-11-26. (2) The viewing-key hashes
    (`compute_channel_key`, `compute_identity_key`) live in `kms`, over the tagged hash in
    `kms::poseidon`, which runs the sponge locally over the Poseidon permutation of the
    `starknet-types-core` Krusty pins, so the key is never copied to an unwiped heap buffer;
    no Krusty export was waited on. (3) `ProofJob` now checks the `proof_facts` header and proving
    block, and binds the pool's single zero-destination message to the facts before returning
    `Finished`, for fresh and resumed jobs. Stage B's public `PROOF2` facts match the commitment
    recomputed from its submitted `apply_actions` call. The node exposes the facts on request;
    the original proof bytes still need an approved capture for local verifier validation.
    (4) Licence: open with legal before further distribution. The exact SDK pin is
    `b40bf109c8e5b97d9d6e8ec6db48b16b9d10a106` (`0.14.3-rc.8`). Its root `LICENSE` is Apache-2.0,
    its `sdk/package.json` declares ISC, and the pinned tree has no `NOTICE` file.
  - *SDK licence review inventory.* Start with the source headers and the S1–S7 diffs, then
    review the fixture generator and the built artifacts. Upstream paths below are under `sdk/src`.

    | Upstream SDK | Wallet-core port |
    | --- | --- |
    | `utils/{crypto,hashes}.ts` | `kms`, `privacy/{entropy,hashes}` |
    | `internal/{client-actions,serialization,proof-invocation-factory}.ts` | `privacy/{client_actions,invocation}` |
    | `internal/{indexer-discovery,channel}.ts`, `interfaces.ts` | `privacy/{discovery,outgoing,incoming}` |
    | `internal/{compiler,pool-simulator}.ts` | `privacy/{compiler,simulator}` |
    | `internal/{private-transfers,proving-service,proving-service-provider,screening-calldata}.ts` | `privacy::{job,prover}` and job steps |
    | `internal/{shadow-account-address,shadow-accounts}.ts` | `privacy::shadow` |
    | Cairo pool `validate_proof` and the SDK's Cairo reference data | The new message-commitment check in `privacy::proof_facts` and its reference-vector test |

    The generated primitives, shadow and job fixtures have separate provenance in the
    [fixture inventory](../crates/bramble-core/tests/fixtures/README.md). The source port entered
    public `main` in #186 and is present in the [v0.12.0 GitHub source release](https://github.com/starknet-innovation/wallet-core/releases/tag/v0.12.0).
    The [v0.12.0 crates.io workflow](https://github.com/starknet-innovation/wallet-core/actions/runs/46500783674)
    was awaiting review on 2026-12-01. Check both crate archives, the WASM package and bundled
    extension, and the iOS and Android libraries and app notices for actual inclusion and
    distribution status. The workspace and private npm package currently declare MIT. Legal should
    resolve the applicable terms for the port and fixtures, approve attribution, modification
    notices and package metadata, and decide whether earlier distributions need corrections.
  - *Submitting a proof* (#223). The proof-bearing INVOKE (SNIP-36) is `send::proof_invoke`:
    its hash (`sign::invoke_hash_with_proof`, through Krusty), its bodies (`InvokeTx::proof`),
    `submitPrepared`'s shape rule (`check_shape`) and `provingBlock`'s maturity rule
    (`proving_block`, `ProvingWait`). `Invoke::with_proof`, only after `Invoke::reviewed`,
    carries the proof through `Plan`, which waits for the proving block at `Confirm` and
    otherwise reuses the review, fees, nonce, Ledger signing and the pending record; an
    undeployed account is refused, as the extension proves only once the class is visible.
    Replayed against `extension-strk20-invoke.jsonl` (Bramble #1084, #1088) for OpenZeppelin, Argent
    (signer array, validated estimate) and Braavos accounts (#228).
    The maturity store (`send::maturity`, `maturity_store`, `maturity_resolve`): the extension's
    rows and conditional writes over `host::Storage`, a `submitting` record's resolution (the
    spent-nonce rule, and a relay claim's `WriteOnce` slot read only at an L1-finalized block),
    the 300 s wall-clock budget on the host's monotonic clock, the plan's journal before the
    write, one send per scope (`LiveSends`), and "Unlock anyway" (`release_pending_write`);
    Bramble's numbers are `strk20::STRK20_MATURITY` (#229). Its deliberate differences:
    a malformed row closes its scope instead of reading clean, a second send on a live scope is
    refused instead of queued, and no unsigned claim is written before the journal. The relay
    claim's `WriteOnce` slots followed with the spend and CallSet relay (`maturity_store.rs`).
  - *Preparing a proof* (1b, core half). `privacy::prepare::ProofPreparation` is `prepareWith`
    and `prepareOnce` around `ProofJob`: the proving-block wait (`send::maturity_wait`, now
    shared with `Plan`'s), the historical-state reads at each candidate block
    (`privacy::readiness`: the account's class, the deposited balances, or both), the flow's
    `beforeProof` as a `Gate` step the host answers, the job at the chosen block, and up to
    three rounds when a round ends throttled (a discovery or prover rate limit, a node's
    `-32005`; the prover judge now tells a throttle, `ProofRefusal::Throttled`). Each wait has
    its budget on the host's monotonic clock (maturity 300 s, the request 120 s, proving
    180 s), with `deadline_ms` for the host to abort a request in flight. A simulation skips the
    gate and returns its call with no proof. A preparation that will be sent takes the scope's
    `LiveClaim` first and hands it back with the proof, and `Plan::with_scope_claim` sends under
    it, as the extension runs `prepare` and `broadcast` in one `submitAccepted` turn. Replayed
    against `extension-strk20-prepare.jsonl` (Bramble `mobile/strk20-prepare-fixtures`). Its
    deliberate differences: a throttled RPC transport (HTTP 429 from the node) is not retried,
    since the host reports a transport failure without its status; the round pause is always
    `attempt × 1 s`, no reply the core reads carrying `Retry-After`; and a throttled read inside
    the flow's gate is the flow's to retry. Not exported.
  - *Live smoke.* The harness (#208, `strk20_live_smoke.rs`, ignored by default, refused under
    CI) proves (Stage A) and, since #226, takes the proof through `Invoke::reviewed`,
    `Invoke::with_proof` and `Plan`, submitting only with `STRK20_SMOKE_SUBMIT` and a fee cap
    (Stage B). Both passed on mainnet against the live discovery service and prover, from a dev
    wallet whose owner confirmed the transaction: Stage A on 2026-11-27 (`register` and
    `register-deposit`), Stage B on 2026-11-30 (a 0.1 STRK `register-deposit`, accepted and
    succeeded in block 18770633; network fee 2.67 STRK, pool fee 4.5 STRK flat).
  - *Mobile export.* `WalletCore::prepare_strk20_registration` starts a
    `Strk20ProofSession` for a vault account and its unlock generation. The host relays requests
    to the selected chain-proven RPC and Bramble's bundled mainnet discovery and prover.
    The Rust gate checks registration and reads the pool fee. The session passes the proof and
    live maturity claim directly to `TransferPlan`, which owns the fee review, confirmation,
    signature and write journal. Service bodies are opaque transport bytes and can contain the
    viewing key. The API exposes neither a key accessor nor a signing callback.
    `WalletCore::unlock_strk20_pending_write` clears a stranded scope after user confirmation.
  - *Self-paid shield.* `WalletCore::prepare_strk20_shield` prepares the deposit and, for a first
    self-shield, the preceding registration. It checks deployment, pool registration, pool fee,
    and public balances before proving. `Strk20ShieldPlan` shows the amount, recipient, registration
    disclosure, and fee review, then rechecks registration, recipient policy, fees, and balances
    before confirming through the journaled send plan. The STRK approval covers exactly the pool
    fee plus any STRK deposit. A non-STRK deposit has its own approval.
  - *Sponsored shield.* A self-shield asks the bundled mainnet sponsor during preparation.
    An unavailable or invalid quote leaves the self-paid route. A verified quote binds the
    deposit approval, caller and SNIP-9 window. The host supplies Unix time when answering the
    quote, then the core uses its monotonic clock. The sponsored review discloses the route,
    registration and fee coverage. Confirmation rechecks registration, pool fee, balance and
    the proof window and journals the proved deposit before releasing the combined relay write.
    A reply without a usable hash leaves the maturity scope guarded for chain recovery.
  - *Private send and unshield.* For single-signer software accounts on mainnet,
    `WalletCore::prepare_strk20_private_send` and `prepare_strk20_unshield` open a
    `Strk20SpendSession`. The session freezes the recipient, amount, registered recipient key
    for private send, and the exact public fee withdrawal. STRK fees match the pool fee.
    Converted fees use fresh independent prices, with fallback to STRK when pricing is unavailable
    or the paymaster reports an unsupported token. The review shows that an unshield pays a
    public address and flags when a private send's public fee names the sent token.
    Confirmation consumes the review once and claims the scope. The gate rechecks deployment,
    pool registration, recipient policy, the pool fee and shielded funds, including both debits
    when they use one token. `ProofPreparation` and `ProofJob` prove the user action and fee
    withdrawal in one signed `CallSet`. A shortfall names the short token
    (`InsufficientFunds { token_symbol }`, the extension's "Not enough private {symbol}"); unlike
    the extension, which compares the amount alone, it counts the relay fee too, since the relay
    takes it from the same private balance. `Strk20SpendSession::progress` reports the
    preparation's phases, then `RelayingPrivately` until the relay answers (#266).

    Both flows use the paymaster's `apply_action` route, without SNIP-9 typed data. The relay
    submits the judged pool `apply_actions` call and proof. Rust checks the proved public withdrawals
    against the review and rechecks the pool fee and proof window before dispatch. It records the
    exact call commitment and its `WriteOnce` slots under a
    unique attempt id, and persists that claim before handing off a single write. The relay hash
    is returned for receipt observation. It can settle the claim when the chain shows the exact
    call succeeded and a slot was written at its receipt block. A lost or uncorrelated answer
    leaves the claim guarded by L1-finalized slot reads. A reply after handoff cannot establish
    non-forwarding through this gateway, so relay errors with no usable hash surface an unknown
    outcome. The explicit unlock remains available when the chain cannot resolve an attempt.

    The Bramble relay fixtures record both quote and execute bodies and claim slots over scripted
    replies. Wallet-core tests drive both signed actions, the review and the journal. Release
    still requires a maintainer-authorized mainnet smoke of both submitted actions with explicit
    amount and fee caps, and the mobile app journeys before advertising capabilities.
    The sponsored route also needs a maintainer-authorized mainnet smoke. Shadow accounts,
    multisig and dapp approvals remain separate.
  - *Multisig STRK20 plan.* The S7 fixtures already cover the threshold `CallSet` aggregate
    and the held-to-resumed proof job. The remaining work connects that engine to the shared
    viewing key, co-signer coordination, proof-bearing transactions and the two apps.
    Start from the P15 baseline at [wallet-core `5ec34e1`](https://github.com/starknet-innovation/wallet-core/blob/5ec34e1/docs/PLAN.md#parity).
    Use the [Bramble multisig handlers at `080a04d7`](https://github.com/starknet-innovation/bramble/tree/080a04d71eb075edbd42ae787ec72a5a4345d3c7/apps/extension/src/background/multisig)
    for wire and journey parity. Registration, shield, private send and unshield for an
    Argent multisig can land independently of origin-scoped shadow accounts and dapp approvals.

    1. **Shared viewing key and private reads.** Implemented in the core using the existing
       `multisigStrk20ViewingKeys` and `multisigStrk20KeyConflicts` records, scoped by multisig
       id, chain and pool. Create, share, accept, report status and forget under the current
       unlock generation. Bind the saved Nostr contact to a live signer before wrapping or
       accepting a key. Keep the existing key on conflict and surface recovery and removal
       through the vault. Read private balances with the stored shared key. The apps get
       status, review data and encrypted gift wraps. The scalar stays in Rust apart from the
       existing privacy service requests.
    2. **Collect and resume the `CallSet`.** Turn `PrepareStep::Held` into a durable pending
       authorization using the extension's versioned package and held envelope. Persist the
       redacted invocation and reviewed action with its proving block, digest and frozen fee
       plan where applicable. Release the in-process claim while waiting for co-owners. On
       import and consent to sign, re-read pinned authority, restore the key slot in Rust,
       recompute the digest and derive the review from the decoded calls. Merge only distinct,
       valid signer fragments for the same request. Teach `NostrSyncPlan` to process key and
       authorization wraps, including retry when the key arrives later or a chain read fails.
       Resume through `ProofPreparation::resumed` under a new scope claim when the threshold
       is met. Reconcile intervening pool writes before using the held proving block. A changed
       signer set, expired proof window or expired held quote requires a fresh review and
       collection. Store and consume held work safely across lock and restart.
    3. **Register and shield through SNIP-36.** Require sharing with at least one co-owner
       when co-owners exist. Reuse P15's pool-message binding for
       `proof_facts` and commit those facts to the frozen multisig INVOKE hash. Extend
       `PreparedInvoke`, intent import and review, and `SubmitPlan` for proof-bearing intents.
       Preserve public intent compatibility. Co-signers review the frozen transaction and
       collect a second threshold over its hash. Make the local proof durable before sharing
       the intent. Only the wallet with the matching local proof bytes can submit. Recheck
       authority, nonce, fee bounds and proof window before broadcasting and journal the write
       first. Observe co-owner pool writes from signed intents so a later proof waits for their
       state to mature even when this wallet did not broadcast them.
    Steps 1–3 merged (#243–#246) for registration and shield; 4a, 4b and step 5's exports merged
    by `v0.14.0` (#251, #252, #254, #256); 4c and the app journeys remain. The
    oracle is the extension's `multisig-strk20-{prove,send,relay,held,import,cards}.ts` and
    `packages/features/privacy/src/multisig/`.

    4. **Relay private send and unshield.** Three PRs. The typed-data route fails closed for
       now (decided 2026-12-02), as single-signer mobile already does: `proof_relay`'s quote
       judge accepts only `type: "apply_action"`.
       - *4a, freeze the fee before collection.* `prepare_multisig_strk20_send` and
         `_unshield` follow `proveRelay`: quote through `send::proof_relay`, compile
         `actions + feeAction`, and when co-owners are needed hold the `CallSet` with the
         frozen plan. The held row gains the extension's optional `plan`
         (`multisigStrk20HeldPlan`); resume uses it and never quotes again, and a row whose plan
         is no longer live is dropped so the action is quoted afresh (`isRelayPlanLive`). The
         proved withdrawals, the fee withdrawal included, bind to the review through the
         existing `pool_actions` and `spend_review` binding, not a second checker.
       - *4b, relay request, submit, refresh, recovery.* A `MultisigStrk20RelayRequest` row
         (call, `feeAction`, signer set and threshold, proof; `collecting`, `ready` or
         `submitted`), counted in the eight-proof cap. Without typed data it is frozen
         straight to `ready` after proving. Submit refuses anything but `ready`, rechecks
         pinned authority, proof window and quote expiry, takes the slots from the call
         (`relayClaimSlots`), journals the write through the existing claim and `WriteOnce`
         journal, then executes through `private_invoke_transport`; once the relay accepts, the
         row is `submitted` even if the session has lapsed. Refresh re-proves only from
         `collecting`, `ready` or `stale`, marking the intent stale before its proof is
         dropped. A lost reply leaves the claim guarded through restart; "Unlock anyway" is the
         existing path. Proof bytes never leave the device.
       - *4c, the typed-data relay authorization (deferred).* Teach the quote judge the
         `invoke` + `typed_data` reply (which also unblocks single-signer), then port
         `typed-review.ts`, `relay-invite.ts` and the relay fragment merge in `records.ts`,
         hashing through `dapp::typed_data`. Import `kind: "relay"` packages (detected and left
         waiting today, `callsets/wire.rs`) in `NostrSyncPlan`; merge only distinct valid
         fragments over the same `messageHash`; bind to the live signer set again before every
         signature; at submit, sign the paymaster's typed data only when its hash, recomputed
         under the hold, equals the stored one. Done once, for single-signer and multisig.
    5. **Ship the mobile journeys.** Key status, share, sign and resume are exported. This
       repository owed (all exported by `v0.14.0`; the send is
       `prepare_multisig_strk20_private_send`): `prepare_multisig_strk20_send` and `_unshield` as a step plan with
       a fee review card (like `Strk20AccountProposal`); relay cards with signer progress and
       the `sign`, `share` or `send` offer in `multisig_strk20_callsets`;
       `submit_multisig_strk20_relay` as a step plan over the host's HTTP;
       `refresh_multisig_strk20` and relay recovery; and `ffi_surface` rows keeping proof bytes
       and the viewing scalar off the surface. 4c adds `sign_` and `share_multisig_strk20_relay`.
       The apps must also wire `confirm_multisig_strk20_key_shared`. Drive the same Rust steps
       from both apps and cover a 2-of-2 flow between the extension and each app, including
       reopening while waiting for co-signers. `CAPABILITIES` stays false for multisig private
       actions until their journeys and a maintainer-authorized mainnet smoke (a 2-of-2 the
       maintainer deploys, explicit amount and fee caps, each transaction confirmed) pass.

    Fixtures: a Bramble generator (`scripts/mobile-strk20-multisig.ts`), run alongside 4a,
    writes the key and authorization wraps, held rows with and without `plan`, proof-bearing
    intents (beyond what #246 already reads), relay requests, and the exact RPC, quote and
    execute bodies; they are copied here unchanged with their README rows. Reuse S7 for engine
    parity. Exercise reordered and duplicate wraps, key conflicts, altered calls and fees,
    wrong scope, signer rotation, threshold or nonce changes, missing local proof, expired
    proofs and quotes and fee plans, lock during sync, a typed-data quote (refused), and a lost
    submit reply followed by restart. Check vault round-trip and FFI surfaces for secret
    handling, and run `bash tools/check.sh all`.

    Order: generator with 4a, then 4b, then step 5's send and unshield exports, then the
    fixture copy and adversarial tests, then the smoke; 4c when the typed-data route is taken
    up.
  - *Left.* A Sepolia smoke needs its own pool, discovery and prover routing. Checking
    `proof_facts` against the proof bytes is tracked separately (#182 decision 3). For Stage B's
    `PROOF2`, use the sequencer's [recursive verifier path](https://github.com/starkware-libs/sequencer/blob/312f7f6ca120d9db3ca775ed70166a09d4cc04b1/crates/starknet_proof_verifier/src/proof_verifier.rs).
    The crates.io verifier `stwo-privacy-circuit-verify` 1.3.1 uses a different proof header and
    output digest from that path.
    A wallet integration needs the matching release, bounded parsing of untrusted proofs and
    verification on native and wasm32. The Bramble journeys
    and mobile capability gates remain for activation and shield. The apps use their native
    HTTP stacks.
  - *Following upstream.* The port is pinned to the extension's SDK pin and moves only when the
    extension does; every bump is re-reviewed as #182's "Following upstream" says (diff the
    ported files in `sdk/src`, regenerate the fixtures, port the diff, update the README row),
    and an unchanged fixture over a changed SDK is still a review item. One known trap: the
    SDK's randomness depends on `@noble/curves` 1.7.0 reading 48 bytes little-endian in
    `mapHashToField` (`privacy::entropy`), so a noble bump can change every compiled random.
  - *Dapp registration and balance disclosure.* `DappSession` queues `mc_strk20Register` and
    `wallet_strk20Balances` under the site's current grant and unlock generation. A balance read
    begins after consent and returns only the approved token scope. Registration holds the
    original waiter through proof preparation and a second transaction fee review. See
    [the dapp host contract](dapp-host.md).
  - *Shadow commitments and private invoke.* For single-signer software accounts on mainnet,
    `DappSession` drives `wallet_strk20ShadowAccountCommitment` and
    `wallet_strk20InvokeTransaction`. The commitment read and signed shadow invocation use the
    same verified-origin scope. The encrypted vault records its use before disclosure or relay
    handoff. `WalletCore::strk20_shadow_scopes` lists those records without network I/O.
    For invoke-phase batches, the core quotes a public STRK fee withdrawal and holds for a
    second confirmation. It binds the returned invoke payload to the signed client action,
    including the computed shadow commitment, and journals the exact pool call and recovery
    slots before releasing the relay request. Site-prepared proofs, deposit-bearing invoke
    batches, shadow balance scans and sweeps, and the mobile app journeys are follow-ups.
- **P16 Dapp connect, approvals and anti-phishing.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: A4 (#1038's card flag, done #273), A9 (connected sites), A10 (switching to the current network), A18, A19; the review-size bound and the bridge's caps under its decisions.* The core takes request validation, grants
  (the vault's `originGrants`, P7), typed-data and invoke review (P9), add-chain and watch-asset,
  and the blocklist and phishing feed: `background/provider/` (2,453), `background/approvals/`
  (4,169), `packages/features/permissions/` (905). The transport is Bramble's and differs by
  platform: mobile has no injected provider, and #990 leaves WalletConnect open.

  **P16 spike findings (2026-11-25): an in-app browser.** Read from Bramble `main` (`898879ff5`)
  and `feature/mobile-wallet` (`caea55300`); platform and library claims are from their public
  docs and source as of this date. Nothing here is built yet; the apps have no WebView, deep link
  or dapp code today.
  - *What the extension injects.* One MV3 content script at `document_start`, top frame only (no
    `all_frames`, no `world: "MAIN"`; `apps/extension/public/manifest.json:34-40`), which adds
    `provider/inpage.js` (`content/index.ts:46-56`). That script defines two frozen globals,
    `window.bramble` and `window.starknet_bramble` (a `StarknetWindowObject`, `id: "bramble"`), and
    fires `bramble#initialized` and `starknet#initialized` (`provider/inpage.ts:159-216`). No
    wallet-standard registration. It reports wallet API `0.10.5` and JSON-RPC `0.10.0`
    (`wallet-protocol/src/provider/versions.ts:20,32`). Events reaching the page are
    `accountsChanged` and `networkChanged` only, and only for a granted origin
    (`content/index.ts:29-44,111-117`).
  - *How dapps find it.* get-starknet v4 and v6, and starknet-react, scan `window` for keys
    starting `starknet` once at load (v6 also listens for wallet-standard); none detects an
    in-app browser. starknetkit does. It spots Argent's by `window.starknet_argentX.isInAppBrowser`,
    and its modal then lists no wallets at all (`src/helpers/mapModalWallets.ts`). It spots
    Braavos's and Keplr's by user agent (`braavos`, `KeplrWalletMobile`), and their connectors
    then switch to in-app mode. So the app injects `starknet_bramble` at document start, never
    aliases `starknet_argentX`, and keeps `braavos` out of its user agent. starknet-react 5.0.3's
    discovery guard (`isWalletObject` in `src/connectors/discovery.ts`) also requires a
    `provider` key. The extension added it (#1065, `readonly provider: undefined` in
    `inpage.ts`); the app's injected script must carry the same key.
  - *Gate order.* Every provider handler runs: parse under the JSON budget (1 MiB, depth 32;
    `core/src/json.ts:26-33`, applied in `wallet-protocol/src/provider/bridge.ts:207-228`), the
    origin check
    (`background/routing/senders.ts:49-111`), the blocklist, admission (100 in flight per page,
    queue 50 global and 5 per origin, 5-minute TTL, connect, switch-chain and watch-asset deduped
    per origin; `background/approvals/approval-limits.ts`), lock, grant (the vault's
    `originGrants`; a page sees at most the active account,
    `vault/src/service/origin-grants.ts:29-39`), review, queue. Invoke, typed data and declare
    review run the same `verifyCalls` and self-call refusal as the wallet's own sends; a poisoned
    payee is flagged at queue time and refused only at execution, so the answer cannot leak the
    address book (`background/provider/provider-ops.ts:149-180,393-398`). A SNIP-9 outside
    execution in typed data goes through the same review (`outside-execution-review.ts`). The
    phishing feed is MetaMask's `eth-phishing-detect` `config.json`, 6 h TTL, stale after 24 h,
    capped at 150k domains, exact host or subdomain match; lookalike and first-seen checks only
    warn (`permissions/src/{phishing-feed,blocklist,origin-history}.ts`).
  - *The core's half.* A `dapp` module in `wallet-core`, sans-IO, whatever carried the request:
    `(origin, method, params JSON, now)` in, an answer, a review card or a refusal out; the queue,
    its caps, TTL and dedupe over the host's clock; grants and `withoutOriginAccess` over the
    vault; the blocklist and the feed as a body, a judge and a cache over `host::Storage`. Review
    reuses `Invoke::reviewed`, `review_flags` and `call_decode`; typed data hashes through Krusty
    (P14 found its SNIP-12 hash agrees with starknet.js); signing happens only at approval, inside
    the core. Bramble's numbers (budgets, caps, TTL, feed URL) go in a `DAPP_POLICY` in
    `bramble-core`. The pure TypeScript to port is about 6,500 lines. That is `wallet-protocol`'s
    provider and add-chain (about 2,050), `permissions` (990), the approval queue (about 1,300),
    and review and typed data (about 2,100, of which the `verify*` files are mostly ported). The
    extension transport, about 1,950 lines, stays the extension's: `inpage.ts`, the content
    script, the side panel's approval surface and the MV3 keepalive.
  - *The app's half: the bridge.* *Recommended*:
    - **iOS.** `WKWebView` (iOS 17, no dependency). The same `inpage.js`, adapted only at its
      `postMessage` seam, as a `WKUserScript` at document start, `forMainFrameOnly: true`, in
      `.page` (dapps must see it, so any page script can call the handler and the message body is
      never trusted). Requests come in over `WKScriptMessageHandlerWithReply`. A request is
      admitted only if `message.frameInfo.isMainFrame`, its `securityOrigin` is `https`, and it
      equals the committed `webView.url`'s origin. Each committed navigation gets an epoch, and
      replies for an older epoch are dropped. iframes can post to handlers even with a main-frame
      script (Chrome iOS now drops them), so a subframe's message is refused, never answered.
    - **Android.** Platform `WebView` plus `androidx.webkit` (a new dependency, pinned exactly).
      It is the only safe bridge: `addWebMessageListener` with `onPostMessage(sourceOrigin,
      isMainFrame, replyProxy)`, and `addDocumentStartJavaScript` (stable since 1.9.0). Both
      are gated on `WebViewFeature.isFeatureSupported`, and the browser is unavailable (fail
      closed) when either is missing. The admission rule is the same: main frame, `https`, equal
      to the committed URL, current epoch. `addJavascriptInterface` is refused: every frame gets
      it and it carries no origin.
    - **Both.** Cleartext is already off on both apps, so there is no `http://localhost` dapp.
      Use a non-persistent website data store to start with: nothing the web writes outlives the
      session, and connections persist anyway through `originGrants`. Keep the platform's own
      warnings on (WebKit's fraudulent-website warning, Android Safe Browsing). The blocklist
      also gates top-level navigation with an interstitial, which the extension cannot do.
      App-Bound Domains do not fit an open-web browser; leave them undeclared.
  - *Lock.* Both apps lock and zeroize on leaving the foreground, and a core call that finishes
    after a lock drops its result (`SessionGuard.kt:5-33`). So a lock should reject every pending
    approval. While locked, passive reads answer as the extension's do: the same as unconnected
    (`background/routing/messages.ts:173-187`). The browser keeps the session where WalletConnect's
    app switch would lock it, which is one more reason to put the browser first.
  - *Mobile gaps.* Until M19–M21 no screen reviewed a call batch (`SendReviewView` is a
    transfer). The dapp invoke card reuses theirs, which merged on 2026-11-26. Mobile's threat model
    says links open in the system browser, "never an in-app web view" (`mobile/docs/
    portfolio-activity.md:44,299`, T5). Explorer links stay that way; the browser is a new
    surface that Bramble's threat model must take on deliberately. `mobile/docs/privacy.md` §9
    still says STRK20 writes wait on a Rust client, which D3 superseded (and which D3's
    2026-11-26 amendment makes the plan again).
  - *Store policy (to confirm before release, with legal).* Apple 2.5.6 requires WebKit (met).
    4.7 is what removed Trust Wallet's and Coinbase Wallet's iOS dapp browsers (2019–2020).
    imToken kept URL entry but dropped its dapp list, and Argent and Braavos ship browsers today.
    *Proposed*: URL entry and the person's own history only, with no curated dapp list at
    first. 3.1.1 (NFTs) applies once P17 ships: the extension shipped NFTs in v0.10.10, so legal
    confirms showing and sending owned NFTs before P17's screens do. Play has no
    in-app-browser rule. `eth-phishing-detect` is under the DBAD licence, not OSI; the extension
    already ships it, so legal reviews it once for both.
  - *PRs.* A generator first (Bramble): request-to-outcome transcripts through the extension's
    real gate order for each method, including the refusals, caps, TTL and blocklist. Then here:
    (1) request parsing, budgets, methods, errors and versions; (2) grants and the queue; (3) the
    blocklist, feed and insights; (4) invoke and typed-data review and signing at approval; (5)
    the export, with `ffi_surface.rs` holding the line that no export signs without a queued,
    approved request. In Bramble: the browser shell and bridge on each app (needs nothing here
    but the inpage script), then the approval screens over M19–M21's card. Not now: WalletConnect
    (same core, another transport), wallet-standard registration (the extension has none), dapp
    privacy flows and shadow accounts (P15's fifth PR).
  - *P16 progress (2026-11-26).* P16's core is done here: every request the extension accepts
    is answered through `DappSession`, except `wallet_strk20PrepareInvoke` (with its simulated
    `register`) and a proof-bearing `wallet_addInvokeTransaction`, both refused with 163 until
    P15 follows up (balances, shadow commitment, invoke and `register` landed in #240–#242), and
    `wallet_addDeclareTransaction`, refused by decision. The host's contract is
    [`docs/dapp-host.md`](dapp-host.md). In Bramble (2026-11-26): the in-app browser and
    connect (#1064), the dapp generator (#1066), the typed-data sign card and the blocked-site
    check (#1069, #1070); the invoke, switch-chain and watch-asset cards followed (#1091).
    - Merged: the hostile-JSON budget over the params text, the wallet API's error codes, the
      method table, and the readers for accounts, permissions, chain id, the discovery methods,
      deployment data, switch-chain and typed data (#122); an invoke's calls, a `null` proof
      refused and any other proof held for P15 (#128); a declare's hashes and contract class
      (#129); add-chain and watch-asset (#130); origin grants (`dapp::grants`, #134); the
      approval queue (#136). `bramble-core`'s `dapp.rs` holds `DAPP_POLICY` and the `mc_*`
      methods.
    - Merged: connecting a site (`dapp::connect`, #139): `wallet_requestAccounts`,
      `getPermissions`, `requestChainId` and the discovery methods through the blocklist, lock
      and grant gates, the connect decision, and the results' shapes for them. The connect-only
      export (#140): `bramble-core`'s `DappSession` (`request`, `pending_approvals`,
      `approve_connect`, `deny_connect`, `settle_expired`), with grants written to the vault,
      the origin checked against `isWalletOrigin`, and `ffi_surface.rs` pinning its exports
      (#140; follow-ups: a dropped card answers 113 as the extension's does, and the network is
      the active account's, the browser's shown network serving only a locked chain-id read). A
      connect card survives a lock, as the extension's does, since a site asking while locked
      is approved after unlock; the spike's "a lock rejects every pending approval" applies
      from the first card that holds session-bound review (invoke, typed data).
    - Merged: the blocklist, phishing feed and site warnings (#141): `dapp::blocklist`
      (`is_blocked_origin`, `origin_insights` and its `SiteWarning` codes), `dapp::phishing_feed`
      (`PhishingFeed`, a request and judge with a one-file cache over `host::Storage`) and
      `dapp::origin_history`; Bramble's lists and feed are `SITE_LISTS` and `PHISHING_FEED` in
      `bramble-core`'s `dapp.rs`.
    - Merged (#152): `DappSession` checking them: a blocked site learns nothing and its card
      cannot be approved, the host refreshes the feed (`refresh_phishing_feed`,
      `answer_phishing_feed`), each card carries `blocked` and its warnings, and a decided card
      records the site's first sighting (deleted with the wallet).
    - Merged: SNIP-12 typed data (`dapp::typed_data`: the gate, chain binding and summary)
      and its signing at approval (`bramble-core`'s `dapp_sign.rs`:
      `approve_sign_typed_data`, `DappCard::SignTypedData`, and `deny` for any card). Signs for
      vault-key OpenZeppelin and Ready (signer-array class) accounts; Ledger, Braavos and a Ready
      account stored at Argent 0.3.x are refused (163) until the device path and the live class
      read land. A SNIP-9 outside execution in typed data (`dapp::outside_execution`) is reviewed
      as an invoke's calls are: flags and call summaries on the card at queue time, a self-call
      refused, and at approval a lookalike payee, spender or operator refused (`refuse_poisoned`,
      re-read trusted set). A lock does not drop typed-data cards, as in the extension.
      `withdraw(request_ids)` drops a gone page's requests and any card no page waits on, so a
      late approval cannot grant or sign for it: a mobile divergence (the extension keeps the
      card until a decision or its expiry). (#156, #158, #160, #161, #166)
    - Merged (#170): `DappSession::is_blocked_site(origin)`, so the in-app browser can refuse to
      load a listed site, not only its requests: a mobile addition (the extension checks only
      requests). Before the host first calls `refresh_phishing_feed`, only the bundled list blocks.
    - Merged (#183, for #180): the sign card's decoded rows. `CheckedTypedData::sign_rows` ports
      the side panel's decoder, and `DappCard::SignTypedData` carries `domain` and `message`
      (`SignRow { key, value, signed }`, signed rows first) and `outside_execution` (set from
      the primary type, calls or none). Not-signed rows occur in one case: a revision 0 domain's
      undeclared `revision`, which Krusty drops before hashing. A document whose rows cannot be
      placed is refused (114), where the extension shows the card and withholds Sign. Missing:
      a merkle field's root row and a revision 1 `string`'s ByteArray felt, which only Krusty's
      encoder computes (krusty-kms #280). Follow-ups, in order:
      1. *Golden rows* (done: Bramble #1078). Bramble's
         `scripts/mobile-parity-dapp/typed-data.ts` records, for each `typedData` and accepted
         `outside` case the gate accepts, `decodeSignRequest` rendered through `signValueText`
         (`card: { domain, message, classified }`, each block `{ signed, unsigned }` as
         `[key, text]` pairs) and `isOutsideExecution` (the extension has no function of that
         name: it records whether `signRequestWarnings` warns). It adds a revision 0 domain with
         an undeclared `revision`, a revision 1 `string`, a three-leaf merkle tree of struct
         leaves and a 324-character key. `dapp_typed_data_parity.rs` compares `sign_rows` to
         them: 28 of 32 cards agree, and the root row, the ByteArray felt (until step 2) and
         the two documents Krusty refuses (no card) are listed deviations.
      2. *Krusty's felts* (when krusty-kms ships #280, bumped deliberately with
         `starknet-types-core`). `sign_rows` prints the root as `<path> ⟨merkle root⟩` and the
         ByteArray felt in `"text" (string = 0x…)`, through `kms.rs`. The `ponytail:` note in
         `sign_rows.rs` goes, the ByteArray felt joins a merkle leaf's order key, and step 1's
         two deviations flip to agreement.
      3. *Release and mobile.* `v0.11.0` carries #183 (step 2 follows in a later tag), then Bramble
         `mobile/p16-sign-typed-data`: rows under `signing.domain` and `signing.message`, the
         not-signed rows apart under `signing.domainUnsigned` and `signing.messageUnsigned`
         (capped at 48), the raw document behind "Raw typed data", and the
         `signing.outsideExecution` warning from `outside_execution` instead of parsing
         `summary`.
    - Merged (#176): the chain methods (`dapp::chain`, `bramble-core`'s `dapp_chain.rs`).
      `wallet_addStarknetChain` is answered at once (`true` for a built-in chain, 117 for any
      other, nothing stored); `wallet_switchStarknetChain` queues a switch card for a connected
      site (`DappCard::SwitchChain`, `approve_switch_chain`), which selects the account the
      site's grant holds on that network, else `ensure_network_account`'s pick, and then shows a
      connect card if the site landed outside its grant; `wallet_deploymentData` answers after
      one chain read the host makes (`DappReply::Read`, `answer_read`), 115 when deployed, 116
      for a class this wallet does not deploy (the extension's `accountDeployment` tries more
      classes; mobile offers only what it would deploy itself), and its gates run again on the
      reply.
    - Merged (#179): `wallet_watchAsset` (`bramble-core`'s `dapp_watch.rs`). The blocklist, queue
      room, then the token's name, symbol and decimals read from the chain (`DappReply::Read`);
      a card (`DappCard::WatchAsset`, `approve_watch_asset`) queued whether or not the token is
      tracked, an already-tracked one a notice whose close answers `true` (audit M1). Approved,
      the token is stored as the site's: `preferences.json` gains the extension's
      `dappTokenIds`, and every review reads `TokenPreferences::trusted` (`portfolio::
      token_sources`), which leaves out a site's token unless it is exactly a curated one
      (audit 171). The person's own add now keeps one record per address, as `upsertToken`
      does. Collectibles use P17's approval card. A token metadata read whose endpoint fails
      returns 114. Added tokens stop at 50 per network for the person and sites alike
      (`MAX_ADDED_TOKENS_PER_NETWORK`, the
      portfolio policy's `max_added_tokens`).
    - Merged (#181): `wallet_addInvokeTransaction` (`bramble-core`'s `dapp_invoke.rs`). The
      blocklist and queue room, the lock and the granted active account (a site granted
      elsewhere is also shown a connect card), an account the wallet signs with, the batch's
      bounds and the self-call refusal, then the unrefused review (`verify_calls`) on the card
      (`DappCard::Invoke`), a poisoned payee flagged, not refused (Sherlock 140). Approving
      (`approve_invoke`) re-checks all of it, reviews again with `Invoke::reviewed` (which
      refuses the poisoned payee) and hands the host a `TransferPlan`, so the fee review, the
      person's confirm and a Ledger account's device signature are every batch's. `settle_invoke`
      answers the page: `{ transaction_hash }` once the node accepted it (`Plan::
      accepted_invoke`), 113 if the plan closed unsigned, 163 if after; `withdraw` closes a plan
      no page waits on. A divergence: the fee is estimated after approval, in the plan, not on
      the card while it waits.
    - *Decided* 2026-11-26: `wallet_addDeclareTransaction` stays refused (163) on mobile, a
      deliberate divergence. Declaring a class is a developer workflow no mobile dapp needs, and
      it would take a declare kind in the plan and Sierra class hashing, which Krusty does not
      have (the extension leaves it to starknet.js when a site omits `class_hash`). Revisit if
      product asks for it: requiring `class_hash` (which the node checks against the class)
      avoids the hashing.
    - Merged (#188): the live class read for typed data (`requireLiveAuthorizableClass`).
      `approve_sign_typed_data` now returns a `DappSignStep`: OpenZeppelin signs at once; a
      Ready or Braavos account first has its live state read, one read at a time
      (`answer_sign_read`), through `Kind::Authorize`, a plan that never signs and runs the send
      review's own account checks (`send::plan_authorize`): the endpoint's chain, then the class
      at an accepted block, Ready's owner, owner type and no guardian, Braavos's key as first
      Stark signer with no 2FA still active. So a Ready account stored at 0.3.x that has
      upgraded signs, one still on 0.3.x does not, Braavos signs `[r, s]`, and every Ready
      account is read before signing (it was not). Stricter than the extension, which checks
      only a Ready account's class for typed data: its owner and guardian too, since a guardian
      account cannot verify one signature. A failed read refuses (163), where the extension
      tries its next endpoint.
    - Merged (#200): Ledger typed data (`bramble-core`'s `dapp_sign_device.rs`), as the
      extension's `executeSignApproval` routes a keyless account through `accountHashSigner`.
      A Ledger account queues a typed-data card like any other and, once approved, takes the
      live read first. Then every check runs under one session hold and the core computes the
      message hash, an outside execution's review included (a lookalike payee is refused
      before the device is asked for anything). The device blind-signs that hash through
      `ledger::HashSigning`, one APDU at a time (`DappSignStep::Device`,
      `answer_sign_device`, `sign_device_transport_failure`). A refusal parks at
      `DeviceRetry` (`retry_sign_device`; `cancel_sign_device` refuses the page, as the side
      panel's reject does), and a lock ends the exchange before another APDU.
      The signature is verified against the stored key. Before it answers the page, the cheap
      checks run again: the same session, the site not blocked, and the card's account still
      the granted active one. The host never passes a hash, and `withdraw` drops a signing
      whose page has gone.
    - Merged (#202): the full export (P16's fifth PR). `DappSession`'s whole surface is audited
      against `ffi_surface.rs`, which still holds that no export signs without a queued card
      the person approved, and the host contract is written down in `docs/dapp-host.md`.
      What remains is outside the core's P16: the STRK20 methods (P15), and Bramble's items
      below.
    - A presented Argent multisig (branch `parity/multisig-dapp-lane`): the selection
      (`set_selected_multisig`) and its site grants live in one side file sealed under the
      vault's data key (`dapp_multisig.rs`, over `wallet-core`'s `side_file`), never the vault.
      A site connects to it, and its typed data signs at threshold 1 with a held signer
      (a Ledger member on its device), after the authority read (`dapp_multisig_sign.rs`).
      Its invoke (`dapp_multisig_invoke.rs`) submits at threshold 1 through the send plan as
      the multisig (`Authorization::ArgentMultisig` now signs an invoke, once the plan reads a
      threshold of 1 and the member among the signers at one block), and above 1 freezes the
      calls as a stored intent through the wallet's own proposal path, broadcasting nothing.
      A higher threshold's typed data, a missing signer, an invoke over the intent budget,
      deployment data and STRK20 are refused before any card with the extension's sentences.
    - *Done* (#140): the connect-only slice is exported first, so Bramble can build and test
      the WebView bridge against real dapps while review and signing follow. Connect's card is
      a site and an account, so the slice does not wait on M19–M21.
    - *Done* (A9): connected sites and their revoke, across the vault and the multisig side
      file (`dapp_grants.rs`). The host's `accountsChanged` duty is in `docs/dapp-host.md`.
    - Owed outside this repo: P16's generator in Bramble (every PR here is on unit tests ported
      from the extension's own); the browser shell, bridge and approval screens on each app; a `provider` key on the app's `starknet_bramble`, as the
      extension's has since #1065, without which starknet-react 5's discovery lists no Bramble wallet;
      the threat-model update for an in-app web view; and legal and store-policy review.
  - *Unknowns.* Whether `WKScriptMessage.frameInfo` reflects send or delivery time across a
    main-frame navigation (the epoch check covers either); the minimum Android WebView for
    `DOCUMENT_START_SCRIPT`; Apple's review outcome. The extension's switch-chain comment says no
    grant is needed, but its code requires one (`approval-limits.ts:7-8`,
    `chain-ops.ts:349-356`). The code is what gets ported.

- **P17 NFTs.** *[Audit](#parity-audit-2026-12-04) 2026-12-04: current; NFT snapshot caching under its decisions.* The extension shipped NFTs on by default in v0.10.10 (Bramble `61507fc49`,
  2026-11-06); #990 and this plan had them as parked. Spiked 2026-11-26 from Bramble `main`
  (`898879ff5`), not run.
  - *What the extension does.* An NFTs tab on Home, on unless the person turns it off
    (`collectiblesPreview: false`, `nftsShown`). Discovery through Starkscan by default or an
    indexer URL the person sets (`nft-indexer.ts`), capped, with every candidate re-proven
    through on-chain `owner_of` before the gallery shows it. ERC-721 and ERC-1155, metadata from
    `token_uri` / `uri` (legacy felt-array URIs too), normalised and bounded
    (`nft-metadata.ts`, `nft-token-metadata.ts`). Send: ERC-721 `transfer_from` and ERC-1155
    `safe_transfer_from` (`collectibles/nft.ts`) through the same verification, fee review,
    poisoned-recipient refusal and Activity rules as a token send (`nft-transfer-submit.ts`).
    Hide as spam, remove a watch, and a site's `wallet_watchAsset` for an NFT queued as a card
    and proven only when approved (`provider/watch-nft.ts`). An on-chain `data:text/html`
    animation runs only after the person presses play, in the manifest-sandboxed
    `sandbox/render.html` (no extension APIs, egress-blocking CSP); Firefox withholds that page
    and its play control. Watched NFTs and the indexer URL live in preferences (`nfts`,
    `nftIndexerUrl`), not the vault. Sizes: `background/portfolio/nft-*` and `watch-nft.ts`
    (1,162), `portfolio/src/collectibles/` (874), the side panel's `collectibles/` (1,568).
  - *Here.* Only what other steps needed: `dapp::watch_asset`'s ERC-721/1155 parsing (P16) and
    call review's watched-NFT contracts and `set_approval_for_all` decoding (`send::call_decode`,
    P9/P12). P17 adds, as
    sans-IO bodies and judges like P11: the indexer and Starkscan bodies and their bounds; the
    `owner_of` / `balance_of` re-proof; `token_uri` / `uri` reads and the metadata normaliser
    (IPFS and data URIs, the extension's size and scheme limits); the two transfer calls as a
    `TransferPlan` kind under P9's review; and the watched-NFT list in the host's preferences
    store.
  - *Mobile.* The gallery, detail and send screens, images only at first: an animation needs a
    second sandbox (a `WKWebView` / `WebView` with no bridge and no network), which waits for
    a reason. Store policy as above (3.1.1).
  - *Order.* Generator first (G-NFT, Bramble: discovery replies, metadata cases, re-proof
    outcomes and both transfers through the extension's own code), then the core and its
    export, then the screens (M-NFT). About P12's size.
  - *Status (2026-12-03).* Core and export on `main`; screens merged in Bramble #1100 as a
    debug preview pending 3.1.1:
    - G-NFT: Bramble #1077 (merged).
    - Fixtures #213; core (a) discovery #214, (b) re-proof, token URI and metadata #215,
      (c) the send #216, (d) the watched list #217; the export #218, images only
      (`ffi_nft*.rs`, with `NFT_POLICY` and `NFT_METADATA_LIMITS`). No animation crosses it,
      and a watch or a send needs the core's own ownership read.
    - Follow-ups after review: the watched-list exports refuse while locked and a read is
      bound to its session; a token URI read fails over on a non-array result; a metadata
      fetch is `https` only; and the two decisions below.

    - The gallery (`wallet.discoverNfts`): the source, the merge of discovered and watched
      NFTs, each re-proof (at most five at once), metadata for watched ones only and the coverage
      downgrade, in the core (`nft::gallery::GalleryRun`) and exported as
      `WalletCore::nft_gallery`; every `discover` fixture case runs through it
      (`nfts_gallery.rs`). The pieces it composes stay exported.

    Not yet ported:
    - Discovery for a watched multisig (`multisigId`): mobile's gallery is an account's.

    Matched by decision (2026-11-27): the send names its recipient in decimal, as the
    extension's live send does, and art and metadata URLs are read as `new URL` reads them and
    shown as its `href` (`js::url`).

    Known departures, all failing closed:
    - An NFT whose only art is an HTML animation shows "art unavailable": no animation crosses
      to mobile, where the extension shows its play control.
    - A host only IDNA can read (non-ASCII, or an `xn--` label) is dropped. The extension
      shows it in punycode.
    - A metadata URI that normalises to an image `data:` URI (a padded one) is no metadata
      here. The extension would `fetch` the data URI and parse its body; the core's fetch is
      an `https` GET only.

    M-NFT waits on legal (3.1.1).

  - *NFT `wallet_watchAsset` in `DappSession`.* `dapp_watch_nft.rs` queues `WatchNft` for
    ERC-721 and ERC-1155 requests, with no RPC or account grant. The card is keyed by origin,
    network, contract and decimal token ID. When NFTs are off, the card still queues and the
    host offers only Close. `approve_watch_nft` binds an `OwnershipRead` to the active account
    shown on the card and the live wallet session. It returns RPC steps through
    `answer_watch_nft_read`, with a fresh ID when it restarts on the next endpoint.
    The approval keeps its queue slot until settlement, so expiry, eviction and the last
    waiter's withdrawal discard the read. A positive result goes through
    `WatchedNfts::watch_from_site` after rechecking the account, session, origin and display
    switch. The page gets `true` after the save, 113 on denial or expiry, or 163 on failed
    approval. `dapp_watch_nft.rs` in the integration suite replays the extension's `watchAsset`
    fixtures. See [the host contract](dapp-host.md) for the iOS and Android card loop and
    gallery refresh after the core tag and the existing 3.1.1 gate.

- **QR scan for recipients (mobile only).** No client scans a QR code, the extension included:
  it only draws one (`shared/qr.ts`; Receive, the wallet card, multisig funding). The extension
  stays without one: whether its side panel can prompt for the camera is untested, and a
  desktop user rarely has a code to point a camera at. Mobile
  already draws the same QR (`QrCode.kt`, `ReceiveAddressView.swift`), whose text is a bare
  address or a Bramble wallet card (`ReceiveScreen.kt`), so a scanner reads both. iOS:
  VisionKit's `DataScannerViewController`, no dependency, `NSCameraUsageDescription`. Android:
  Play services' code scanner (`play-services-code-scanner`) needs no camera permission, but
  it is a new pinned dependency, works only where Play services runs (not de-Googled phones),
  and may download its module on first use; CameraX with a decoder is the no-Google alternative. A scanned value
  goes through exactly the checks a pasted one does, fills the recipient field and stops at
  review; it never skips the poisoned-recipient refusal. Nothing here: a wallet card already
  parses through `contact_card::parse` and an address through the send flow's own check. One
  Bramble PR (M-QR), unblocked.

Bramble's alone, with nothing needed here: Android's token management, its multisig stepper,
participant picker and shared-account home, the analytics consent and diagnostics screens, and
the screens for what the core already has (hidden accounts, the activity facts).

Not parity:

- QR scanning is not parity (no client has it); mobile adds it on its own (see above).
- Devnet (`SN_DEVNET`, a developer's local node), and the custom chains a dapp once added
  (`wallet-model/src/networks/custom-network.ts`; nothing adds one now). P4's RPC override is the
  extension's whole custom-RPC feature.
- Mobile's stricter relay rule (no `ws:` on loopback) is deliberate and stays. Its backup order
  (the wallet is saved before the backup check, where the extension checks first) is a
  difference #990 lists and nobody has decided; it is Bramble's to settle, and needs nothing
  here.
- Two of #990's smaller differences are decided, both as the extension does. A Braavos (or
  Ledger) account's key is a multisig signer and deployer like any other (`local_public_keys`
  in `ffi_nostr_multisig.rs`; only the funding list leaves Braavos out, a screen's choice), and
  the class check before a multisig is created: `accounts::multisig_declared` re-hashes the
  declared CASM (Blake2s, through `starknet-rust-core`, which Krusty already brings) against the
  pinned compiled class hash. Bramble's catalog may carry that pin as `compiledClassHash` (read
  first; `class_declared.rs`'s literal is the fallback until the generator emits it), and
  `tests/class_declared.rs` holds the pin to the published CASM.
- Adding a co-signer by account address (`getMultisigSignerAccount`) is
  `accounts::signer_account`, exported as `MultisigSignerAccountRead`: the class at a pinned
  block, then OpenZeppelin's `get_public_key` or the Argent Stark owner; anything else is refused
  with the extension's sentences.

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
| Later phases: vault container (envelope v3), storage and clock traits, sans-IO RPC, transaction hashing, transfer planning, portfolio/history/privacy logic, Nostr relay paging and gift-wrap batch checks | Later phases: the extension's vault schema (v13), UniFFI foreign traits adapting to `wallet-core`'s, catalogs, multisig coordination policy (identifier, relays, sync window, who counts as a co-signer), iOS/extension-only assets |

The resource bounds (mnemonic, passphrase, Nostr event and data sizes) are Bramble's numbers, kept in
`wallet-core` because they protect against oversized input rather than express product taste.
So are `container.rs`'s `bramble.mobile.*` format and scope strings: they are bytes on disk, bound
into every sealed slot, and changing them orphans every mobile vault. A second wallet wanting its
own would make them arguments then.

`bramble-core` keeps the crate, lib and UniFFI module names mobile already uses (`bramble_core`,
`BrambleCore`, `org.bramble.core`), so the last mobile step (2.7) swaps the dependency without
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

Features (on `bramble-core`): `raw-keys` (default) exports the functions that take or return a raw
Stark private key, which the extension's vault needs until Phase 3.2; `extension` (default,
implied by `raw-keys`) exports the extension's other KMS and Nostr functions, several of which take
or return a recovery phrase; mobile builds `--no-default-features --features mobile`, so neither
reaches its bindings. `mobile` adds the mobile wallet's surface (2.7), and
`testing` (implies `mobile`) its integration-test hooks. `bindgen` adds the Swift/Kotlin generator
binary. `wallet-core` has no features.

## Phases

Each phase names the crate a module lands in; the table above decides anything not named.

0. **Scaffold** (done): the layout above, KMS and Nostr ported, native and wasm32 builds, parity
   tests in Rust and through the built wasm under Node, CI and release workflows. Split into
   `wallet-core` and `bramble-core` the same day; the exported API did not change.
1. **Golden suite** (done): every fixture the extension generates for mobile, 22 files from
   Bramble `0a4bd84c`, copied into `crates/bramble-core/tests/fixtures/` under the manifest
   described in Golden tests and hash-checked by `crates/bramble-core/tests/fixtures.rs`. The
   hand-cut `nostr-parity.json` subset gave way to the whole `nostr-multisig-parity.json`.
   Bramble writes them into `mobile/core/tests/fixtures/` with `bun run mobile:parity`, which also
   runs the transaction and privacy generators:
   - KMS, accounts and a sealed envelope: `extension-parity.json`, `accounts-parity-*.json`.
   - Nostr multisig: `nostr-multisig-parity.json`.
   - Portfolio, tokens, history rows: `portfolio-parity.jsonl`.
   - Privacy: `extension-privacy-*.json`.
   - Transactions: `extension-transactions-*.json`.

   Bramble's `mobile/core/tests/fixtures/` also holds fixtures that are *not* extension output;
   they are not golden and were not copied: `vault-v1.json`, `vault-v2-*.json`,
   `vault-v3-container.json` and `migration-v1-to-v5.golden.json` were written by earlier mobile
   cores and pin mobile's own migration chain; `ui-coordination.json` drives the iOS UI suite;
   `rust-gift-wrap.json` runs the other way (Rust writes it, the extension opens it). Those move
   with their modules as ordinary regression fixtures. The golden fixtures for modules not yet
   ported sit in this repo unused until their phase: `portfolio-parity.jsonl`,
   `extension-privacy-*.json`, `extension-transactions-observation.json` (2.4), and
   `accounts-parity-recovery.json` and `accounts-parity-rules.json` (Bramble's wording and rules,
   2.7). Where the
   extension has behaviour mobile ports but no generator covers it, the generator is added in
   Bramble first.
2. **Mobile adoption** (`feature/mobile-wallet`), one module group at a time. Mobile's crate is
   also named `bramble-core`, so until the last step it cannot depend on this repo's
   `bramble-core`; it depends on `wallet-core` (plain Rust, no UniFFI, so no second scaffolding
   in the binary) at a tag. Each step moves the module's mechanism from `mobile/core` into
   `wallet-core` per the Generic and Bramble table, and its Rust parity test
   (`tests/*_parity.rs` in `mobile/core`) into `crates/bramble-core/tests/`, reading the golden
   copies from Phase 1; `mobile/core`
   takes the new tag, deletes its copy and keeps Bramble's constants and exports. From then on,
   mobile work on that mechanism is a PR here.
   1. **KMS, Nostr, felt** (already in `wallet-core`). Mobile bumps Krusty 0.11 → 2.0.0 across
      the whole crate and then takes `kms.rs`, `nostr.rs` and `felt.rs` from `wallet-core`.
      Mobile has no users yet, so Krusty 2.0.0 is taken without a separate diff review: the
      golden fixtures are the check that mobile derives and signs as the extension does.
      Steps, in order:
      1. **Krusty bump in mobile** (one PR on `feature/mobile-wallet`; needs nothing from this
         repo). Tried on a copy of `0a4bd84c`: with `krusty-kms` and `krusty-kms-common` at
         `=2.0.0` and `bip39` at `=3.0.0` the crate builds with no source change, clippy is
         clean, and 369 tests pass (3 network tests ignored) with every fixture byte-identical.
         The PR:
         - `Cargo.toml`: `krusty-kms` and `krusty-kms-common` `=0.11.0` → `=2.0.0`; `bip39`
           `=2.2.2` → `=3.0.0`, the version Krusty 2.0.0 uses, so the lockfile holds one copy
           (`ui.rs`'s word assist needs no change). `starknet-types-core` stays `=0.2.4`.
           `cargo tree -d` lists no second `krusty-kms`, `bip39` or `starknet-types-core`. The
           comment above the pins names `mobile-core-pins.test.ts`, which does not exist; it
           should name `mobile-generated.test.ts`.
         - `src/lib.rs`: `krusty_version: "2.0.0"`.
         - Bramble's `tests/conformance/mobile-generated.test.ts` ("the Rust core pins the same
           Krusty release as the extension"): drop the npm-pin equality, which the extension
           keeps at 0.11 until 3.1, and check instead that `Cargo.toml`'s pin equals
           `lib.rs`'s `krusty_version`. Step 3 points it at `wallet_core::KRUSTY_VERSION`.
         - Comments and docs naming 0.11.0 as mobile's Krusty: `send/mod.rs`, `send/sign.rs`,
           `privacy/mod.rs`, `argent_multisig.rs`, `kms.rs`, `mobile/SCOPE.md`; and
           `scripts/generate-mobile-parity-vectors.ts`, whose header says to bump Krusty in
           `package.json` and `Cargo.toml` together (now: re-run after bumping either).
         - `rust-gift-wrap.json` regenerated (`BRAMBLE_WRITE_FIXTURES=1 cargo test --test
           nostr_multisig_parity`), so `mobile-nostr-parity.test.ts` opens a wrap Krusty 2.0
           made with the extension's 0.11. Without it the test opens the old 0.11 wrap and
           proves nothing about 2.0. It is a regression fixture, so regenerating it is allowed.
           Tried: the regenerated wrap opens in the extension's test, and a tampered one fails.
         - Checks: `cargo test`, clippy with `-D warnings`, `bun run check` in Bramble, and an
           iOS and Android build. Swift and Kotlin bindings regenerate with no diff.
         - If a golden fixture ever fails here, Krusty changed behaviour: stop and report it
           upstream; never edit the fixture.
      2. **Nostr parity gaps in `wallet-core`** (done), found by comparing mobile's `nostr.rs`
         and `kms.rs` with the core:
         - `open_nostr_event` opens a gift wrap from a parsed `NostrEvent`, re-serialised as the
           extension's `JSON.stringify(event)` and re-checked against the event grammar.
           `open_nostr_application_data` (event JSON) is now a wrapper over it.
         - `stark_public_key` takes a `SecretFelt`, for mobile's `scoped_viewing_public_key`
           (recovery compares it with the key a privacy pool holds).
         - Parity tests: the parsed open against `nostr-multisig-parity.json`'s gift wrap and
           its refused variants; the public key against `extension-parity.json`'s `publicKeyX`.
           Still open, in Bramble: the privacy fixtures hold no viewing *public* keys, so the
           composed `previewStrk20ViewingPublicKey` has no golden vector. Add one to the privacy
           generator, and test against it once it is copied here.
      3. **Mobile takes the core** (M2) at `v0.1.0`, tagged at `35abc8b`. That tag makes a
         GitHub release only: `release.yml` skips npm while `js/package.json` is private, which
         it stays until Phase 3.1. Mobile pins `wallet-core` by `git` and `tag`
         (`wallet-core = { git = "https://github.com/starknet-innovation/wallet-core", tag =
         "v0.1.0" }`); `Cargo.lock` records the commit. In `Cargo.toml`, `sha2` moves `=0.11.0`
         → `=0.11.1`: the core pins `=0.11.1`, and two exact pins in one semver range do not
         resolve. Every other shared pin already agrees. `krusty-kms` and `krusty-kms-common`
         stay direct dependencies at the core's pin, because `kms_accounts.rs`,
         `argent_multisig.rs`, `account_catalog.rs`, `networks.rs` and `send/` still name
         Krusty; `cargo tree -d` must list neither twice. Mobile's `CoreError` gains
         `From<wallet_core::Error>`, variant for variant as `bramble-core`'s here. From the tag
         after `v0.1.0` the package is `starknet-wallet-core`; mobile keeps every `wallet_core::`
         path with `wallet-core = { package = "starknet-wallet-core", git = …, tag = … }`.
         `felt.rs` becomes `pub(crate) use wallet_core::felt;`, `nostr.rs` maps onto the core
         (`ApplicationData` → `NostrApplicationData`), and `kms.rs` keeps only mobile's glue
         (`Ladder` and its serde names, `normalise_phrase`, error mapping, `OZ_ACCOUNT_VERSION`)
         until 2.7. `krusty_version` reads `wallet_core::KRUSTY_VERSION`. The KMS half of
         mobile's `parity.rs` and the key and gift-wrap tests in `nostr_multisig_parity.rs`
         are deleted, since `crates/bramble-core/tests/parity.rs` covers them;
         `privacy_key_boundary.rs` is pointed at where derivation now lives. By name: from
         `parity.rs`, `accounts_and_signatures_match_the_extension`; from
         `nostr_multisig_parity.rs`, `coordination_keys_match_the_extension` and
         `opens_the_extension_gift_wrap_and_refuses_its_variants`. Its
         `rust_gift_wraps_round_trip_and_the_committed_one_still_opens` stays: it writes
         `rust-gift-wrap.json`, which the extension's `mobile-nostr-parity.test.ts` opens.
         `felt.rs` here and in mobile export the same functions, so its 24 importers do not
         change. The conformance test from step 1 now checks that `Cargo.lock` resolves one
         `krusty-kms` equal to the `Cargo.toml` pin and that `lib.rs` reads
         `wallet_core::KRUSTY_VERSION`. Checks as step 1; the Swift and Kotlin bindings
         regenerate with no diff, because nothing exported changes.

      What step 3 needs from this repo:
      - (done) `wallet-core`'s API was String in, String out, and `StarkKeypair.private_key` a
        plain `String`. Mobile works in `Felt` and holds keys in `Zeroizing`
        (`kms_accounts.rs` calls `kms::private_key`). `wallet-core` now borrows secrets (`&str`)
        and returns them zeroizing: phrases as `Zeroizing<String>`, private and viewing keys as
        Krusty's `SecretFelt` (re-exported, redacted `Debug`). `bramble-core` converts to `String`
        only at the FFI, behind `raw-keys`. The Nostr event grammar mobile's relay code uses
        (`NostrEvent`, `parse_event_json`, `event_from_value`, `has_recipient_tag`,
        `is_public_key`, `safe_non_negative_integer`, `kms::utf16_length`) is public.
        Mobile's implementation is still in flux, so where it differs from the extension it takes
        the core's behaviour rather than the core bending to it: its 256-byte passphrase bound
        becomes the extension's 1,024 UTF-16 units (`wallet-model/preferences/passphrase.ts`), and
        its `oz_class_hash` stops reading Krusty's `latest` and uses `OZ_ACCOUNT_VERSION` (3.0.0,
        `account-contract.ts`), so a Krusty bump cannot move its addresses.
      - (done) The Nostr parity gaps in step 2.
   2. **Vault and accounts**: `container.rs` (envelope v3, byte-compatible) and the vault
      mechanics into `wallet-core`, with plain Rust `Storage` and `Clock` traits; mobile's
      `files.rs` implements `Storage`. The v12 schema and migrations are Bramble's and stay in
      `mobile/core` until 2.7; mobile's vault moves to the extension's schema after it (Vault switch).
      In `wallet-core`: `envelope.rs` (mobile's `vault.rs`), `container.rs`, and `host.rs`
      (`Storage`, `Clock`, mobile's `ClockReading`). The vault version is an argument (mobile's
      `VAULT_VERSION` stays Bramble's), and so is the passphrase rule: `SealingKey::create` no
      longer calls `check_password`, so mobile checks first. Mobile's `HostClock` adapts to
      `Clock`, and `migrations_tests.rs` uses `SealingKey::from_parts` where it used `fixed`.

      Mobile's side (M3):
      - `vault.rs` keeps only Bramble's passphrase rule (`check_password`,
        `MIN_PASSWORD_LENGTH`) and re-exports `wallet_core::envelope`. `container.rs` becomes a
        re-export of `wallet_core::container`, with `parse(text)` → `parse(text, VAULT_VERSION)`.
      - `clock.rs` keeps the UniFFI `HostClock` foreign trait and implements
        `wallet_core::host::Clock` for it; `ClockReading` comes from the core. `files.rs` gains
        a `Storage` over `write_atomic` for the container's `read` and `write`.
      - `SealingKey::create` no longer checks the passphrase. Its one production caller,
        `wallet.rs`'s `create_vault`, is reached only from `create_wallet_on_network` and
        `import_wallet`, which both call `check_password` first. The check moves into
        `create_vault`, so a third caller cannot skip it; `testing.rs`'s two hooks call it
        too. A test proves a passphrase under the minimum is still refused on create and on
        import.
      - `SealingKey::fixed` → `from_parts` in `container.rs`'s tests and `migrations_tests.rs`.
      - `parity.rs` loses `opens_an_envelope_the_extension_sealed` and
        `opens_a_dek_slot_the_extension_sealed` (`vault_parity.rs` here covers them) and, after
        M2, is empty and deleted. `vault-v1.json`, `vault-v2-*.json`, `vault-v3-container.json`
        and `migration-v1-to-v5.golden.json` stay and must pass untouched: they are the proof
        the swap changed no byte on disk.
      - Not in M3: the mobile vault → v12 migration.

      **Accounts** (A1, A2 here; M5 in mobile). Mobile's account mechanism is `kms_accounts.rs`
      (198 lines: family addresses through Krusty), `recovery_scan.rs` (499: the sans-IO
      discovery scan), `recovery_advisory.rs` (402: the scan's signer and privacy-pool reads)
      and the rule half of `recovery.rs` (499, of which scan shapes and the keep rule are
      mechanism and the rest is row wording and restore). It must move before 2.7 because
      `kms_accounts.rs` names Krusty and `bramble-core` may not. The split, by the
      argument-or-constant rule:

      | Into `wallet-core` (`src/accounts/`) | Stays Bramble's (mobile until 2.7, then `bramble-core`) |
      | --- | --- |
      | `Ladder` (`Account`, `Address`, `ArgentX`) with `kind()`, `vendor(family)` and `fits(family)`; `kms::account_key(phrase, passphrase, ladder, index)` (mobile's `kms::private_key`) and its public key | `Ladder`'s serde names (the vault spells them) and UniFFI derive, through `#[uniffi::remote]` |
      | `AccountFamily` with the extension's wire spelling | `accountFamilyName` ("Bramble", "Ready", "Braavos") |
      | `family_address(family, class_hash, argent_shape, salt, public_key)` and `constructor_calldata(..)` (the same placement, for a deployment): class and salt **required**; Krusty builds the calldata and address; an Argent class Krusty lists must have the layout the caller names, and one it does not list is refused unless the caller passes `Unlisted(shape)` | `resolve_class` (OZ at `OZ_ACCOUNT_VERSION`, `argent_default`, Braavos has none), salt `0x0` for OZ and the public key otherwise; Xverse as the one `Unlisted` class |
      | `accounts::scan::Scan`, one per (fingerprint, network), `next(phrase, passphrase, &ScanConfig, manual)` / `submit(responses)`; judging reuses `send::judge::answer` rather than a third reply parser; `MAX_CANDIDATES` (an input bound, like the resource bounds) | `ScanConfig`'s contents: shapes in order, each with its `creatable` flag (`isCreatableCandidate`), `RECOVERY_SCAN_LIMITS`, the tokens whose balance counts as funded, the privacy pool per network |
      | `accounts::advisory`: which reads a live class needs, `Restriction` (Guardian, OwnerChanged, OwnerType, Release, StrongSigner) from the reads and the block time, `registered_elsewhere` (the own viewing key derived in the core); "signs for" reads the same `send::Authorization` the plan takes, so the class lists are not passed twice; the pool's `get_public_key` selector beside `plan_probe`'s | `RESTRICTION_COPY`, the privacy-pool note, scan status lines |
      | `rpc::Request { id, body, max_response_bytes, optional }` and `rpc::Response` (mobile's `rpc_request.rs` without UniFFI) | their UniFFI records, through `#[uniffi::remote]` |
      | | `RecoveryCandidate` and its wording (`candidateName`, `candidateTitle`, hints, selection keys), `derive_selections` (restore checks over vault records), `account_store.rs` |

      Each `wallet-core` file stays under 500 lines: `accounts/mod.rs` (ladders, families,
      addresses), `accounts/scan.rs`, `accounts/advisory.rs`, with tests beside them.

      - **A1, account addresses** (needs nothing). `Ladder`, `AccountFamily`, `account_key` and
        `family_address`. Test `accounts_parity.rs` here: every vector in both
        `accounts-parity-families-*.json` derives the extension's public key and address on its
        ladder, class and salt (mobile's `every_family_and_class_derives_the_extensions_address`
        and `split_family_fixtures_agree_on_the_phrase`), and `kms_accounts.rs`'s Xverse test
        (it deploys with Argent 0.4 calldata at its own address); its class-rules test stays in
        mobile with `resolve_class`. The test
        reads the class table from `generated/accounts.json` once F3 copies it; until then it
        holds the extension's layouts for the four Argent classes the families fixtures name.
        `parity.rs`'s `every_family_ladder_matches_the_extension` stays as it is: it checks the
        FFI's raw-key exports, which `accounts_parity.rs` does not reach. Done: `Ladder`,
        `AccountFamily`, `ArgentLayout` and `ArgentShape`, `family_address` and
        `constructor_calldata` in `accounts/mod.rs`; `kms::{account_key, account_public_key}`.
      - **A2, recovery scan** (needs A1, F3). `accounts::{scan, advisory}` and `rpc::Request`.
        Tests: `accounts_scan_parity.rs` over `accounts-parity-scan.json` (G3: shapes, creatable
        rule, scan target, keep rule, signing verdicts, registered elsewhere), and
        `accounts_scan_mechanism.rs`, mobile's `tests/recovery.rs` scan cases against a canned
        node (a quiet wallet, activity across families, a pause and retry, exact ids, a manual
        index, a network reset) plus `recovery_scan.rs`'s and `recovery_advisory.rs`'s unit tests.
        Tag after A2. Done, with these differences from the text above: `submit` takes the
        phrase, passphrase and config again (mobile read its own session; the scan stores no
        secret) and refuses another phrase or network; the config, candidates, keep rule and
        gap limit are in a third file, `accounts/scan_rules.rs`; the scan keeps mobile's
        class-hash judging as `scan::judge_class_hash`, built on `send::judge::answer`, because
        `send::judge::class_hash` reads any result as deployed and does not return the class;
        `ScanConfig` also carries the network, the reserved indexes and a `SaltRule` per shape;
        limits that would underflow or pass `MAX_CANDIDATES` in one batch are refused; a Ready
        shape under a BIP-39 passphrase fails the batch closed. The two Krusty-against-catalog
        tests are in `accounts_scan_parity.rs`. One fixture case is not reproduced exactly: a
        pool key spelled with more than 64 hex digits is read by the extension (`BigInt`) and
        counts as no answer here (the felt grammar); the verdicts in the fixture agree.
      - **M5, mobile takes it** (Bramble, needs A2's tag). `kms_accounts.rs` and
        `recovery_advisory.rs` are deleted; `send/wallet_ext.rs`'s `deployment` takes its Argent
        calldata from `constructor_calldata`; `recovery_scan.rs` keeps the UniFFI step record and
        status lines and builds `ScanConfig` from `account_catalog`, `networks` and the privacy
        route; `recovery.rs` keeps wording and `derive_selections`, whose `record_at` calls the
        core's `family_address`; `argent_preset` and `account_catalog`'s Krusty import go. The core
        places a Braavos class only if Krusty lists it as a deployment class
        (`BraavosAccount::try_with_class_hash`), and an Argent class only on a layout that agrees
        with Krusty's; `resolve_class` still decides which of those Bramble offers, a check
        mobile's `family_address` made itself. Its two
        Krusty tests (`krusty_constructors_agree_with_the_extension_table`,
        `open_zeppelin_class_is_krustys_on_every_network`) check Krusty against the catalog, so
        they move here into A2's tests, over F3's `accounts.json`.
        `accounts_parity.rs` loses the two family tests (here now) and keeps
        `discovery_rows_are_worded_like_the_extension`, `advisory_notes_are_worded_like_the_extension`
        and the names, labels and groups tests, which are Bramble's copy and rules and move in
        2.7. So `accounts-parity-recovery.json` and `accounts-parity-rules.json` stay unread
        here until 2.7. `tests/recovery.rs`'s restore cases stay: they exercise the vault write.
        Checks as M4; the Swift and Kotlin bindings regenerate with no diff.

      After M5, mobile names Krusty (`krusty_kms_common`) only for `ChainId` and `KmsError` in
      `kms.rs` and `networks.rs`, which 2.6 replaces with `wallet_core::NetworkId` and
      `wallet_core::Error`, and in `argent_multisig.rs` (2.5). Since M7 (2.4b) `networks.rs` uses the
      core's `NetworkId` and no longer names Krusty; `kms.rs` and `argent_multisig.rs` remain.
   3. **Sans-IO transactions**: `rpc.rs`, `send/*` and transaction hashing, Argent and Braavos
      paths, into `wallet-core`; Bramble's defaults (fee margins, which flows it offers) stay
      with the Bramble crate. Done:
      - `rpc.rs` whole, and from `send/` the mechanism modules `u256`, `fees`, `judge`,
        `rpc_bodies`, `sign` and `calls`, with the types they use folded into them. The chain id
        comes from `NetworkId::chain_id()` (Krusty) rather than mobile's network catalog;
        `js_trim` and `short_label` live in `send::calls` until 2.4 brings the `js/*` shims;
        `sign::Deployment::address()` is the counterfactual-address check mobile made with
        Krusty directly. `CoreError` gains `Rpc`.
      - The state machine (`plan*.rs`) as `send::plan::Plan`, step for step. What tied it to
        mobile's `WalletCore` comes in from outside instead: `PlanHost` (lent to each
        `advance`) owns the session check, signing (`sign(hash, renew)`), the activity log
        (`record_pending`, `observe`; a signed write's record is never dropped, whatever the
        node answers) and explorer URLs; Bramble's account catalog rides in `Authorization`
        (Argent classes and their shapes, Braavos signing classes and implementation), as the
        Phase 2.6 rule asks; and its numbers are a `Policy`.
        `bramble-core` holds them: `FEE_MARGIN_PERCENT` (50), `REVIEWED_FEE_HEADROOM` (3/2),
        `CONFIRMATION_DELAYS_MS`, together as `SEND_POLICY`, each checked against the rules
        fixture. `Plan` is `&mut self`; the FFI object's mutex and its poison-closes rule stay
        with the wrapper. What the plan signs it derives itself: `Transfer::new` validates the
        request and builds the calldata, summary and verifier flags (mobile's
        `prepare_transfer` mechanism), and `Plan::new` drops a deployment that does not
        reproduce the account's address. A zero `Headroom` denominator fails closed.
      - Tests, all over fixtures already here: `transactions_rules_parity.rs` (mobile's
        `send/fixture_tests.rs`, less explorer URLs and the activity store, which move with
        2.4); `transactions_wire_parity.rs` (every request body in the OpenZeppelin, Ready and
        Braavos captures rebuilt, every signed hash recomputed from its own fields, its bounds
        re-derived from a quoted estimate, every hash the extension signed accounted for);
        `transactions_plan_parity.rs` and `transactions_refusal_parity.rs` (mobile's three
        `transactions_*_parity.rs`: the plan drives all 20 captures and 18 refusals with a test
        `PlanHost` on the published phrase, in `tests/plan_support`, checking every hash is signed
        in the extension's order, plus checkpoints, a lock after review and a fee past the
        headroom); `transactions_plan_mechanism.rs` (mobile's `transactions_plan.rs` against its
        canned node: wrong chain, out-of-order replies, node errors, write transport failure,
        hash mismatch, poisoned recipient, the 200-poll deployment wait, unknown deployment
        state, a missing bulk-estimate entry).

      Mobile's side (M4): take `v0.2.1` (`wallet-core = { package = "starknet-wallet-core", git =
      …, tag = "v0.2.1" }`, with `zeroize` `=1.9.0` → `=1.9.1` and `serde_json` `=1.0.151` →
      `=1.0.154`, the core's pins), delete `rpc.rs` and those `send/` files and `use
      wallet_core::{rpc, send::*}`. Mobile's plan still drops the pending record of a write the
      node errored on (`store::discard` in `plan_deploy.rs` and `plan_submit.rs`); the core's
      does not (#25), so those calls go, the record stays until `observe` settles it, and the
      failure carries the hash. Mobile's tests that expect the record gone change with it.
      `recovery_advisory.rs` reads the same account state outside a plan; its imports from
      mobile's `send::plan_probe` become `wallet_core::send::plan_probe`, except
      `ARGENT_SIGNER_ARRAY`: it is a catalog string the core does not hold (`ArgentClass` carries
      `signer_array` as a flag), so it moves from mobile's `plan_probe.rs` into `account_catalog`.
      `TransferPlan` becomes a UniFFI object around `Mutex<Plan>` holding `Weak<WalletCore>` and
      the session generation; its `PlanHost` maps onto `plan_sign`,
      `session_generation`, `activity::store` (`PendingRecord` → `Entry`, direction "out",
      status "pending") and `history::explorer`; `sign` must refuse once the generation moved,
      as `plan_sign` does. `wallet_ext.rs` keeps preparing plans (vault records, contacts,
      catalogs), building `Authorization` from `account_catalog` and calling `Transfer::new`.
      Records keep their UniFFI
      derives through `#[uniffi::remote]` until 2.7. Mobile's wallet-level tests
      (`transactions_lifecycle.rs`, `transactions_block_pin.rs`, and the contact, tracked-token
      and locked-prepare cases of `transactions_plan.rs`) stay there: they exercise its locks,
      store and address book through that wrapper.
   4. **Portfolio, history, privacy reads**: `portfolio/*`, `history/*`, `activity/*`,
      `privacy/*` into `wallet-core`, with the `js/*` JavaScript-semantics shims beside whichever
      code calls them; the iOS `include_str!` in `history/appearance.rs` moves to the Bramble
      crate's `generated/`. At about 11,200 lines this is the largest step, larger than 2.1–2.3
      together, so it goes in four parts, each a port here and an M PR in mobile, in the order
      the imports allow:
      1. **2.4a Shims** (1,638, plus `history/time.rs`, 196): `js/*` (Big, Number, JSON, regex)
         into `wallet-core::js`, with `send::calls::{js_trim, short_label}` moving beside them,
         and `history/time.rs` (no crate imports), whose `format_saved_data_label`
         `portfolio/snapshots.rs` uses. Unit tests only; their golden coverage comes through the
         later parts. Done (#43): the eight `js` files and `time.rs` are byte copies of
         mobile's; `short_label` joined `js::num`, and `send::calls` re-exports both names. M6
         (Bramble #922) makes mobile's `js` and `history::time` re-exports and points its
         private `js_trim` and `short_label` copies at the core.
      2. **2.4b Portfolio** (2,958): `portfolio/*`, plus `history/explorer.rs`'s
         `is_account_id_for_network`, which `snapshots.rs` uses and which itself imports
         `portfolio::model`, so it cannot go earlier. Oracle `portfolio-parity.jsonl`; tests
         `portfolio_parity.rs`, `token_parity.rs`, `portfolio_state.rs`. It reads `networks` six
         times: this is where the 2.6 rule first applies, so define the network and token
         records in `wallet-core` here, once, as arguments, and every later part reuses them.
         Done (#44): `catalog.rs` holds `NetworkInfo`, `TokenInfo`, `TokenRegistry` and the
         borrowed `Catalogs`, plain records with no serde (Bramble parses its own JSON), and
         `NetworkId` gains the extension's spelling (`catalog_id`). `PriceBook`,
         `BalanceSnapshots` and `TokenPreferences` are plain values with `&mut self`; mobile
         keeps the FFI objects as wrappers around a lock. `strk_address` answers `None` where
         mobile panicked on a catalog without STRK. Two functions that only return a sentence
         (`token_network_error`, `balance_failure_copy`) stay Bramble's. `canonical_account_id`
         came with `is_account_id_for_network`. `networks.json` and `token-registry.json` are
         copied as fixtures for the tests. `portfolio_state.rs` moved its portfolio cases; its
         history and activity cases follow in 2.4c. Still in `wallet-core` and candidates for
         2.6: the `bramble.mobile.portfolio.v1` schema string, the curated USDC.e alias, the
         CoinGecko base URL and the rule that only mainnet has fiat prices.
      3. **2.4c History and activity** (3,565): `history/*` and `activity/*`, which import each
         other. Oracle `portfolio-parity.jsonl` rows and `extension-transactions-observation.json`;
         tests `history_parity.rs`, `row_parity.rs`, and the explorer-URL and activity-store
         cases 2.3 left out of `transactions_rules_parity.rs`. Done (#45): `history/*` and
         `activity/*` as plain Rust. The activity log is `ActivityLog` over `host::Storage`,
         which gains one method, `rename`, for setting an unreadable file aside (the vault never
         calls it; it is a breaking change for anyone implementing `Storage`). The process-wide
         file lock becomes `&mut self`: the wallet keeps one log per file and serialises calls.
         The 4 MiB bound is checked on the bytes read, since `Storage` reports no size, and a
         read that errors is set aside like a corrupt file. `ActivityBook` and `HistoryScan`
         are plain values. `ActivityKind` is defined in `history::activity` (it was only in
         mobile's send wrapper). Explorer links take the network catalog and answer `None` for
         a network it lacks. Staying Bramble's: the empty-state and unavailable notices, the
         failure-notice sentence (with its fixture loops, in mobile's tests), deleting the log
         with the wallet, and the iOS icon-name test. Still in `wallet-core` and candidates for
         2.6: the Starkscan API base URL, "Untracked token", and row hints that name Bramble.
      4. **2.4d Privacy** (3,007): `privacy/*`. `plan.rs` and `plan_steps.rs` hold `WalletCore`
         as `send/plan*.rs` did, so they take a host trait the way `Plan` takes `PlanHost`;
         `wallet_ext.rs` stays in mobile. Oracle `extension-privacy-*.json` and G1's vector;
         tests `privacy_parity.rs`, `privacy_plan.rs`. Done (#46): `privacy/*` as plain
         Rust. `PrivacyReadPlan` is a `&mut self` state machine lent a `PrivacyHost` on every
         `advance`, whose one method returns the scoped viewing key as a `SecretFelt` or `None`
         (locked, or the account gone); the wallet keeps the session, the generation check and
         the record lookup. The key is held in `SecretFelt`, written into one zeroizing body,
         and the body stays zeroizing until the host takes it (mobile copied it out at the
         step). Routing and limits are plain records (`privacy::config::{Route, Limits}`); the
         JSON loader and the test override stay Bramble's. Two rules are enforced in the core
         as well as in the wallet's loader, because the route is now an argument: an OHTTP
         route is not configured, and the discovery URL must be an `https` service URL
         (`isServiceUrl`). `DeploymentState` is defined in `send::types` (it was only in
         mobile's send wrapper). `privacy/json.rs` stays beside `js::json`: it refuses
         duplicate keys and non-safe integers where `js::json` is last-wins. The parity suite
         is three files (`privacy_parity.rs`, `privacy_gates_parity.rs`, `privacy_plan.rs`)
         over `privacy.json` copied as a fixture.
   5. **Multisig coordination**: what sits around the Nostr wrap/open the core already has,
      and is today written twice (the extension's `background/multisig/multisig-coordination-ops.ts`,
      `multisig-nostr-publish.ts`, `multisig-sync-window.ts` and the paging half of
      `nostr-relay.ts`; mobile's `coordination.rs`, `nostr_relay.rs`, `ffi_nostr_multisig.rs`).
      Sans-IO: the host keeps the WebSockets and the address book and passes in what it read.
      The extension's TypeScript is the oracle *and* the shape: functions keep its names and
      arguments, so its later swap (3.4) replaces bodies, not call sites, and mobile adapts to
      them. A Bramble generator for these rules comes first (see Golden tests).
      - `wallet-core`: relay-URL grammar (`isNostrRelayUrl`), gift-wrap batch validation
        (`parsedGiftWraps`: kind 1059, `p` tag, no duplicate ids, batch bound), sync paging
        (unseen-first bounding, the `until` cursor, interleaving candidates across relays) and
        acknowledgement counting.
      - `bramble-core`: the `bramble.multisig` identifier, default relays and "one custom relay
        replaces the defaults", `MAX_SYNC_PAGES`, the sync window (30-day first lookback, 3-day
        incremental, retry cut-off), recipient selection and the sender rule (a saved contact on
        the network whose Stark key's Argent signer GUID is in the signer set).

      It goes in two parts. **2.5a, the multisig account** (done, #47): mobile's
      `argent_multisig.rs`, `multisig_rpc.rs`, `class_declared.rs` and the validators of
      `multisig_store.rs`, into `wallet-core`'s `accounts::{multisig, multisig_read,
      multisig_declared, multisig_records}`, so mobile names Krusty only in `kms.rs`. How it differs
      from the table above: the pinned class and its signer limit travel together as an argument,
      `ArgentMultisigClass` (no `bramble-core` constant yet: Bramble's value is
      `generated/multisig.json`, which stays mobile's until 2.6, and the tests read a fixture copy
      of it); the name-length limit is an argument to `is_record`; the reads are plain `&mut self`
      values; replies go through `send::judge::answer` and `judge::chain`, while the block pin,
      the class check (a zero class is unsupported, not undeployed) and code-only not-found
      matching keep mobile's judging (the class-declared read has since matched the
      extension's: code 28 or "class hash not found", then the CASM re-hash), since
      `send::judge`'s would change those verdicts; the
      records keep serde (they are the extension's stored JSON shape); the observed-authority
      fallback and the registry file stay in mobile; `lenient_hex_felt` moved from mobile's
      `contact_card.rs` into `js::felt`. **2.5b, the coordination** (done, #48), the rest of this
      section, with the extension's names and arguments (snake-cased): `nostr::relay_url`
      (`is_nostr_relay_url`, which now accepts `ws:` on `127.0.0.1` and `localhost` as the
      extension does), `nostr::relay` (`valid_relay_urls`, `parsed_gift_wraps` in the extension's
      order of checks, `publish_many_nostr_gift_wraps` and mobile's acknowledgement counting),
      `nostr::sync` (`sync_nostr_gift_wraps`, mobile's `SyncJudge` extended to pages:
      unseen-first bounding, the `until` cursor, the page cap, per-page subscription ids) and
      `nostr::sync_window` (`nostr_sync_since`, `retryable_synced_at`, `is_wrap_past_retry`), with
      the page cap and relay count as `RelayLimits` and the lookbacks as `SyncLookbacks`; the
      retry cut-off is the first lookback, as in the TypeScript, so it has no constant of its own.
      `bramble-core`'s `coordination` holds the identifier, default relays, `MAX_SYNC_PAGES`, the
      lookbacks, `coordination_relay_urls`, `with_nostr_relay_url`, `is_coordination_signer` and
      `coordination_recipients` (over plain address-book records, with the extension's `Map`
      dedupe), as plain Rust until 2.7 exports them. Every case of the three G2 fixtures passes;
      none is skipped. Left for 2.7 with the coordination file: the stored-relay normaliser,
      `is_trusted`'s package parsing and `is_checkpoint` (no fixture cases).
   6. **Catalogs**: `generated/*.json` are Bramble's; `wallet-core` takes catalogs as arguments.
      Done (#49): `bramble-core` gains `generated/{networks,token-registry,accounts,multisig}.json`
      (Bramble's assets, byte-identical to their fixture copies, which a test checks) and
      `catalogs::{networks, accounts, account_address, multisig}`, mobile's loaders as plain Rust
      (no UniFFI until 2.7), including `multisig_constants.rs` and the class rules of
      `account_address.rs` (`resolve_class`, `argent_shape`), which the table below did not list.
      The tests that hand-built catalog records now read these. `wallet-core`'s remaining
      Bramble strings became arguments: `portfolio::PortfolioPolicy` (the
      `bramble.mobile.portfolio.v1` schema, the price API base, the one priced network) for
      `PriceBook`, `BalanceSnapshots` and `TokenPreferences`; `history::HistoryPolicy` (the
      Starkscan API base, the untracked-token name, the pre-confirmed hint that names Bramble) for
      `ActivityBook`, the Starkscan functions and `activity_groups`; and the USDC.e alias joined
      the registry as `TokenRegistry::aliases`. Bramble's values are `PORTFOLIO_POLICY`,
      `HISTORY_POLICY` and `LEGITIMATE_ALIASES` in `bramble-core`. All breaking. Left in
      `wallet-core`: `container.rs`'s format strings (Open questions) and the extension's own copy
      the fixtures check (row copy, activity labels, notices). Mobile keeps its own loaders and
      copies of the policies until 2.7 swaps them for these; M12 follows the new signatures and
      drops mobile's direct Krusty dependency (only `kms.rs` named it, for `ChainId` and
      `SecretFelt`; `networks.rs` no longer did).
   7. **Swap**: what remains in `mobile/core` that is Bramble's but not mobile-only (constants,
      v12 schema and migrations, catalogs, the UniFFI surface, `HostStorage` and `HostClock` as
      `#[uniffi::export(with_foreign)]` traits adapting to `wallet-core`'s) moves into this
      repo's `bramble-core`. `mobile/core` is then replaced by a git dependency on it at a tag
      (same crate, lib and module names), Swift and Kotlin regenerate on UniFFI 0.29.5 → 0.31.2,
      and builds use `--no-default-features --features mobile`.

      **The port** (open, #50): every file of `mobile/core/src` at Bramble
      `8d1f4b8c` except `bin/uniffi-bindgen.rs` moved, copied unchanged but for paths, behind
      `bramble-core`'s `mobile` feature; its modules keep their crate-root names (`src/mobile.rs`,
      included by `lib.rs`). Merged rather than copied: `CoreError` (the union, the extension's
      variants first), `CoreInfo` and `core_info`, `StarkSignature` (wallet-core's), the catalogs
      (2.6's `catalogs::*` replace `networks.rs`, `account_catalog.rs`, `multisig_constants.rs` and
      the class rules of `account_address.rs`, regaining mobile's UniFFI attributes under
      `mobile`), `OZ_ACCOUNT_VERSION`, and `coordination` (mobile's file becomes
      `coordination::file`, whose relay set and sync window are 2.5b's
      `coordination_relay_urls` and `SYNC_LOOKBACKS`). `security.rs`, `biometric.rs`, `backup.rs`
      and `public_store.rs` moved too, under `mobile`: `wallet.rs` uses them and two export through
      the same UniFFI module. Mobile's tests run with `--features mobile,testing`; its regression
      fixtures are in `crates/bramble-core/tests/regression/`. The vault chain still ends at v5;
      the plan put the v5 → v12 step before M13, but M13 merged first (see Vault switch). Found
      in review: one crate exporting both surfaces put the extension's phrase-handling exports
      (`generate_mnemonic` returns a phrase; five more take one) into mobile's bindings, so they
      moved behind a default `extension` feature mobile leaves off; and the FFI-surface test's scan
      missed exports written under `cfg_attr`, now fixed. `catalogs::GENERATED` lists every
      generated file with the path Bramble writes it to, for M13's drift test.
      **M13** (Bramble): `mobile/core` keeps its manifest, lockfile, `bin/uniffi-bindgen.rs`,
      `generated/` (the generators' output) and `tests/fixtures/` (the generators' output and the
      conformance tests' input), and depends on this crate by `rev` with
      `default-features = false, features = ["mobile"]`; the build scripts build the dependency
      (`cargo build -p bramble-core --lib`), which yields the same library names, and its own
      bindgen reads this crate's `uniffi.toml`, so Swift and Kotlin keep their module names. A test
      there holds `generated/` to `catalogs::GENERATED`. As built (Bramble #929): as above, with
      `uniffi.toml` gone (the bindgen reads this crate's) and cargo-ndk given `--manifest-path`;
      no Swift or Kotlin app code changed; both apps build and pass their unit tests on the
      regenerated bindings, which equal this crate's.

      <a id="vault-switch"></a>**Vault switch** (decided 2026-11-13; replaces the v5 → v12
      migration first placed here). M13 merged before it, so mobile still writes its own vault
      version 5 (`migrations.rs`: a chain v1 → v5 inside the DEK container) while the extension
      writes schema v13 (#826 added the multisig STRK20 viewing keys) inside a bare v3 envelope.
      No mobile vault holds funds yet, so mobile switches format rather than migrating:
      - `bramble-core` writes the extension's v13 payload, unchanged in shape and validated by a
        port of its rules (`packages/platform/vault/src/schema/`), inside mobile's existing DEK
        container. The container stays (its biometric slot is mobile's); which container the
        extension uses is the separate Open question, since this changes only the payload.
      - The v1 → v5 chain goes: most of `migrations.rs`, `migrations_tests.rs`,
        `tests/migration.rs`, and the regression vaults `vault-*.json` and
        `migration-v1-to-v5.golden.json`. A container whose payload is not v13 fails closed with
        an error telling the user to reset the wallet; there is no converter.
      - Mobile's records map onto the extension's. `id` (`<network>:<address>`), `address` and
        `class_hash` keep their values; `network` → `networkId`; `public_key` → `publicKeyX`, plus
        `publicKeyY` for `starknet-bip44` (`kms::StarkKeypair::public_key_y`); `family` →
        `accountContractType`; `deployment_salt` → `deploymentSalt`, which v13 requires for
        Argent and Braavos and forbids for OpenZeppelin. `ladder` and `account_index` →
        `derivation`: `Account` is `starknet-bip44` at `{accountIndex: i, addressIndex: 0}`,
        `Address` (Braavos's) at `{accountIndex: 0, addressIndex: i}`, `ArgentX` is
        `argentx-bip44` at `{addressIndex: i}` (the extension's `recoveryLadderIndex` reads each
        back as `i`). `originGrants`, `importedSeeds`, `accountSecrets`, `shadowAccountScopes` and
        the multisig key lists are written empty.
      - Every account's derived private key is sealed in `signingKeys`, as the extension does and
        its validator requires. The keys stay inside Rust and never cross the FFI outward, so the
        mobile build still returns no raw key; it is still a custody change and the PR says so.
        Since P3 one key crosses inward: `import_private_key` takes a pasted key and seals it
        (see AGENTS.md).
      - Mobile's BIP39 passphrase (`mnemonicPassphrase`) is dropped: v13 has no field for it, and
        the extension's recovery refuses one. Both apps pass `nil` to `import_wallet`'s
        `passphrase` today, so the argument goes, which changes the bindings (M14 updates the call
        sites).
      - Labels and groups leave the vault for `public_store.rs`, as the extension keeps them in
        preferences. `backupPending` and `recoveryPending` are mobile's own (the extension has
        neither) and move there too. None is secret.
      - The oracle is G4: the extension's own store and schema code seal a v13 vault for the
        published phrase and a fixed account set (OZ, Argent, Braavos, a Ready `argentx-bip44`
        account). The test opens it, checks its payload passes the ported validators and
        re-serialises to equal JSON, and checks that a vault mobile builds for the same phrase
        and accounts holds an equal payload.
      - When the extension's schema moves past v13, mobile follows in a release of this crate,
        until Phase 3.2 makes the core the one writer.

      As built (V1): `vault_v13.rs` replaces `migrations.rs`. The container's `version` is 13, the
      payload's `schemaVersion`. Reading accepts exactly the subset of v13 mobile writes: the six
      collections it has no use for (`originGrants`, `importedSeeds`, `accountSecrets`,
      `shadowAccountScopes` and both multisig key lists) must be empty, `mnemonic` must not be
      null, and every derivation must be one of mobile's three ladders or, since P3,
      `imported-raw-key`, whose sealed key is checked against the record's public key and
      address and is the one that signs (the rest of this paragraph is about phrase accounts). A
      vault holding anything else is refused, not half-read, so their validators are not ported
      until mobile holds them. On what it accepts, the extension's rules (field grammar, canonical
      felts, the account ↔ signing-key bijection, the active account) and mobile's stronger ones
      apply: every record, `publicKeyY` and sealed `privateKey` must equal what the phrase
      derives. Signing
      still derives each phrase account's key per call, so its sealed key is checked, never used.
      An imported key (P3) has no phrase to derive from, so the session holds it in memory
      (`VaultPayload::imported_keys`, zeroized on lock) for the whole unlock, where before P3 the
      session held only the phrase. An earlier
      build's vault (bare envelope or container 2 to 5) is refused only after its password is
      proven, which resets the backoff; `delete_wallet` proves the password without reading the
      payload, so such a vault can still be deleted in the app. Labels, groups and
      `backupPending` are `public_store`'s `preferences.json`. Each mutation moves either the
      accounts or the preferences, and writes only that file, so every write stays one atomic
      file; a new wallet's preferences are written just before its vault, and a label or group
      member naming an account the vault lacks is dropped on load. `recoveryPending` is no longer stored: it is `accounts.is_empty()`, which the old
      validator already required it to equal. Internal `passphrase` parameters (`kms`, the scan)
      stay and are passed `None`.

   Mobile-only platform glue with no extension counterpart (biometric slots, file storage, app
   UI state) stays in the app, or in `bramble-core` behind mobile's build, unless the extension
   gains it.

   <a id="unassigned-modules"></a>**Where every mobile file goes.** All of `mobile/core/src` at
   `01bd6517`, 23,114 lines including inline tests, so no file falls into 2.7's "what remains"
   by omission. Placements not yet ported are proposals, confirmed when their step starts.

   | Step | Mobile files | Lines | Lands in |
   | --- | --- | --- | --- |
   | 2.1–2.3, done | `kms.rs`, `nostr.rs`, `vault.rs`, `container.rs`, `clock.rs`, `files.rs` (glue left after M2–M4) | 448 | glue; 2.7 moves what is Bramble's |
   | 2.3, done | `send/{mod, plan, types, wallet_ext, fixture_tests}.rs` (`TransferPlan` and its tests) | 1,122 | `bramble-core` at 2.7 |
   | 2.2 Accounts | `kms_accounts.rs`, `recovery_scan.rs`, `recovery_advisory.rs`, `recovery.rs` | 1,598 | split as 2.2 says |
   | 2.4a–d | `js/*`, `portfolio/*`, `portfolio_testing.rs`, `history/*`, `activity/*`, `privacy/*` | 11,168 | `wallet-core`; copy and assets in `bramble-core` |
   | 2.5 | `coordination.rs`, `nostr_relay.rs`, `ffi_coordination.rs`, `ffi_nostr_multisig.rs` (each with `_tests`), `multisig_constants.rs`, `argent_multisig.rs`, `multisig_rpc.rs`, `multisig_store.rs`, `class_declared.rs` | 3,417 | constructor layout, authority read, relay paging in `wallet-core`; registry, pinned class, relays, sync window in `bramble-core` |
   | 2.6 | `account_catalog.rs`, `networks.rs` (and `generated/*.json`) | 638 | `bramble-core`; `wallet-core` takes them as arguments |
   | 2.7 | `wallet.rs`, `wallet_accounts.rs`, `records.rs`, `testing.rs`, `lib.rs`, `rpc_request.rs` (the UniFFI object and records); `account_store.rs`, `migrations.rs`, `migrations_tests.rs` (vault schema); `contacts.rs`, `contact_card.rs`, `groups.rs`, `account_names.rs`, `avatar.rs`, `ui.rs` (extension product rules) | 4,151 | `bramble-core` |
   | 2.7, provisional | `security.rs` (wrong-passphrase backoff) | 269 | `bramble-core` under `mobile`; see Open questions |
   | 2.7 | `biometric.rs`, `backup.rs`, `public_store.rs` | 299 | `bramble-core` under `mobile` (mobile-only glue that exports through the same module) |
   | stays | `bin/uniffi-bindgen.rs` | 4 | mobile's generator binary |

   2.7 is still about 5,700 lines (its own files plus the send wrapper and the glue). Its
   account rules and wording have golden fixtures already (`accounts-parity-rules.json`,
   `accounts-parity-recovery.json`); its UniFFI object has none, and needs none, since mobile's
   own tests come with it.

   One constraint orders this. `bramble-core` never names `krusty_kms`, and after M4 mobile
   still does in `kms_accounts.rs`, `account_catalog.rs` and `send/wallet_ext.rs` (2.2 Accounts
   removes all three), `kms.rs` and `networks.rs` (`ChainId`, `KmsError`; 2.6) and
   `argent_multisig.rs` (2.5). Each needs a home in `wallet-core` before 2.7.
3. **Extension adoption** (Bramble PRs to `main`), after [Parity](#parity), against a
   `bramble-core` that by then covers everything the extension does:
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
        (3.0.0), as `account-contract.ts` does, never `latest`, so a Krusty bump cannot move
        addresses. OpenZeppelin addresses still use salt `0x0`, which `account-contract.ts`
        passes explicitly; the adapter forwards an omitted salt as omitted (`bramble-core` then
        uses the public key, as Krusty does today).
      - `deriveStrk20ViewingKey` refuses non-canonical scopes (`0x0123`), as Krusty 0.11 does
        today.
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
4. **Later**: nothing left here. NFTs shipped in the extension (v0.10.10) and moved into
   [Parity](#parity) as P17, with the rest of this phase (Ledger, dapp provider and permissions,
   STRK20 submission, swap, gasless, allowances), ahead of Phase 3.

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

The extension's TypeScript is the reference implementation. Its generators in Bramble
(`scripts/generate-mobile-parity-vectors.ts`, which also imports
`generate-mobile-transaction-vectors.ts` and `generate-mobile-privacy-vectors.ts`, all behind
`bun run mobile:parity`) run the real code paths (Krusty, `encryptJson`, account discovery,
transfer planning, portfolio rendering) and write JSON fixtures. Re-running them leaves no diff;
seals with fresh randomness are kept while the extension still opens them.

- **Here**: the fixtures live in `crates/bramble-core/tests/fixtures/`, with `README.md` as the
  manifest: the Bramble commit (one for all files), and per file the generator and the sha256. A
  test checks the hashes, so a hand-edited fixture fails. Bramble stays the source: syncing is
  re-running the generator there and copying the files, never editing them here.
- **Three harnesses, one set of vectors**: the Rust tests (`crates/bramble-core/tests/*.rs`,
  which exercise `wallet-core` through Bramble's constants), the built wasm under Node
  (`js/test/smoke.test.mjs`, so the shipped artifact is what is tested), and mobile, whose
  existing parity tests move here with their modules. `wallet-core`'s own unit tests cover its
  grammar and bounds without Bramble's fixtures.
- **Drift**: `bun run check` in Bramble (the `tests/conformance/mobile-*.test.ts` suites) fails
  when a committed fixture no longer matches what the extension produces, so an extension change
  that alters behaviour forces a re-generate, and the re-copied fixture then fails here until the
  core matches. After Phase 3 those same conformance tests run the extension through the core,
  proving each swap changed nothing.
- **Gaps**: mobile-only behaviour (biometric, file storage) has ordinary Rust tests; it has no
  oracle. Extension behaviour without a generator gets one in Bramble before its module is ported.
  Multisig coordination (2.5) is the known case: `nostr-multisig-parity.json` covers keys and one
  gift wrap, not recipient selection, the sender rule, sync paging or the sync window.
- **G1, the viewing public key vector** (Bramble, `feature/mobile-wallet`).
  `computeViewingKeys()` in `scripts/mobile-privacy-fixture.ts` adds, per case, the public key
  the extension's `previewStrk20ViewingPublicKey`
  (`packages/platform/vault/src/accounts/strk20-viewing-key.ts`) returns. It lands in
  `extension-privacy-wire.json` under `viewingKeys`; mobile's `privacy_parity.rs` asserts it.
  F1 here: copy the fixtures at the new Bramble commit (only that file's hash changes), update
  its row and the commit line, and add a test in `parity.rs` that
  `stark_public_key(derive_strk20_viewing_key(..))` equals it. As built (Bramble #919):
  `computeViewingKeys()` is in `scripts/mobile-privacy-wire.ts`, and each phrase account gains
  `viewingPublicKey`; mobile matched it with no change. F1 (#42) copied it; `parity.rs` checks both that
  composition and `accounts::advisory::own_viewing_public_key` against it.
- **G2, the multisig coordination generator** (Bramble, `feature/mobile-wallet`). It needs
  `main` merged into the branch first: `multisig-nostr-publish.ts` and
  `multisig-sync-window.ts` exist only on `main`, and the generators only on the branch. A new
  fixture, `nostr-coordination-parity.json`, written by a new file beside
  `scripts/mobile-assets/write-nostr-multisig-parity.ts` and reached from `mobile:parity`,
  calling the extension's own functions over fixed inputs. One section per rule 2.5 ports:
  - relay URLs `isNostrRelayUrl` accepts and refuses;
  - gift-wrap batches through `parsedGiftWraps`: wrong kind, missing `p` tag, duplicate ids,
    a batch over the bound;
  - sync paging: unseen-first bounding, the `until` cursor, candidates interleaved across
    relays, `MAX_SYNC_PAGES`;
  - acknowledgement counts per relay;
  - the sync window: first lookback, incremental lookback, the retry cut-off, at fixed clocks;
  - relay policy: the defaults, and one custom relay replacing them;
  - recipient selection and the sender rule, over a fixed address book and signer set.

  `tests/conformance/mobile-nostr-parity.test.ts` gains the drift check. Mobile's
  `nostr_relay.rs` and `coordination.rs` are tested against it where they already implement a
  rule, which shows where mobile and the extension differ before anything is ported. F2 here
  copies it; it sits unused until 2.5. As built (Bramble #920): three files,
  `nostr-coordination-parity-{rules,relays,paging}.json` (Bramble's 500-line limit covers JSON),
  with no extension code extracted. Mobile differs in six cases, which its test lists and does
  not assert: it refuses `ws:` on loopback where the extension accepts it, and it reads one page
  per relay with no `until` cursor and filters seen wraps after the batch bound. It has no
  gift-wrap batch validation, retry cut-off, recipient selection or `MAX_SYNC_PAGES` at all.
  2.5 takes the extension's behaviour for each.
- **G3, the recovery scan generator** (Bramble, `feature/mobile-wallet`). The families fixtures
  prove addresses and `accounts-parity-recovery.json` proves row wording, but nothing proves the
  scan itself: which shapes it walks, which coordinates it lists with no history, how far it
  goes, or the signing verdicts. Mobile's scan tests run against a canned node it wrote. G3
  exports `recoveryScanShapes` and `isCreatableCandidate` from
  `apps/extension/src/background/onboarding/onboarding-ops.ts` (module-private today; move them
  beside `recoveryScanTarget` in `wallet-model/src/accounts/recovery.ts`) and writes
  `accounts-parity-scan.json` from `scripts/mobile-parity-accounts.ts`, with sections (as built:
  a sibling `scripts/mobile-parity-scan.ts` writes two files, the signing verdicts in
  `accounts-parity-scan-signing.json`, because Bramble's 500-line limit covers JSON; the keep rule
  is exported too, as `keepsRecoveryCandidate`):
  - shapes in order, with and without a BIP-39 passphrase, and each shape's creatable flag;
  - `recoveryScanTarget` and the keep rule over fixed candidate sets (a quiet wallet, a ladder of
    real accounts, the `maxScannedIndexes` ceiling, a manual index);
  - `argentSigningRestriction` and `braavosSigningRestriction` over a fake provider answering
    fixed reads: each restriction, no restriction, a read that fails, a Braavos 2FA removal
    before and after `expire_at`;
  - `strk20RegisteredElsewhere`: no key, this wallet's key, another key.
- **F3** copies it and `mobile/core/generated/accounts.json` (written by `bun run mobile:assets`,
  `scripts/generate-mobile-assets.ts` through `mobile-assets/accounts.ts`, from the extension's
  account tables, so it is extension output; the only fixture not written by `mobile:parity`,
  which the README's intro then says) as
  a fixture, so tests here read the class table, Xverse's class and the scan limits rather than
  hand-copying hashes as `tests/plan_support` does today. One Bramble commit covers every file,
  so F3 re-copies all of them; a re-copied fixture that fails here means the core is behind the
  extension, and the core is fixed, never the fixture.
- **G4, a v13 vault** (Bramble #947, merged), for the [vault switch](#vault-switch): the
  extension's own store and schema code seal a v13 vault for the published phrase and a fixed
  account set (OZ, Argent, Braavos, Ready), written as the payload and the sealed file
  (`vault-v13.json`, read by `tests/vault_v13.rs`).
- **The wasm harness covers only what is exported.** `smoke.test.mjs` replays the KMS and Nostr
  vectors. The vault and send modules are not exported through UniFFI yet, so on wasm32 they are
  linted and never run. That is acceptable until 3.2 and 3.3 export them, and those steps extend
  the smoke test with the vault and transaction fixtures.
- **Where fixtures are written after 2.7.** The generators write into
  `mobile/core/tests/fixtures/`, which 2.7 deletes, and `rust-gift-wrap.json` is written by a
  mobile test. Both need a home by then (see Open questions).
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

## Process

Added 2026-11-09 after reviewing the first day's work. Items marked *proposed* are not agreed.

- **Adoption keeps pace with porting.** The core stays at most one step ahead of mobile. 2.4 is
  not ported until M2, M3 and M4 have merged. A module in both repos is written twice, which is
  what this repo exists to stop.
- **Key-custody code gets a recorded second review.** #13, #19, #20 and #22 (about 7,100 added
  lines) merged with no review on GitHub. Before M2 merges, someone other than the author reviews
  `envelope.rs`, `container.rs`, `send/sign.rs` and `send/plan*.rs` and records it in an issue
  here. *Proposed*: the ruleset requires one approval on `main` from then on.
  **Not done as of 2026-11-10**: M2, M3 and M4 have merged, no issue records the review, and the
  `main` ruleset requires no approval (it blocks deletion and force-push only). The review now
  covers #25 and #31 as well, and should be recorded before A1 merges, since A1 and A2 add
  key-derivation paths.
- **The Status table is updated in the PR that changes it**, in either repo's half.
- **Tags are signed.** `v0.1.0` is annotated but unsigned, and a tag is never moved, so it stays
  that way; later tags use `git tag -s`.
- **Provisional, 2026-11-11**: the stacked port PRs (#39 onwards) are unmerged and untagged, so
  each mobile adoption PR pins `wallet-core` by `rev` at its port branch's tip and says it moves
  to a tag before merge. A port branch a mobile branch pins only gains commits; it is not
  rebased or amended. This is the proposed rule below, used because nothing can be tagged yet.
- **The package check and a stale local Cargo cache (2026-11-12).** On the machine that ran
  these ports, `check.sh`'s `package` step failed from 2.5b on, which was first put down to the
  published 0.2.2 lacking the APIs `bramble-core` now uses. Wrong: `cargo package --workspace`
  verifies `bramble-core` against the workspace's own `wallet-core`, and CI's package step passed
  on #48 and #49; the local failure came from a stale extracted copy of the published 0.2.2 in
  `~/.cargo/registry/src`. With a clean `CARGO_HOME`, `check.sh all` passes on #48, #49 and #50
  at 0.2.2. The breaking changes since 0.2.2 (`Storage::rename`, 2.6's constructors) still call
  for 0.3.0 at the next release.
- *Proposed*: **mobile may pin a `rev` between tags** during Phase 2. Every tag needs a version
  bump in three files, and `Cargo.lock` records the commit either way. Tags would mark 2.7 and
  each npm publish. `AGENTS.md` says mobile pins a tag; change both together if agreed.
- **Dependabot does not propose what the hard rules forbid.** Add ignores for
  `starknet-types-core` (follows Krusty), `uniffi*` (follows ubrn and `uniffi-runtime-wasm`) and
  `wasm-bindgen` (must equal the CLI), and close #10, #11 and #12. Done (#24; `wasm-bindgen`
  added later).
- **#16 (crate READMEs, crates.io) is split.** The READMEs and a LICENSE file (both crates
  declare MIT and the repo has none) go in now. Publishing waits on the crates.io question
  below. Its rename to `starknet-wallet-core` is the part with a deadline: M2 writes the package
  name into mobile, so the rename lands and is tagged before M2 merges, or is dropped.
- **Housekeeping** (done on this branch): `tests/fixtures/README.md` said only KMS, accounts and
  Nostr had ported modules; it now names the tests that read each group.

## Open questions

- Which vault container the extension uses after 3.2. `container.rs` is mobile's (a DEK, a
  passphrase slot, a biometric slot). The extension stores a bare v3 envelope under
  `bramble:encrypted-store:<key>`, with a freshness check on its lineage in `chrome.storage` that
  the core has no notion of. Either the extension migrates to the container or the core opens
  bare envelopes, and one of them owns the freshness check.
- What a `VaultSession` does when the MV3 service worker restarts: keep the extension's
  plaintext passphrase mirror in `storage.session`, or unlock again (see Key exposure).
- PBKDF2 in wasm: whether its unlock cost and losing WebCrypto's non-extractable key are
  accepted (see Key exposure). Measured 2026-11-20 (Apple M5, macOS 27.2, Node 24.18, rustc
  1.97.1): `envelope::open` at `KDF_ITERATIONS` (600,000) takes 155 ms median in the release
  wasm (n = 30, 152–171; a fresh process's first call 155–160), against 43 ms (42–48) for
  WebCrypto `deriveKey` and 28 ms for native release Rust: 3.6 times WebCrypto, per round.
  Method: a throwaway export (not kept) ran `envelope::open` on an envelope WebCrypto sealed, in
  the `npm run build` wasm, interleaved with `deriveKey` on the same password and 16-byte salt,
  first round discarded; native Rust derived the same key bytes. Under load the medians swung to
  250–1,000 ms. Not measured: Chrome's service worker, slower laptops and phones (assumed to
  keep the ratio), wasm `simd128` (off; `sha2` has a backend for it). The wasm call also blocks
  the worker for its length, where WebCrypto runs off-thread.
- Where the generators write after 2.7. *Provisional*: they keep writing Bramble's
  `mobile/core/tests/fixtures/`, which M13 keeps (the conformance tests read it there), and this
  repo copies from it as before.
  `rust-gift-wrap.json` and `ui-coordination.json` are settled by the 2.7 port: Rust writes them
  into `crates/bramble-core/tests/regression/` (`BRAMBLE_WRITE_FIXTURES=1`), and Bramble copies
  them to where the extension and the iOS UI suite read them.
- Whether `security.rs` (wrong-passphrase backoff) is mechanism for `wallet-core` or mobile-only
  glue; it depends on whether the extension has, or wants, the same rule. Provisionally in
  `bramble-core` under `mobile` (2.7).
- npm scope: `@starknet-innovation` (matches the GitHub org) or `@starknetfoundation` (matches Krusty).
  Deferred; settle before the first npm publish (Phase 3.1), since the extension's pin fixes the
  name. Tags before then don't publish to npm.
- Which `starknet-types-core` the sequencer runs (0.2.4 is reported but unconfirmed). It matters only
  if this repo starts sharing types with sequencer or node crates; until then Krusty sets the pin.
- UniFFI 0.29.5 → 0.31.2: what changes in the generated Swift and Kotlin (Phase 2.7). From the
  2.7 port: no exported name, argument, field or case of mobile's changed and nothing was added
  (the extension's exports are behind `extension`); `CoreError`'s cases are reordered (the
  extension's first), which changes their wire numbers; the rest is generator code (handles for
  pointers, synthesised `Equatable`/`Hashable`, qualified Kotlin type names). The apps' build
  against it is M13's.
- `HostStorage` is synchronous and `chrome.storage` is not; the extension side needs a write-through
  mirror (the pattern `encrypted-store.ts` already uses).
- The JS binding generator for the extension (ubrn `wasm2`, pre-production, or wasm-bindgen
  directly) is decided at Phase 3.1, not now; the Rust surface does not depend on it.
- Whether the devnet OZ class hash moves into the core or stays a TypeScript constant.
- When a second wallet wants `wallet-core`: publish it to crates.io, and whether it ships its own
  UniFFI feature or each wallet keeps exporting from its own crate (today's answer).
- *Provisional, 2.5b*: the core accepts `ws:` relays on loopback, as the extension does (its
  fixture says so); mobile keeps refusing every `ws:` relay as a platform rule (App Transport
  Security and `usesCleartextTraffic=false` block cleartext), on top of the core's grammar
  (M11, Bramble #927). Revisit if a mobile build ever needs a local relay.
- Mobile's coordination sync pages as the extension's does: `bramble-core` exports
  `RelayStep::NextPage { close_frame, request }` and runs the judge at `RELAY_LIMITS`
  (`MAX_SYNC_PAGES`, 4) instead of a page cap of 1, and the three paging cases mobile skipped are
  asserted through mobile's judge. Bramble owes the adoption, in the same PR as the bump, since
  the new case breaks no build: `RelayTransport.swift` and `CoordinationTransport.kt` check only
  for `Finish`, so they would ignore a `NextPage`, time out, and lose the relay's first page. On
  `NextPage` each sends `close_frame` then `request` on the same socket, restarts the request
  timeout (the extension's is per page), and keeps reading.
- Which modules count as mobile-only glue, and whether they live in the app or in `bramble-core`
  behind mobile's build (Phase 2).
- What makes a STRK20 proof on a phone (P15). Settled 2026-11-23: nothing on the phone; the
  SDK sends actions to StarkWare's proving service, as the extension does. Mobile embeds the
  pinned SDK for its client side for now and ports it to Rust later (see
  [Road to parity](#road-to-parity), D3). Amended 2026-11-26 (#182): the client is ported to
  Rust now, and no app runs the SDK (see "P15 port" under P15 in [Parity](#parity)).
- What carries a dapp's requests on mobile (P16): WalletConnect, as #990 assumes, or something
  else. It decides which of the extension's provider rules the core can share unchanged.
  Settled 2026-11-25: an in-app browser, WalletConnect later (see
  [Road to parity](#road-to-parity), D2, and the P16 spike findings).
- Whether Ledger on mobile is Bluetooth only, and whether iOS can reach the device at all the way
  the app needs (P8). Settled 2026-11-23: Bluetooth first on both apps, Android USB later (iOS
  has no USB route to a Ledger), with the core's Bluetooth framing and a thin shim per app (amended
  2026-11-26, in place of Ledger's mobile SDK); Ledger-only wallets supported (see [Road to parity](#road-to-parity), D1).
