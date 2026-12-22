# Golden fixtures

Written by the Bramble extension's real code paths, never by hand. Bramble
(`starknet-innovation/bramble`) is the source: `bun run mobile:parity` writes every file below into
`mobile/core/tests/fixtures/`, except `accounts.json`, `multisig.json`, `networks.json`, `privacy.json` and
`token-registry.json`, which `bun run mobile:assets` renders from the extension's account, multisig,
network, privacy-routing and token tables into `mobile/core/generated/`. Syncing is copying them here
unchanged, all at one Bramble commit. `tests/fixtures.rs` checks this table against the directory:
every file must be listed, and its sha256 must match.

All files: Bramble commit `caea553003905ee5a947fcde1772a125d93c620f` (`feature/mobile-wallet`, 2026-11-25, merging
#1034). Against `aa9d9d1df` (the merge of `main` at v0.10.11) no file changed; four are new: G7i's
`vault-v13-full.json`, `vault-v14.json` and `vault-v13-to-v14.json` (#1033; the last two since
replaced, see the twenty-fifth exception) and G7h's
`extension-gasless.jsonl` (#1034). Against the copy before that (`1771d951`) twelve files changed: the
padded address labels of #884 (`accounts-parity-rules.json`, `portfolio-parity.jsonl`,
`extension-transactions-presentation.json`, `extension-multisig-transactions.json`,
`extension-multisig-transactions-refusals.json`, `extension-staking.jsonl`, and the summaries in
`extension-call-review.jsonl`, `extension-swap.jsonl` and
`extension-transactions-verification.json`), the 56-call cap and the flags' `text`
(`extension-call-review.jsonl`, `extension-swap.jsonl`), the no-pool privacy copy
(`extension-privacy-rules.json`), the receipt fee's `throughProvider`
(`extension-activity-detail.jsonl`) and the review copy (`extension-transactions-copy.json`).
One file is from another commit: `extension-dapp.jsonl` (P16's generator), Bramble `a13f314af972135cd2a21e96d19d39bd0ecc2e7c`
(`main`, merging #1229), which adds nine `wallet_switchStarknetChain` lines to the `connect` block
(`scripts/mobile-parity-dapp/connect.ts`, audit A10). Against the previous copy (Bramble `47b5aaff2`, #1078) one other
line changed: `outside`'s "a spender mimicking a contact" now refuses at signing, as Bramble #1038 made the extension
do. The next full copy brings every file to one commit again. Every file is byte-identical to its copy at that commit; privacy SDK
`vendor/starknet-privacy` at `b40bf109` (Bramble's pin).
A second exception: `extension-ledger.jsonl` comes from Bramble commit `fdfd44f4a4a7f38559ffcd56121ee3144c34fb32`
(`fixtures/p8-braavos-ledger`, Bramble #1079), which appends the `braavosDeploy` line (a Braavos account at
Ready's scheme deployed through the extension's send path, every hash signed on the device); its
first fifteen lines are byte-identical to `cd1a18a10d84714ecbc92a37d65fbf75645a0e0f`
(`feature/mobile-wallet`, 2026-11-26, merging Bramble #1061). `bun run mobile:ledger` writes it by hand, not `mobile:parity`: it runs
the extension's Ledger client against app-starknet 2.4.3 (the pinned Nano S+ ELF, sha256
`8f15435c…`) in the digest-pinned Speculos image, seeded with the published parity phrase, so it
needs Docker and the vendored app and nothing checks it for drift. Its two `plan` signatures are
over hashes the core's plan printed (`ledger_parity.rs`'s ignored `print_plan_hashes`), not the
extension's; its second `version` line is a reply the generator wrote (`recorded: false`).
A third exception: five files are copied from Bramble `main` at
`8abdf15170a44de84750c6f46e9dc7434ae87e8a` (2026-12-15), byte-identical there.
`extension-transactions-verification.json`, `extension-nfts.jsonl` (P17's generator, which landed
as `dd85d9ae8` on `fixtures/g-nft`), `extension-gasless.jsonl` and `extension-settings-parity.jsonl`
were last regenerated in `e51be92ee` (merging `main` into `feature/mobile-wallet`, 2026-12-02,
after #1117) for three extension fixes from v0.10.12: #1037 (`371fb1c1c`) spells a send summary's
recipient as a short hex label, not the decimal felt (the first two files); #1039 (`542870274`)
takes a felt entrypoint as its selector, so the honest selector-felt gasless `review` case is
accepted, signed and submitted (its line still carries the stale `knownExtensionBug` note, which
no test reads); and #1036 (`2825b6e70`) refuses a bare `#` fragment in an RPC URL. In each the core
already behaved as the fixed extension except NFT sends, whose recipient `nft/transfer.rs`
re-spelled in decimal until this copy; the tests now compare those lines as usual.
`extension-privacy-copy.json` was last changed in `9b7a2bb66` (2026-12-09), whose P15 app work
added 92 strings and changed or removed none.
A fourth exception: `extension-multisig-import.jsonl` (G7c's import cases) and
`extension-call-review.jsonl` come from Bramble commit `00ffc0a5ebff96538729e97f22fe8b459f88c9a5`
(`fixtures/a4-spender-flag`, cut from `feature/mobile-wallet` at `88c0cf7c2`; #1149, merged into
`main` as `ed7ed17b4c7c4605d2cdc7d38dd5e8b9286d53b7`, byte-identical there), which
adds three `flags` cases to `scripts/mobile-parity-calls/flags.ts` (an approve to a lookalike
spender, an operator grant to a lookalike, and an approve of 0 to one, a revoke that raises
nothing) and drops the multisig review's stale `divergence` note on "an approve to a contact's
lookalike", whose refusal is #1038's (`c5aef7424`) spender sentence; it changes no other code.
Against the copy before (`232e21510`, merging #1074) the import file changes on two lines: that
case, now refused, and "another account class", whose stub refuses another class as the real read
does (`576c53822`). The call review's first 32 `flags` lines and every other line are unchanged.
The import generator, `scripts/mobile-parity-multisig-import/`, landed with #1042 (`edc94db3c`).
A fifth exception: `extension-strk20-primitives.json`, `extension-strk20-shadow.json` and
`extension-strk20-jobs.jsonl` (the STRK20 SDK port, #182) come from Bramble's
`mobile/strk20-port-fixtures`, cut from `feature/mobile-wallet` at `7a7713f14` and merged there as
`f88a40d2e56d2175adbd97a10f1297c50f7930ba` (#1075), byte-identical at that merge; all three as of
commit `f57fb8370b0254a2054c4f66a86729e0a60f2893`: the
primitives unchanged since `ea886ca115a058626cbbace946d79ecb8969f72d`, the shadow-account and
invoke vectors unchanged since `6f22fb539`, and the jobs keeping the first 27 lines of
`533cbeeae5da69c7310910c5997cd4e05b1da50c` byte for byte, then 12 for the invoke phase and
shadow accounts (S6, `ddb5c1903604f402e02e327c9f7a3bbbc53c5ad7`): 9 proof jobs and 3
shadow-account reads marked by a `kind`, then 12 more (S7, those 39 lines byte for byte): 6
multisig lines (`mobile-strk20-batches-multisig.ts`; 4 jobs carrying `inputs.multisig` and a
`multisig` record, and a co-signer review and the authorization refusals marked by a
`multisig-*` `kind`) and 6 single-signer jobs (repeated recipients, deposits beside spent notes,
a moved `block_ref`); 51 lines in all. They record the vendored SDK at Bramble's pin
(`b40bf109`, `0.14.3-rc.8`, whose `sdk/src` equals `fcc7c90`): the primitives from `sdk/src`
directly, the jobs through the extension's `prepareWith` over the bundle with
`crypto.getRandomValues`, `fetch` and `Date.now` stubbed. The discovery, nonce and prover replies in
the jobs are scripted by the generator, not recorded from a service.
A sixth exception: `extension-strk20-invoke.jsonl` (the proof-bearing INVOKE, SNIP-36) comes from
Bramble `f45162f55af41f45eded25e205eec3e95afb3d6d` (`mobile/strk20-proof-invoke-families`, merged
into `feature/mobile-wallet` as `d4b0dae9e0fa7f22597ec82b95ab193a0e1be860`, #1088, byte-identical
there); its generator,
`scripts/mobile-strk20-invoke.ts`, runs the extension's `estimateInvokeFee`, `submitPrepared` and
`provingBlock` against a scripted node, so every node reply is the generator's, and the proof data
and facts are fake felts. Sepolia's lines use the mainnet pool on the Sepolia chain id. The invoke
cases run for an OpenZeppelin account, then (ids `argent-*`, `braavos-*`, appended after every
other line, which are unchanged) for an Argent 0.4.0 and a Braavos account, whose live class and
signer reads the node answers with the wallet's key as sole signer. Its last five lines, the
`poisoning` cases (audit A1), come from Bramble `0269830d71fbe824974ac5dccac3ff788ef2be7a`
(`fixtures/a1-strk20-poisoned-spender`, on `feature/mobile-wallet` at `88c0cf7c2`, not yet
merged), which appends them through `scripts/mobile-strk20-invoke-poisoning.ts` and leaves every
earlier line byte-identical: a dapp's private-invoke request read by `readStrk20ActionRequest`,
then `poisonedStrk20ActionFlags` (the card's flag) and `refusePoisonedStrk20Actions` (the
refusal before the proof) against one saved contact and the default tracked tokens.
A seventh exception: `extension-strk20-prepare.jsonl` (a proof's preparation, P15 1b) comes from
Bramble `e3556deca7b1fb4febc194b860b1cf5834a86c53` (`mobile/strk20-prepare-fixtures`, not yet
merged into `feature/mobile-wallet`). Its generator, `scripts/mobile-strk20-prepare.ts`, runs the extension's
`prepareWith` with the production maturity runtime against a scripted node, and replaces the
SDK's builder and prover at the seams `prepareWith` takes, so every node reply and every build and
prove outcome is the generator's (failures as the SDK's own error text).

An eighth exception: `extension-gateway-refusal.jsonl` (audit A3, the wallet gateway's coded
refusal of a broadcast) comes from Bramble `95c62b1523ed20c665205a2f9c1b4a56144e7991`
(`fixtures/a3-gateway-refusal`, cut from `feature/mobile-wallet` at `88c0cf7c2`; #1148, merged into
`main` as `1481e137b5c2ec7dc793a50bed84311133496c96`, byte-identical there),
which adds `scripts/mobile-parity-gateway-refusal.ts` and its drift test and changes no other
code. Its 32 lines run `rpcEndpointClass`, `gatewayBroadcastRefusal`, `timedRpcFetch` and
`withRpcWrite` (over a real starknet.js provider) against one canned answer each; every body is
the generator's.

A ninth exception: `extension-transactions-observation.json` comes from Bramble
`87023a26c39c4e912727cdd35393356149393397` (`fixtures/a2-tx-not-found-outcome`, cut from
`feature/mobile-wallet` at `88c0cf7c2`; #1147, merged into `main` as
`18704d941793d565a0e92083d752f9cf9b7442fc`, byte-identical there), which adds `observation.notFound` through
`scripts/mobile-transactions-not-found.ts` and changes no other code; every other key is
unchanged from its copy at `88c0cf7c2`. Its eight sequences run the extension's
`reconciledOutcome` over not-found and found reports, each step's entry folding in the outcome
before (audit A2); `transactions_not_found_parity.rs` reads them, failure notice included.

The STRK20 relay transcript, generated routing, and wire fixture that embeds it come from Bramble companion commit
`1019e110be21b992a5b0790fe8f335e94c3d4371`, on `feature/mobile-wallet`. The transcript records the
extension's quote and execute codecs and ABI slot extraction for private send and unshield.
The proof and relay replies are scripted. The wallet-core integration tests separately check the
signed `CallSet` for both actions and the reviewed fee withdrawal.

The multisig STRK20 relay fixture, `extension-strk20-multisig.jsonl`, comes from Bramble
`24b40f80cd` (`mobile/strk20-multisig-fixtures`, #1118, merged into `feature/mobile-wallet` as
`9c29b8758d1a3afcb8f076c8716817f72e47000c`). Its generator, `scripts/mobile-strk20-multisig.ts`,
runs the extension's multisig handlers for a 2-of-3 Argent multisig whose owners are the parity
phrase's accounts 0–2 (the shared viewing key from account 9): the key and `CallSet` wraps, held
rows with and without a relay `plan`, co-signing, the relay's quote and execute bodies and claim
slots over scripted node, paymaster and prover replies, and each refusal and import verdict.

The typed-data relay fixture, `extension-strk20-typed-relay.jsonl` (step 4c), comes from Bramble
`e9eeeb7ef` (Bramble #1186, merged into `main` at `a4771b614`; the fixture was first written at `47e3b43a3e`, and splitting
the generator left its bytes unchanged), cut from `main` at `914725f7d`. Its generator,
`scripts/mobile-strk20-typed-relay.ts` with `mobile-strk20-typed-relay-round.ts`, drives the extension's own code: `buildStrk20PaymasterPlan`
over `invoke_and_apply_action` quotes for public approvals (accepted and refused),
`submitStrk20PaymasterPlan` signing as a single signer, `reviewMultisigStrk20TypedData`, a
multisig relay round through the background router (the `kind: "relay"` invite as published, a
co-owner's import, card, signature and returned invite, the merge and the aggregate submit), the
invite validator, fragment and merge rules, and the co-owner invites the sync keeps or refuses.
Every paymaster and node reply is scripted, not recorded from a live service. The extension never
quotes typed data for its own multisig send or unshield, so the relay row is built as
`freezeRelay` writes one for an `invoke_and_apply_action` plan. It is read by `wallet-core`'s
`send/proof_relay_typed_parity_tests.rs` (quote, single and aggregate bodies) and `bramble-core`'s
`privacy/callsets/typed_relay_parity_tests.rs` (review, invite import, fragments and merge, the
shared package, rotation).

A tenth exception: `extension-privacy-rules.json` (A5, another wallet's registration) comes from
Bramble `2f95092553eb48e0e5864419ca13d88f01ed02f0` (`fixtures/a5-privacy-other-wallet`, cut from
`feature/mobile-wallet` at `88c0cf7c2`; #1150, merged into `main` as
`2d6eed691f0505736fc6939d5f291effd1dce338`, byte-identical there, after a test-only commit,
`d4a29c3fa`, that runs its drift check without the vendored SDK). Every earlier line is unchanged; it adds
an `other-wallet` reading to the static and journey rows, an `other-wallet` discovery result to
every journey, and a `registration` table: `isForeignStrk20Registration` over parity accounts 0
and 1's viewing public keys, and `strk20RegistrationBlock` over scripted `get_public_key`
replies read through the runtime's `readStrk20PublicKey` (`scripts/mobile-privacy-registration.ts`),
with the `starknet_call` each sent. The replies are the generator's.

An eleventh exception: `extension-node-rejection.jsonl` (audit A12, the node's own reason for a
refusal) comes from Bramble `0f13fdd743d5df8a5dea41ed50ca8cbc7b72adfd`
(`fixtures/a12-node-rejection`, #1151, cut from `main` at `3732dcc9d`, not yet merged), which adds
`scripts/mobile-parity-node-rejection.ts` and its drift test and changes no other code. Its 45
lines run `nodeRejectionReason` and `networkRejectionMessage` over the error a real starknet.js
provider throws for each canned JSON-RPC `error` on a write (through `withRpcWrite`, so an error
without a numeric code is the broadcast guard's unknown outcome), and the reply a dapp gets
(`invokeFailureResponse`, then `toProviderPayload`); every error is the generator's.

A twelfth exception: `extension-activity-backfill.jsonl` (audit A13, the slow pass's receipt-fee
backfill) comes from Bramble `373433d6cda4d330b064f6daa4f7863502e7d3c7`
(`fixtures/a13-fee-backfill`, #1152, cut from `main` at `3732dcc9d`, not yet merged), which adds
`scripts/mobile-parity-activity-backfill.ts` and its drift test and changes no other code. Its 17
lines run `reconcileScope` on the slow tier over stored rows, with a status read that answers
nothing and a receipt read that answers every hash: the rows due a status read, the rows read for
a fee (the backfill), and each row afterwards; every row is the generator's.

A thirteenth exception: `extension-activity-upkeep.jsonl` (audit A13b and A13c, what the activity
log keeps and a reverted chain leg) comes from Bramble `ffa13baeb0d9972a1e20b7fef60366384f55b49a`
(`fixtures/a13bc-activity-upkeep`, #1155, cut from `main` at `2d6eed691`, not yet merged), which
adds `scripts/mobile-parity-activity-upkeep.ts` and its drift test and changes no other code. Its
`record` block runs `entriesAfterRecord` over logs built to hit each retention rule; its `merge`
block runs `mergeReconciledHistory` over a seeded log with a stubbed status read: the hashes read,
the rows returned and the whole log after. The byte budget is not in it: mobile bounds its own
file in its own bytes (`activity::retention`). Every row is the generator's.

A fourteenth exception: `extension-multisig-refresh.jsonl` (audit A20, and A8's owed line) comes
from Bramble `b3d229fb51e533bd9692b136b2c7ea12a0f91fe6` (`fixtures/a20-refresh-recovery`, #1157,
cut from `main` at `2d6eed691`, not yet merged), which adds
`scripts/mobile-parity-multisig-refresh/` and its drift test and changes no other code. Its
`recover` block runs the background's own `wallet.refreshMultisig` over a seeded registry, its
status and nonce reads the production ones over a canned node and its authority read a stub
answering the record's own configuration: per refresh, the requests with the replies fed, the
intents and the activity log after. Its `signers` block runs `getArgentMultisigSignerPublicKeys`
over a production provider on the same canned node. The multisig and its members are G5's; the
chain's blocks, events and the webauthn GUID are the generator's.

A fifteenth exception: `extension-strk20-requests.jsonl` (audit A19, a site's STRK20 requests)
comes from Bramble `d2bd3961436c2ac4b24a7e33249df5b2e014d31f`
(`fixtures/a19-strk20-requests`, #1158, cut from `main` at `2d6eed691`, not yet merged), which
adds `scripts/mobile-strk20-requests.ts`, its drift test and a `shadowAccountScopes` option on
its STRK20 test harness, and changes no other code. Each case runs the page path: the provider bridge, the background handler over the
harness's stubbed SDK service and node, and the wire mapping (`errorForMessage`). Its `read`
block records what each `wallet_strk20InvokeTransaction` params reads to and the error the site
gets; its `register` and `notice` blocks, the notice a request is held on and what closing it
answers. The stubbed relay quotes its fee in the batch's own token, which is why a deposit beside
an invoke is a privacy leak there.

A sixteenth exception: `extension-tokens-upkeep.jsonl` (audit A11, removing tokens and tracking
held ones) comes from Bramble `fee8b1e8097345f43905a01666f55db4ffb53d38` (`fixtures/a11-tokens`,
#1159, cut from `main` at `2d6eed691`, not yet merged), which adds
`scripts/mobile-parity-tokens-upkeep{,-held,-shared}.ts`, wires them into
`generate-mobile-parity-vectors.ts`, adds a drift test and changes no other code. Its `remove`
block drives `wallet.removeToken`, `upsertToken` and `setTokenHidden` through `handleTokenOps`
and the store over seeded documents, recording the document after each step; `removedQuery` is `wasTokenRemoved`, `stored` whether a stored
`removedTokens` loads. Its `held`, `probe`, `heldRegistry`, `privateRead` and `privateHeld`
blocks run `readAccountPortfolio` over a stubbed balance read, `curatedProbe` on an injected
clock, the curated registry, `privateReadTokens` and `trackPrivatelyHeldTokens`. The documents'
custom tokens and balances are the generator's.

A seventeenth exception: `extension-relay-signatures.jsonl` (audit A18, outside executions signed
for relay) comes from Bramble `0e9c04682942ee28688e22befd487b6ee09a70f8`
(`fixtures/a18-relay-signatures`, cut from `main` at `c53fee765`; #1163, merged into `main` as
`ba40d57085d35fd19035ef56d5db38175373e995`, byte-identical there), which adds
`scripts/mobile-parity-relay-{signatures,status}.ts`, wires them into
`generate-mobile-parity-vectors.ts`, adds a drift test and changes no other code. Its `terms` block
is `outsideExecutionTerms` over starknet.js's `outsideExecution.getTypedData` documents and
hand-changed ones; `record` drives `recordRelaySignature` (with each account family),
`updateStatuses` and `list` over `createRelaySignatureLog` and a memory store on an injected clock,
with the stored array after each step; `refresh` runs `refreshRelaySignatures` over a seeded log and
a provider stub that logs each read in order (a `node` throw is starknet.js's `RpcError`, a
`transport` throw a failed POST); `rows` is each record's words from the side panel's catalog and
formatters, checked present in `relayRow`'s HTML. Hashes, nonces, sites and replies are the
generator's.
A eighteenth exception: `extension-sponsored-deploy.jsonl` (audit A17, sponsored account
deployment) comes from Bramble `615720418d47d0c38bc2cb0a5d73e9437bc9cbd4`
(`fixtures/a17-sponsored-deploy`, cut from `main` at `c53fee765`; #1164, merged into `main` as
`b96cecc8b46f069e191cdb1819e9d6fdf44f68bd`, byte-identical there), which adds
`scripts/mobile-parity-sponsored-deploy/`, wires it into `generate-mobile-parity-vectors.ts`, adds a
drift test and changes no other code. Its `classes`, `deployments` and `data` blocks run
`isSponsorableAccountClass`, `isSponsorableDeployment` and `sponsoredDeploymentData`; `wire` records
the exact quote and broadcast requests, `postSponsoredRelay`'s classification of each scripted
answer and `quoteSponsoredDeploy` and `submitSponsoredDeploy` over echo and broadcast variants;
`refusalWindow`, `store` and `hold` run `refusalWindowEnd`, `createPendingDeployments` over a
scripted key-value store (each operation's answer and the value stored after it) and
`sponsoredAttemptState` with `guardDeployments`; `offer` and `submit` run `wallet.deploySponsorship`
and `wallet.deployAccountSponsored` through the background's handlers over the extension's
sponsored-deploy harness. Accounts are keyed by the parity phrase's first Sepolia public key; the
relay is the harness's test URL.
A nineteenth exception: `extension-flags.jsonl` (audit A16, remote feature flags) comes from
Bramble `ff0f48467a425ae2dda1c094d3889979282aeb31` (`fixtures/a16-flags`, cut from `main` at
`c53fee765`; #1168, merged into `main` as `a1e6d9ba3e41514ad349390c9646d3e1f7fa801f`, byte-identical
there), which adds `scripts/mobile-parity-flags/` (`index`, `publisher`, `verify`, `evaluate`,
`client`), wires it into `generate-mobile-parity-vectors.ts`, adds a drift test and changes no other
code. Its blocks run the build's catalog constants, `canonicalBytes`, `decodeBase64url`,
`importTrustedFlagKeys`, `verifyFlagDocument`, `flagBucket`, `drawInstallBucket` (over a scripted
`crypto.getRandomValues`), `evaluateFlags` and `createFeatureFlagClient` over a scripted store,
clock and fetch. Every document is signed by one of two fixture-only Ed25519 keys whose seeds the
script derives from the parity phrase and never writes out; the fixture holds only their public
keys, and no bundled key signs anything. Recopied from Bramble `main` at `c388382bab`, byte-identical
to `d98a0175a` (#1140), which adds `pq.accounts` (`{ enabled: false, remote: "toggle" }`) to the
bundled catalog and to the two `client` cases that run it; nothing else changed.
A twentieth exception: `extension-account-recovery.jsonl` (audit A14, removing a guardian or
Braavos 2FA, and Home's signability read) comes from Bramble
`8a355ca047ef7f2bea829dfb7da4be4dca5d2c8a` (`fixtures/a14-account-recovery`, cut from `main` at
`c53fee765`; #1165, merged into `main` as `8e988a8179deb045e074acf46b7c3007fc81f4fc`, byte-identical
there), which adds `scripts/mobile-parity-account-recovery/`, wires it into
`generate-mobile-parity-vectors.ts`, adds a drift test and changes no other code. Its `escape` block
runs `readEscapeState` over each escape shape; `argentReview`, `argentSubmit`, `braavosReview` and
`braavosSubmit` drive the background's own review and submit handlers (the hashes signed, the
writes, the activity rows); `signability` drives `wallet.accountSignability`. Every read is the
production one over a canned node, each request recorded with the reply fed; a request whose fetch
failed is named in `transport`. The guardian, 2FA signer, escape times, delays and clocks are the
generator's.
A twenty-first exception: `extension-own-accounts.jsonl` (audit A15, adding the wallet's own accounts
after onboarding) comes from Bramble `0863922ba05064cdad270714ffc105ffcca9c9c9`
(`fixtures/a15-own-accounts`, cut from `main` at `c53fee765`; #1166, merged into `main` as
`40109503b60cf7d3bb855ac98346562ce5239c2c`, byte-identical there), which adds
`scripts/mobile-parity-own-accounts.ts`, wires it into `generate-mobile-parity-vectors.ts`, adds a
drift test and changes no other code. Its `before` vault is written by the extension's vault service
on the parity phrase; its `import` and `refusal` blocks drive `wallet.importOwnAccounts` through the
background's message handler over that service (each refusal also through the service's
`importSeedAccounts` alone), recording the answer and the vault written; its `row` block is
`candidateState` with the row's enabled and note rules read from `recovery-account-ui.ts`. The
second phrase is BIP-39's published reference phrase. Recopied from Bramble `main` at
`074424ed6d`, byte-identical to its regeneration in `0116ea3ac` (after #1143): the two vaults it
writes are now at schema 15 with an empty `pqSigners`, and nothing else changed.

A twenty-second exception: `extension-address-import.jsonl` (audit A15b and A15c, importing an
account by its pasted address) comes from Bramble `98b92d296` (`fixtures/a15-address-import`;
#1167, merged into `main` as `51ff6d7b5fff880237be6c40caf1b56edfebafda`, byte-identical there),
which adds
`scripts/mobile-parity-address-import/`, wires it into `generate-mobile-parity-vectors.ts`, adds a
drift test and changes no other code. Its `read` block runs `getAccountOwner` over a scripted node
(every request as sent and the answer given); `sources` and `verdict` run `readOwner` with a
stubbed reader per source; `find` and `write` drive `wallet.findOwnAccountByAddress`,
`wallet.importOwnAccounts`, first run's `wallet.recoverAccounts` and `ensureNetworkAccount`
through the background's message handler over the real vault service on the parity phrase, with
the owner reader answering per address and source and the advisory probes stubbed. Every pasted
address and the foreign owner key are made up; every phrase key is the parity phrase's.
Recopied from Bramble `main` at `074424ed6d`, byte-identical to `87697b118` (#1174), which gives
the generator the own-accounts stub chain (`pqChain: unprotected`): the vaults it writes are now
at schema 15 with an empty `pqSigners`, and nothing else changed.

A twenty-third exception: `extension-strk20-shadow-ops.jsonl` (the Shadow accounts view's balance
read and sweep, #443 PR 5) comes from Bramble `9e32eaf59` (#1218; merged as `1ab8cca36` with the fixture
byte-identical), which adds
`scripts/mobile-strk20-shadow-ops.ts`, wires it into `generate-mobile-privacy-vectors.ts`, adds a
drift test (`mobile-generated.test.ts`) and changes no other code. Each line runs the background's message handler
(`wallet.strk20ShadowAccountBalances`, `wallet.strk20PrepareShadowSweep`, `wallet.strk20Execute`)
over recorded scopes, with the production `get_shadow_accounts` and `getTokenBalances` reads against
a scripted JSON-RPC node, recording every request body in order with its reply and the handler's
answer. Its `read` lines are replayed by `privacy/shadow_balances_tests.rs`; its `sweep` lines are
C2's.

A twenty-fourth exception: `extension-gasless-charged.jsonl` (audit A21, what a confirmed gasless
transaction actually charged) comes from Bramble `a5fa70efc5aebf4cf66cc2292cb10d2c2a1d42b1`
(`fixtures/a21-gasless-charged`, #1217, cut from `main` at `c388382ba`; merged as `513e260ce` with
the fixture byte-identical), which adds
`scripts/mobile-parity-gasless-charged/` and its drift test, exports two helpers from
`scripts/mobile-parity-activity/fees.ts`, and changes no other code. Its `fee` block runs
`chargedGaslessFee` over receipt events; `receiptEvents` what `getTransactionEvents` yields for one
receipt reply through starknet.js; `wants`, `summary` and `read` the background's
`wantsChargedFee`, `chargedGaslessSummary` and `chargedGaslessFees` (a stub events reader);
`merge` the store's `updateStatuses` applying a charged-fee outcome; and `reconcile`
`reconcileScope` over one or more passes against a stubbed node. Its one `knownExtensionBug` line
(a backfilled gasless row also taking the relayer's receipt fee) is asserted as a departure. Every
address, amount and hash is made up but the tracked tokens and the pinned mainnet forwarder.

A twenty-fifth exception: `vault-v15.json`, `vault-v15-pq.json` and `vault-v13-to-v15.json` (P7 and
P18 at the extension's schema 15) come from Bramble `29ab4afcdcf8a86e2daf95dab76ad91311ebef0d`
(`fixtures/vault-v15`, cut from `main` at `a13f314af`), which retires the generator's reduction of
the service's v15 vault to v14 (`asV14`) and changes no other code; `vault-v13.json`,
`vault-v13-imported.json` and `vault-v13-full.json` are byte-identical there. `vault-v15.json`
replaces `vault-v14.json`: the same full wallet as the service writes it, with a turn-on that
reverted, so both post-quantum maps are present and empty. `vault-v13-to-v15.json` replaces
`vault-v13-to-v14.json`: the extension's unlock now writes 15, and mobile's writes 14
(`vault_migration.rs` compares at 14). `vault-v15-pq.json` is a phrase wallet with OpenZeppelin
indexes 0 to 2: an upgraded SLH-DSA signer on 0, a pending SLH-DSA turn-on on 1 (placeholder hash
and time, nothing broadcast), a created SLH-DSA account, and 2 active and unprotected
(`vault_v15.rs`: the two signers' accounts operated, the pending one kept as `QuantumProtected`).

A twenty-sixth exception: `extension-pq-signing.jsonl` (P18, post-quantum account signing) comes
from Bramble `94f919387` (`fixtures/p18-pq-signing`, on `main` at `a13f314af`, not yet merged),
which adds `scripts/mobile-parity-pq-signing.ts` and its drift test and registers it in
`generate-mobile-parity-vectors.ts`. Its
`send` lines run the extension's `estimateInvokeFee` and `submitErc20Transfer` against the canned
node of `mobile-transactions-capture.ts` (the same replies as `plan_support::node::Node`), signed
by the vault's `signAccountHash` over Krusty WASM 4.1.0 on the published phrase: SLH-DSA and
Falcon-512, hybrid and post-quantum-only, Sepolia and Mainnet, plus two Stark-only sends.
`refusal` is the vault's `recordPqSigner` refusing a key the phrase does not derive, and
`signAccountHash` after that record was written underneath it, which still signs; that line is
asserted as a known difference in `pq_signing_parity.rs`.

The STRK20 activity fixture, `extension-strk20-activity.jsonl`, comes from Bramble `170981e25`
(`fixtures/1131-strk20-activity`, #1137, merged into `feature/mobile-wallet` as
`c5b655ac5f84537d5e0042094141cf1dff10de62`). Its generator, `scripts/mobile-strk20-activity.ts`,
runs each operation through the extension's background handler (prepare, then
`wallet.strk20Execute`, or a dapp's two approvals for a staged registration) and records the entry
`recordSubmittedActivity` wrote, and `hasPendingRegistration` over log entries. Its rows are read by
bramble-core's `privacy/activity.rs`; its `pending` lines are not replayed, since mobile has no
pending-registration state (a second registration is refused by the maturity wait instead).

Generators are under `scripts/` in Bramble; each fixture's is reached from
`generate-mobile-parity-vectors.ts`.

## Where Bramble's copy has moved on

Checked against Bramble `main` at `cb33b7230` (2026-12-17): every file here is byte-identical to
Bramble's copy of the same name but `extension-dapp.jsonl`, which comes from #1229's later merge
(above) and is byte-identical there. `extension-strk20-sponsored-shield.jsonl` has no Bramble
copy (its row names how it was recorded); Bramble keeps eight older mobile fixtures this table
leaves out (`vault-v1.json`, `vault-v2-*.json`, `vault-v3-container.json`,
`migration-v1-to-v5.golden.json`, `argent-multisig-0.2.0.casm`, `ui-coordination.json`,
`rust-gift-wrap.json`; see the end of this file).

| File | Generator | sha256 |
| --- | --- | --- |
| `extension-parity.json` | `generate-mobile-parity-vectors.ts` | `a897813e2d532d86ed483bb3e909870ec30013dfc95f9c131279a603dfb98ef1` |
| `accounts-parity-families-mainnet.json` | `mobile-parity-accounts.ts` | `ca50194ee4bb565e0d5ab6c4d61f50369efa79f046ff10b4d5c54b1198710594` |
| `accounts-parity-families-sepolia.json` | `mobile-parity-accounts.ts` | `6cfb3ecc0490ec06c8a53b50fc795b749a818e11d3410b06f1a8c8ba14514634` |
| `accounts-parity-recovery.json` | `mobile-parity-accounts.ts` | `15fa78d7a9fa08a17e82585f83b1d8d6282c1e6c5414673b1d2d345c1f1f2c85` |
| `accounts-parity-rules.json` | `mobile-parity-accounts.ts` | `27b8c6f75126972f1d52c370d13fe32f1a223a76d0fbfa3a45d903d022d483c2` |
| `accounts-parity-scan.json` | `mobile-parity-scan.ts` | `1dec0dea47148d4f8b1f3d4ab3e527e99e1e2b344a70880cfb776aff0afa7b80` |
| `accounts-parity-scan-signing.json` | `mobile-parity-scan.ts` | `650589076793744ea3057610c2e7afb1985c265efac1c3dc05ea580f6ac1f01e` |
| `accounts.json` | `generate-mobile-assets.ts` (`mobile-assets/accounts.ts`) | `67bfdf2f70406e7e3f694ea97a66431d1d7e3ad33c153f86bf6780693eb259d3` |
| `multisig.json` | `generate-mobile-assets.ts` | `70d6712f8cb5d7f3b09a87d7896919b835295f9c3e52a86cea9da85b4222676e` |
| `networks.json` | `generate-mobile-assets.ts` | `7c143b575ddb42550bfe3e4caffaad3de22d9b1ae8b7acdfa71d5ee50744e296` |
| `privacy.json` | `generate-mobile-assets.ts` | `2f4dff4d8ff80923c08e5f6969b56bc1b1e133926792fe2f859ba24ad006f08a` |
| `token-registry.json` | `generate-mobile-assets.ts` | `83b8a9a6ae6fe98650daa28969828e29936d1e2c8f1e6cd130cd7a3560a88255` |
| `nostr-multisig-parity.json` | `mobile-assets/write-nostr-multisig-parity.ts` | `445cbbcbb0104350709ac3cfc93a74a6dc5af2286de674e0512ceb020ed6357e` |
| `nostr-coordination-parity-rules.json` | `mobile-assets/write-nostr-coordination-parity.ts` | `961cebd8144d12397dcfda445b30708d63156e528d7b3c7edd3d71ef18bf4c4b` |
| `nostr-coordination-parity-relays.json` | `mobile-assets/write-nostr-coordination-parity.ts` | `f5df889ec2e42ba1bf2271878f1af56572403f61e4c6875b97cec88ce125ca1b` |
| `nostr-coordination-parity-paging.json` | `mobile-assets/write-nostr-coordination-parity.ts` | `c57293ac4507bc310ffdb1510e508f829d589615e3757597d8e52a8d20a147a5` |
| `portfolio-parity.jsonl` | `mobile-parity-portfolio/` | `dbfb6119814faba09197ef127c1f8e4e01413579d6624a4e2c2dcfcd15cb71ce` |
| `extension-privacy-copy.json` | `generate-mobile-privacy-vectors.ts` | `6b3bda41559c5c9d16a9b240b8103900f00db69fb7449cfb1eacc69dd8c0f492` |
| `extension-privacy-rules.json` | `generate-mobile-privacy-vectors.ts` | `5c47b5332279c07ded31ea901ac459d47114792acc184a39aa79fedd59eb7b5f` |
| `extension-privacy-wire.json` | `generate-mobile-privacy-vectors.ts` | `9ff8f46ea3f2f48e365bdc9164798843b255607662d3211b98b809cb7a553305` |
| `extension-strk20-primitives.json` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-primitives.ts`) | `d375aaebaf5f9d065b75ef29092b21902a56ceb4a66be7daec3206655c9495b4` |
| `extension-strk20-shadow.json` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-shadow.ts`) | `fb4d030acc502f4270b0096ca760b7836737b8c178e5a148dd6e10957dab7b56` |
| `extension-strk20-jobs.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-jobs.ts`) | `1fb30930c343a7ef57189c9de0f315f3659d9decbb2826300f24c55317f80b91` |
| `extension-strk20-invoke.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-invoke.ts`) | `c26a38d698b28587a2196d9a5ae44dabb1172ea79bcdb1b84467668df3e24e89` |
| `extension-strk20-prepare.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-prepare.ts`) | `06545909607120b198c80aa78cdab97d737b35d25b790eed31edfd47b3313c37` |
| `extension-strk20-sponsored-shield.jsonl` | Bramble `898879ff5`, `quoteSponsoredShield` and `submitSponsoredShield` from `sponsored-shield.ts`, scripted gateway | `fe27f2d147faac16aadef68679870984770693382161e4011f00b44ba27926a0` |
| `extension-strk20-relay.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-relay.ts`) | `a61c6dec6538d159aebe22362d2fc5784486bc75b06302be9677e2c9760270bb` |
| `extension-strk20-activity.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-activity.ts`) | `16e0c91cfd37010b34003f289c954749bb0e17dbbc326073910ced2bac05f8ac` |
| `extension-strk20-multisig.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-multisig.ts`) | `845eadd99a736d661728321c6ab34a9bbec77fd7946571770dc3496f5140b448` |
| `extension-strk20-typed-relay.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-typed-relay.ts`) | `3bcc0a620cb101a771cf78e06afb9174081f8b448517ba8d0f563e74d32ce028` |
| `extension-transactions-argent-refusals.json` | `generate-mobile-transaction-vectors.ts` | `f2eb7492ca5425e618b9954b22fc666bf7a2a4645438ba8837a1c3f6b78d2997` |
| `extension-transactions-argent-upgraded.json` | `generate-mobile-transaction-vectors.ts` | `9d14e829c7c2dfccb940e150984036db18a528ddd65f134763371049981b8156` |
| `extension-transactions-argent.json` | `generate-mobile-transaction-vectors.ts` | `854103a684d841a7ed2949ac238283d17a934cd7cba9a9d29b522868959edb5f` |
| `extension-transactions-braavos-refusals.json` | `generate-mobile-transaction-vectors.ts` | `5c15ab334651870307d8259a6c75865f8a5e555fa53b2bf50d468879eeefa102` |
| `extension-transactions-braavos.json` | `generate-mobile-transaction-vectors.ts` | `fe2a1bdaf2420700b70396b7214fcb706f2f6aab88fa46ee6fa17f1ed3fc9f4f` |
| `extension-transactions-copy.json` | `generate-mobile-transaction-vectors.ts` | `0b3904f1f16c3d180b1478d8e9a60a80854d81e2a3c17f00331226dff6c5cdbc` |
| `extension-transactions-observation.json` | `generate-mobile-transaction-vectors.ts` | `6221b1ade3aadf9b1c5957b6da9cecb6e683fdd3c2b98050fec8571b95e6318a` |
| `extension-transactions-presentation.json` | `generate-mobile-transaction-vectors.ts` | `b374f88f25e31cb4e4d2360e5639c6b6e5fc7516c2592563004765087d6f968a` |
| `extension-transactions-rules.json` | `generate-mobile-transaction-vectors.ts` | `65673321490171d26684a2e133c23e821d8ac185227f220e21ca383e719af825` |
| `extension-transactions-status.json` | `generate-mobile-transaction-vectors.ts` | `8e36ccc8e9a9752b5d2d704a43fbcb4325cf5a1b6d1bbfc01042a6f6277db671` |
| `extension-transactions-verification.json` | `generate-mobile-transaction-vectors.ts` | `84e3f63c692b62343b87090524d7950e10caf6e95fa45d0ce50867b1046a9d79` |
| `extension-transactions-wire.json` | `generate-mobile-transaction-vectors.ts` | `a4e8085ad6b5e14f05c66f291b8198a167cae729e639a812c7af908d412d8e3d` |
| `extension-activity-detail.jsonl` | `mobile-parity-activity/` | `f4a53faad7bb3f3b24d1eee3fee6a956919bc5b24fdf86d2909b917ab48e7d48` |
| `extension-activity-feed.jsonl` | `mobile-parity-activity-feed/` | `109a0a25356ef2ada1a27eb5e09509b894cdb24763ce102d02f5db052d1fbbe9` |
| `extension-allowances.jsonl` | `mobile-parity-allowances/` | `11085ef20db40299f91af82512afb9db25e3d0b0150220e350352c436e673d3b` |
| `extension-swap.jsonl` | `mobile-parity-swap/` | `86408b02ba6f86fc6141ab06418b41da66ba8426860c20ec57c720203fc0c838` |
| `extension-staking.jsonl` | `mobile-parity-staking/` | `6e5b51fcf743981c7486d3aac6ea3adef03cfffb670b20c1f9801aa8f2e27c96` |
| `extension-multisig-transactions.json` | `generate-mobile-parity-vectors.ts` (`mobile-multisig-*.ts`) | `6af5ce7e64ed96da66c8cfc77b264e230395846ad9f3851b1f7fd7f9afe8c8a3` |
| `extension-multisig-transactions-refusals.json` | `generate-mobile-parity-vectors.ts` (`mobile-multisig-*.ts`) | `80b278d7f23092c70ae76306b813cb5fe13cea8e79b018d7223d9fa5a7185653` |
| `extension-multisig-transactions-signers.json` | `generate-mobile-parity-vectors.ts` (`mobile-multisig-*.ts`) | `78ad15af9b68692724cdb1e84118591870f545db892eeaf40ff1e92fe2d9a5b3` |
| `extension-multisig-import.jsonl` | `mobile-parity-multisig-import/` | `6f73bbffaa301c60efe18261a4f029e059bfbbf0beea703e8528940cb07d1937` |
| `extension-call-review.jsonl` | `mobile-parity-calls/` | `71970a5d200d514c83a3876b31f624784205ef4a5db105598c6a0999fc37a4f2` |
| `vault-v13.json` | `generate-mobile-parity-vectors.ts` (`mobile-parity-vault.ts`) | `d4f0cf2a62d209cd05286a6d81b372bdaf1d356ba273b41e3e8ed2437912977f` |
| `vault-v13-imported.json` | `generate-mobile-parity-vectors.ts` (`mobile-parity-vault.ts`) | `099ced8a46789f9d3cf7d3c679d5c5287876ccab618b7e7674c9ef65c774da97` |
| `extension-settings-parity.jsonl` | `mobile-parity-settings.ts` | `917731e37daf411dfc37fe65cf520ddd5a3f07fb64aff500a340ef8ff2b8648c` |
| `extension-stark-name.jsonl` | `mobile-parity-stark-name.ts` | `6b12f77b5f9393c078019d671d13b4965cedcf24e0e0bc387ae29814b328ee79` |
| `extension-gateway-refusal.jsonl` | `mobile-parity-gateway-refusal.ts` | `18361e028c476d35e57a01b9e72c52dcfcdc5ee2683aa3ff8e19387dbe765c40` |
| `extension-node-rejection.jsonl` | `mobile-parity-node-rejection.ts` | `caf1f0a53a7eda7a3a63afbc53b559c2b693e2e9deb447936695bdb87e9318c1` |
| `extension-activity-backfill.jsonl` | `mobile-parity-activity-backfill.ts` | `2b78ee9a654e01c76f8039ed187d6a47b47f8f6469b4d89b39b42a187e29207b` |
| `extension-activity-upkeep.jsonl` | `mobile-parity-activity-upkeep.ts` | `bffbab4e29ed08773fa63e119d693e12b29db98507da7d3209e5a2e479f94e6a` |
| `extension-multisig-refresh.jsonl` | `mobile-parity-multisig-refresh/` | `5642986e165f138bbb80a13d4ace3a555d03c38a0f048e4abaafc49417eb4e1b` |
| `extension-strk20-requests.jsonl` | `mobile-strk20-requests.ts` | `7a02843ece81e819fe0422db1a796498e6ce13d4880692e6718e0142830b4cf0` |
| `extension-tokens-upkeep.jsonl` | `mobile-parity-tokens-upkeep.ts` | `61048acae02c9123713f3aa309fc33a703e0d7744fa107a0ad746334a1a9290e` |
| `extension-relay-signatures.jsonl` | `mobile-parity-relay-signatures.ts` | `ceb23a7cef5d0a49ba08f3f6c46c3090823fe3a35a213039cb53cbe7b374fce7` |
| `extension-sponsored-deploy.jsonl` | `mobile-parity-sponsored-deploy/` | `0df25447d9871cf1b323d5a3b764d2dbd82a83da563d9b2814ee1473c98372bd` |
| `extension-flags.jsonl` | `mobile-parity-flags/` | `3e79cff2732750a19f4b8bb16513680deb6f832f8755679a0f9915297bb4fb34` |
| `extension-account-recovery.jsonl` | `mobile-parity-account-recovery/` | `ce72c30ba1333e7d3ae38be83bcf6e77ff11e72cbfc4c703b34dadf22d5248d9` |
| `extension-own-accounts.jsonl` | `mobile-parity-own-accounts.ts` | `8c71144a4df56477b036ed988bcd486fde9f2b65dbd961ea47689cf3d981bd5a` |
| `extension-address-import.jsonl` | `mobile-parity-address-import/` | `072244839e15dea14e0cdf6f87388fd0d1165fd33e68a6c35eda56d74dda9d3a` |
| `extension-strk20-shadow-ops.jsonl` | `generate-mobile-privacy-vectors.ts` (`mobile-strk20-shadow-ops.ts`) | `9522fbe456b0a42ca1d3cd96179be4f2643dc99affde8a913426ce236c9b8704` |
| `vault-v13-full.json` | `generate-mobile-parity-vectors.ts` (`mobile-parity-vault-full.ts`) | `fc436cfa55d752a8782112a42b5d08632bcef69f736310823fd8e0f1d8434834` |
| `vault-v15.json` | `generate-mobile-parity-vectors.ts` (`mobile-parity-vault-full.ts`) | `7876de5105e9444b0c0fb67290d13a447294456fca2e71fbb1e1d0398e724d2f` |
| `vault-v15-pq.json` | `generate-mobile-parity-vectors.ts` (`mobile-parity-vault-full.ts`) | `6cb0cca5d060039f2013b8785b0e2cce023b1f54e14650c1d619c6be36da19c5` |
| `vault-v13-to-v15.json` | `generate-mobile-parity-vectors.ts` (`mobile-parity-vault-full.ts`) | `768b8a8caf26a1fdba6b01f0a0952cc098e676cd6f34d78962909bb8027af895` |
| `extension-gasless.jsonl` | `mobile-parity-gasless/` | `132ec025a3cb27938f69e610f20eff25a241795f784da924f99a86002e5f48df` |
| `extension-dapp.jsonl` | `mobile-parity-dapp/` | `574faee1ed218250bf9b78f5a25b58d0fc2fea5a2e43fd8e71076595d4a2abeb` |
| `extension-nfts.jsonl` | `mobile-parity-nfts/` | `673e7ce15a760dec337c511a21507aac8201669cb239939c4b63a9faf47291fa` |
| `extension-ledger.jsonl` | `mobile-ledger-speculos.ts` (`bun run mobile:ledger`) | `cf6200ca373c4d476a1e02f205a6f265032baaffff8ca32d47b4138d4f5d6aa0` |
| `extension-gasless-charged.jsonl` | `mobile-parity-gasless-charged/` | `6f39274991996485cda34fa4ca317c49aa7146ebe96f346ca870655ab9c53373` |
| `extension-pq-signing.jsonl` | `mobile-parity-pq-signing.ts` | `f47971b3cc897ff2ff033234bee9b66d97a8324833b37646c6879873d764d0e1` |

Read today: `extension-parity.json` (`parity.rs`, `vault_parity.rs`),
`accounts-parity-families-sepolia.json` and `nostr-multisig-parity.json` (`parity.rs`;
`nostr-multisig-parity.json`'s `argent`, `classHash` and `joins` with `multisig.json` as Bramble's
pinned class and limits also in `multisig_parity.rs`), `extension-privacy-wire.json`'s viewing keys (`parity.rs`), both
`accounts-parity-families-*.json` and `accounts.json` (`accounts_parity.rs`), both
`accounts-parity-scan*.json` and `accounts.json` (`accounts_scan_parity.rs`; `accounts.json` and
the scan's shapes also feed `accounts_scan_mechanism.rs`), and every
`extension-transactions-*.json` (`transactions_*_parity.rs`; `-observation` in
`transactions_rules_parity.rs`, its `notFound` in `transactions_not_found_parity.rs`; `-status`'s `notices` sentences are Bramble's copy, which mobile
asserts), and `portfolio-parity.jsonl` (all but `status.empty`, Bramble's
empty-state copy, which mobile asserts, and the top-level `activity.onChain`, which no test has
read) with `networks.json` and
`token-registry.json` as Bramble's catalogs (`portfolio_parity.rs`, `token_parity.rs`,
`history_parity.rs`, `row_parity.rs`; the catalogs also feed `portfolio_state.rs` and
`transactions_rules_parity.rs`'s explorer links), and `extension-privacy-wire.json` and
`extension-privacy-rules.json` with `privacy.json` as Bramble's privacy routing and `networks.json`
(`privacy_parity.rs`, `privacy_gates_parity.rs`, `privacy_plan.rs`), and all three
`nostr-coordination-parity-*.json` with `multisig.json`'s coordination, relay and Nostr values and
`nostr-multisig-parity.json`'s `relayUrls` (`nostr_coordination_parity.rs`), and `vault-v13.json`
(`vault_v13.rs`), and `extension-activity-detail.jsonl` (`activity_parity.rs`; its `receiptFee`
block's `throughProvider` records the extension's starknet.js path, which no test reads), and
`vault-v13-imported.json` (`vault_v13_imported.rs`), `extension-settings-parity.jsonl`
(`settings_parity.rs`), `extension-stark-name.jsonl` (`stark_name_parity.rs`), `extension-gateway-refusal.jsonl`
(`gateway_refusal_parity.rs`), `extension-node-rejection.jsonl` (`node_rejection_parity.rs`),
`extension-activity-backfill.jsonl` (`activity_backfill_parity.rs`),
`extension-gasless-charged.jsonl` (`gasless_charged_parity.rs`, every block; its
`knownExtensionBug` line and the cases the core reads differently are asserted as departures),
`extension-activity-upkeep.jsonl` (`activity_upkeep_parity.rs`),
`extension-multisig-refresh.jsonl` (`multisig_refresh_parity.rs`, its `recover` block; the
`signers` block is not read yet),
`extension-strk20-requests.jsonl` (`strk20_requests_parity.rs`, its `read` block),
`extension-tokens-upkeep.jsonl` (`token_upkeep_parity.rs`, every block),
`extension-relay-signatures.jsonl` (every line: `relay_signatures_parity.rs` its `terms` and
`record` blocks, `relay_status_parity.rs` `refresh`, and `ffi_relay_signatures.rs`'s unit test
`rows`),
`extension-sponsored-deploy.jsonl` (`sponsored_deploy_parity.rs`: `classes`, `deployments`,
`data` and `wire` but its `networks` line; the other blocks are not read yet),
`extension-account-recovery.jsonl` (`account_recovery_parity.rs`, its `escape` and `signability`
blocks; `account_recovery_plan_parity.rs`, its review and submit blocks),
`extension-own-accounts.jsonl` (`own_accounts_parity.rs`),
`extension-address-import.jsonl` (`address_import_tests.rs` in `src/` for its `read`, `sources`
and `verdict` blocks, `address_import_parity.rs` for `find`, `address_write_parity.rs` for
`write`),
`extension-activity-feed.jsonl` with `networks.json` for the explorer links
(`activity_feed_parity.rs`), `extension-call-review.jsonl` (`calls_review_parity.rs`: the call
summaries, the review flags and a queued card's, a multicall on the wire and the batches refused up
front),
`extension-allowances.jsonl` (`allowances_parity.rs`; its `log` and `recording` blocks
`allowances_log_parity.rs`, its `scan` and `tracked` transcripts `allowances_scan_parity.rs`),
`extension-swap.jsonl` (`swap_parity.rs`; an accepted build's `executed` reply is the extension's
submit, which no test reads), `extension-staking.jsonl` (`staking_parity.rs`, and its `action`
block `staking_action_parity.rs`), `vault-v13-full.json`, `vault-v15.json` and
`vault-v13-to-v15.json` (`vault_migration.rs`: each payload against its sealed copy, the first two
written back unchanged, and unlocking the migration's input writing back its output at 14),
`vault-v15-pq.json` (`vault_v15.rs`: opened at 15, its signers' accounts operated and its pending one kept), and `extension-ledger.jsonl`
(`ledger_parity.rs`: the readers, `DeviceSigning`, `KeyEnumeration`, `Plan::with_device` and,
under `mobile`, `LedgerKeyReader` with `ledger_account_candidates`), and
`extension-gasless.jsonl` (every line: `gasless_parity.rs` its `hash`, `review` and `offers`
blocks, `gasless_reads_parity.rs` the rest; the lines the core departs from, its
`knownExtensionBug` lines among them, are asserted as departures), and `extension-dapp.jsonl`
(every line: `dapp_request_parity.rs` its `request` block, `dapp_connect_parity.rs` `connect`,
`grants` and `queue`, `dapp_sites_parity.rs` `site`, `feedParse` and `feed`,
`dapp_typed_data_parity.rs` `typedData` and `outside` with their sign cards, `dapp_sign_parity.rs` `sign`; each case the core departs from is listed
there with its reason and asserted as a departure), and `extension-nfts.jsonl`'s `watched` block,
`addNft` and `watchAsset` (`nfts_watched_parity.rs`: the page's reader, then the store, with the
recorded node replies as the ownership verdict; the
`gallery candidates`' `indexed` and `merged` wait for the rest of P17), and its `indexer`,
`starkscan`, `ownership`, `tokenUri`, `metadata`, `image` and `calls` blocks (every line:
`nfts_core_parity.rs`, the indexer's past-u256 token id asserted as a departure); `discover` and
`transfer` are read in part by `nfts_export.rs`.
`extension-privacy-copy.json` is the source of
Bramble's generated Swift and Kotlin privacy copy; no Rust function returns those sentences, so
no test here reads it. `extension-multisig-transactions.json` is read by
`multisig_deploy_parity.rs` (`deploy`), `multisig_proposal_parity.rs` (`proposal`),
`multisig_signers_parity.rs` (the proposal's summary) and `multisig_intent_review.rs` (the
proposal's summary as the intent card's call line, and the first signer change of `-signers.json`). `multisig_signers_parity.rs` also reads
all of `-signers.json` and the `calls` part of `-refusals.json`; `multisig_deploy_parity.rs` its
`deploySubmit` part and `multisig_refusals_parity.rs` every other part
(`multisig_import_mechanism.rs` builds on its `readyIntent` and `account`).
`extension-multisig-import.jsonl` is read by `multisig_import_parity.rs` (every line; its
`divergence` lines and the wallet-level cases mobile does not share are asserted as departures). See
[P1](../../../../docs/PLAN.md#mobile-parity).
`extension-strk20-multisig.jsonl` is read by bramble-core's `privacy/callsets/wire_parity_tests.rs`
(parties, key wrap, co-signing, relay fragments, the twelve imports), `privacy/multisig_hold_parity_tests.rs`
(held rows, quotes, plan checks) and `privacy/multisig_relay_parity_tests.rs` (relay, refresh, submit), and
by wallet-core's `send/proof_relay_multisig_parity_tests.rs` (claim slots, the execute body); each
file's module doc lists where this core departs from the extension. The rest sit
here unused until their Phase 2 step moves the matching mobile parity test in (see `docs/PLAN.md`,
Phase 1).

Not here, because they are not extension output: `vault-v3-container.json` (an earlier mobile
core), `ui-coordination.json` (iOS UI suite) and `rust-gift-wrap.json` (Rust
writes it, the extension opens it). They move with their modules as ordinary regression fixtures.

`tests/conformance/mobile-*.test.ts` in Bramble fails when a committed fixture drifts from the
extension, so a behaviour change there forces a re-generate; re-copy, update the hashes and commit
in this table, and the core then fails here until it matches.
