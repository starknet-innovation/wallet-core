# DappSession: the host contract

What the Bramble apps' in-app browser does around `bramble-core`'s `DappSession` (P16). The core
owns every rule: gates, the queue, grants, reviews, hashing and signing. The host establishes the
asking origin, moves bytes (JSON-RPC, HTTP, APDUs), shows cards, and relays each reply to the page
that asked. The method-level rules live in each `dapp_*.rs` module's docs; this page is the loop
around them.

## Setup

- One `DappSession::new(wallet, tokens)` per `WalletCore`, sharing the app's `TokenPreferences`
  (the one the portfolio screens use), so a site's tracked token and the person's own edits
  share one store.
- Approvals live in memory and die with the process, as the extension's die with its service
  worker. A card survives a lock; approving one needs the wallet unlocked.
- Before loading a page, `is_blocked_site(origin)`: a listed origin gets an interstitial, not the
  page. On launch and every six hours, `refresh_phishing_feed(now_ms)`: perform the returned
  `HttpRequest` exactly as described and pass the outcome to `answer_phishing_feed`. `None`
  means the cached list is fresh.

## Origins and ids

- `origin` is the main frame's committed `https` origin, as the platform reports it for the
  message (see "P16 spike findings" in `docs/PLAN.md`). A message the bridge cannot attribute
  to the current main frame and epoch is dropped, never passed in.
- `request_id` is the host's own, unique across every page. Each settled reply comes back as a
  `DappSettled { request_id, reply }`; deliver it to the page that sent that id.
- `shown` is the network the browser shows. It supplies the network when no active account is
  available, including for a watch request queued while locked.
- `now_ms` is the host's wall clock: site first-seen records and card warnings. Expiry and the
  idle lock run on the core's own monotonic clock.

## A presented multisig

`set_selected_multisig(Some(id))` on `WalletCore` presents a saved Argent multisig to sites in
place of the active account, while the active account is on its network; `None` presents the
active account again, and `selected_multisig()` reads it (both need an unlocked wallet). Show the
presented account wherever the active one is shown beside a card, and echo its id as
`reviewed_account_id`. A site sees it only after approving a connect card for it; its grant is
the multisig's own, so the vault account behind it is never served in its place.
`remove_multisig` drops its grants and the selection.

The selection and the multisig's grants live in one file sealed under the vault's key. If that
file exists but cannot be opened or does not validate (a newer `schemaVersion` after a
downgrade, a damaged body), `selected_multisig()` returns `Storage` and sites see no account at
all until the person clears the selection (`set_selected_multisig(None)`) or removes the
multisig. Either of those replaces the file; selecting a multisig or connecting a site is refused
until then, and the vault account behind the multisig is never shown in the meantime. Like the
vault (and the extension's ledger), the file has no anti-rollback: someone who can write the
app's storage can restore an older sealed copy for the same vault and bring back grants removed
since. This is an accepted property.

While a multisig is presented, `wallet_signTypedData` queues a card only at threshold 1 with a
signer this wallet holds; approving it starts the multisig's authority read in the usual
`DappSignStep::Read` loop, then the core returns the aggregate signature. A Ledger member signs
it on its device through the usual `DappSignStep::Device` steps. A higher threshold, a missing
signer, `wallet_deploymentData` and the STRK20 methods are refused at once: code 163 with the
extension's sentence as `message` (for example "This multisig needs more than one signer.").
Show that message to the person.

`wallet_addInvokeTransaction` queues an ordinary `DappCard::Invoke` with `account_id` the
multisig's id and `multisig_threshold` its stored threshold (a higher threshold over the intent
budget, or a multisig whose signers are not known, is refused first). Say on the card what
approving does: at 1 it submits; above 1 it saves the calls for the other signers and sends
nothing. `approve_invoke` then returns:

- Threshold 1: `Plan`, run like any batch (`fee_balance` is the multisig's STRK). The plan reads
  the multisig's class, a threshold of exactly 1 and this wallet's member among its signers at
  one block, at review and again before the member signs (a Ledger member through the plan's
  `Device` steps). `MultisigAuthorityChanged` means the chain no longer allows one signature;
  show "This multisig changed since this request was reviewed." `settle_invoke` answers the
  page as for any batch. No member held: `Settled` with "This wallet doesn't hold a signer for
  this multisig."
- Above 1: `MultisigRead { read }`. Drive it (`next_request`, `accept_response`,
  `transport_failed`) and call `propose_invoke(approval_id, read)`. That returns
  `MultisigProposal { proposal, signer_account_id }`, or `Settled` when the chain's signers no
  longer match. Run the proposal (`advance` from `Start`, as the wallet's own proposals) until
  `Proposed`; nothing is signed or sent. Then `settle_invoke` answers the page with code 163,
  "Multisig proposal saved. It was not submitted." When `signer_account_id` is set, offer to add
  that member's signature to the stored intent the usual way (`multisig_intent_read`, then
  `sign_multisig_intent`, or `sign_multisig_intent_on_device` for a Ledger member). The
  intent's card shows its fee ceiling before anyone signs.

## Connected sites

`connected_sites()` lists every site with a stored grant, whichever account is active, in origin
order. Each site lists its vault accounts, then its multisigs (`multisig: true`). Show each
account with its name (`account_display_name`, or the multisig's name) and
`account_label(address)`, with a Disconnect button. When a site has two or more accounts, also
show Disconnect all. `revoke_origin(origin, Some(id))` disconnects one account, and
`revoke_origin(origin, None)` disconnects the site. Each returns the new list. Both need the
wallet unlocked. A multisig side file that cannot be opened or validated lists vault accounts
only, and a revoke then removes the vault grant and refuses (`Storage`); re-read the list.

## accountsChanged

The core does not track pages. After any of these calls succeeds, re-read each open page's
accounts:

- `revoke_origin`;
- a call that changes the active account (`select_account`, adding, importing or restoring
  accounts, the network switch);
- `set_account_hidden`, `set_selected_multisig` and `remove_multisig`;
- lock and unlock.

To re-read a page, call `request(origin, "wallet_requestAccounts", Some("{\"silent_mode\":true}"), shown, id)`.
It never queues a card, and it answers `[]` while the wallet is locked. Compare the result with
the last account list that page was given by `wallet_requestAccounts`, `mc_requestAccounts` or
`mc_accounts`. When they differ, emit `accountsChanged` with the new list, which may be empty. A
page that was never given accounts is told only once it has some, as the extension's bridge does
(`pageEventsFor`).

## The request loop

`request(origin, method, params, shown, request_id)` returns a `DappReply`:

| Reply | Host does |
| --- | --- |
| `Result { json }` / `Error { code, message, data }` | answer the page now |
| `Read { network, requests }` | POST the batch to an endpoint for `network` (the person's RPC override first), then `answer_read(request_id, responses)`. A failed POST is passed as an empty body. Its reply is another `DappReply`, handled the same way. |
| `Pending { approval_id }` | hold the page's reply; refresh the card list |

`Read` is used by `wallet_deploymentData` (then answers) and ERC-20 `wallet_watchAsset` (then a
card). ERC-721 and ERC-1155 `wallet_watchAsset` return `Pending` directly.
`wallet_switchStarknetChain` to the network the site's account is already on answers `true` at
once, unless a multisig is presented; any other switch returns `Pending` with a `SwitchChain`
card.
`request` itself fails (`CoreError`) only when the wallet's state cannot be read (not when it is
locked). Answer the page UNKNOWN_ERROR (163) and nothing is held.

## Cards

`pending_approvals(now_ms)` lists the cards, oldest first, each with its site's warnings. A
blocked site's card can only be denied. Re-read the list after every call that returns
`Pending` or settles anything. `deny(approval_id, now_ms)` declines any card (USER_REFUSED_OP,
except that a watch-asset notice answers `true`).

Approving, by card kind. Each returns the settled replies, or a step loop:

- **Connect**: `approve_connect(approval_id, reviewed_account_id, now_ms)`, echoing the active
  account the person saw beside the card. The grant is written to the vault.
- **SwitchChain**: `approve_switch_chain(approval_id, now_ms)`.
- **WatchAsset**: `approve_watch_asset(approval_id, now_ms)`. Afterwards, write
  `tokens.persisted()` to `preferences.json`, as after any other token edit. The core does not
  write it.
- **WatchNft** matches the card's `network`, `contract` and decimal `token_id` to the active
  account the person sees. The card's `standard` is the site's claim. When `nfts_shown()` is
  false, show a close-only notice and call `deny` on close. Otherwise call
  `approve_watch_nft(approval_id, reviewed_account_id, now_ms)` with the active account ID
  shown on the card. Refresh the card list when approval starts. Drive the resulting
  `DappWatchNftStep` using the configured endpoints for `network`, with the user's RPC override
  first.

  | Step | Host does |
  | --- | --- |
  | `Read { network, request, next_endpoint }` | POST the supplied request, advancing to the next endpoint only when `next_endpoint` is true. Pass its `RpcReply` to `answer_watch_nft_read(approval_id, reply, has_next_endpoint)`. Echo `request.id`, use `body: None` when nothing usable arrived, and set `has_next_endpoint` when the endpoint list has another entry. |
  | `Settled { settled }` | Deliver each page's reply. On `true`, the core has saved the watch in `nfts.v1.json`. Refresh the account's gallery. |
  | `Ignored` | Discard the stale or duplicate call's result. Any current read continues. |

- **Invoke**: `approve_invoke(...)` returns `DappInvokeStart`. `Settled` answers the pages now.
  `Plan { plan }` is a `TransferPlan`, run like any other: `advance` from `Start`, show its
  review (the fee is estimated here), the person's `Confirm`, and a Ledger account's device
  steps. After each step the host handles, call `settle_invoke(approval_id)`. It returns
  nothing while the plan runs, then the page's answer: `{ transaction_hash }` once the node
  accepted it, USER_REFUSED_OP if the plan closed with nothing signed, UNKNOWN_ERROR if it
  closed after. At the review, `plan.gasless_offers(...)` offers paying the fee in another
  token exactly as for a transfer (Mainnet, deployed, STRK short of the fee plus the STRK the
  calls spend; never a pool batch). Once the person chooses one, the plan is closed and the
  `GaslessFee` runs the submission; `settle_invoke` waits for it, then answers the relay's
  `{ transaction_hash }`, or UNKNOWN_ERROR if it was refused or lost (it never falls back to
  STRK).
- **STRK20 approvals.** Show the origin and the reviewed account. On a
  registration card, disclose that registration publicly links the account and its viewing
  public key. On a balances card, show the requested tokens or that an empty list means all
  nonzero private balances. Call `approve_strk20(approval_id, now_ms)` after consent, then
  keep driving the same approval id through `advance_strk20`. A shadow commitment card
  shows the label, optional nonce and anonymizer. A private invoke card shows the exact actions.
  If `address_poisoning` is set, offer Deny only. A batch with a `shadow_account_invoke` also
  carries `shadow` (`Strk20ShadowInvokeReview`), derived from the validated request: state it as
  the extension's `strk20Review.shadow.*` lines (runs `calls.len()` calls through shadow account
  `#nonce` for `origin`; the anonymizer; per settlement "back into private notes" when `own`,
  else naming the recipient, plus the whole-balance line under `collect: All`, or "Nothing
  settles" when empty; the control line), with the calls' targets, entry points and calldata
  expandable.
- **STRK20 notices.** A `Strk20Notice { kind }` card is close-only (the extension's
  `strk20-unavailable`): a shadow commitment or shadow invoke on a network with no anonymizer
  (`NoAnonymizer`), or whose scope record would pass its bounds (`RecordLimit`). Show the
  extension's line for the kind and only a Close control, which calls `deny`: the site then gets
  163 with the reason as `data` (`NoAnonymizer`) or plain 163 (`RecordLimit`). Expiry answers 113
  through `settle_expired`. Never call `approve_strk20` on one (it answers nothing).

  | Step | Host does |
  | --- | --- |
  | `Read { network, step }` | Relay the balance read on that network. Echo its request id with `DappStrk20Reply::Privacy`. |
  | `Prepare { network, step }` | Relay proof preparation on that network. Echo its request id with `DappStrk20Reply::Privacy`. |
  | `Send { network, step }` | Drive the registration transaction using `DappStrk20Reply::Send`. Submit a write request at most once. |
  | `FeeReview { review }` | Show the exact registration transaction and fee. Send `StepReply::Confirm` after the person's confirmation or call `cancel_strk20` on dismissal. |
  | `InvokeQuote { request }` | POST the quote request and echo its id with `DappStrk20Reply::Privacy`. |
  | `InvokeFeeReview { fee }` | Show the public STRK fee withdrawal and the original action review. Send `ConfirmInvoke { unix_ms }` after confirmation, with the device's Unix time in milliseconds: the activity row's submission time. |
  | `InvokeExecute { request }` | POST the relay write at most once. Disable redirects, caching, retries and logging. A lost reply leaves the outcome unknown and the wallet's maturity record intact. |
  | `InvokeOutcomeUnknown { replies }` | Show that the relay write may still land and deliver the refusal to the original requester. |
  | `Settled { replies }` | Deliver the balances array, commitment, transaction hash or refusal to the original requester. |

  Proof and read POST bodies are opaque and can contain the viewing key. Relay them only to
  the specified URL, with logging, redirects and caching disabled. Never send them to the page.
  A page withdrawal discards outstanding approval work. A relay write already handed to the host
  can still land, so always pass its answer (or `TransportFailure`) to `advance_strk20`, even
  after a withdrawal, a lock or a revoked grant: the core records the transaction hash and the
  activity row, and a site no longer authorized gets only the unknown-outcome refusal. The flow
  holds the account's claim on private sends until that answer or `cancel_strk20`.

- **SignTypedData**: `approve_sign_typed_data(approval_id, reviewed_account_id, now_ms)`
  returns a `DappSignStep`; loop until `Settled`:

  | Step | Host does |
  | --- | --- |
  | `Read { network, id, body }` | POST `body`, then `answer_sign_read(approval_id, id, reply)` (an empty reply when the POST failed) |
  | `Device { apdu }` | send to the Ledger, then `answer_sign_device(approval_id, reply)`, or `sign_device_transport_failure(approval_id, failure)` |
  | `DeviceRetry { reason }` | show `reason` (the extension's rejection code); on the person's retry `retry_sign_device(approval_id)`, on their cancel (or the host's sign timeout) `cancel_sign_device(approval_id)` |
  | `Settled { settled }` | deliver each reply |

  A signed SNIP-9 outside execution is recorded as signed for relay before the pages are
  answered (best effort; never withholds the signature). The Activity screen lists those rows
  apart from transactions: `WalletCore::relay_signatures(account_id)`, refreshed on Activity
  open or refresh through `relay_signature_refresh(account_id, now_ms)` (post its `requests()`,
  then `answer(replies)` until `Done`).

  The host never passes a hash or a document: the core signs only the card's hash, computed
  after every check.

A decision on a card that has already settled, expired or been withdrawn, or one of another
kind, answers nothing (an empty list, `Settled { settled: [] }`, or `Ignored` for NFT watches).

## Timers

- **Expiry.** While any request is held, call `settle_expired()` on a timer (once a second is
  plenty) and after every other call. It answers expired and evicted cards as a deny is
  answered.
- **Idle lock.** Only the person's decisions that act through the vault renew it: `approve_connect`,
  `approve_switch_chain`, `approve_invoke`, `approve_sign_typed_data`, `approve_strk20` and
  `revoke_origin`. A page's requests, reads, device steps, `deny`, `approve_watch_asset`,
  `approve_watch_nft` and `connected_sites` never do. A lock
  voids an in-progress NFT ownership read, a typed-data signing (live read or device), or a
  plan that has not signed.

## Navigation

When a page navigates away, reloads or closes, call `withdraw(request_ids)` with every request
id that page still holds. Its requests are dropped unanswered. A card no other page waits on is
withdrawn along with any NFT ownership read. A typed-data signing in progress is dropped (the
device is sent nothing more), and an invoke plan no page waits on is closed. A private invoke
whose relay write is already out is kept, answering no page, until that write's answer. A
`Pending` reply that arrives after its page has gone must also be withdrawn. Otherwise its card
stays approvable until it expires.

## What is not here

- `wallet_addDeclareTransaction` is refused (163) on mobile, by decision (`docs/PLAN.md`, P16).
- STRK20 proof preparation for site submission and wallet-owned shadow balance scans and sweeps remain P15 follow-ups.
- The rest of the extension's STRK20 notice (`strk20-notice.ts`). The core holds the
  no-anonymizer and record-limit cases on `Strk20Notice` (above). The extension also holds
  another wallet's registration, an account already registered, a Ledger account and a failed
  check or quote on a notice; the core shows the ordinary card for those and answers the refusal
  after approval (113 on denial or expiry). Its record precheck also counts the scope table's
  half-vault byte budget (`SHADOW_ACCOUNT_SCOPES_BUDGET`); the core checks the count bounds only.
- The inpage provider script, the WebView bridge and the approval screens are Bramble's.
