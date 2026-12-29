module multisig_transaction_lifecycle {
  // Multisig transaction lifecycle: the persisted intent store (multisig_intents.rs), the
  // process-global operation claims (multisig_guard.rs:256), state reads (multisig_rpc.rs),
  // proposal and submission plans (multisig_tx_plans.rs), device signing
  // (multisig_tx_device.rs), imports (multisig_tx_import.rs), refresh/recovery and removal.
  //
  // Abstractions:
  // * An intent id stands for its prepared transaction hash (intent_id is derived from it).
  // * Signer keys are small ints; MEMBERS are the snapshot's members, key 4 is an outsider,
  //   key 0 stands for a zero / unparseable felt. Signature verification is an opaque input.
  // * A config snapshot is an int (1 or 2); a "change signers" call set (calls == 2) flips it.
  // * The chain (one account's nonce, config and the hashes it has seen) is environment state.
  // * The store caps are scaled from 25 per multisig / 100 overall (multisig_intents.rs:17,19)
  //   to 2 / 3 so that the eviction branches are reachable with four ids.

  // ---------------------------------------------------------------- constants
  pure val IDS = Set(1, 2, 3, 4)
  pure val ID_DOMAIN = 0.to(5)          // 0: empty id, 5: well-formed but unknown id
  pure val ACCOUNTS = Set(1, 2)         // saved multisig records; account 1 is the one read
  pure val MEMBERS = Set(1, 2, 3)
  pure val KEY_DOMAIN = 0.to(4)
  pure val KEYS_ASC = [1, 2, 3, 4]      // GUID order of the keys
  pure val THRESHOLD = 2
  pure val MAX_INTENTS_PER_MULTISIG = 2 // code: 25, scaled
  pure val MAX_INTENTS = 3              // code: 100, scaled
  pure val AUTH_ID = 1                  // first id of the inner authority read
  pure val NONCE_ID = 1000              // multisig_rpc.rs:144
  pure val LOOKUP_ID = 2000             // multisig_rpc.rs:146
  pure val REREAD_ID = 3000             // multisig_tx_plans.rs:32
  pure val MAX_NONCE = 8                // bound on environment transactions

  // ---------------------------------------------------------------- types
  type Phase = Collecting | Ready | Stale | Submitted | Accepted | Rejected
  type Intent = { id: int, account: int, calls: int, nonce: int, config: int, sigs: List[int], phase: Phase }

  type Slot = Append | Evict(int) | StoreFull

  type AuthStage = AuthUnasked | AuthPending | AuthAvailable(int) | AuthUnavailable
  type NonceStage = NonceUnasked | NoncePending | NonceRead(int) | NonceFailed
  type Lookups = { asked: Set[int], owed: Set[int], pending: bool, found: Set[int] }
  type LookupStage = NoLookups | Looking(Lookups)
  type IntentCtx = { id: int, prepared: int, full: bool, stale: Set[int] }
  type Purpose = Plain | ForIntent(IntentCtx) | Refresh(Set[int])
  type StateRead = { purpose: Purpose, network: int, address: int, auth: AuthStage, nonce: NonceStage, lookups: LookupStage, malformedNonce: bool }
  type AuthRead = { network: int, address: int, stage: AuthStage }
  type Body = Answer(int) | Malformed
  type ReadStatus = StatusNone | StatusAvailable | StatusNetworkUnavailable | StatusAuthorityUnavailable

  type Request = Transfer(bool) | ChangeSigners | Repropose(int)
  type ProposalCtx = { gen: int, calls: int, config: int, confirm: bool, reproposed: int }
  type ProposalPlan = NoProposal | Preparing(ProposalCtx)
  type Prepared = { hash: int, lookupFailed: bool, inOrder: bool }

  type DevStage = DevReady | DevSigning | DevRetry
  type Device = { id: int, key: int, gen: int, stage: DevStage }
  type DevAnswer = Continue | WrongDevice | UserRejected | Verified | Tampered
  type DeviceReply = { answer: DevAnswer }

  type SubStage = SubStart | SubBroadcast | SubReread
  type Submission = { id: int, gen: int, stage: SubStage, intent: Intent }
  type NodeReply = StartReply | NodeAccepted(int) | FeeExpiredReply | NodeErrorReply | GatewayRefusedReply | IndeterminateReply | NonceReply(int) | TransportReply

  type Claim = SubmitClaim(int) | SignClaim({ id: int, key: int, gen: int })
  type SigFelt = { canonical: bool, nonZero: bool, over: int }
  type Package = { intent: Intent, fits: bool, parses: bool }

  type Outcome =
    | Idle
    | Proposed({ id: int, risked: bool })
    | AlreadySent
    | ResendUnconfirmed
    | ProposalRefused
    | SoftwareSigned({ id: int, key: int })
    | DeviceSigned({ id: int, key: int })
    | DeviceRestarted({ id: int, key: int })
    | DeviceEnded
    | SubmittedOut({ id: int, hash: int })
    | Indeterminate(int)
    | FeeExpiredOut(int)
    | SubmissionEnded
    | RemovedOut(int)
    | RemoveFailed(int)
    | ImportedOut(int)
    | ReconcilePartial
    | ChainChanged(int)
    | FeeReplacementOpened({ id: int, replacement: Set[int] })
    | ReviewOpened({ id: int, fresh: bool })

  type Wallet = {
    rows: List[Intent], healthy: bool, writable: bool,
    unlocked: bool, gen: int, savedConfig: int,
    authRead: AuthRead, read: StateRead,
    proposal: ProposalPlan, devices: Set[Device], subs: List[Submission],
    claims: Set[Claim], removing: Set[int], tomb: Set[int], activity: Set[int],
    // ghosts
    sigLog: Set[(int, int)], evicted: Set[Intent], reviewed: Set[int], feeOpened: Set[int],
    replacements: Set[int], staleSessionWrite: bool, reappeared: bool,
    accountChecked: Set[int], accountRemoved: Set[int], outcome: Outcome,
    usedReads: Set[(int, int)]   // (intent acted on, intent the consumed read was for)
  }
  type Chain = { nonce: int, config: int, seen: Set[int] }

  // ---------------------------------------------------------------- intents (pure)
  pure def terminal(i: Intent): bool = Set(Stale, Accepted, Rejected).contains(i.phase)
  pure def sigSet(i: Intent): Set[int] = i.sigs.foldl(Set(), (a, k) => a.union(Set(k)))
  pure def sortedList(ks: Set[int]): List[int] = KEYS_ASC.foldl([], (acc, k) => if (ks.contains(k)) acc.append(k) else acc)
  pure def lifecycleValid(i: Intent): bool = match i.phase {
    | Collecting => i.sigs.length() < THRESHOLD
    | Ready => i.sigs.length() == THRESHOLD
    | Stale => i.sigs.length() <= THRESHOLD
    | _ => i.sigs.length() == THRESHOLD
  }
  /// is_valid: known id and account, member signatures in strict GUID order, count fits state.
  pure def valid(i: Intent): bool = and {
    IDS.contains(i.id), ACCOUNTS.contains(i.account),
    i.sigs.indices().forall(k => MEMBERS.contains(i.sigs.nth(k)) and (k == 0 or i.sigs.nth(k - 1) < i.sigs.nth(k))),
    i.sigs.length() <= THRESHOLD,
    lifecycleValid(i),
  }
  pure def allowedNext(p: Phase): Set[Phase] = match p {
    | Accepted => Set(Accepted)
    | Collecting => Set(Collecting, Ready, Stale)
    | Ready => Set(Accepted, Ready, Rejected, Stale, Submitted)
    | Rejected => Set(Rejected)
    | Stale => Set(Stale, Submitted)
    | Submitted => Set(Accepted, Rejected, Submitted)
  }
  /// can_replace (wallet-core multisig_intent.rs:328).
  pure def canReplace(a: Intent, b: Intent): bool = and {
    a.id == b.id, a.account == b.account, a.calls == b.calls, a.nonce == b.nonce, a.config == b.config,
    allowedNext(a.phase).contains(b.phase), lifecycleValid(a), sigSet(a).subseteq(sigSet(b)), valid(b),
  }
  pure def hasId(xs: List[Intent], id: int): bool = xs.select(x => x.id == id).length() > 0
  pure def rowOf(xs: List[Intent], id: int): Intent = xs.select(x => x.id == id).head()
  pure def idsOf(xs: List[Intent]): Set[int] = xs.foldl(Set(), (a, x) => a.union(Set(x.id)))
  /// Placement of a new id (multisig_intents.rs:83-98).
  pure def placement(xs: List[Intent], i: Intent): Slot = {
    val own = xs.select(x => x.account == i.account)
    val ownTerminal = own.select(x => terminal(x))
    val anyTerminal = xs.select(x => terminal(x))
    if (own.length() >= MAX_INTENTS_PER_MULTISIG)
      (if (ownTerminal.length() > 0) Evict(ownTerminal.head().id) else StoreFull)
    else if (xs.length() >= MAX_INTENTS)
      (if (anyTerminal.length() > 0) Evict(anyTerminal.head().id) else StoreFull)
    else Append
  }
  pure def placeable(xs: List[Intent], i: Intent): bool = match placement(xs, i) {
    | StoreFull => false
    | _ => true
  }
  /// upsert's checks (multisig_intents.rs:105-125), with load passing.
  pure def canUpsert(xs: List[Intent], i: Intent): bool =
    valid(i) and (if (hasId(xs, i.id)) canReplace(rowOf(xs, i.id), i) else placeable(xs, i))
  pure def applyUpsert(xs: List[Intent], i: Intent): List[Intent] =
    if (hasId(xs, i.id)) xs.foldl([], (acc, x) => acc.append(if (x.id == i.id) i else x))
    else match placement(xs, i) {
      | Evict(e) => xs.select(x => x.id != e).append(i)
      | Append => xs.append(i)
      | StoreFull => xs
    }
  pure def evictedBy(xs: List[Intent], i: Intent): Set[Intent] =
    if (hasId(xs, i.id)) Set()
    else match placement(xs, i) {
      | Evict(e) => Set(rowOf(xs, e))
      | _ => Set()
    }
  pure def sigPairs(xs: List[Intent]): Set[(int, int)] =
    xs.foldl(Set(), (acc, x) => acc.union(x.sigs.foldl(Set(), (a, k) => a.union(Set((x.id, k))))))
  /// Install a new row list, carrying the ghost signature log along.
  pure def setRows(s: Wallet, xs: List[Intent]): Wallet =
    { ...s, rows: xs, sigLog: s.sigLog.filter(p => hasId(xs, p._1)).union(sigPairs(xs)) }
  pure def doUpsert(s: Wallet, i: Intent): Wallet =
    { ...setRows(s, applyUpsert(s.rows, i)), evicted: s.evicted.union(evictedBy(s.rows, i)) }
  /// A store whose error the caller ignores (best effort).
  pure def tryUpsert(s: Wallet, i: Intent): Wallet =
    if (s.healthy and s.writable and canUpsert(s.rows, i)) doUpsert(s, i) else s
  pure def unsignedIntent(id: int, account: int, calls: int, nonce: int, config: int): Intent =
    { id: id, account: account, calls: calls, nonce: nonce, config: config, sigs: [], phase: Collecting }
  /// with_signature: a Collecting intent below threshold gains a member key not yet present.
  pure def withSignatureOk(i: Intent, k: int): bool =
    i.phase == Collecting and MEMBERS.contains(k) and not(sigSet(i).contains(k)) and i.sigs.length() < THRESHOLD
  pure def signedWith(i: Intent, k: int): Intent = {
    val ks = sigSet(i).union(Set(k))
    { ...i, sigs: sortedList(ks), phase: if (ks.size() == THRESHOLD) Ready else Collecting }
  }
  pure def needsLookup(i: Intent): bool = i.phase == Stale and i.sigs.length() == THRESHOLD
  pure def staleVersions(xs: List[Intent], account: int, calls: int): Set[int] =
    idsOf(xs.select(x => x.account == account and x.calls == calls and needsLookup(x)))
  /// merge_imported (wallet-core multisig_intent.rs): an open local intent gains incoming signers.
  pure def merged(local: Intent, incoming: Intent): Intent =
    if (not(Set(Collecting, Ready).contains(local.phase))) local
    else {
      val ks = incoming.sigs.foldl(sigSet(local), (a, k) => if (a.size() >= THRESHOLD) a else a.union(Set(k)))
      { ...incoming, sigs: sortedList(ks), phase: if (ks.size() == THRESHOLD) Ready else Collecting }
    }
  /// fee_replacement (multisig_tx_refresh.rs:41-57): last maximum in storage order wins.
  pure def feeReplacement(xs: List[Intent], id: int): Set[int] =
    if (not(hasId(xs, id)) or rowOf(xs, id).phase != Stale) Set()
    else {
      val src = rowOf(xs, id)
      val cands = xs.select(x => x.id != id and Set(Collecting, Ready).contains(x.phase) and x.account == src.account and x.calls == src.calls and x.nonce == src.nonce and x.config == src.config)
      cands.foldl(Set(), (best, x) =>
        if (best.size() > 0 and cands.select(b => best.contains(b.id)).head().sigs.length() > x.sigs.length()) best else Set(x.id))
    }

  // ---------------------------------------------------------------- reads (pure)
  pure def minOf(xs: Set[int]): int = xs.fold(100, (a, b) => if (b < a) b else a)
  pure def readConfig(r: StateRead): int = match r.auth { | AuthAvailable(c) => c | _ => -1 }
  pure def authAvailable(r: StateRead): bool = match r.auth { | AuthAvailable(_) => true | _ => false }
  pure def authPending(r: StateRead): bool = r.auth == AuthPending
  pure def readNonce(r: StateRead): int = match r.nonce { | NonceRead(n) => n | _ => -1 }
  pure def nonceRead(r: StateRead): bool = match r.nonce { | NonceRead(_) => true | _ => false }
  pure def readFound(r: StateRead): Set[int] = match r.lookups { | Looking(l) => l.found | NoLookups => Set() }
  pure def lookingUp(r: StateRead): bool = match r.lookups { | Looking(l) => l.owed != Set() | NoLookups => false }
  pure def lookupPending(r: StateRead): bool = match r.lookups { | Looking(l) => l.pending | NoLookups => false }
  pure def lookupOwed(r: StateRead): Set[int] = match r.lookups { | Looking(l) => l.owed | NoLookups => Set() }
  pure def readIntentId(r: StateRead): int = match r.purpose { | ForIntent(c) => c.id | _ => -1 }
  pure def isRefresh(r: StateRead): bool = match r.purpose { | Refresh(_) => true | _ => false }
  /// finished(): every lookup answered and the nonce read (multisig_rpc.rs:253-262).
  pure def readFinished(r: StateRead): bool = nonceRead(r) and not(lookingUp(r))
  /// The hashes a read looks up once it knows the nonce (multisig_rpc.rs:183-205).
  pure def targets(p: Purpose, n: int): Set[int] = match p {
    | Plain => Set()
    | ForIntent(c) => if (n == c.prepared) c.stale else if (c.full and n > c.prepared) Set(c.id) else Set()
    | Refresh(st) => st
  }
  pure def lookupsFor(p: Purpose, n: int): LookupStage = match p {
    | Plain => NoLookups
    | _ => Looking({ asked: targets(p, n), owed: targets(p, n), pending: false, found: Set() })
  }
  /// The id of the request the read is waiting on, or -1.
  pure def pendingId(r: StateRead): int =
    if (r.nonce == NoncePending) NONCE_ID
    else if (lookupPending(r)) LOOKUP_ID + minOf(lookupOwed(r))
    else if (authPending(r)) AUTH_ID
    else -1
  pure def answerLookup(r: StateRead, b: Body): StateRead = match r.lookups {
    | Looking(l) => {
        val h = minOf(l.owed)
        { ...r, lookups: Looking({ ...l, owed: l.owed.exclude(Set(h)), pending: false,
            found: if (b == Answer(1)) l.found.union(Set(h)) else l.found }) }
      }
    | NoLookups => r
  }
  pure def answerAuth(b: Body): AuthStage = match b { | Answer(c) => AuthAvailable(c) | Malformed => AuthUnavailable }
  /// accept_response on a read waiting for `id` (multisig_rpc.rs:330-345).
  pure def acceptRead(r: StateRead, b: Body): StateRead =
    if (r.nonce == NoncePending)
      (match b {
        | Answer(n) => { ...r, nonce: NonceRead(n), lookups: lookupsFor(r.purpose, n) }
        | Malformed => { ...r, nonce: NonceFailed }
      })
    else if (lookupPending(r)) answerLookup(r, b)
    else { ...r, auth: answerAuth(b) }
  /// status() (multisig_rpc.rs:365-378).
  pure def readStatus(r: StateRead): ReadStatus = match r.auth {
    | AuthUnasked => StatusNone
    | AuthPending => StatusNone
    | AuthUnavailable => StatusAuthorityUnavailable
    | AuthAvailable(_) =>
        if (r.nonce == NonceFailed) StatusNetworkUnavailable
        else if (nonceRead(r) and not(lookingUp(r))) StatusAvailable
        else StatusNone
  }
  pure def plainRead(network: int, address: int): StateRead =
    { purpose: Plain, network: network, address: address, auth: AuthUnasked, nonce: NonceUnasked, lookups: NoLookups, malformedNonce: false }
  /// A finished intent read, matching the stored intent's snapshot and nonce, no stale version
  /// seen on chain (require_chain / require_current / stale_resend, multisig_guard.rs:315-360).
  pure def current(xs: List[Intent], r: StateRead, id: int): bool = and {
    hasId(xs, id), readFinished(r), readIntentId(r) == id,
    r.network == 1, r.address == rowOf(xs, id).account,
    readConfig(r) == rowOf(xs, id).config, readNonce(r) == rowOf(xs, id).nonce,
    readFound(r) == Set(),
  }
  pure def claimFree(s: Wallet, c: Claim): bool = not(s.claims.contains(c))
  pure def signClaim(id: int, key: int, gen: int): Claim = SignClaim({ id: id, key: key, gen: gen })
  /// The review host step dd2d048a: a reproposed intent is signed only after its full card review.
  pure def reviewedIfReplacement(s: Wallet, id: int): bool = not(s.replacements.contains(id)) or s.reviewed.contains(id)
  /// fresh() (multisig_tx_device.rs:223-248).
  pure def fresh(s: Wallet, d: Device): bool =
    s.unlocked and s.gen == d.gen and s.healthy and hasId(s.rows, d.id) and withSignatureOk(rowOf(s.rows, d.id), d.key)
  pure def endDevice(s: Wallet, d: Device): Wallet =
    { ...s, devices: s.devices.exclude(Set(d)), claims: s.claims.exclude(Set(signClaim(d.id, d.key, d.gen))) }
  pure def moveDevice(s: Wallet, d: Device, st: DevStage): Wallet =
    { ...s, devices: s.devices.exclude(Set(d)).union(Set({ ...d, stage: st })) }
  pure def endSubmission(s: Wallet, p: Submission): Wallet =
    { ...s, subs: s.subs.select(x => x != p), claims: s.claims.exclude(Set(SubmitClaim(p.id))) }
  pure def moveSubmission(s: Wallet, p: Submission, st: SubStage): Wallet =
    { ...s, subs: s.subs.foldl([], (acc, x) => acc.append(if (x == p) { ...p, stage: st } else x)) }
  pure def hasSub(s: Wallet, p: Submission): bool = s.subs.select(x => x == p).length() > 0

  // ---------------------------------------------------------------- state
  var w: Wallet
  var chain: Chain

  pure val EMPTY_WALLET: Wallet = {
    rows: [], healthy: true, writable: true, unlocked: true, gen: 0, savedConfig: 1,
    authRead: { network: 1, address: 1, stage: AuthUnasked }, read: plainRead(1, 1),
    proposal: NoProposal, devices: Set(), subs: [], claims: Set(), removing: Set(), tomb: Set(), activity: Set(),
    sigLog: Set(), evicted: Set(), reviewed: Set(), feeOpened: Set(), replacements: Set(),
    staleSessionWrite: false, reappeared: false, accountChecked: Set(), accountRemoved: Set(), outcome: Idle,
    usedReads: Set(),
  }
  /// A read the host has driven to its end against the initial chain (nonce 5, config 1).
  pure def drivenRead(p: Purpose): StateRead =
    { ...plainRead(1, 1), purpose: p, auth: AuthAvailable(1), nonce: NonceRead(5), lookups: lookupsFor(p, 5) }
  pure def intentPurpose(i: Intent): Purpose =
    ForIntent({ id: i.id, prepared: i.nonce, full: i.sigs.length() == THRESHOLD, stale: Set() })
  pure def seeded(i: Intent): Wallet = { ...setRows(EMPTY_WALLET, [i]), read: drivenRead(intentPurpose(i)) }
  pure val C1: Intent = unsignedIntent(1, 1, 1, 5, 1)
  pure val R1: Intent = signedWith(signedWith(C1, 1), 2)
  pure val CHAIN0: Chain = { nonce: 5, config: 1, seen: Set() }
  type Seed = { w: Wallet, chain: Chain }
  /// Starting points, as the tests seed them: an empty wallet, possibly with an earlier
  /// removal record; one intent of account 1 with
  /// its intent read already driven; a stale version, already sent, beside its fee replacement; a submission
  /// already handed to the node, with the disk writable or refusing writes; a device signing under way; an intent another co-signer has
  /// broadcast, read after the nonce moved; and an accepted signer change not yet reconciled.
  pure val SEEDS: Set[Seed] = Set(
    { w: EMPTY_WALLET, chain: CHAIN0 },
    { w: { ...EMPTY_WALLET, tomb: Set(1), read: drivenRead(Plain) }, chain: CHAIN0 },
    { w: seeded(C1), chain: CHAIN0 },
    { w: seeded(signedWith(C1, 2)), chain: CHAIN0 },
    { w: seeded(R1), chain: CHAIN0 },
    { w: { ...setRows(EMPTY_WALLET, [{ ...R1, phase: Stale }, signedWith(unsignedIntent(2, 1, 1, 5, 1), 3)]),
           read: drivenRead(Plain) }, chain: { nonce: 6, config: 1, seen: Set(1) } },
    { w: { ...seeded(R1), subs: [{ id: 1, gen: 0, stage: SubBroadcast, intent: R1 }], claims: Set(SubmitClaim(1)) },
      chain: CHAIN0 },
    { w: { ...seeded(R1), subs: [{ id: 1, gen: 0, stage: SubBroadcast, intent: R1 }], claims: Set(SubmitClaim(1)),
           writable: false }, chain: CHAIN0 },
    { w: { ...seeded(signedWith(C1, 2)), devices: Set({ id: 1, key: 1, gen: 0, stage: DevSigning }),
           claims: Set(signClaim(1, 1, 0)) }, chain: CHAIN0 },
    { w: { ...setRows(EMPTY_WALLET, [R1]),
           read: { ...plainRead(1, 1), purpose: ForIntent({ id: 1, prepared: 5, full: true, stale: Set() }),
                   auth: AuthAvailable(1), nonce: NonceRead(6),
                   lookups: Looking({ asked: Set(1), owed: Set(), pending: false, found: Set(1) }) } },
      chain: { nonce: 6, config: 1, seen: Set(1) } },
    { w: { ...setRows(EMPTY_WALLET, [{ ...signedWith(signedWith(unsignedIntent(3, 1, 2, 5, 1), 1), 2), phase: Submitted }]),
           activity: Set(3), read: drivenRead(Plain) },
      chain: { nonce: 6, config: 2, seen: Set(3) } },
  )

  action startFrom(seed: Seed): bool = all {
    w' = seed.w,
    chain' = seed.chain,
  }

  action init = {
    nondet seed = SEEDS.oneOf()
    startFrom(seed)
  }

  // ---------------------------------------------------------------- intent store
  /// multisig_intents::upsert(dir, intent)
  action multisig_intents_upsert(intent: Intent): bool = all {
    valid(intent),
    w.healthy,
    canUpsert(w.rows, intent),
    w.writable,
    w' = { ...doUpsert(w, intent), outcome: Idle },
    chain' = chain,
  }

  /// multisig_intents::remove(dir, id): Ok(true) path; Ok(false) writes nothing.
  action multisig_intents_remove(id: int): bool = all {
    w.healthy,
    hasId(w.rows, id),
    w.writable,
    w' = { ...setRows(w, w.rows.select(x => x.id != id)), outcome: Idle },
    chain' = chain,
  }

  /// multisig_intents::remove_account_if_unchanged(dir, account_id, checked)
  action multisig_intents_remove_account_if_unchanged(account_id: int, checked: Set[int]): bool = all {
    w.healthy,
    w.rows.select(x => x.account == account_id).foldl(true, (ok, x) => ok and checked.contains(x.id)),
    w.writable,
    w' = { ...setRows(w, w.rows.select(x => x.account != account_id)),
           accountChecked: checked, accountRemoved: idsOf(w.rows.select(x => x.account == account_id)), outcome: Idle },
    chain' = chain,
  }

  // ---------------------------------------------------------------- removal
  /// WalletCore::remove_multisig_intent: validation, claim, tombstone (multisig_tx_remove.rs:20-33).
  action WalletCore_remove_multisig_intent(intent_id: int): bool = all {
    intent_id != 0,
    w.unlocked,
    claimFree(w, SubmitClaim(intent_id)),
    w.healthy,
    hasId(w.rows, intent_id),
    w.writable,
    w' = { ...w, claims: w.claims.union(Set(SubmitClaim(intent_id))), removing: w.removing.union(Set(intent_id)),
           tomb: w.tomb.union(Set(intent_id)), outcome: Idle },
    chain' = chain,
  }

  /// The rest of the same call: re-check unlock, delete, release the claim (:34-39).
  action finishRemoval(intent_id: int): bool = all {
    w.removing.contains(intent_id),
    val ok = w.unlocked and w.healthy and w.writable and hasId(w.rows, intent_id)
    val s = if (ok) setRows(w, w.rows.select(x => x.id != intent_id)) else w
    all {
      w' = { ...s, removing: w.removing.exclude(Set(intent_id)), claims: w.claims.exclude(Set(SubmitClaim(intent_id))),
             outcome: if (ok) RemovedOut(intent_id) else RemoveFailed(intent_id) },
      chain' = chain,
    },
  }

  // ---------------------------------------------------------------- reads
  /// WalletCore::multisig_intent_read(intent_id, now_ms): an intent-specific read handle.
  action WalletCore_multisig_intent_read(intent_id: int): bool = all {
    w.unlocked,
    w.healthy,
    hasId(w.rows, intent_id),
    val i = rowOf(w.rows, intent_id)
    all {
      w' = { ...w, read: { ...plainRead(1, i.account),
               purpose: ForIntent({ id: i.id, prepared: i.nonce, full: i.sigs.length() == THRESHOLD,
                                    stale: staleVersions(w.rows, i.account, i.calls) }) }, outcome: Idle },
      chain' = chain,
    },
  }

  /// WalletCore::multisig_refresh_read(multisig_id, now_ms)
  action WalletCore_multisig_refresh_read(multisig_id: int): bool = all {
    w.unlocked,
    ACCOUNTS.contains(multisig_id),
    w.healthy,
    w' = { ...w, read: { ...plainRead(1, multisig_id),
             purpose: Refresh(idsOf(w.rows.select(x => x.account == multisig_id and needsLookup(x)))) }, outcome: Idle },
    chain' = chain,
  }

  /// MultisigStateRead::new(network, address)
  action MultisigStateRead_new(network: int, address: int): bool = all {
    address != 0,
    w' = { ...w, read: plainRead(network, address), outcome: Idle },
    chain' = chain,
  }

  /// MultisigStateRead::next_request: authority first, then the nonce, then lookups.
  action MultisigStateRead_next_request: bool = all {
    val r = w.read
    val r2 =
      if (r.auth == AuthUnasked) { ...r, auth: AuthPending }
      else if (authAvailable(r) and r.nonce == NonceUnasked) { ...r, nonce: NoncePending }
      else match r.lookups {
        | Looking(l) => { ...r, lookups: Looking({ ...l, pending: true }) }
        | NoLookups => r
      }
    all {
      r.auth == AuthUnasked or (authAvailable(r) and r.nonce == NonceUnasked)
        or (nonceRead(r) and lookingUp(r) and not(lookupPending(r))),
      w' = { ...w, read: r2, outcome: Idle },
      chain' = chain,
    },
  }

  /// MultisigStateRead::accept_response(id, body)
  action MultisigStateRead_accept_response(id: int, body: Body): bool = all {
    pendingId(w.read) != -1,
    id == pendingId(w.read),
    w' = { ...w, read: { ...acceptRead(w.read, body), malformedNonce: w.read.malformedNonce or (w.read.nonce == NoncePending and body == Malformed) }, outcome: Idle },
    chain' = chain,
  }

  /// MultisigStateRead::transport_failed(id): a failed lookup leaves that hash unknown.
  action MultisigStateRead_transport_failed(id: int): bool = all {
    pendingId(w.read) != -1,
    id == pendingId(w.read),
    w' = { ...w, read: { ...acceptRead(w.read, Malformed), malformedNonce: w.read.malformedNonce or w.read.nonce == NoncePending }, outcome: Idle },
    chain' = chain,
  }

  /// MultisigAuthorityRead::start / new(network, address)
  action MultisigAuthorityRead_new(network: int, address: int): bool = all {
    address != 0,
    w' = { ...w, authRead: { network: network, address: address, stage: AuthUnasked }, outcome: Idle },
    chain' = chain,
  }

  /// MultisigAuthorityRead::next_request
  action MultisigAuthorityRead_next_request: bool = all {
    w.authRead.stage == AuthUnasked,
    w' = { ...w, authRead: { ...w.authRead, stage: AuthPending }, outcome: Idle },
    chain' = chain,
  }

  /// MultisigAuthorityRead::accept_response(id, body)
  action MultisigAuthorityRead_accept_response(id: int, body: Body): bool = all {
    w.authRead.stage == AuthPending,
    id == AUTH_ID,
    w' = { ...w, authRead: { ...w.authRead, stage: answerAuth(body) }, outcome: Idle },
    chain' = chain,
  }

  /// MultisigAuthorityRead::transport_failed(id)
  action MultisigAuthorityRead_transport_failed(id: int): bool = all {
    w.authRead.stage == AuthPending,
    id == AUTH_ID,
    w' = { ...w, authRead: { ...w.authRead, stage: AuthUnavailable }, outcome: Idle },
    chain' = chain,
  }

  // ---------------------------------------------------------------- queries with guards
  /// WalletCore::multisig_fee_replacement(intent_id); the ghost notes the host opened it.
  action WalletCore_multisig_fee_replacement(intent_id: int): bool = all {
    w.unlocked,
    w.healthy,
    hasId(w.rows, intent_id),
    w' = { ...w, feeOpened: w.feeOpened.union(Set(intent_id)),
           outcome: FeeReplacementOpened({ id: intent_id, replacement: feeReplacement(w.rows, intent_id) }) },
    chain' = chain,
  }

  /// Review freshness: the supplied authority equals the snapshot (multisig_tx.rs:435-437).
  pure def reviewFresh(xs: List[Intent], id: int, r: StateRead): bool = readConfig(r) == rowOf(xs, id).config

  /// WalletCore::multisig_intent_review(intent_id, tokens, read); the ghost notes the host opened it.
  action WalletCore_multisig_intent_review(intent_id: int, read: StateRead): bool = all {
    w.unlocked,
    w.healthy,
    hasId(w.rows, intent_id),
    read.address == rowOf(w.rows, intent_id).account,
    read.network == 1,
    w' = { ...w, reviewed: w.reviewed.union(Set(intent_id)),
           outcome: ReviewOpened({ id: intent_id, fresh: reviewFresh(w.rows, intent_id, read) }) },
    chain' = chain,
  }

  /// WalletCore::prepare_multisig_deployment(multisig_id, deployer_account_id): returns a plan.
  action WalletCore_prepare_multisig_deployment(multisig_id: int, deployer_account_id: int): bool = all {
    ACCOUNTS.contains(multisig_id),
    MEMBERS.contains(deployer_account_id),
    w' = { ...w, outcome: Idle },
    chain' = chain,
  }

  // ---------------------------------------------------------------- proposal
  pure def requestOk(s: Wallet, request: Request): bool = match request {
    | Transfer(ok) => ok
    | ChangeSigners => true
    | Repropose(id) => hasId(s.rows, id) and rowOf(s.rows, id).account == 1 and rowOf(s.rows, id).phase == Stale
  }
  pure def requestCalls(s: Wallet, request: Request): int = match request {
    | Transfer(_) => 1
    | ChangeSigners => 2
    | Repropose(id) => rowOf(s.rows, id).calls
  }
  pure def reproposedId(request: Request): int = match request { | Repropose(id) => id | _ => 0 }

  /// WalletCore::propose_multisig_transaction(read, request, tokens, confirm_resend)
  action WalletCore_propose_multisig_transaction(read: StateRead, request: Request, confirm_resend: bool): bool = all {
    read.network == 1,
    read.address == 1,
    authAvailable(read),
    readConfig(read) == w.savedConfig,
    requestOk(w, request),
    reproposedId(request) == 0 or w.feeOpened.contains(reproposedId(request)),
    w.unlocked,
    w' = { ...w, proposal: Preparing({ gen: w.gen, calls: requestCalls(w, request), config: readConfig(read),
                                       confirm: confirm_resend, reproposed: reproposedId(request) }), outcome: Idle },
    chain' = chain,
  }

  /// MultisigProposal::advance(reply): prepared transaction, stale-version lookups, finish.
  pure def proposalCtx(pp: ProposalPlan): ProposalCtx = match pp {
    | Preparing(c) => c
    | NoProposal => { gen: -1, calls: 0, config: 0, confirm: false, reproposed: 0 }
  }

  action MultisigProposal_advance(reply: Prepared): bool = all {
    w.proposal != NoProposal,
    val p = proposalCtx(w.proposal)
    val i = unsignedIntent(reply.hash, 1, p.calls, chain.nonce, p.config)
    val versions = staleVersions(w.rows, 1, p.calls)
    val sent = versions.intersect(chain.seen) != Set()
    val maybe = reply.lookupFailed and versions != Set()
    val live = w.gen == p.gen and w.unlocked
    val ok = reply.inOrder and not(sent) and (not(maybe) or p.confirm) and live
             and w.healthy and w.writable and canUpsert(w.rows, i)
    val s = if (ok) doUpsert(w, i) else w
    all {
      w' = { ...s, proposal: NoProposal,
             replacements: if (ok and p.reproposed != 0) w.replacements.union(Set(i.id)) else w.replacements,
             reappeared: w.reappeared or (ok and w.tomb.contains(i.id)),
             outcome: if (not(reply.inOrder)) ProposalRefused else if (sent) AlreadySent
                      else if (maybe and not(p.confirm)) ResendUnconfirmed
                      else if (ok) Proposed({ id: i.id, risked: maybe }) else ProposalRefused },
      chain' = chain,
    },
  }

  /// MultisigProposal::close
  action MultisigProposal_close: bool = all {
    w.proposal != NoProposal,
    w' = { ...w, proposal: NoProposal, outcome: Idle },
    chain' = chain,
  }

  // ---------------------------------------------------------------- chain check side effects
  /// require_chain's refusal path: a finished read that no longer matches marks the intent
  /// stale (best effort) and may recover its own broadcast (multisig_guard.rs:336-360).
  action WalletCore_require_chain(intent_id: int): bool = all {
    hasId(w.rows, intent_id),
    readFinished(w.read),
    val i = rowOf(w.rows, intent_id)
    val r = w.read
    val recovered = readIntentId(r) == intent_id and readConfig(r) == i.config and readNonce(r) > i.nonce
                    and readFound(r).contains(intent_id) and i.sigs.length() == THRESHOLD
    val s1 = tryUpsert(w, { ...i, phase: Stale })
    val s2 = if (recovered) tryUpsert(s1, { ...i, phase: Submitted }) else s1
    all {
      Set(Collecting, Ready, Stale).contains(i.phase),
      r.address == i.account,
      readConfig(r) != i.config or readNonce(r) != i.nonce,
      w' = { ...s2, activity: if (recovered) w.activity.union(Set(intent_id)) else w.activity, outcome: ChainChanged(intent_id) },
      chain' = chain,
    },
  }

  /// recover_on_refresh: a finished refresh read recovers stale versions seen on chain.
  action recoverOnRefresh: bool = all {
    isRefresh(w.read),
    readFinished(w.read),
    w.healthy,
    val found = readFound(w.read)
    val s = w.rows.foldl(w, (acc, x) =>
      if (x.account == w.read.address and needsLookup(x) and found.contains(x.id)) tryUpsert(acc, { ...x, phase: Submitted }) else acc)
    all {
      w' = { ...s, activity: w.activity.union(found), outcome: Idle },
      chain' = chain,
    },
  }

  // ---------------------------------------------------------------- signing
  /// WalletCore::sign_multisig_intent(intent_id, signer_account_id, state)
  action WalletCore_sign_multisig_intent(intent_id: int, signer_account_id: int, state: StateRead): bool = all {
    hasId(w.rows, intent_id),
    rowOf(w.rows, intent_id).phase == Collecting,
    collectingReadOk(w.rows, state, intent_id),
    w.unlocked,
    reviewedIfReplacement(w, intent_id),
    withSignatureOk(rowOf(w.rows, intent_id), signer_account_id),
    claimFree(w, signClaim(intent_id, signer_account_id, w.gen)),
    w.healthy,
    canUpsert(w.rows, signedWith(rowOf(w.rows, intent_id), signer_account_id)),
    w.writable,
    w' = { ...doUpsert(w, signedWith(rowOf(w.rows, intent_id), signer_account_id)),
           usedReads: w.usedReads.union(Set((intent_id, readIntentId(state)))),
           outcome: SoftwareSigned({ id: intent_id, key: signer_account_id }) },
    chain' = chain,
  }

  /// WalletCore::import_multisig_signature(intent_id, public_key, r, s, state)
  action WalletCore_import_multisig_signature(intent_id: int, public_key: int, r: SigFelt, s: SigFelt, state: StateRead): bool = all {
    intent_id != 0,
    public_key != 0 and r.canonical and r.nonZero and s.canonical and s.nonZero,
    hasId(w.rows, intent_id),
    rowOf(w.rows, intent_id).phase == Collecting,
    current(w.rows, state, intent_id),
    w.unlocked,
    reviewedIfReplacement(w, intent_id),
    withSignatureOk(rowOf(w.rows, intent_id), public_key),
    r.over == intent_id,
    claimFree(w, signClaim(intent_id, public_key, w.gen)),
    w.healthy,
    canUpsert(w.rows, signedWith(rowOf(w.rows, intent_id), public_key)),
    w.writable,
    w' = { ...doUpsert(w, signedWith(rowOf(w.rows, intent_id), public_key)),
           usedReads: w.usedReads.union(Set((intent_id, readIntentId(state)))),
           outcome: SoftwareSigned({ id: intent_id, key: public_key }) },
    chain' = chain,
  }

  /// collecting_intent calls require_chain before taking the device claim.
  pure def collectingReadOk(xs: List[Intent], state: StateRead, id: int): bool = current(xs, state, id)

  /// WalletCore::sign_multisig_intent_on_device(intent_id, signer_account_id, state, ...)
  action WalletCore_sign_multisig_intent_on_device(intent_id: int, signer_account_id: int, state: StateRead): bool = all {
    hasId(w.rows, intent_id),
    rowOf(w.rows, intent_id).phase == Collecting,
    current(w.rows, state, intent_id),
    w.unlocked,
    reviewedIfReplacement(w, intent_id),
    withSignatureOk(rowOf(w.rows, intent_id), signer_account_id),
    claimFree(w, signClaim(intent_id, signer_account_id, w.gen)),
    w' = { ...w, devices: w.devices.union(Set({ id: intent_id, key: signer_account_id, gen: w.gen, stage: DevReady })),
           claims: w.claims.union(Set(signClaim(intent_id, signer_account_id, w.gen))),
           usedReads: w.usedReads.union(Set((intent_id, readIntentId(state)))), outcome: Idle },
    chain' = chain,
  }

  /// MultisigDeviceSigning::start
  action MultisigDeviceSigning_start(d: Device): bool = all {
    w.devices.contains(d),
    val go = d.stage == DevReady and fresh(w, d)
    all {
      w' = if (go) { ...moveDevice(w, d, DevSigning), outcome: Idle } else { ...endDevice(w, d), outcome: DeviceEnded },
      chain' = chain,
    },
  }

  /// MultisigDeviceSigning::reply(reply)
  action MultisigDeviceSigning_reply(d: Device, reply: DeviceReply): bool = all {
    w.devices.contains(d),
    val live = w.unlocked and w.gen == d.gen
    val signed = signedWith(rowOf(w.rows, d.id), d.key)
    val stores = d.stage == DevSigning and live and reply.answer == Verified and fresh(w, d)
                 and w.writable and canUpsert(w.rows, signed)
    val s =
      if (d.stage == DevSigning and live and reply.answer == Continue) { ...moveDevice(w, d, DevSigning), outcome: Idle }
      else if (d.stage == DevSigning and live and reply.answer == WrongDevice) { ...moveDevice(w, d, DevRetry), outcome: Idle }
      else if (stores) { ...endDevice(doUpsert(w, signed), d), outcome: DeviceSigned({ id: d.id, key: d.key }) }
      else { ...endDevice(w, d), outcome: DeviceEnded }
    all { w' = s, chain' = chain },
  }

  /// MultisigDeviceSigning::transport_failure(failure)
  action MultisigDeviceSigning_transport_failure(d: Device): bool = all {
    w.devices.contains(d),
    val parks = d.stage != DevReady and w.unlocked and w.gen == d.gen
    all {
      w' = if (parks) { ...moveDevice(w, d, DevRetry), outcome: Idle } else { ...endDevice(w, d), outcome: DeviceEnded },
      chain' = chain,
    },
  }

  /// MultisigDeviceSigning::retry
  action MultisigDeviceSigning_retry(d: Device): bool = all {
    w.devices.contains(d),
    val restart = d.stage != DevReady and fresh(w, d)
    all {
      w' = if (restart) { ...moveDevice(w, d, DevSigning), outcome: DeviceRestarted({ id: d.id, key: d.key }) }
           else { ...endDevice(w, d), outcome: DeviceEnded },
      chain' = chain,
    },
  }

  /// Dropping the handle releases its claim.
  action dropDevice(d: Device): bool = all {
    w.devices.contains(d),
    w' = { ...endDevice(w, d), outcome: DeviceEnded },
    chain' = chain,
  }

  // ---------------------------------------------------------------- submission
  /// WalletCore::submit_multisig_intent(intent_id, state)
  action WalletCore_submit_multisig_intent(intent_id: int, state: StateRead): bool = all {
    hasId(w.rows, intent_id),
    Set(Ready, Stale).contains(rowOf(w.rows, intent_id).phase),
    current(w.rows, state, intent_id),
    rowOf(w.rows, intent_id).sigs.length() == THRESHOLD,
    w.unlocked,
    claimFree(w, SubmitClaim(intent_id)),
    w' = { ...w, subs: w.subs.append({ id: intent_id, gen: w.gen, stage: SubStart, intent: rowOf(w.rows, intent_id) }),
           claims: w.claims.union(Set(SubmitClaim(intent_id))),
           usedReads: w.usedReads.union(Set((intent_id, readIntentId(state)))), outcome: Idle },
    chain' = chain,
  }

  pure def flipConfig(c: int, calls: int): int = if (calls == 2) 3 - c else c

  /// MultisigSubmission::advance(reply)
  action MultisigSubmission_advance(p: Submission, reply: NodeReply): bool = all {
    hasSub(w, p),
    val live = w.unlocked and w.gen == p.gen
    val acceptedOk = p.stage == SubBroadcast and reply == NodeAccepted(p.id)
    val toReread = p.stage == SubBroadcast and reply == FeeExpiredReply
    val reread = p.stage == SubReread and (reply == NonceReply(REREAD_ID) or reply == TransportReply)
    val indeterminate = p.stage == SubBroadcast and (reply == IndeterminateReply or reply == TransportReply)
    val writes = acceptedOk or reread
    val stored =
      if (acceptedOk) tryUpsert(w, { ...p.intent, phase: Submitted })
      else if (reread) tryUpsert(w, { ...p.intent, phase: Stale })
      else w
    val s =
      if (p.stage == SubStart and reply == StartReply and live) moveSubmission(w, p, SubBroadcast)
      else if (toReread) moveSubmission(w, p, SubReread)
      else endSubmission(stored, p)
    all {
      w' = { ...s,
             activity: if (acceptedOk or indeterminate) w.activity.union(Set(p.id)) else w.activity,
             staleSessionWrite: w.staleSessionWrite or (p.stage == SubStart and reply == StartReply and not(live) and s.subs.select(x => x.id == p.id and x.stage == SubBroadcast).length() > 0),
             outcome: if (acceptedOk) SubmittedOut({ id: p.id, hash: p.id })
                      else if (indeterminate) Indeterminate(p.id)
                      else if (reread) FeeExpiredOut(p.id)
                      else if (p.stage == SubStart and reply == StartReply and live) Idle
                      else if (toReread) Idle
                      else SubmissionEnded },
      chain' = if (acceptedOk) { nonce: chain.nonce + 1, config: flipConfig(chain.config, p.intent.calls),
                                 seen: chain.seen.union(Set(p.id)) } else chain,
    },
  }

  /// MultisigSubmission::close
  action MultisigSubmission_close(p: Submission): bool = all {
    hasSub(w, p),
    w' = { ...endSubmission(w, p), outcome: SubmissionEnded },
    chain' = chain,
  }

  // ---------------------------------------------------------------- import
  /// The import's observed path: fully signed and the read saw its hash on chain.
  pure def importObserved(state: StateRead, inc: Intent): bool =
    inc.sigs.length() == THRESHOLD and readIntentId(state) == inc.id and readFound(state).contains(inc.id)
  /// The intent the import stores: merged with a local copy, Submitted when observed.
  pure def importStored(xs: List[Intent], state: StateRead, inc: Intent): Intent = {
    val base = if (hasId(xs, inc.id)) merged(rowOf(xs, inc.id), inc) else inc
    if (importObserved(state, inc)) { ...base, phase: Submitted } else base
  }

  /// WalletCore::import_multisig_intent(package, state, tokens)
  action WalletCore_import_multisig_intent(package: Package, state: StateRead): bool = all {
    package.fits,
    package.parses,
    ACCOUNTS.contains(package.intent.account),
    w.healthy,
    readFinished(state),
    readConfig(state) == package.intent.config,
    importObserved(state, package.intent) or readNonce(state) == package.intent.nonce,
    valid(importStored(w.rows, state, package.intent)),
    w.unlocked,
    canUpsert(w.rows, importStored(w.rows, state, package.intent)),
    w.writable,
    w' = { ...doUpsert(w, importStored(w.rows, state, package.intent)),
           activity: if (importObserved(state, package.intent)) w.activity.union(Set(package.intent.id)) else w.activity,
           reappeared: w.reappeared or w.tomb.contains(package.intent.id), outcome: ImportedOut(package.intent.id) },
    chain' = chain,
  }

  // ---------------------------------------------------------------- listing and reconciliation
  /// WalletCore::multisig_intents(multisig_id): first settles submitted intents from activity.
  action WalletCore_multisig_intents(multisig_id: int, finality: Phase): bool = all {
    w.unlocked,
    w.healthy,
    val s = w.rows.foldl(w, (acc, x) =>
      if (x.account == multisig_id and x.phase == Submitted and w.activity.contains(x.id) and chain.seen.contains(x.id))
        tryUpsert(acc, { ...x, phase: finality }) else acc)
    all { w' = { ...s, outcome: Idle }, chain' = chain },
  }

  /// reconcile: advance the account config, then mark the applied change intents Accepted
  /// (multisig_guard.rs:195-226); an intent write failure leaves the config advanced.
  action reconcile(multisig_id: int, intentWriteFails: bool): bool = all {
    multisig_id == 1,
    w.healthy,
    w.savedConfig != chain.config,
    val applied = w.rows.select(x => x.account == 1 and x.phase == Submitted and x.calls == 2 and chain.seen.contains(x.id))
    val s = if (intentWriteFails) w else applied.foldl(w, (acc, x) => tryUpsert(acc, { ...x, phase: Accepted }))
    all {
      applied.length() > 0,
      w' = { ...s, savedConfig: chain.config, outcome: if (intentWriteFails) ReconcilePartial else Idle },
      chain' = chain,
    },
  }

  // ---------------------------------------------------------------- environment
  action lock: bool = all { w' = { ...w, unlocked: false, gen: w.gen + 1, outcome: Idle }, chain' = chain }
  action unlock: bool = all { not(w.unlocked), w' = { ...w, unlocked: true, outcome: Idle }, chain' = chain }
  action toggleDisk: bool = all { w' = { ...w, writable: not(w.writable), outcome: Idle }, chain' = chain }
  action toggleFile: bool = all { w' = { ...w, healthy: not(w.healthy), outcome: Idle }, chain' = chain }
  /// Another co-signer's wallet broadcasts a version of an intent this wallet holds.
  action externalSubmit(id: int): bool = all {
    hasId(w.rows, id),
    rowOf(w.rows, id).account == 1,
    rowOf(w.rows, id).nonce == chain.nonce,
    rowOf(w.rows, id).config == chain.config,
    w' = { ...w, outcome: Idle },
    chain' = { nonce: chain.nonce + 1, config: flipConfig(chain.config, rowOf(w.rows, id).calls), seen: chain.seen.union(Set(id)) },
  }
  /// An unrelated transaction moves the account nonce.
  action externalTx: bool = all {
    chain.nonce < MAX_NONCE,
    w' = { ...w, outcome: Idle },
    chain' = { ...chain, nonce: chain.nonce + 1 },
  }

  // ---------------------------------------------------------------- step
  pure val SAMPLES: Set[Intent] =
    IDS.map(id => unsignedIntent(id, 1, 1, 5, 1))
      .union(IDS.map(id => unsignedIntent(id, 2, 1, 5, 1)))
      .union(IDS.map(id => signedWith(unsignedIntent(id, 1, 1, 5, 1), 2)))
      .union(IDS.map(id => { ...signedWith(signedWith(unsignedIntent(id, 2, 1, 5, 1), 1), 2), phase: Accepted }))
      .union(IDS.map(id => signedWith(signedWith(unsignedIntent(id, 1, 1, 5, 1), 2), 3)))
      .union(IDS.map(id => { ...signedWith(signedWith(unsignedIntent(id, 1, 1, 5, 1), 1), 2), phase: Stale }))
      .union(Set({ ...unsignedIntent(1, 1, 1, 5, 1), sigs: [2, 1] }))
  pure val PACKAGES: Set[Intent] =
    IDS.map(id => signedWith(unsignedIntent(id, 1, 1, 5, 1), 1))
      .union(IDS.map(id => signedWith(signedWith(unsignedIntent(id, 1, 2, 5, 1), 1), 3)))
      .union(Set({ ...unsignedIntent(2, 1, 1, 5, 1), sigs: [4] }))
  pure val REQUESTS: Set[Request] = Set(Transfer(true), Transfer(false), ChangeSigners).union(ID_DOMAIN.map(id => Repropose(id)))
  pure val READ_IDS: Set[int] = Set(AUTH_ID, NONCE_ID, REREAD_ID).union(IDS.map(h => LOOKUP_ID + h))
  pure val DEV_ANSWERS: Set[DevAnswer] = Set(Continue, WrongDevice, UserRejected, Verified, Tampered)

  /// The body a node would give for the read's pending request: the chain's truth, or junk.
  def truthfulBody(r: StateRead): Body =
    if (r.nonce == NoncePending) Answer(chain.nonce)
    else if (lookupPending(r)) (if (chain.seen.contains(minOf(lookupOwed(r)))) Answer(1) else Answer(0))
    else Answer(chain.config)

  action environment(id: int): bool = any {
    lock, unlock, toggleDisk, toggleFile, externalTx, externalSubmit(id),
  }

  action step = any {
    // direct store calls, removal and intent import
    nondet i = SAMPLES.oneOf()
    nondet id = ID_DOMAIN.oneOf()
    any {
      all { not(Set(Submitted, Accepted).contains(i.phase)), multisig_intents_upsert(i) },
      multisig_intents_remove(i.id),
      nondet a = 0.to(3).oneOf()
      nondet c = IDS.powerset().oneOf()
      multisig_intents_remove_account_if_unchanged(a, c),
      WalletCore_remove_multisig_intent(id),
      finishRemoval(id),
      nondet inc = PACKAGES.oneOf()
      nondet fits = Bool.oneOf()
      WalletCore_import_multisig_intent({ intent: inc, fits: fits, parses: true }, w.read),
    },
    // opening a read
    nondet id = ID_DOMAIN.oneOf()
    any {
      WalletCore_multisig_intent_read(id),
      WalletCore_multisig_refresh_read(id),
      nondet n = Set(1, 2).oneOf()
      MultisigStateRead_new(n, id),
    },
    // driving the read: a request to send, or an answer to the pending one
    any {
      MultisigStateRead_next_request,
      all {
        pendingId(w.read) != -1,
        nondet id = READ_IDS.oneOf()
        nondet good = Bool.oneOf()
        any {
          MultisigStateRead_accept_response(id, if (good) truthfulBody(w.read) else Malformed),
          MultisigStateRead_transport_failed(id),
        },
      },
    },
    // proposal
    any {
      nondet req = REQUESTS.oneOf()
      nondet confirm = Bool.oneOf()
      WalletCore_propose_multisig_transaction(w.read, req, confirm),
      all {
        w.proposal != NoProposal,
        nondet hash = IDS.oneOf()
        nondet failed = Bool.oneOf()
        nondet inOrder = Bool.oneOf()
        MultisigProposal_advance({ hash: hash, lookupFailed: failed, inOrder: inOrder }),
      },
      MultisigProposal_close,
    },
    // host screens, the standalone authority read and other guarded queries
    nondet id = ID_DOMAIN.oneOf()
    any {
      WalletCore_multisig_fee_replacement(id),
      WalletCore_multisig_intent_review(id, w.read),
      nondet k = KEY_DOMAIN.oneOf()
      WalletCore_prepare_multisig_deployment(id, k),
      MultisigAuthorityRead_next_request,
      all {
        w.authRead.stage == AuthPending,
        nondet rid = READ_IDS.oneOf()
        nondet good = Bool.oneOf()
        any {
          MultisigAuthorityRead_accept_response(rid, if (good) Answer(chain.config) else Malformed),
          MultisigAuthorityRead_transport_failed(rid),
        },
      },
      nondet n = Set(1, 2).oneOf()
      MultisigAuthorityRead_new(n, id),
    },
    // signing
    any {
      nondet id = ID_DOMAIN.oneOf()
      all {
        hasId(w.rows, id),
        rowOf(w.rows, id).phase == Collecting,
        nondet k = KEY_DOMAIN.oneOf()
        any {
          WalletCore_sign_multisig_intent(id, k, w.read),
          WalletCore_sign_multisig_intent_on_device(id, k, w.read),
          nondet rc = Bool.oneOf()
          nondet sz = Bool.oneOf()
          nondet over = IDS.oneOf()
          WalletCore_import_multisig_signature(id, k, { canonical: rc, nonZero: true, over: over }, { canonical: true, nonZero: sz, over: over }, w.read),
        },
      },
    },
    // device handles
    all {
      w.devices != Set(),
      nondet d = w.devices.oneOf()
      nondet b = Bool.oneOf()
      any {
        MultisigDeviceSigning_start(d),
        MultisigDeviceSigning_retry(d),
        MultisigDeviceSigning_transport_failure(d),
        dropDevice(d),
        nondet ans = DEV_ANSWERS.oneOf()
        MultisigDeviceSigning_reply(d, { answer: ans }),
      },
    },
    // submission
    any {
      nondet id = ID_DOMAIN.oneOf()
      WalletCore_submit_multisig_intent(id, w.read),
      all {
        w.subs.length() > 0,
        nondet j = w.subs.indices().oneOf()
        any {
          MultisigSubmission_close(w.subs.nth(j)),
          nondet rep = Set(StartReply, NodeAccepted(w.subs.nth(j).id), NodeAccepted(5), FeeExpiredReply, NodeErrorReply,
                           GatewayRefusedReply, IndeterminateReply, NonceReply(REREAD_ID), NonceReply(NONCE_ID), TransportReply).oneOf()
          MultisigSubmission_advance(w.subs.nth(j), rep),
        },
      },
    },
    // chain checks, listing and reconciliation
    nondet id = ID_DOMAIN.oneOf()
    any {
      WalletCore_require_chain(id),
      recoverOnRefresh,
      nondet f = Set(Accepted, Rejected).oneOf()
      WalletCore_multisig_intents(id, f),
      nondet fails = Bool.oneOf()
      reconcile(id, fails),
    },
    // the environment
    nondet id = IDS.oneOf()
    environment(id),
  }

  // ---------------------------------------------------------------- invariants
  /// An invalid or duplicate stored intent makes load refuse the whole file, hiding every intent.
  invariant stored_intents_loadable: bool =
    w.rows.length() <= MAX_INTENTS
    and w.rows.indices().forall(j => valid(w.rows.nth(j)) and w.rows.select(x => x.id == w.rows.nth(j).id).length() == 1)

  /// Placement over the per-multisig cap would grow one account's intents without bound.
  invariant placement_respects_caps: bool =
    ACCOUNTS.forall(a => w.rows.select(x => x.account == a).length() <= MAX_INTENTS_PER_MULTISIG)

  /// Evicting an open intent would silently discard a transaction co-signers are still signing.
  invariant evicts_only_settled: bool = w.evicted.forall(i => terminal(i))

  /// A stored signature that disappears from its intent forces signers to sign again or blocks submission.
  invariant signatures_never_lost: bool =
    w.sigLog.forall(p => not(hasId(w.rows, p._1)) or sigSet(rowOf(w.rows, p._1)).contains(p._2))

  /// A lost claim or duplicate plan could broadcast the same intent twice.
  invariant exclusive_submission: bool =
    w.subs.indices().forall(j => w.claims.contains(SubmitClaim(w.subs.nth(j).id))
      and w.subs.select(x => x.id == w.subs.nth(j).id).length() == 1)

  /// Deleting an intent while it is being broadcast loses the record of a transaction that may land.
  invariant removal_excludes_submission: bool =
    w.subs.indices().forall(j => not(w.removing.contains(w.subs.nth(j).id)))

  /// Two live device prompts for the same signer and intent in one session could double-sign.
  invariant exclusive_signing: bool =
    w.devices.forall(d => w.claims.contains(signClaim(d.id, d.key, d.gen))
      and w.devices.filter(x => x.id == d.id and x.key == d.key and x.gen == d.gen).size() == 1)

  /// A plan that writes the wallet after its session ended acts on a wallet the user has locked.
  /// The session gates dispatch. Recording a reply after dispatch is permitted after locking.
  invariant plans_stay_in_session: bool = not(w.staleSessionWrite)

  /// A Submitted or Accepted intent whose hash the chain never saw misleads the user about a payment.
  /// Direct persistence samples are unsigned/collecting/stale. Terminal records are written
  /// by the submission and reconciliation flows. The chain abstraction covers account 1.
  invariant submitted_was_on_chain: bool =
    w.rows.indices().forall(j => {
      val row = w.rows.nth(j)
      row.account != 1 or not(Set(Submitted, Accepted).contains(row.phase)) or chain.seen.contains(row.id)
    })

  /// Reporting Submitted for a hash other than the frozen one misidentifies what the user paid for.
  invariant submitted_is_frozen_hash: bool = match w.outcome {
    | SubmittedOut(o) => o.hash == o.id and chain.seen.contains(o.hash)
    | _ => true
  }

  /// A new unconfirmed proposal while a stale version of the same calls is on chain could pay twice.
  invariant no_unconfirmed_double_pay: bool = match w.outcome {
    | Proposed(o) => o.risked or not(w.rows.select(x => x.id != o.id and x.account == 1 and x.phase == Stale
                       and x.calls == rowOf(w.rows, o.id).calls and chain.seen.contains(x.id)).length() > 0)
    | _ => true
  }

  /// AlreadySent without a stale version on chain would block a payment the user still owes.
  invariant already_sent_is_sound: bool =
    w.outcome != AlreadySent or w.rows.indices().exists(j => w.rows.nth(j).phase == Stale and chain.seen.contains(w.rows.nth(j).id))

  /// A proposal that stored signatures would sign without any signer's consent.
  invariant proposal_stores_unsigned: bool = match w.outcome {
    | Proposed(o) => hasId(w.rows, o.id) and rowOf(w.rows, o.id).sigs == []
    | _ => true
  }

  /// Reporting Signed without the signature stored makes the user believe they co-signed.
  invariant signed_means_stored: bool = match w.outcome {
    | DeviceSigned(o) => hasId(w.rows, o.id) and sigSet(rowOf(w.rows, o.id)).contains(o.key)
        and (rowOf(w.rows, o.id).phase == Ready iff rowOf(w.rows, o.id).sigs.length() == THRESHOLD)
    | SoftwareSigned(o) => hasId(w.rows, o.id) and sigSet(rowOf(w.rows, o.id)).contains(o.key)
    | _ => true
  }

  /// A restarted device signing for an intent that no longer needs the key prompts the user for nothing.
  invariant retry_restarts_needed_signing: bool = match w.outcome {
    | DeviceRestarted(o) => hasId(w.rows, o.id) and withSignatureOk(rowOf(w.rows, o.id), o.key)
    | _ => true
  }

  /// Account deletion that erases an intent outside the checked set loses a newly arrived proposal.
  invariant account_removal_checked: bool = w.accountRemoved.subseteq(w.accountChecked)

  /// A finished read without an available authority would let a check pass against no snapshot.
  invariant finished_read_has_authority: bool =
    not(readFinished(w.read)) or (authAvailable(w.read) and lookupOwed(w.read) == Set() and not(lookupPending(w.read)))

  /// A failed nonce read that still reports Available would let a stale nonce pass as current.
  invariant failed_nonce_ends_read: bool =
    not(w.read.malformedNonce) or (w.read.nonce == NonceFailed and readStatus(w.read) == StatusNetworkUnavailable and pendingId(w.read) == -1 and not(readFinished(w.read)))

  /// Signing or submitting on a plain, refresh or other intent's read would skip this intent's chain check.
  invariant sign_and_submit_use_intent_reads: bool = w.usedReads.forall(p => p._1 == p._2)

  /// Crediting an answer to a hash the read never asked about would invent chain evidence.
  invariant read_answers_only_asked: bool = match w.read.lookups {
    | NoLookups => true
    | Looking(l) => l.found.union(l.owed).subseteq(l.asked)
  }

  /// Looking up the wrong hashes would miss a version already sent or mis-recover another.
  invariant lookups_target_the_right_hashes: bool = match w.read.lookups {
    | NoLookups => true
    | Looking(l) => match w.read.purpose {
        | Plain => false
        | Refresh(st) => l.asked == st
        | ForIntent(c) =>
            if (readNonce(w.read) == c.prepared) l.asked == c.stale
            else if (readNonce(w.read) > c.prepared and c.full) l.asked == Set(c.id)
            else l.asked == Set()
      }
  }

  // ---------------------------------------------------------------- observations
  /// A proposal is stored collecting with no signature.
  observation proposal_collecting_unsigned: bool = match w.outcome { | Proposed(_) => true | _ => false }
  /// A first signer has signed and a second is still needed.
  observation partially_signed: bool = w.rows.indices().exists(j => w.rows.nth(j).phase == Collecting and w.rows.nth(j).sigs.length() == 1)
  /// A transaction has its threshold of signatures.
  observation ready_to_submit: bool = w.rows.indices().exists(j => w.rows.nth(j).phase == Ready)
  /// A device signature was stored.
  observation device_signature_stored: bool = match w.outcome { | DeviceSigned(_) => true | _ => false }
  /// A device signing is parked waiting for the person to fix the device.
  observation device_parked_for_retry: bool = w.devices.exists(d => d.stage == DevRetry)
  /// The node accepted the frozen hash and the intent is stored Submitted.
  observation intent_submitted: bool = w.rows.indices().exists(j => w.rows.nth(j).phase == Submitted)
  /// A submitted intent settled Accepted.
  observation intent_accepted: bool = w.rows.indices().exists(j => w.rows.nth(j).phase == Accepted)
  /// An intent was marked stale.
  observation intent_marked_stale: bool = w.rows.indices().exists(j => w.rows.nth(j).phase == Stale)
  /// The node accepted the write but the Submitted store did not persist.
  observation accepted_not_persisted: bool = match w.outcome {
    | SubmittedOut(o) => hasId(w.rows, o.id) and rowOf(w.rows, o.id).phase != Submitted
    | _ => false
  }
  /// A broadcast ended indeterminate and was filed in activity.
  observation broadcast_indeterminate: bool = match w.outcome { | Indeterminate(_) => true | _ => false }
  /// A fee refusal led to a nonce reread.
  observation submission_rereading: bool = w.subs.indices().exists(j => w.subs.nth(j).stage == SubReread)
  /// A proposal was refused because a stale version is already on chain.
  observation proposal_already_sent: bool = w.outcome == AlreadySent
  /// A removal record exists while the intent is still stored (removal failed or raced).
  observation tombstone_with_row: bool = w.rows.indices().exists(j => w.tomb.contains(w.rows.nth(j).id) and not(w.removing.contains(w.rows.nth(j).id)))
  /// A removed intent came back through import or proposal.
  observation removed_intent_reappeared: bool = w.reappeared
  /// A nonce read failed, ending the read unavailable.
  observation read_network_unavailable: bool = w.read.nonce == NonceFailed
  /// An intent read finished with its lookups answered.
  observation intent_read_finished: bool = readIntentId(w.read) != -1 and readFinished(w.read)
  /// The fee-replacement screen found a replacement version for a stale intent.
  observation fee_replacement_found: bool = match w.outcome { | FeeReplacementOpened(o) => o.replacement != Set() | _ => false }
  /// A review was opened against an authority that no longer matches the snapshot.
  observation review_authority_changed: bool = match w.outcome { | ReviewOpened(o) => not(o.fresh) | _ => false }
  /// Reconciliation advanced the config but left the intents unchanged.
  observation reconcile_partial: bool = w.outcome == ReconcilePartial
  /// A stale intent was recovered as submitted from a chain lookup.
  observation stale_recovered: bool = match w.outcome { | ChainChanged(id) => hasId(w.rows, id) and rowOf(w.rows, id).phase == Submitted | _ => false }
}
