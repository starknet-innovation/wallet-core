module sponsored_account_deployment {
  // Sponsored account deployment: the offer (sponsored_deploy.rs), the submission
  // (sponsored_deploy_submit.rs), the relay judges (gasless/sponsored_deploy.rs) and the
  // pending-attempt store (gasless/sponsored_pending.rs).
  //
  // Actors: the host driving up to two sessions (SponsoredDeployment), a direct caller of the
  // PendingDeployments API (or another process) holding its own loaded copy, the relay, the
  // chain, storage and the wallet core. Every with_pending call is one atomic step (the
  // process-wide STORE_LOCK); the direct caller's copy is not under that lock.

  // ---------------------------------------------------------------- constants
  pure val ACCOUNTS: Set[int] = Set(1, 2, 3)
  pure val SIDS: Set[int] = Set(1, 2)
  /// The code's PENDING_POLICY.limit is 256 (sponsored_deploy.rs:56); scaled down so a full
  /// store is reachable with three accounts.
  pure val LIMIT: int = 2
  pure val HOLD_MS: int = 180000
  pure val HOUR_MS: int = 3600000
  pure val DAY_MS: int = 86400000
  pure val U64_MAX: int = 18446744073709551615
  pure val U64_MOD: int = 18446744073709551616
  pure val CLASS_READ_ID: int = 34359738368
  pure val WRONG_RPC_ID: int = 7
  pure val NOW0: int = 1796731200000
  pure val ACCOUNT_CLASS: int = 170
  pure val OTHER_CLASS: int = 1
  pure val TX_HASH: int = 1451
  pure val TX_HASH2: int = 1452
  pure val FEE: int = 1000

  // ---------------------------------------------------------------- types
  type Boot = NoBoot | BootId(int)
  type Refusal = NotRefused | RefusedUntil(int)
  type TxHash = NoHash | HashOf(int)
  type Entry = { account: int, since: int, holdUntil: int, holdBoot: Boot, refused: Refusal, hash: TxHash }
  type MaybeEntry = NoEntry | Found(Entry)
  type Disk = Missing | Corrupt | Doc(List[Entry])
  type Store = { entries: List[Entry], readable: bool }
  type Time = { unixMs: int, boot: int, mono: int }
  type OnChain = OnDeployed | OnUndeployed | OnUnknown
  type AttemptState = ANone | ADeployed | AHeld | AMayLand | ARefused
  type ReserveResult = Reserved | Exists | Full
  type Reason = BudgetExhausted | AlreadyAttempted | RateLimited
  type Window = NoWindow | Until(int)
  type ChainState = Empty | ClassAt(int)
  type ChainAnswer = AnsClass(int) | AnsUndeployed | AnsError
  type Payload = EchoOf(int) | WrongShape | TxHashText(int)
  type Body = ErrorOnly(Reason) | ResultOnly(Payload) | ErrorAndResult
  type HttpOutcome = Transport | Response({ status: int, envelopeOk: bool, body: Body })
  type Classified = Lost | CRefused(Reason) | CResult(Payload)
  type QuoteVerdict = Sponsored | QRefused(Reason) | Unavailable
  type ExecuteVerdict = Hash(int) | Indeterminate | XRefused(Reason)
  type Reply = RStart | RRpc({ id: int, body: ChainAnswer }) | RHttp(HttpOutcome) | RConfirm(int)
  type Stage =
    | Start | OfferChain | OfferQuote | Offered
    | ReserveChain(int) | Status(int) | Quote(int) | Execute(int)
    | Reread({ now: int, reason: Reason })
    | Closed
  type Sponsorship = Available | HeldOffer | NoOffer
  type Message = MsgWalletLocked | MsgAlreadyDeployed | MsgInProgress | MsgStatusUnknown | MsgUnexpected
  type Step = NoStep | SRpc | SHttp | SOffer(Sponsorship) | SSubmitted(int) | SDeclined | SFailed(Message) | SUnknown(TxHash)
  type DataVal = NullData | DataOf(int)
  type Balance = Unread | BaseUnits(int) | Malformed
  type Plan = { account: int, generation: int, reviewed: bool, sponsorable: bool, hasRelay: bool, classKnown: bool }
  type Session = {
    instance: int, coreEpoch: int, account: int, generation: int, classHash: int, relayOn: bool, data: DataVal,
    eligible: bool, nowMs: int, stage: Stage, step: Step,
  }
  type Row = { hash: int, account: int, failed: bool }
  type World = {
    disk: Disk, activity: Set[Row], writeFails: bool, logFails: bool,
    chain: int -> ChainState, clock: Time, gen: int, unlocked: bool, coreEpoch: int, created: int,
    shieldQuote: ShieldHeld,
  }
  type Loaded = { store: Store, base: Disk }
  type Broadcast = { instance: int, account: int, data: DataVal, echo: DataVal }
  type AttemptLog = NoAttempt | AttemptRecord({ account: int, onChain: OnChain, result: AttemptState, before: Store, after: Store, failedCb: bool })
  type ReserveLog = NoReserve | ReserveRecord({ account: int, time: Time, result: ReserveResult, before: Store, after: Store })
  type JudgedLog = NoJudged | JudgedRecord({ outcome: HttpOutcome, classified: Classified })
  type ReadLog = NoRead | ReadRecord({ answer: ChainAnswer, expected: int, verdict: OnChain })
  type AbandonLog = NoAbandon | AbandonRecord({ stage: Stage, beforeHas: bool, afterHas: bool, writable: bool })
  type HeldLog = NoHeld | HeldRecord({ answer: bool, entry: MaybeEntry, time: Time })
  type FrozenLog = NotFrozen | FrozenAt(Disk)
  type Ghost = {
    outstanding: Set[Broadcast], lastAttempt: AttemptLog, lastReserve: ReserveLog,
    lastJudged: JudgedLog, lastRead: ReadLog, lastAbandon: AbandonLog, lastHeld: HeldLog,
    frozen: FrozenLog,
  }
  // sponsored shield (gasless/sponsored_shield.rs): an untrusted relay quote, abstracted to the
  // fields the judges check; `bound` says the supplied typed data rebuilds to the same
  // account-bound hashes for the reviewed calls.
  type ShieldCaller = CallerZero | CallerAny | CallerPaymaster
  type ShieldFee = NoFeeField | StrkFee(int) | BadFee
  type ShieldReply = { status: int, envelopeOk: bool, version: int, caller: ShieldCaller, bound: bool, after: int, before: int, fee: ShieldFee }
  type ShieldEstimate = NoEstimate | Estimate(int)
  type ShieldQuote = { caller: ShieldCaller, after: int, before: int, fee: ShieldEstimate }
  type ShieldHeld = NoShieldQuote | ShieldQuoteOf({ quote: ShieldQuote, reply: ShieldReply })
  type ReserveOut = { store: Store, result: ReserveResult }
  type AttemptOut = { store: Store, result: AttemptState }
  type SaveOut = { ok: bool, world: World }
  type Reservation = Persisted | RDeclined | RExists(bool)
  type ReserveW = { res: Reservation, world: World, ghost: Ghost }
  type AttemptW = { state: AttemptState, readable: bool, world: World, ghost: Ghost }
  type Effect = { world: World, ghost: Ghost }
  type Out = { stage: Stage, step: Step, world: World, ghost: Ghost }
  type HeldOut = { answer: bool, world: World, ghost: Ghost }

  // ---------------------------------------------------------------- state
  var world: World
  var sessions: int -> Session
  var loaded: Loaded
  var ghost: Ghost

  // ---------------------------------------------------------------- pending store (sponsored_pending.rs)
  pure def hasEntry(es: List[Entry], a: int): bool = es.select(e => e.account == a).length() > 0

  /// PendingDeployments::entry: the first entry of the account.
  pure def entryOf(es: List[Entry], a: int): MaybeEntry = {
    val m = es.select(e => e.account == a)
    if (m.length() > 0) Found(m.nth(0)) else NoEntry
  }

  pure def isMarker(e: Entry): bool = e.refused == NotRefused

  /// First valid occurrence per account wins (sponsored_pending.rs:184-188).
  pure def dedupe(es: List[Entry]): List[Entry] =
    es.foldl(List(), (acc, e) => if (hasEntry(acc, e.account)) acc else acc.append(e))

  pure val UNREADABLE: Store = { entries: List(), readable: false }

  pure def loadDoc(es: List[Entry]): Store = {
    val kept = dedupe(es)
    if (kept.length() > LIMIT) UNREADABLE else { entries: kept, readable: true }
  }

  /// PendingDeployments::load: no file is empty and readable; a corrupt file or more valid
  /// unique rows than the limit is empty and unreadable.
  pure def loadStore(d: Disk): Store = match d {
    | Missing => { entries: List(), readable: true }
    | Corrupt => UNREADABLE
    | Doc(es) => loadDoc(es)
  }

  /// PendingEntry::held (sponsored_pending.rs:71-75).
  pure def entryHeld(e: Entry, t: Time): bool =
    e.holdUntil > 0 and e.holdBoot == BootId(t.boot) and t.mono < e.holdUntil

  pure def keepOnReserve(e: Entry, unixMs: int): bool = match e.refused {
    | NotRefused => true
    | RefusedUntil(u) => unixMs < u
  }

  pure def newEntry(a: int, t: Time): Entry =
    { account: a, since: t.unixMs, holdUntil: t.mono + HOLD_MS, holdBoot: BootId(t.boot), refused: NotRefused, hash: NoHash }

  pure def reserveAfterPrune(st: Store, a: int, t: Time, kept: List[Entry]): ReserveOut =
    if (not(st.readable) or kept.length() >= LIMIT) { store: { ...st, entries: kept }, result: Full }
    else { store: { ...st, entries: kept.append(newEntry(a, t)) }, result: Reserved }

  /// PendingDeployments::reserve: Exists before pruning; prune expired refusals; Full when
  /// unreadable or at the limit; otherwise append a held entry.
  pure def reserveStore(st: Store, a: int, t: Time): ReserveOut =
    if (hasEntry(st.entries, a)) { store: st, result: Exists }
    else reserveAfterPrune(st, a, t, st.entries.select(e => keepOnReserve(e, t.unixMs)))

  pure def setHash(es: List[Entry], a: int, h: int): List[Entry] =
    es.foldl(List(), (acc, e) => acc.append(if (e.account == a) { ...e, hash: HashOf(h) } else e))

  pure def zeroHold(es: List[Entry], a: int): List[Entry] =
    es.foldl(List(), (acc, e) => acc.append(if (e.account == a) { ...e, holdUntil: 0 } else e))

  pure def refusalRecord(a: int, unixMs: int, until: int): Entry =
    { account: a, since: unixMs, holdUntil: 0, holdBoot: NoBoot, refused: RefusedUntil(until), hash: NoHash }

  /// PendingDeployments::record_refusal: replace on match, append on miss, no capacity check.
  pure def recordRefusalStore(st: Store, a: int, unixMs: int, until: int): Store =
    if (hasEntry(st.entries, a))
      { ...st, entries: st.entries.foldl(List(), (acc, e) => acc.append(if (e.account == a) refusalRecord(a, unixMs, until) else e)) }
    else { ...st, entries: st.entries.append(refusalRecord(a, unixMs, until)) }

  /// PendingDeployments::forget.
  pure def forgetStore(st: Store, a: int): Store = { ...st, entries: st.entries.select(e => e.account != a) }

  /// PendingDeployments::record_hash.
  pure def recordHashStore(st: Store, a: int, h: int): Store = { ...st, entries: setHash(st.entries, a, h) }

  /// PendingDeployments::end_hold.
  pure def endHoldStore(st: Store, a: int): Store = { ...st, entries: zeroHold(st.entries, a) }

  pure def markerOf(m: MaybeEntry): bool = match m {
    | NoEntry => false
    | Found(e) => isMarker(e)
  }

  /// PendingDeployments::needs_chain.
  pure def needsChain(st: Store, a: int): bool = markerOf(entryOf(st.entries, a))

  pure def hashFailed(e: Entry, failedCb: bool): bool = match e.hash {
    | NoHash => false
    | HashOf(h) => failedCb
  }

  pure def attemptOnMarker(st: Store, e: Entry, a: int, t: Time, onChain: OnChain, failedCb: bool): AttemptOut =
    if (onChain == OnDeployed) { store: forgetStore(st, a), result: ADeployed }
    else if (not(entryHeld(e, t))) { store: st, result: AMayLand }
    else if (onChain != OnUndeployed or not(hashFailed(e, failedCb))) { store: st, result: AHeld }
    else { store: endHoldStore(st, a), result: AMayLand }

  pure def attemptOnEntry(st: Store, e: Entry, a: int, t: Time, onChain: OnChain, failedCb: bool): AttemptOut =
    match e.refused {
      | RefusedUntil(u) =>
          if (t.unixMs < u) { store: st, result: ARefused }
          else { store: forgetStore(st, a), result: ANone }
      | NotRefused => attemptOnMarker(st, e, a, t, onChain, failedCb)
    }

  /// PendingDeployments::attempt_state (sponsored_pending.rs:303-332).
  pure def attemptStore(st: Store, a: int, t: Time, onChain: OnChain, failedCb: bool): AttemptOut =
    match entryOf(st.entries, a) {
      | NoEntry => { store: st, result: ANone }
      | Found(e) => attemptOnEntry(st, e, a, t, onChain, failedCb)
    }

  /// PendingDeployments::save: never writes an unreadable copy; a write can fail.
  pure def saveW(w: World, st: Store): SaveOut =
    if (st.readable and not(w.writeFails)) { ok: true, world: { ...w, disk: Doc(st.entries) } }
    else { ok: false, world: w }

  pure def rowFailed(activity: Set[Row], h: TxHash): bool = match h {
    | NoHash => false
    | HashOf(x) => activity.exists(r => r.hash == x and r.failed)
  }

  pure def entryHashOf(m: MaybeEntry): TxHash = match m {
    | NoEntry => NoHash
    | Found(e) => e.hash
  }

  /// The `failed` callback of `attempt`: Activity in every scope holds the hash as failed.
  pure def failedIn(st: Store, a: int, activity: Set[Row]): bool =
    rowFailed(activity, entryHashOf(entryOf(st.entries, a)))

  // ---------------------------------------------------------------- relay judges (gasless/sponsored_deploy.rs)
  pure def classifyResponse(status: int, envelopeOk: bool, body: Body): Classified =
    if (status >= 500 or not(envelopeOk)) Lost
    else match body {
      | ErrorOnly(r) => CRefused(r)
      | ErrorAndResult => Lost
      | ResultOnly(p) => if (status >= 200 and status < 300) CResult(p) else Lost
    }

  /// classify (sponsored_deploy.rs:146-170).
  pure def classify(o: HttpOutcome): Classified = match o {
    | Transport => Lost
    | Response(r) => classifyResponse(r.status, r.envelopeOk, r.body)
  }

  pure def echoMatches(p: Payload, data: DataVal): bool = match p {
    | EchoOf(d) => data == DataOf(d)
    | WrongShape => false
    | TxHashText(h) => false
  }

  /// judge_quote: only an exact echo of the frozen deployment is Sponsored.
  pure def judgeQuote(o: HttpOutcome, data: DataVal): QuoteVerdict = match classify(o) {
    | Lost => Unavailable
    | CRefused(r) => QRefused(r)
    | CResult(p) => if (echoMatches(p, data)) Sponsored else Unavailable
  }

  pure def echoPayload(p: Payload): DataVal = match p {
    | EchoOf(d) => DataOf(d)
    | WrongShape => NullData
    | TxHashText(h) => NullData
  }

  pure def echoOf(o: HttpOutcome): DataVal = match classify(o) {
    | CResult(p) => echoPayload(p)
    | Lost => NullData
    | CRefused(r) => NullData
  }

  pure def executePayload(p: Payload): ExecuteVerdict = match p {
    | TxHashText(h) => if (h != 0) Hash(h) else Indeterminate
    | EchoOf(d) => Indeterminate
    | WrongShape => Indeterminate
  }

  /// judge_execute: a nonzero transaction hash is the relay's claim; Lost is Indeterminate.
  pure def judgeExecute(o: HttpOutcome): ExecuteVerdict = match classify(o) {
    | Lost => Indeterminate
    | CRefused(r) => XRefused(r)
    | CResult(p) => executePayload(p)
  }

  /// class_on_chain: Deployed only for the expected class.
  pure def classOnChain(ans: ChainAnswer, expected: int): OnChain = match ans {
    | AnsClass(c) => if (c == expected) OnDeployed else OnUnknown
    | AnsUndeployed => OnUndeployed
    | AnsError => OnUnknown
  }

  /// judge::class_hash: deployment presence, not class equality (Status and Reread).
  pure def classPresence(ans: ChainAnswer): OnChain = match ans {
    | AnsClass(c) => OnDeployed
    | AnsUndeployed => OnUndeployed
    | AnsError => OnUnknown
  }

  pure def chainAnswerOf(c: ChainState): ChainAnswer = match c {
    | Empty => AnsUndeployed
    | ClassAt(x) => AnsClass(x)
  }

  /// refusal_window_end (sponsored_deploy.rs:76-82): next UTC midnight with unchecked (wrapping)
  /// multiplication, or a checked hour.
  pure def refusalWindowEnd(r: Reason, now: int): Window = match r {
    | BudgetExhausted => Until(((now / DAY_MS + 1) * DAY_MS) % U64_MOD)
    | AlreadyAttempted => if (now + HOUR_MS > U64_MAX) NoWindow else Until(now + HOUR_MS)
    | RateLimited => NoWindow
  }

  // ---------------------------------------------------------------- sponsored shield judges
  /// The shared result gate (sponsored_shield.rs:95-117): 2xx and a strict envelope.
  pure def shieldResultGate(r: ShieldReply): bool = r.status >= 200 and r.status < 300 and r.envelopeOk

  /// authorization (sponsored_shield.rs:151-242): domain version 1 or 2, a caller that is neither
  /// zero nor ANY_CALLER, the rebuilt hashes match, and both bounds fit u64.
  pure def shieldAuthorized(r: ShieldReply): bool =
    (r.version == 1 or r.version == 2) and r.caller == CallerPaymaster and r.bound
      and r.after >= 0 and r.after <= U64_MAX and r.before >= 0 and r.before <= U64_MAX

  pure def estimateOf(f: ShieldFee): ShieldEstimate = match f {
    | StrkFee(x) => Estimate(x)
    | NoFeeField => NoEstimate
    | BadFee => NoEstimate
  }

  /// judge_quote (sponsored_shield.rs:254-294): a bad fee amount discards the whole quote.
  pure def shieldJudgeQuote(r: ShieldReply): ShieldHeld =
    if (shieldResultGate(r) and shieldAuthorized(r) and r.fee != BadFee)
      ShieldQuoteOf({ quote: { caller: r.caller, after: r.after, before: r.before, fee: estimateOf(r.fee) }, reply: r })
    else NoShieldQuote

  /// Quote::live (sponsored_shield.rs:32-37).
  pure def quoteLive(q: ShieldQuote, now: int, minimum: int): bool =
    now < 2^53 and q.after < now and q.before > now and q.before - now >= minimum

  // ---------------------------------------------------------------- reply helpers
  pure def isClassRead(r: Reply): bool = match r {
    | RRpc(x) => x.id == CLASS_READ_ID
    | _ => false
  }
  pure def bodyOf(r: Reply): ChainAnswer = match r {
    | RRpc(x) => x.body
    | _ => AnsError
  }
  pure def isHttp(r: Reply): bool = match r {
    | RHttp(o) => true
    | _ => false
  }
  pure def httpOf(r: Reply): HttpOutcome = match r {
    | RHttp(o) => o
    | _ => Transport
  }
  pure def isConfirm(r: Reply): bool = match r {
    | RConfirm(n) => true
    | _ => false
  }
  pure def confirmNow(r: Reply): int = match r {
    | RConfirm(n) => n
    | _ => 0
  }
  pure def asksHttp(st: Stage): bool = match st {
    | OfferQuote => true
    | Quote(n) => true
    | Execute(n) => true
    | _ => false
  }
  pure def isQuote(st: Stage): bool = match st {
    | Quote(n) => true
    | _ => false
  }
  pure def isExecute(st: Stage): bool = match st {
    | Execute(n) => true
    | _ => false
  }

  /// Stage::reserved_unsent: Status or Quote only.
  pure def reservedUnsent(st: Stage): bool = match st {
    | Status(n) => true
    | Quote(n) => true
    | _ => false
  }

  pure def isOutbound(st: Stage): bool = match st {
    | Status(n) => true
    | Quote(n) => true
    | Execute(n) => true
    | _ => false
  }

  // ---------------------------------------------------------------- must-enforce guards
  /// intent 16af: the session is driven with Start.
  pure def startDrivesSession(st: Stage, reply: Reply): bool = (st == Start) iff (reply == RStart)
  /// intent 74ee: an Http reply answers an Http step the session asked, once.
  pure def httpAnswersAskedStep(st: Stage, reply: Reply): bool = isHttp(reply) implies asksHttp(st)
  /// intent 0752: the execute request is answered by its single Http reply, never retried.
  pure def executeAnsweredOnce(st: Stage, reply: Reply): bool = isExecute(st) implies isHttp(reply)
  pure def sessionCurrent(s: Session, w: World): bool = w.unlocked and w.gen == s.generation
  /// intent 45a7: the wallet is unlocked before the execute request leaves.
  pure def walletUnlockedBeforeExecute(s: Session, w: World, reply: Reply): bool =
    (isQuote(s.stage) and isHttp(reply) and s.relayOn and judgeQuote(httpOf(reply), s.data) == Sponsored)
      implies sessionCurrent(s, w)
  /// intent bfea: the balance is base units or None.
  pure def balanceInBaseUnits(b: Balance): bool = b != Malformed
  /// intent c935: the caller's loaded copy is still the durable one (read-modify-save under its lock).
  pure def loadedCopyCurrent(l: Loaded, w: World): bool = l.base == w.disk

  // ---------------------------------------------------------------- session (sponsored_deploy*.rs)
  /// A session handle is free, or its old session is closed and dropped by the host.
  def canOpen(sid: int): bool =
    if (sessions.keys().contains(sid)) sessions.get(sid).stage == Closed else true

  pure def done(stage: Stage, step: Step, w: World, g: Ghost): Out = { stage: stage, step: step, world: w, ghost: g }

  /// SubmitContext::time / time_at: a supplied wall time and the core's monotonic clock.
  pure def timeAt(w: World, unixMs: int): Time = { unixMs: unixMs, boot: w.clock.boot, mono: w.clock.mono }

  pure def short(b: Balance): bool = match b {
    | BaseUnits(x) => x < FEE
    | Unread => false
    | Malformed => false
  }

  /// WalletCore::deploy_sponsorship's frozen context and eligibility.
  pure def newSession(plan: Plan, b: Balance, now: int, instance: int, coreEpoch: int): Session = {
    val data = if (plan.sponsorable) DataOf(plan.account) else NullData
    {
      instance: instance, coreEpoch: coreEpoch, account: plan.account, generation: plan.generation,
      classHash: if (plan.classKnown) ACCOUNT_CLASS else 0,
      relayOn: plan.hasRelay, data: data,
      eligible: short(b) and plan.hasRelay and data != NullData,
      nowMs: now, stage: Start, step: NoStep,
    }
  }

  /// `attempt`: attempt_state under with_pending, saving iff the entries changed.
  pure def attemptW(w: World, g: Ghost, a: int, t: Time, onChain: OnChain): AttemptW = {
    val st = loadStore(w.disk)
    val cb = failedIn(st, a, w.activity)
    val r = attemptStore(st, a, t, onChain, cb)
    val w2 = if (r.store.entries != st.entries) saveW(w, r.store).world else w
    {
      state: r.result, readable: r.store.readable, world: w2,
      ghost: { ...g, lastAttempt: AttemptRecord({ account: a, onChain: onChain, result: r.result, before: st, after: r.store, failedCb: cb }) },
    }
  }

  /// SponsoredDeployment::reserve: only Reserved saves, and must save for Persisted.
  pure def reserveW(w: World, g: Ghost, a: int, t: Time): ReserveW = {
    val st = loadStore(w.disk)
    val r = reserveStore(st, a, t)
    val g2 = { ...g, lastReserve: ReserveRecord({ account: a, time: t, result: r.result, before: st, after: r.store }) }
    val sv = saveW(w, r.store)
    match r.result {
      | Reserved => if (sv.ok) { res: Persisted, world: sv.world, ghost: g2 } else { res: RDeclined, world: w, ghost: g2 }
      | Full => { res: RDeclined, world: w, ghost: g2 }
      | Exists => { res: RExists(needsChain(r.store, a)), world: w, ghost: g2 }
    }
  }

  /// SponsoredDeployment::forget: forget and save, ignoring the result.
  pure def forgetW(w: World, a: int): World = saveW(w, forgetStore(loadStore(w.disk), a)).world

  /// SponsoredDeployment::declined: record a known window or forget; on a failed save forget
  /// and save again, ignoring the result.
  pure def declinedW(w: World, a: int, now: int, reason: Reason): World = {
    val st = loadStore(w.disk)
    val st1 = match refusalWindowEnd(reason, now) {
      | Until(u) => recordRefusalStore(st, a, now, u)
      | NoWindow => forgetStore(st, a)
    }
    val sv = saveW(w, st1)
    if (sv.ok) sv.world else saveW(w, forgetStore(st1, a)).world
  }

  pure def readChain(g: Ghost, ans: ChainAnswer, expected: int): Ghost =
    { ...g, lastRead: ReadRecord({ answer: ans, expected: expected, verdict: classOnChain(ans, expected) }) }

  pure def judged(g: Ghost, o: HttpOutcome): Ghost =
    { ...g, lastJudged: JudgedRecord({ outcome: o, classified: classify(o) }) }

  /// offer_after.
  pure def offerAfter(s: Session, w: World, g: Ghost, onChain: OnChain): Out = {
    val r = attemptW(w, g, s.account, timeAt(w, s.nowMs), onChain)
    if (r.state == AHeld) done(Closed, SOffer(HeldOffer), r.world, r.ghost)
    else if (r.state != ANone or not(r.readable) or not(s.eligible) or not(s.relayOn))
      done(Closed, SOffer(NoOffer), r.world, r.ghost)
    else done(OfferQuote, SHttp, r.world, r.ghost)
  }

  /// start.
  pure def startSession(s: Session, w: World, g: Ghost): Out =
    if (not(sessionCurrent(s, w))) done(Closed, SOffer(NoOffer), w, g)
    else if (needsChain(loadStore(w.disk), s.account)) done(OfferChain, SRpc, w, g)
    else offerAfter(s, w, g, OnUnknown)

  /// offer_quoted.
  pure def offerQuoted(s: Session, w: World, g: Ghost, o: HttpOutcome): Out = {
    val g2 = judged(g, o)
    if (s.relayOn and judgeQuote(o, s.data) == Sponsored) done(Offered, SOffer(Available), w, g2)
    else done(Closed, SOffer(NoOffer), w, g2)
  }

  /// end: forget, then close with the step.
  pure def endWith(s: Session, w: World, g: Ghost, step: Step): Out = done(Closed, step, forgetW(w, s.account), g)

  pure def statusStep(now: int, w: World, g: Ghost): Out = done(Status(now), SRpc, w, g)

  pure def quoteStep(s: Session, now: int, w: World, g: Ghost): Out =
    if (s.relayOn) done(Quote(now), SHttp, w, g) else done(Closed, SDeclined, w, g)

  pure def resolveReserve(s: Session, w: World, g: Ghost, now: int): Out = {
    val rv = reserveW(w, g, s.account, timeAt(w, now))
    if (rv.res == Persisted) statusStep(now, rv.world, rv.ghost) else done(Closed, SDeclined, rv.world, rv.ghost)
  }

  /// resolve: an earlier attempt, deployed, held, or over and reserved afresh.
  pure def resolve(s: Session, w: World, g: Ghost, now: int, onChain: OnChain): Out = {
    val r = attemptW(w, g, s.account, timeAt(w, now), onChain)
    match r.state {
      | ADeployed => done(Closed, SFailed(MsgAlreadyDeployed), r.world, r.ghost)
      | AHeld => done(Closed, SFailed(MsgInProgress), r.world, r.ghost)
      | ANone => resolveReserve(s, r.world, r.ghost, now)
      | AMayLand => done(Closed, SDeclined, r.world, r.ghost)
      | ARefused => done(Closed, SDeclined, r.world, r.ghost)
    }
  }

  pure def confirmReserved(s: Session, now: int, rv: ReserveW): Out = match rv.res {
    | Persisted => statusStep(now, rv.world, rv.ghost)
    | RDeclined => done(Closed, SDeclined, rv.world, rv.ghost)
    | RExists(nc) =>
        if (nc) done(ReserveChain(now), SRpc, rv.world, rv.ghost)
        else resolve(s, rv.world, rv.ghost, now, OnUnknown)
  }

  /// confirm: session check, then reserve and persist.
  pure def confirm(s: Session, w: World, g: Ghost, now: int): Out =
    if (not(sessionCurrent(s, w))) done(Closed, SFailed(MsgWalletLocked), w, g)
    else confirmReserved(s, now, reserveW(w, g, s.account, timeAt(w, now)))

  pure def broadcastOf(s: Session, o: HttpOutcome): Broadcast =
    { instance: s.instance, account: s.account, data: s.data, echo: echoOf(o) }

  pure def quotedSponsored(s: Session, w: World, g: Ghost, now: int, o: HttpOutcome): Out =
    if (sessionCurrent(s, w))
      done(Execute(now), SHttp, w, { ...g, outstanding: g.outstanding.union(Set(broadcastOf(s, o))) })
    else endWith(s, w, g, SFailed(MsgWalletLocked))

  /// SponsoredDeployment::quoted: the execute request is the wallet's own frozen data.
  pure def quoted(s: Session, w: World, g: Ghost, now: int, o: HttpOutcome): Out = {
    val g2 = judged(g, o)
    if (not(s.relayOn)) endWith(s, w, g2, SDeclined)
    else match judgeQuote(o, s.data) {
      | Sponsored => quotedSponsored(s, w, g2, now, o)
      | QRefused(r) => done(Closed, SDeclined, declinedW(w, s.account, now, r), g2)
      | Unavailable => endWith(s, w, g2, SDeclined)
    }
  }

  pure def recordFresh(s: Session, w: World, g: Ghost, h: int): Out = {
    val w1 = { ...w, activity: w.activity.union(Set({ hash: h, account: s.account, failed: false })) }
    done(Closed, SSubmitted(h), saveW(w1, recordHashStore(loadStore(w1.disk), s.account, h)).world, g)
  }

  /// record: the row only when no row of any account holds the hash, then the hash joins the
  /// attempt (pending save result ignored).
  pure def recordHash(s: Session, w: World, g: Ghost, h: int): Out =
    if (w.logFails) done(Closed, SUnknown(HashOf(h)), w, g)
    else if (w.activity.exists(r => r.hash == h)) done(Closed, SUnknown(NoHash), w, g)
    else recordFresh(s, w, g, h)

  /// broadcast.
  pure def broadcast(s: Session, w: World, g: Ghost, now: int, o: HttpOutcome): Out = {
    val g2 = judged(g, o)
    if (not(s.relayOn)) done(Closed, SUnknown(NoHash), w, g2)
    else match judgeExecute(o) {
      | Hash(h) => recordHash(s, w, g2, h)
      | Indeterminate => done(Closed, SUnknown(NoHash), w, g2)
      | XRefused(r) =>
          done(Reread({ now: now, reason: r }), SRpc, w, { ...g2, outstanding: g2.outstanding.filter(b => b.instance != s.instance) })
    }
  }

  pure def statusRead(s: Session, w: World, g: Ghost, now: int, ans: ChainAnswer): Out = match classPresence(ans) {
    | OnUndeployed => quoteStep(s, now, w, g)
    | OnDeployed => endWith(s, w, g, SFailed(MsgAlreadyDeployed))
    | OnUnknown => endWith(s, w, g, SFailed(MsgStatusUnknown))
  }

  pure def rereadStep(s: Session, w: World, g: Ghost, now: int, reason: Reason, ans: ChainAnswer): Out =
    if (classPresence(ans) == OnDeployed) endWith(s, w, g, SFailed(MsgAlreadyDeployed))
    else done(Closed, SDeclined, declinedW(w, s.account, now, reason), g)

  pure def abandonWorld(s: Session, w: World): World = match s.stage {
    | Reread(rr) => declinedW(w, s.account, rr.now, rr.reason)
    | _ => if (reservedUnsent(s.stage)) forgetW(w, s.account) else w
  }

  /// abandon: Reread declines, Status/Quote forget, anything else (Execute) keeps the hold.
  pure def abandon(s: Session, w: World, g: Ghost): Effect = {
    val w2 = abandonWorld(s, w)
    {
      world: w2,
      ghost: { ...g, lastAbandon: AbandonRecord({
        stage: s.stage,
        beforeHas: hasEntry(loadStore(w.disk).entries, s.account),
        afterHas: hasEntry(loadStore(w2.disk).entries, s.account),
        writable: not(w.writeFails),
      }) },
    }
  }

  pure def unexpected(s: Session, w: World, g: Ghost): Out = {
    val ab = abandon(s, w, g)
    done(Closed, SFailed(MsgUnexpected), ab.world, ab.ghost)
  }

  /// submit_step: the submission's dispatch; any other pair abandons and fails.
  pure def submitStep(s: Session, w: World, g: Ghost, reply: Reply): Out = match s.stage {
    | Offered => if (isConfirm(reply)) confirm(s, w, g, confirmNow(reply)) else unexpected(s, w, g)
    | ReserveChain(now) =>
        if (isClassRead(reply))
          resolve(s, w, readChain(g, bodyOf(reply), s.classHash), now, classOnChain(bodyOf(reply), s.classHash))
        else unexpected(s, w, g)
    | Status(now) => if (isClassRead(reply)) statusRead(s, w, g, now, bodyOf(reply)) else unexpected(s, w, g)
    | Quote(now) => if (isHttp(reply)) quoted(s, w, g, now, httpOf(reply)) else unexpected(s, w, g)
    | Execute(now) => if (isHttp(reply)) broadcast(s, w, g, now, httpOf(reply)) else unexpected(s, w, g)
    | Reread(rr) => if (isClassRead(reply)) rereadStep(s, w, g, rr.now, rr.reason, bodyOf(reply)) else unexpected(s, w, g)
    | _ => unexpected(s, w, g)
  }

  /// SponsoredDeployment::step: the offer's three pairs, else submit_step.
  pure def stepSession(s: Session, w: World, g: Ghost, reply: Reply): Out = match s.stage {
    | Start => if (reply == RStart) startSession(s, w, g) else submitStep(s, w, g, reply)
    | OfferChain =>
        if (isClassRead(reply))
          offerAfter(s, w, readChain(g, bodyOf(reply), s.classHash), classOnChain(bodyOf(reply), s.classHash))
        else submitStep(s, w, g, reply)
    | OfferQuote => if (isHttp(reply)) offerQuoted(s, w, g, httpOf(reply)) else submitStep(s, w, g, reply)
    | _ => submitStep(s, w, g, reply)
  }

  /// SponsoredDeployment::advance: the stage is taken before the core is checked.
  pure def applyAdvance(s: Session, w: World, g: Ghost, reply: Reply): Out =
    if (s.coreEpoch != w.coreEpoch) done(Closed, SFailed(MsgWalletLocked), w, g)
    else stepSession(s, w, g, reply)

  /// SponsoredDeployment::cancel: always closes; abandons only with a live core.
  pure def applyCancel(s: Session, w: World, g: Ghost): Effect =
    if (s.coreEpoch == w.coreEpoch) abandon(s, w, g) else { world: w, ghost: g }

  pure def heldInside(m: MaybeEntry, t: Time): bool = match m {
    | NoEntry => false
    | Found(e) => entryHeld(e, t)
  }

  /// held(core, account): wall time 0, the core's clock; attempt with Undeployed only if held.
  pure def applyHeld(w: World, g: Ghost, a: int): HeldOut = {
    val t = timeAt(w, 0)
    val e = entryOf(loadStore(w.disk).entries, a)
    val inside = heldInside(e, t)
    val r = attemptW(w, g, a, t, OnUndeployed)
    val answer = inside and r.state == AHeld
    val w2 = if (inside) r.world else w
    val g2 = if (inside) r.ghost else g
    { answer: answer, world: w2, ghost: { ...g2, lastHeld: HeldRecord({ answer: answer, entry: e, time: t }) } }
  }

  pure def finish(g: Ghost, d: Disk): Ghost = match g.frozen {
    | NotFrozen => if (loadStore(d).readable) g else { ...g, frozen: FrozenAt(d) }
    | FrozenAt(x) => g
  }

  // ---------------------------------------------------------------- actions
  action commit(w: World, ss: int -> Session, l: Loaded, g: Ghost): bool = all {
    world' = w,
    sessions' = ss,
    loaded' = l,
    ghost' = finish(g, w.disk),
  }

  action runSession(sid: int, reply: Reply): bool = {
    val s = sessions.get(sid)
    val out = applyAdvance(s, world, ghost, reply)
    commit(out.world, sessions.set(sid, { ...s, stage: out.stage, step: out.step }), loaded, out.ghost)
  }

  /// models WalletCore::deploy_sponsorship(plan, strk_balance, now_unix_ms); `sid` is the
  /// returned session handle.
  action WalletCore_deploy_sponsorship(sid: int, plan: Plan, strk_balance: Balance, now_unix_ms: int): bool = all {
    canOpen(sid),
    plan.reviewed,
    balanceInBaseUnits(strk_balance),
    now_unix_ms == world.clock.unixMs,
    commit({ ...world, created: world.created + 1 },
      sessions.put(sid, newSession(plan, strk_balance, now_unix_ms, world.created + 1, world.coreEpoch)), loaded, ghost),
  }

  /// models SponsoredDeployment::advance(reply) with the host's captured obligations.
  action SponsoredDeployment_advance(sid: int, reply: Reply): bool = all {
    sessions.keys().contains(sid),
    startDrivesSession(sessions.get(sid).stage, reply),
    httpAnswersAskedStep(sessions.get(sid).stage, reply),
    executeAnsweredOnce(sessions.get(sid).stage, reply),
    walletUnlockedBeforeExecute(sessions.get(sid), world, reply),
    runSession(sid, reply),
  }

  /// Adversarial host (threat-2): replays, misorders or forges a reply to any session.
  action hostForgesReply(sid: int, reply: Reply): bool = all {
    sessions.keys().contains(sid),
    runSession(sid, reply),
  }

  /// models SponsoredDeployment::cancel().
  action SponsoredDeployment_cancel(sid: int): bool = all {
    sessions.keys().contains(sid),
    val eff = applyCancel(sessions.get(sid), world, ghost)
    commit(eff.world, sessions.set(sid, { ...sessions.get(sid), stage: Closed }), loaded, eff.ghost),
  }

  /// models held(core, account).
  action held(account: int): bool = {
    val h = applyHeld(world, ghost, account)
    commit(h.world, sessions, loaded, h.ghost)
  }

  /// A direct caller (or another process) loads its own copy: PendingDeployments::load.
  action callerLoads: bool = commit(world, sessions, { store: loadStore(world.disk), base: world.disk }, ghost)

  /// models PendingDeployments::reserve(account, time).
  action PendingDeployments_reserve(account: int, time: Time): bool = {
    val r = reserveStore(loaded.store, account, time)
    commit(world, sessions, { ...loaded, store: r.store },
      { ...ghost, lastReserve: ReserveRecord({ account: account, time: time, result: r.result, before: loaded.store, after: r.store }) })
  }

  /// models PendingDeployments::record_hash(account, hash).
  action PendingDeployments_record_hash(account: int, hash: int): bool =
    commit(world, sessions, { ...loaded, store: recordHashStore(loaded.store, account, hash) }, ghost)

  /// models PendingDeployments::record_refusal(account, unix_ms, until).
  action PendingDeployments_record_refusal(account: int, unix_ms: int, until: int): bool =
    commit(world, sessions, { ...loaded, store: recordRefusalStore(loaded.store, account, unix_ms, until) }, ghost)

  /// models PendingDeployments::end_hold(account).
  action PendingDeployments_end_hold(account: int): bool =
    commit(world, sessions, { ...loaded, store: endHoldStore(loaded.store, account) }, ghost)

  /// models PendingDeployments::forget(account).
  action PendingDeployments_forget(account: int): bool =
    commit(world, sessions, { ...loaded, store: forgetStore(loaded.store, account) }, ghost)

  /// models PendingDeployments::save(storage).
  action PendingDeployments_save: bool = {
    val sv = saveW(world, loaded.store)
    commit(sv.world, sessions, if (sv.ok) { ...loaded, base: sv.world.disk } else loaded, ghost)
  }

  /// models PendingDeployments::attempt_state(account, time, on_chain, failed).
  action PendingDeployments_attempt_state(account: int, time: Time, on_chain: OnChain, failed: bool): bool = all {
    loadedCopyCurrent(loaded, world),
    val r = attemptStore(loaded.store, account, time, on_chain, failed)
    commit(world, sessions, { ...loaded, store: r.store },
      { ...ghost, lastAttempt: AttemptRecord({ account: account, onChain: on_chain, result: r.result, before: loaded.store, after: r.store, failedCb: failed }) }),
  }

  /// The shield's caller judges an untrusted quote and keeps what judge_quote returns
  /// (sponsored_shield::judge_quote, authorization).
  action shieldCallerJudgesQuote(reply: ShieldReply): bool =
    commit({ ...world, shieldQuote: shieldJudgeQuote(reply) }, sessions, loaded, ghost)

  // ---------------------------------------------------------------- environment
  action tick(d: int): bool =
    commit({ ...world, clock: { ...world.clock, unixMs: world.clock.unixMs + d, mono: world.clock.mono + d } }, sessions, loaded, ghost)

  action reboot: bool =
    commit({ ...world, clock: { ...world.clock, boot: world.clock.boot + 1, mono: 5 } }, sessions, loaded, ghost)

  action land(account: int, cls: int): bool = all {
    world.chain.get(account) == Empty,
    commit({ ...world, chain: world.chain.set(account, ClassAt(cls)) }, sessions, loaded, ghost),
  }

  action corruptStorage: bool =
    commit({ ...world, disk: Corrupt }, sessions, loaded, { ...ghost, frozen: FrozenAt(Corrupt) })

  action setFaults(writeFails: bool, logFails: bool): bool =
    commit({ ...world, writeFails: writeFails, logFails: logFails }, sessions, loaded, ghost)

  action lockWallet: bool = all {
    world.unlocked,
    commit({ ...world, unlocked: false }, sessions, loaded, ghost),
  }

  action unlockWallet(gen: int): bool = all {
    not(world.unlocked),
    commit({ ...world, unlocked: true, gen: gen }, sessions, loaded, ghost),
  }

  /// The core is dropped (the sessions' weak references die) and the host opens a new, locked
  /// core over the same data directory.
  action destroyCore: bool =
    commit({ ...world, coreEpoch: world.coreEpoch + 1, unlocked: false }, sessions, loaded, ghost)

  action txFailed(h: int): bool = all {
    world.activity.exists(r => r.hash == h and not(r.failed)),
    commit({ ...world, activity: world.activity.map(r => if (r.hash == h) { ...r, failed: true } else r) }, sessions, loaded, ghost),
  }

  // ---------------------------------------------------------------- init / step
  pure val INIT_GHOST: Ghost = {
    outstanding: Set(), lastAttempt: NoAttempt, lastReserve: NoReserve, lastJudged: NoJudged,
    lastRead: NoRead, lastAbandon: NoAbandon, lastHeld: NoHeld, frozen: NotFrozen,
  }

  pure val INIT_DISKS: Set[Disk] = Set(
    Missing,
    Corrupt,
    Doc(List(refusalRecord(2, NOW0, NOW0 + HOUR_MS))),
    Doc(List({ account: 3, since: NOW0 - 1000, holdUntil: HOLD_MS, holdBoot: BootId(1), refused: NotRefused, hash: HashOf(TX_HASH2) })),
    Doc(List(refusalRecord(2, NOW0, NOW0 + HOUR_MS),
             { account: 3, since: NOW0 - 1000, holdUntil: HOLD_MS, holdBoot: BootId(1), refused: NotRefused, hash: HashOf(TX_HASH2) })),
  )

  pure val INIT_ACTIVITY: Set[Set[Row]] = Set(
    Set(),
    Set({ hash: TX_HASH, account: 9, failed: false }),
    Set({ hash: TX_HASH2, account: 3, failed: true }),
  )

  /// The chain as the plans were reviewed, or with account 2 deployed since its review.
  pure val INIT_CHAINS: Set[int -> ChainState] = Set(
    ACCOUNTS.mapBy(a => Empty),
    ACCOUNTS.mapBy(a => if (a == 2) ClassAt(ACCOUNT_CLASS) else Empty),
  )

  action initWith(disk0: Disk, activity0: Set[Row], logFails0: bool, chain0: int -> ChainState): bool = all {
    world' = {
      disk: disk0, activity: activity0, writeFails: false, logFails: logFails0,
      chain: chain0, clock: { unixMs: NOW0, boot: 1, mono: 0 },
      gen: 1, unlocked: true, coreEpoch: 0, created: 0,
      shieldQuote: NoShieldQuote,
    },
    sessions' = Map(),
    loaded' = { store: loadStore(disk0), base: disk0 },
    ghost' = finish(INIT_GHOST, disk0),
  }

  action init: bool = {
    nondet disk0 = INIT_DISKS.oneOf()
    nondet activity0 = INIT_ACTIVITY.oneOf()
    nondet logCoin = 0.to(3).oneOf()
    nondet chain0 = INIT_CHAINS.oneOf()
    // the activity log starts out failing in one trace in four
    initWith(disk0, activity0, logCoin == 0, chain0)
  }

  /// The plans and balances a host opens a session with: an eligible reviewed plan for each
  /// account, and each way out of eligibility or out of the captured obligations.
  pure def openRequests(gen: int): Set[{ plan: Plan, balance: Balance }] = {
    val base = { account: 1, generation: gen, reviewed: true, sponsorable: true, hasRelay: true, classKnown: true }
    ACCOUNTS.map(a => { plan: { ...base, account: a }, balance: BaseUnits(0) }).union(Set(
      { plan: { ...base, classKnown: false }, balance: BaseUnits(0) },
      { plan: { ...base, account: 2, sponsorable: false }, balance: BaseUnits(0) },
      { plan: { ...base, account: 3, hasRelay: false }, balance: BaseUnits(0) },
      { plan: { ...base, generation: gen - 1 }, balance: BaseUnits(0) },
      { plan: { ...base, reviewed: false }, balance: BaseUnits(0) },
      { plan: { ...base, account: 2 }, balance: Unread },
      { plan: { ...base, account: 3 }, balance: BaseUnits(FEE) },
      { plan: base, balance: Malformed },
    ))
  }

  pure val BODIES: Set[Body] = Set(
    ErrorOnly(BudgetExhausted), ErrorOnly(AlreadyAttempted), ErrorOnly(RateLimited),
    ResultOnly(EchoOf(1)), ResultOnly(EchoOf(2)), ResultOnly(EchoOf(3)), ResultOnly(WrongShape),
    ResultOnly(TxHashText(0)), ResultOnly(TxHashText(TX_HASH)), ResultOnly(TxHashText(TX_HASH2)),
    ErrorAndResult,
  )

  pure val HTTP_OUTCOMES: Set[HttpOutcome] =
    Set(Transport, Response({ status: 200, envelopeOk: false, body: ResultOnly(EchoOf(1)) }))
      .union(Set(200, 403, 502).map(st => BODIES.map(b => Response({ status: st, envelopeOk: true, body: b }))).flatten())

  pure val HTTP_REPLIES: Set[Reply] = HTTP_OUTCOMES.map(o => RHttp(o))

  pure val ALL_ANSWERS: Set[ChainAnswer] = Set(AnsClass(ACCOUNT_CLASS), AnsClass(OTHER_CLASS), AnsUndeployed, AnsError)

  /// What an honest host answers for the step it was given: the reply kind the stage asked
  /// for, a chain read that reflects the chain or fails. Forged answers come from
  /// hostForgesReply.
  pure def ok200(b: Body): Reply = RHttp(Response({ status: 200, envelopeOk: true, body: b }))
  pure def refused403(r: Reason): Reply = RHttp(Response({ status: 403, envelopeOk: true, body: ErrorOnly(r) }))

  /// A relay answering a quote: an exact echo, a refusal, a wrong shape, or a lost reply.
  /// Swapped deployments, bad envelopes and 5xx replies come from hostForgesReply.
  pure def quoteReplies(s: Session): Set[Reply] =
    Set(ok200(ResultOnly(EchoOf(s.account))), ok200(ResultOnly(WrongShape)), RHttp(Transport),
        refused403(BudgetExhausted), refused403(AlreadyAttempted), refused403(RateLimited))

  /// A relay answering an execute: a hash, a zero hash, a refusal, or a lost reply.
  pure val EXECUTE_REPLIES: Set[Reply] =
    Set(ok200(ResultOnly(TxHashText(TX_HASH))), ok200(ResultOnly(TxHashText(TX_HASH2))), ok200(ResultOnly(TxHashText(0))),
        RHttp(Transport), refused403(BudgetExhausted), refused403(RateLimited))

  pure def honestReplies(s: Session, w: World): Set[Reply] = match s.stage {
    | Start => Set(RStart)
    | Offered => Set(RConfirm(w.clock.unixMs), RConfirm(0))
    | OfferQuote => quoteReplies(s)
    | Quote(n) => quoteReplies(s)
    | Execute(n) => EXECUTE_REPLIES
    | _ => Set(chainAnswerOf(w.chain.get(s.account)), AnsError).map(b => RRpc({ id: CLASS_READ_ID, body: b }))
  }

  /// The replies of a host, relay and chain that all cooperate: the subset of honestReplies
  /// on the path to a sponsored deployment (or a broadcast the relay refuses). Picked three times in four so that sampling
  /// reaches the end of the submission; honestReplies still offers every other answer.
  pure def cooperativeReplies(s: Session, w: World): Set[Reply] = match s.stage {
    | Start => Set(RStart)
    | Offered => Set(RConfirm(w.clock.unixMs))
    | OfferQuote => Set(ok200(ResultOnly(EchoOf(s.account))))
    | Quote(n) => Set(ok200(ResultOnly(EchoOf(s.account))))
    | Execute(n) => Set(ok200(ResultOnly(TxHashText(TX_HASH))), ok200(ResultOnly(TxHashText(TX_HASH2))), refused403(BudgetExhausted))
    | _ => Set(RRpc({ id: CLASS_READ_ID, body: chainAnswerOf(w.chain.get(s.account)) }))
  }

  /// Shield quotes: a valid one and each single deviation the judges tell apart.
  pure def shieldReplies(nowS: int): Set[ShieldReply] = {
    val base = { status: 200, envelopeOk: true, version: 1, caller: CallerPaymaster, bound: true,
                 after: nowS - 60, before: nowS + 600, fee: StrkFee(5) }
    Set(base, { ...base, version: 2 }, { ...base, version: 3 }, { ...base, caller: CallerZero },
        { ...base, caller: CallerAny }, { ...base, bound: false }, { ...base, status: 502 },
        { ...base, envelopeOk: false }, { ...base, fee: BadFee }, { ...base, fee: NoFeeField },
        { ...base, before: nowS + 5 }, { ...base, before: nowS + 10 }, { ...base, after: nowS },
        { ...base, before: U64_MAX + 1 })
  }

  /// Every reply a misbehaving host could send.
  pure def forgedReplies(w: World): Set[Reply] =
    Set(RStart, RConfirm(w.clock.unixMs), RConfirm(0), RConfirm(U64_MAX))
      .union(Set(CLASS_READ_ID, WRONG_RPC_ID).map(id => ALL_ANSWERS.map(b => RRpc({ id: id, body: b }))).flatten())
      .union(HTTP_REPLIES)

  action step: bool = any {
    // the host answers the step a session gave it
    all {
      sessions.keys().size() > 0,
      nondet sid = SIDS.oneOf()
      all {
        sessions.keys().contains(sid),
        sessions.get(sid).stage != Closed,
        nondet coin = 0.to(3).oneOf()
        nondet reply = (if (coin > 0) cooperativeReplies(sessions.get(sid), world)
                        else honestReplies(sessions.get(sid), world)).oneOf()
        SponsoredDeployment_advance(sid, reply)
      }
    },
    // everything else: disruptions, a direct store caller, the environment
    any {
    // the host opens a session on the Deploy screen
    {
      nondet sid = SIDS.oneOf()
      all {
        canOpen(sid),
        nondet request = openRequests(world.gen).oneOf()
        nondet now = Set(0, world.clock.unixMs).oneOf()
        WalletCore_deploy_sponsorship(sid, request.plan, request.balance, now)
      }
    },
    // a direct caller of the pending store (or another process)
    {
      nondet account = ACCOUNTS.oneOf()
      nondet unixMs = Set(0, world.clock.unixMs).oneOf()
      nondet onChain = Set(OnDeployed, OnUndeployed, OnUnknown).oneOf()
      nondet failed = Bool.oneOf()
      nondet hash = Set(0, TX_HASH).oneOf()
      nondet until = Set(world.clock.unixMs, world.clock.unixMs + HOUR_MS).oneOf()
      any {
        callerLoads,
        PendingDeployments_reserve(account, timeAt(world, unixMs)),
        PendingDeployments_record_hash(account, hash),
        PendingDeployments_record_refusal(account, unixMs, until),
        PendingDeployments_end_hold(account),
        PendingDeployments_forget(account),
        PendingDeployments_save,
        PendingDeployments_attempt_state(account, timeAt(world, unixMs), onChain, failed),
      }
    },
    // cancellation and the hold guard
    {
      nondet sid = SIDS.oneOf()
      nondet account = ACCOUNTS.oneOf()
      any {
        SponsoredDeployment_cancel(sid),
        held(account),
      }
    },
    // the environment: clocks, chain, storage, activity, wallet, forged replies, the shield
    any {
      { nondet d = Set(1000, HOLD_MS, HOUR_MS, DAY_MS).oneOf() tick(d) },
      reboot,
      {
        nondet account = ACCOUNTS.oneOf()
        nondet cls = Set(ACCOUNT_CLASS, OTHER_CLASS).oneOf()
        land(account, cls)
      },
      corruptStorage,
      {
        nondet writeFails = Bool.oneOf()
        nondet logFails = Bool.oneOf()
        setFaults(writeFails, logFails)
      },
      lockWallet,
      { nondet gen = Set(world.gen, world.gen + 1).oneOf() unlockWallet(gen) },
      destroyCore,
      { nondet h = Set(TX_HASH, TX_HASH2).oneOf() txFailed(h) },
      all {
        sessions.keys().size() > 0,
        nondet sid = SIDS.oneOf()
        nondet reply = forgedReplies(world).oneOf()
        hostForgesReply(sid, reply)
      },
      { nondet shieldReply = shieldReplies(world.clock.unixMs / 1000).oneOf() shieldCallerJudgesQuote(shieldReply) },
    },
    },
  }

  // ---------------------------------------------------------------- views for properties
  val diskUnreadable: bool = not(loadStore(world.disk).readable)

  def diskMarker(a: int): bool = loadStore(world.disk).entries.select(e => e.account == a and isMarker(e)).length() > 0

  def diskRefusal(a: int): bool = loadStore(world.disk).entries.select(e => e.account == a and not(isMarker(e))).length() > 0

  def stepIs(st: Step): bool = sessions.keys().exists(k => sessions.get(k).step == st)

  pure def isSubmitted(st: Step): bool = match st {
    | SSubmitted(h) => true
    | _ => false
  }

  pure def unknownWithHash(st: Step): bool = match st {
    | SUnknown(h) => h != NoHash
    | _ => false
  }

  pure def isReread(st: Stage): bool = match st {
    | Reread(rr) => true
    | _ => false
  }

  pure def holdEndedEarly(a: AttemptLog): bool = match a {
    | AttemptRecord(r) => r.before != r.after and hasEntry(r.after.entries, r.account) and r.result == AMayLand
    | NoAttempt => false
  }

  pure def cancelForgot(a: AbandonLog): bool = match a {
    | AbandonRecord(r) => reservedUnsent(r.stage) and r.beforeHas and not(r.afterHas)
    | NoAbandon => false
  }

  // ---------------------------------------------------------------- observations
  /// A session offered sponsorship and waits for Confirm.
  observation sponsorship_offered: bool = sessions.keys().exists(k => sessions.get(k).stage == Offered)

  /// An earlier attempt held the account, so the offer said Held and closed.
  observation held_offer_closed: bool = stepIs(SOffer(HeldOffer))

  /// The relay's hash was recorded and the session reported Submitted.
  observation deployment_submitted: bool = sessions.keys().exists(k => isSubmitted(sessions.get(k).step))

  /// The broadcast's outcome is unknown and no hash is named (lost reply or duplicate hash).
  observation outcome_unknown_without_hash: bool = stepIs(SUnknown(NoHash))

  /// The activity log failed, so the unknown outcome names the hash.
  observation outcome_unknown_with_hash: bool = sessions.keys().exists(k => unknownWithHash(sessions.get(k).step))

  /// The sponsor declined and its refusal window was recorded.
  observation declined_with_refusal_window: bool =
    sessions.keys().exists(k => sessions.get(k).step == SDeclined and diskRefusal(sessions.get(k).account))

  /// The sponsor declined and nothing about the account was kept.
  observation declined_and_forgotten: bool =
    sessions.keys().exists(k => sessions.get(k).step == SDeclined and not(hasEntry(loadStore(world.disk).entries, sessions.get(k).account)))

  /// The submission found the account already deployed.
  observation already_deployed_reported: bool = stepIs(SFailed(MsgAlreadyDeployed))

  /// The deployment status read failed, so the submission stopped.
  observation status_unknown_reported: bool = stepIs(SFailed(MsgStatusUnknown))

  /// A reply the step did not ask for failed the session.
  observation unexpected_reply_failed: bool = stepIs(SFailed(MsgUnexpected))

  /// The wallet was locked or changed generation during the session.
  observation wallet_locked_failed: bool = stepIs(SFailed(MsgWalletLocked))

  /// The relay refused the broadcast and the chain is being read again.
  observation refused_broadcast_rereading: bool = sessions.keys().exists(k => isReread(sessions.get(k).stage))

  /// A failed attempt transaction ended the hold early but kept the marker.
  observation hold_ended_marker_kept: bool = holdEndedEarly(ghost.lastAttempt)

  /// A full (or unreadable) store refused a new reservation.
  observation reservation_refused_full: bool = match ghost.lastReserve {
    | ReserveRecord(r) => r.result == Full
    | NoReserve => false
  }

  /// Cancelling (or an unexpected reply) before the broadcast forgot the reservation.
  observation cancel_forgot_reservation: bool = cancelForgot(ghost.lastAbandon)

  /// A caller's copy holds more entries than the limit (record_refusal has no capacity check);
  /// saved, it would load unreadable.
  observation caller_copy_over_limit: bool = loaded.store.entries.length() > LIMIT

  /// A possibly-landed broadcast's marker outlived its hold.
  observation marker_outlived_hold: bool =
    ghost.outstanding.exists(b => loadStore(world.disk).entries.select(e =>
      e.account == b.account and isMarker(e) and not(entryHeld(e, world.clock))).length() > 0)

  /// The shield caller holds a quote still live with the 10-second margin.
  observation shield_quote_live: bool = match world.shieldQuote {
    | ShieldQuoteOf(x) => quoteLive(x.quote, world.clock.unixMs / 1000, 10)
    | NoShieldQuote => false
  }

  /// The shield caller holds an accepted quote whose window no longer allows execution.
  observation shield_quote_not_live: bool = match world.shieldQuote {
    | ShieldQuoteOf(x) => not(quoteLive(x.quote, world.clock.unixMs / 1000, 10))
    | NoShieldQuote => false
  }

  // ---------------------------------------------------------------- invariants
  /// Two possibly-landed sponsored broadcasts for one account would make the sponsor pay twice.
  invariant at_most_one_live_broadcast: bool =
    ghost.outstanding.forall(b1 => ghost.outstanding.forall(b2 =>
      b1.account == b2.account implies b1.instance == b2.instance))

  /// A broadcast that may still land must keep its durable marker until the chain shows a class,
  /// or the account would be offered (and pay for) a second deployment.
  invariant outstanding_broadcast_keeps_marker: bool =
    ghost.outstanding.forall(b =>
      world.chain.get(b.account) != Empty or diskUnreadable or diskMarker(b.account))

  /// A session past reservation must have a durable marker before the relay hears anything,
  /// or a crash would forget an attempt that may land.
  invariant outbound_steps_have_durable_marker: bool =
    sessions.keys().forall(k =>
      isOutbound(sessions.get(k).stage) implies
        (world.chain.get(sessions.get(k).account) != Empty or diskUnreadable or diskMarker(sessions.get(k).account)))

  /// The broadcast must carry exactly the deployment the relay's quote echoed, or the sponsor
  /// could deploy a deployment the wallet never checked.
  invariant broadcast_matches_accepted_quote: bool =
    ghost.outstanding.forall(b => b.data != NullData and b.data == b.echo)

  /// A loaded copy with two entries for one account would let reserve and forget disagree.
  invariant store_accounts_unique: bool =
    loaded.store.entries.indices().forall(i => loaded.store.entries.indices().forall(j =>
      i != j implies loaded.store.entries.nth(i).account != loaded.store.entries.nth(j).account))

  /// One relay hash filed twice would charge the sponsor's deploy row twice.
  invariant activity_hash_unique: bool =
    world.activity.forall(r1 => world.activity.forall(r2 => r1.hash == r2.hash implies r1 == r2))

  /// An unreadable store must never be overwritten, or a hidden attempt is erased.
  invariant unreadable_store_never_written: bool = match ghost.frozen {
    | NotFrozen => true
    | FrozenAt(d) => world.disk == d
  }

  pure def heldAnswerOk(h: HeldLog): bool = match h {
    | NoHeld => true
    | HeldRecord(r) => r.answer implies heldEntryOk(r.entry, r.time)
  }
  pure def heldEntryOk(m: MaybeEntry, t: Time): bool = match m {
    | NoEntry => false
    | Found(e) => e.refused == NotRefused and e.holdUntil > 0 and e.holdBoot == BootId(t.boot) and t.mono < e.holdUntil
  }

  /// `held` says yes only for a non-refusal entry held in this boot, or self-paid deploys are blocked wrongly.
  invariant held_answer_matches_entry: bool = heldAnswerOk(ghost.lastHeld)

  pure def attemptDeletesOk(a: AttemptLog): bool = match a {
    | NoAttempt => true
    | AttemptRecord(r) => (r.result == ADeployed) implies (r.onChain == OnDeployed and not(hasEntry(r.after.entries, r.account)))
  }
  /// A Deployed verdict must delete the entry and only follow the account's own class on chain.
  invariant attempt_deployed_deletes_entry: bool = attemptDeletesOk(ghost.lastAttempt)

  pure def holdOfMaybe(m: MaybeEntry): int = match m {
    | NoEntry => 0
    | Found(e) => e.holdUntil
  }
  pure def holdEndOk(a: AttemptLog): bool = match a {
    | NoAttempt => true
    | AttemptRecord(r) =>
        (holdOfMaybe(entryOf(r.before.entries, r.account)) > 0 and hasEntry(r.after.entries, r.account)
          and holdOfMaybe(entryOf(r.after.entries, r.account)) == 0)
          implies (r.onChain == OnUndeployed and r.failedCb)
  }
  /// A hold may end early only for a failed transaction while the chain shows the address empty.
  invariant hold_ends_early_only_on_failed_empty: bool = holdEndOk(ghost.lastAttempt)

  pure def mayLandKeepsOk(a: AttemptLog): bool = match a {
    | NoAttempt => true
    | AttemptRecord(r) => (r.result == AMayLand) implies markerOf(entryOf(r.after.entries, r.account))
  }
  /// An attempt that may land keeps its marker, so the account is never offered again.
  invariant attempt_mayland_keeps_marker: bool = mayLandKeepsOk(ghost.lastAttempt)

  pure def reserveExistsOk(l: ReserveLog): bool = match l {
    | NoReserve => true
    | ReserveRecord(r) => (r.result == Exists) implies (hasEntry(r.before.entries, r.account) and r.after == r.before)
  }
  /// Exists must leave the earlier attempt untouched so it is resolved, not repeated.
  invariant reserve_exists_changes_nothing: bool = reserveExistsOk(ghost.lastReserve)

  pure def shedOk(r: { account: int, time: Time, result: ReserveResult, before: Store, after: Store }): bool =
    r.before.entries.foldl(true, (ok, e) => ok and (hasEntry(r.after.entries, e.account) or not(keepOnReserve(e, r.time.unixMs))))
  pure def reserveShedOk(l: ReserveLog): bool = match l {
    | NoReserve => true
    | ReserveRecord(r) => shedOk(r)
  }
  /// Reserve sheds only expired refusal records; dropping a marker would allow a double deploy.
  invariant reserve_sheds_only_expired_refusals: bool = reserveShedOk(ghost.lastReserve)

  pure def newHoldOk(l: ReserveLog): bool = match l {
    | NoReserve => true
    | ReserveRecord(r) => (r.result == Reserved) implies heldEntryOk(entryOf(r.after.entries, r.account), r.time)
  }
  /// A fresh reservation must hold the account, or a concurrent self-paid deploy may run.
  invariant new_reservation_holds: bool = newHoldOk(ghost.lastReserve)

  pure def fullOk(l: ReserveLog): bool = match l {
    | NoReserve => true
    | ReserveRecord(r) =>
        ((r.result == Full) implies not(hasEntry(r.after.entries, r.account)))
          and ((r.result == Reserved) implies (r.before.readable and r.after.entries.length() <= LIMIT))
  }
  /// A full or unreadable store refuses instead of adding beyond the limit.
  invariant full_store_refuses_without_evicting: bool = fullOk(ghost.lastReserve)

  pure def abandonOk(l: AbandonLog): bool = match l {
    | NoAbandon => true
    | AbandonRecord(r) =>
        ((reservedUnsent(r.stage) and r.writable) implies not(r.afterHas))
          and (isExecute(r.stage) implies r.afterHas == r.beforeHas)
  }
  /// Cancel forgets an unsent reservation and keeps a sent broadcast's marker.
  invariant cancel_forgets_only_unsent: bool = abandonOk(ghost.lastAbandon)

  pure def judgedOk(l: JudgedLog): bool = match l {
    | NoJudged => true
    | JudgedRecord(r) => lostOutcome(r.outcome) implies r.classified == Lost
  }
  pure def lostOutcome(o: HttpOutcome): bool = match o {
    | Transport => true
    | Response(r) => r.status >= 500 or not(r.envelopeOk) or r.body == ErrorAndResult
  }
  /// A 5xx, transport failure or bad envelope must never be trusted as a refusal or result.
  invariant lost_replies_never_trusted: bool = judgedOk(ghost.lastJudged)

  pure def readOk(l: ReadLog): bool = match l {
    | NoRead => true
    | ReadRecord(r) => (r.verdict == OnDeployed) iff (r.answer == AnsClass(r.expected))
  }
  pure def shieldHeldOk(h: ShieldHeld): bool = match h {
    | NoShieldQuote => true
    | ShieldQuoteOf(x) =>
        x.reply.status >= 200 and x.reply.status < 300 and x.reply.envelopeOk and x.reply.bound
          and x.reply.caller == CallerPaymaster and (x.reply.version == 1 or x.reply.version == 2)
          and x.reply.fee != BadFee and x.quote.before <= U64_MAX
          and x.quote.after == x.reply.after and x.quote.before == x.reply.before
  }
  /// A kept shield quote must be bound to the reviewed account and calls with a restricted
  /// caller, or the sponsor could execute calls the person never approved.
  invariant shield_quote_bound_to_reviewed_calls: bool = shieldHeldOk(world.shieldQuote)

  /// After the relay refuses a broadcast the session asks for a fresh chain read and no longer
  /// counts the broadcast as possibly landed; otherwise a refusal could be recorded blind.
  invariant refused_broadcast_reads_chain_again: bool =
    sessions.keys().forall(k =>
      isReread(sessions.get(k).stage) implies
        (sessions.get(k).step == SRpc and ghost.outstanding.forall(b => b.instance != sessions.get(k).instance)))

  /// Deployed only for the account's own class; anything else must not delete the attempt.
  invariant class_verdict_requires_own_class: bool = readOk(ghost.lastRead)
}
