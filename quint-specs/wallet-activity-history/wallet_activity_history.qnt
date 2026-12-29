module wallet_activity_history {
  // Wallet activity history: the persisted activity log (activity.v1.json, one row set per
  // account scope plus sync records), the in-memory ActivityLog.stuck flag, the per-book
  // Starkscan cooldown (retry_at), the host-held PendingMerge, the sans-IO HistoryScan and the
  // host-held activity filter.
  //
  // Abstractions: hashes are felt values (padding equality is exact int equality); a row's
  // token/counterparty/amount leg key is `leg`; MAX_ENTRIES_PER_SCOPE (200), MAX_ACTIVITY_SCOPES
  // (50), the byte budget (MAX_FILE_BYTES, counted here in rows), quarantine slots (1000),
  // MAX_ALERTS_PER_DRAIN (5) and MAX_HISTORY_ENTRIES (25) are scaled down so retention runs.

  // ---------------------------------------------------------------- types

  type Status = Pending | Preconfirmed | Accepted | Rejected | Reverted
  type Notice = NoNotice | NoticePending | NoticeDelivered
  type Origin = WalletOrigin | Discovered
  type Direction = DirIn | DirOut | DirNone
  type Kind = KTransfer | KInvoke
  type Counterparty = NoCounterparty | CounterpartyOf(int)
  type Relay = NoRelay | RelayUntil(int)
  type Fee = NoFee | FeePaid(int)
  type UserFee = NoUserFee | GaslessFee({ signed: int, amount: int })

  type Entry = {
    account: str,
    hash: int,
    leg: int,
    birth: int, // ghost identity, stable across relay settlement
    status: Status,
    notice: Notice,
    origin: Origin,
    direction: Direction,
    kind: Kind,
    zeroAmount: bool,
    untracked: bool,
    counterparty: Counterparty,
    seen: bool,
    finalized: bool,
    notFound: int,
    submittedAt: int,
    relay: Relay,
    feePaid: Fee,
    sponsored: bool,
    userFee: UserFee,
    chargedRead: bool,
    valid: bool
  }

  type Sync = NeverSynced | Synced({ at: int, unavailable: bool })
  type Log = { scopes: str -> Set[Entry], sync: str -> Sync }
  type FileState = Missing | Valid | Corrupt
  type Fs = {
    file: FileState,
    disk: Log,
    quarantined: int,
    renameOk: bool,
    writeOk: bool,
    overwroteCorrupt: bool
  }
  type Loaded = { log: Log, stuck: bool, fs: Fs }
  type Kept = NoKept | KeptRow({ scope: str, hash: int })
  type Fitted = Unfit | Fits(Log)
  type Saved = { fs: Fs, ok: bool }
  type MaybeEntry = NoEntry | SomeEntry(Entry)
  type MaybeRow = NoRow | SomeRow({ scope: str, e: Entry })
  type Tier = NoTier | Fast | Slow
  type Observation = ObsUnknown | ObsNotFound | ObsFound({ status: Status, finalized: bool, seen: bool })
  type StatusResult = NoStatus | SomeStatus(Status)
  type Charge = NoCharge | ChargeOf(int)
  type RetryAfter = NoRetryAfter | RetryAfterMs(int)
  type Cooldown = NoCooldown | CooldownMs(int)
  type Outcome = PageAnswered(Set[Entry]) | HttpFailed({ status: int, retryAfter: RetryAfter })
  type MergeRec = { scope: str, rows: Set[Entry], reads: Set[int], now: int }
  type MergeSlot = NoMerge | HeldMerge(MergeRec)
  type ScanPhase = SLatest | SToken(int) | SDating | SRestart | SDone
  type ReplyResult = ROk | RNodeError | RTransport
  type Reply = { id: int, result: ReplyResult }
  type ScanRec = {
    phase: ScanPhase,
    outstanding: Set[int],
    nextId: int,
    firstId: int,
    tokens: int,
    counted: Set[int],
    failed: Set[int]
  }
  type ScanSlot = NoScan | Scanning(ScanRec)
  type ScanResult = NotFinished | Finished(Set[int])
  type StatusFilter = AllStatuses | OnlyStatus(Status)
  type Ui = { scope: str, status: StatusFilter }
  type Race = NoSnapshot | Snapshot(Fs)
  type IfAbsent = IfAbsentNone | IfAbsentWritten | IfAbsentHeld | IfAbsentNotKeepable
  type RowKey = { scope: str, hash: int, leg: int }
  type ReadAnswer = {
    rows: Set[Entry],
    unavailable: bool,
    failedAnywhere: bool,
    wantsFee: bool,
    wantsChargedFee: bool,
    feeBackfill: Set[int],
    relayPending: bool,
    historyDue: bool,
    starkscanRequest: bool,
    mergeRequests: Set[int],
    scanFinish: ScanResult
  }

  type LastOp =
    | OpInit
    | OpOther
    | OpRead(ReadAnswer)
    | OpRecordHeld({ scope: str, hash: int })
    | OpRecorded({ scope: str, hash: int, saved: bool, evicted: bool })
    | OpIfAbsent({ scope: str, hash: int, result: IfAbsent })
    | OpForgot({ scope: str, hash: int, saved: bool })
    | OpObserved({ scope: str, hash: int, obs: Observation, result: StatusResult })
    | OpRetired({ scope: str, now: int, count: int })
    | OpDrained({ scope: str, taken: Set[Entry], messages: Set[str] })
    | OpSettled({ scope: str, message: int, tx: int, ok: bool })
    | OpFeeRecorded({ scope: str, hash: int, ok: bool })
    | OpPaidRecipients({ net: str, cap: int, result: List[int] })
    | OpStarkscanFailed({ now: int, cooldown: int })
    | OpMergeStaged
    | OpMergeFinished({ scope: str, now: int, saved: bool })
    | OpMarkedUnavailable({ scope: str, now: int, saved: bool })
    | OpScanStale
    | OpRemoved
    | OpRemovalFailed
    | OpInvalidRecord
    | OpCorrupted
    | OpForeignWrite
    | OpRendered(Set[Entry])

  type Ghost = {
    tick: int,
    prev: Log,
    last: LastOp,
    handedOut: Set[RowKey],
    submitted: Set[(str, int)]
  }

  // ---------------------------------------------------------------- constants

  pure val SCOPES: Set[str] = Set("A", "B", "C")
  /// "X" stands for an account id that is not canonical for its network.
  pure val ACCOUNT_IDS: Set[str] = Set("A", "B", "C", "X")
  pure val NETWORKS: Set[str] = Set("SN_MAIN", "SN_SEPOLIA")
  pure val HASHES: Set[int] = Set(1, 2, 3)
  pure val STATUSES: Set[Status] = Set(Pending, Preconfirmed, Accepted, Rejected, Reverted)
  pure val BOOLS: Set[bool] = Set(false, true)
  pure val MAX_ROWS: int = 3            // MAX_ENTRIES_PER_SCOPE = 200 (store.rs:45)
  pure val MAX_SCOPES: int = 2          // MAX_ACTIVITY_SCOPES = 50 (retention.rs:21)
  pure val MAX_FILE_ROWS: int = 5       // MAX_FILE_BYTES byte budget (store.rs:46)
  pure val MAX_QUARANTINE: int = 2      // quarantine slots n < 1000 (store.rs:192)
  pure val MAX_ALERTS_PER_DRAIN: int = 1 // 5 (observation.rs:25)
  pure val NOT_FOUND_FAILURE_THRESHOLD: int = 3
  pure val UNRESOLVED_WINDOW_MS: int = 3600000
  pure val L1_FINALITY_WINDOW_MS: int = 604800000
  pure val HISTORY_FRESH_MS: int = 300000
  pure val HISTORY_RETRY_MS: int = 60000
  pure val DEFAULT_COOLDOWN_MS: int = 30000
  pure val MAX_COOLDOWN_MS: int = 300000
  /// Abstract identity of the Transfer selector 0x99cd8bde…96e9 (transfer_event.rs:13).
  pure val TRANSFER_EVENT_KEY: int = 1
  pure val GASLESS_CAP: int = 3
  pure val EXECUTE_BEFORE: int = 1790000600
  pure val BIG: int = 10000000000000
  pure val ITER: Set[int] = 0.to(8)

  pure val RECORD_TIMES: Set[int] = Set(0, 1000, 61000)
  pure val TIMES: Set[int] = Set(0, 1000, 61000, 3601000, 604801000)
  pure val NOW_PICKS: Set[int] = Set(-1, 0, 1000, 61000, 301000, 3601000)
  pure val PARTIES: Set[Counterparty] = Set(NoCounterparty, CounterpartyOf(0), CounterpartyOf(7), CounterpartyOf(8))
  pure val RELAYS: Set[Relay] = Set(NoRelay, RelayUntil(EXECUTE_BEFORE))
  pure val CHARGES: Set[Charge] = Set(NoCharge, ChargeOf(0), ChargeOf(1), ChargeOf(GASLESS_CAP), ChargeOf(GASLESS_CAP + 1))
  pure val HTTP_STATUSES: Set[int] = Set(0, 200, 404, 429, 503)
  pure val RETRY_AFTERS: Set[RetryAfter] = Set(NoRetryAfter, RetryAfterMs(12000), RetryAfterMs(900000))
  pure val OBSERVATIONS: Set[Observation] =
    Set(ObsUnknown, ObsNotFound).union(
      STATUSES.map(s => BOOLS.map(f => BOOLS.map(n => ObsFound({ status: s, finalized: f, seen: n }))).flatten()).flatten())
  pure val STATUS_FILTERS: Set[StatusFilter] = Set(AllStatuses).union(STATUSES.map(s => OnlyStatus(s)))

  pure def maxI(a: int, b: int): int = if (a > b) a else b
  pure def minI(a: int, b: int): int = if (a < b) a else b
  pure def satSub(a: int, b: int): int = if (a > b) a - b else 0
  pure def netOf(s: str): str = if (s == "C") "SN_SEPOLIA" else "SN_MAIN"
  pure def scoped(a: str): bool = SCOPES.contains(a)

  pure def mkEntry(a: str, h: int, leg: int, st: Status, org: Origin, kind: Kind, dir: Direction,
                   zero: bool, untracked: bool, party: Counterparty, sub: int, relay: Relay,
                   sponsored: bool, userFee: UserFee, valid: bool): Entry =
    { account: a, hash: h, leg: leg, birth: 0, status: st, notice: NoNotice, origin: org, direction: dir,
      kind: kind, zeroAmount: zero, untracked: untracked, counterparty: party, seen: false,
      finalized: false, notFound: 0, submittedAt: sub, relay: relay, feePaid: NoFee,
      sponsored: sponsored, userFee: userFee, chargedRead: false, valid: valid }

  // On-chain row templates; "SELF" is replaced by the scope the rows are applied to.
  pure val CH_OUT: Entry = mkEntry("SELF", 1, 1, Accepted, Discovered, KTransfer, DirOut, false, false, CounterpartyOf(7), 1000, NoRelay, false, NoUserFee, true)
  pure val CH_IN: Entry = mkEntry("SELF", 2, 1, Accepted, Discovered, KTransfer, DirIn, false, false, CounterpartyOf(8), 61000, NoRelay, false, NoUserFee, true)
  pure val CH_IN_UNTRACKED: Entry = mkEntry("SELF", 2, 2, Accepted, Discovered, KTransfer, DirIn, false, true, CounterpartyOf(8), 61000, NoRelay, false, NoUserFee, true)
  pure val CH_ZERO: Entry = mkEntry("SELF", 3, 1, Accepted, Discovered, KTransfer, DirOut, true, false, CounterpartyOf(8), 301000, NoRelay, false, NoUserFee, true)
  pure val CH_OUT_UNTRACKED: Entry = mkEntry("SELF", 3, 2, Accepted, Discovered, KTransfer, DirOut, false, true, CounterpartyOf(8), 301000, NoRelay, false, NoUserFee, true)
  pure val CH_WALLET: Entry = mkEntry("SELF", 3, 3, Accepted, WalletOrigin, KTransfer, DirOut, false, false, CounterpartyOf(7), 1000, NoRelay, false, NoUserFee, true)
  pure val CH_FOREIGN: Entry = mkEntry("B", 1, 2, Accepted, Discovered, KTransfer, DirIn, false, false, CounterpartyOf(7), 1000, NoRelay, false, NoUserFee, true)
  pure val CH_INVALID: Entry = mkEntry("SELF", 2, 3, Accepted, Discovered, KTransfer, DirIn, false, false, CounterpartyOf(7), 1000, NoRelay, false, NoUserFee, false)
  pure val ROW_SETS: Set[Set[Entry]] = Set(
    Set(),
    Set(CH_OUT),
    Set(CH_OUT, CH_IN),
    Set(CH_IN_UNTRACKED, CH_ZERO),
    Set(CH_OUT_UNTRACKED, CH_OUT),
    Set(CH_WALLET),
    Set(CH_FOREIGN, CH_IN),
    Set(CH_INVALID, CH_OUT)
  )
  pure val OUTCOMES: Set[Outcome] =
    ROW_SETS.map(r => PageAnswered(r)).union(
      HTTP_STATUSES.map(st => RETRY_AFTERS.map(ra => HttpFailed({ status: st, retryAfter: ra }))).flatten())

  pure val EMPTY_LOG: Log = {
    scopes: SCOPES.mapBy(s => Set()),
    sync: SCOPES.mapBy(s => NeverSynced)
  }

  // ---------------------------------------------------------------- log helpers

  pure def allRows(l: Log): Set[Entry] = SCOPES.map(s => l.scopes.get(s)).flatten()
  pure def totalRows(l: Log): int = SCOPES.fold(0, (n, s) => n + l.scopes.get(s).size())
  pure def scopeRows(l: Log, a: str): Set[Entry] = if (scoped(a)) l.scopes.get(a) else Set()
  pure def withScope(l: Log, a: str, rows: Set[Entry]): Log = l.with("scopes", l.scopes.set(a, rows))

  /// valid(entry, scope) on load (store.rs:142-188): invalid rows and rows of another scope drop.
  pure def dropInvalid(l: Log): Log =
    l.with("scopes", SCOPES.mapBy(s => l.scopes.get(s).filter(e => e.valid and e.account == s)))

  /// Corrupt, wrong-version or oversized file (store.rs:218-235).
  pure def unreadable(fs: Fs): bool =
    fs.file == Corrupt or (fs.file == Valid and totalRows(fs.disk) > MAX_FILE_ROWS)

  /// The log as a load would read it, without the quarantine side effect.
  pure def view(fs: Fs): Log =
    if (unreadable(fs)) EMPTY_LOG else if (fs.file == Valid) dropInvalid(fs.disk) else EMPTY_LOG

  /// load_log (store.rs:218): resets stuck, quarantines an unreadable file, reads it as empty.
  pure def loadLog(fs: Fs): Loaded =
    if (unreadable(fs)) {
      if (fs.renameOk and fs.quarantined < MAX_QUARANTINE)
        { log: EMPTY_LOG, stuck: false, fs: fs.with("file", Missing).with("quarantined", fs.quarantined + 1) }
      else
        { log: EMPTY_LOG, stuck: true, fs: fs }
    } else if (fs.file == Valid) {
      { log: dropInvalid(fs.disk), stuck: false, fs: fs }
    } else {
      { log: EMPTY_LOG, stuck: false, fs: fs }
    }

  // ---------------------------------------------------------------- retention (retention.rs)

  pure def isOwed(e: Entry): bool = match e.notice {
    | NoticePending => true
    | NoticeDelivered => false
    | NoNotice => e.status == Pending or e.status == Preconfirmed
  }

  /// keep_order: owed first, then wallet origin, then newest.
  pure def keepScore(e: Entry): int =
    (if (isOwed(e)) 2 * BIG else 0) + (if (e.origin == WalletOrigin) BIG else 0) + e.submittedAt

  pure def worstOf(rows: Set[Entry]): MaybeEntry =
    rows.fold(NoEntry, (acc, e) => match acc {
      | NoEntry => SomeEntry(e)
      | SomeEntry(w) => if (keepScore(e) < keepScore(w)) SomeEntry(e) else acc
    })

  pure def dropOne(rows: Set[Entry], m: MaybeEntry): Set[Entry] = match m {
    | NoEntry => rows
    | SomeEntry(w) => rows.exclude(Set(w))
  }

  /// keep_best(rows, limit): the best `limit` rows by keep_order.
  pure def keepBest(rows: Set[Entry], limit: int): Set[Entry] =
    ITER.fold(rows, (acc, i) => if (acc.size() > limit) dropOne(acc, worstOf(acc)) else acc)

  pure def scopeScore(rows: Set[Entry]): int =
    (if (rows.exists(e => isOwed(e))) 2 * BIG else 0) + rows.fold(0, (m, e) => maxI(m, e.submittedAt))

  /// within_scope_limit: the written scope stays, the weakest other scopes are dropped.
  pure def withinScopeLimit(scopes: str -> Set[Entry], written: str): str -> Set[Entry] =
    ITER.fold(scopes, (acc, i) => {
      val others = SCOPES.filter(s => s != written and acc.get(s).size() > 0)
      if (others.size() + 1 <= MAX_SCOPES) acc
      else {
        val victim = others.fold("", (v, s) =>
          if (v == "") s else if (scopeScore(acc.get(s)) < scopeScore(acc.get(v))) s else v)
        acc.set(victim, Set())
      }
    })

  pure def isKept(k: Kept, s: str, e: Entry): bool = match k {
    | NoKept => false
    | KeptRow(r) => r.scope == s and r.hash == e.hash
  }

  pure def worstRow(l: Log, k: Kept): MaybeRow =
    SCOPES.fold(NoRow, (acc, s) =>
      l.scopes.get(s).filter(e => not(isKept(k, s, e))).fold(acc, (a, e) => match a {
        | NoRow => SomeRow({ scope: s, e: e })
        | SomeRow(w) => if (keepScore(e) < keepScore(w.e)) SomeRow({ scope: s, e: e }) else a
      }))

  pure def shed(l: Log, k: Kept): Log = match worstRow(l, k) {
    | NoRow => l
    | SomeRow(w) => withScope(l, w.scope, l.scopes.get(w.scope).exclude(Set(w.e)))
  }

  /// fitted / within_byte_budget: shed settled-then-oldest rows, never the kept row.
  pure def fitted(l: Log, k: Kept): Fitted =
    if (totalRows(l) <= MAX_FILE_ROWS) Fits(l)
    else {
      val t = ITER.fold(l, (acc, i) => if (totalRows(acc) > MAX_FILE_ROWS) shed(acc, k) else acc)
      if (totalRows(t) <= MAX_FILE_ROWS) Fits(t) else Unfit
    }

  /// save_keeping (store.rs:264-272): refused while stuck or unfit; the write itself may fail.
  pure def saveKeeping(fs: Fs, stuck: bool, l: Log, k: Kept): Saved =
    if (stuck) { fs: fs, ok: false }
    else match fitted(l, k) {
      | Unfit => { fs: fs, ok: false }
      | Fits(t) =>
        if (fs.writeOk)
          { fs: fs.with("file", Valid).with("disk", t).with("overwroteCorrupt", fs.overwroteCorrupt or unreadable(fs)),
            ok: true }
        else { fs: fs, ok: false }
    }

  // ---------------------------------------------------------------- observation (observation.rs)

  pure def tierOf(st: Status, finalized: bool): Tier =
    if (st == Pending or st == Preconfirmed) Fast
    else if (st == Accepted and not(finalized)) Slow
    else NoTier

  pure def windowMs(t: Tier): int = if (t == Fast) UNRESOLVED_WINDOW_MS else L1_FINALITY_WINDOW_MS

  pure def isObservedAt(st: Status, finalized: bool, sub: int, at: Tier, now: int): bool =
    tierOf(st, finalized) == at and satSub(now, sub) < windowMs(at)

  pure def isObserved(st: Status, finalized: bool, sub: int, now: int): bool =
    isObservedAt(st, finalized, sub, Fast, now) or isObservedAt(st, finalized, sub, Slow, now)

  pure def isExpired(st: Status, hasNotice: bool, sub: int, now: int): bool =
    not(hasNotice) and tierOf(st, false) == Fast and satSub(now, sub) >= UNRESOLVED_WINDOW_MS

  pure def isFailure(s: Status): bool = s == Rejected or s == Reverted

  pure def rank(s: Status): int = match s {
    | Pending => 0
    | Preconfirmed => 1
    | Accepted => 2
    | Rejected => 3
    | Reverted => 3
  }

  pure def monotonic(cur: Status, obs: Status): Status =
    if (isFailure(cur)) cur
    else if (isFailure(obs)) obs
    else if (rank(obs) >= rank(cur)) obs
    else cur

  pure def withOutcome(e: Entry, before: Status, nextStatus: Status): Entry =
    e.with("status", nextStatus).with("notice",
      if (e.notice == NoNotice and (before == Accepted or before == Preconfirmed) and isFailure(nextStatus))
        NoticePending
      else e.notice)

  /// observe_entry (store.rs:439-498).
  pure def observeEntry(e: Entry, o: Observation): Entry =
    if (tierOf(e.status, e.finalized) == NoTier) e
    else match o {
      | ObsUnknown => e
      | ObsNotFound => {
        val misses = e.notFound + 1
        val nextStatus =
          if (misses >= NOT_FOUND_FAILURE_THRESHOLD
              and (e.seen or e.status == Preconfirmed or e.status == Accepted)
              and e.status != Accepted) Rejected
          else e.status
        withOutcome(e.with("notFound", misses), e.status, nextStatus)
      }
      | ObsFound(f) => {
        val nextStatus = monotonic(e.status, f.status)
        withOutcome(e.with("notFound", 0).with("seen", e.seen or f.seen).with("finalized", e.finalized or f.finalized),
                    e.status, nextStatus)
      }
    }

  // ---------------------------------------------------------------- fees, relays, recipients

  /// detail.rs:30-38.
  pure def wantsFee(e: Entry): bool =
    e.origin == WalletOrigin and not(e.sponsored) and e.userFee == NoUserFee and e.feePaid == NoFee
      and (e.status == Accepted or e.status == Reverted)

  /// charged_fee.rs:113.
  pure def wantsChargedFee(e: Entry): bool =
    e.origin == WalletOrigin and e.userFee != NoUserFee and not(e.chargedRead) and e.status == Accepted

  /// merge_charged_fee (charged_fee.rs:140-164): read flag first, charge lands only if 0 < c <= stored.
  pure def mergeChargedFee(e: Entry, charged: Charge): Entry = {
    val read = e.with("chargedRead", true)
    match charged {
      | NoCharge => read
      | ChargeOf(c) => match e.userFee {
        | NoUserFee => read
        | GaslessFee(f) =>
          if (c > 0 and c <= f.amount and read.valid) read.with("userFee", GaslessFee({ signed: f.signed, amount: c }))
          else read
      }
    }
  }

  pure def failedAnywhere(l: Log, h: int): bool =
    allRows(l).exists(e => e.hash == h and isFailure(e.status))

  pure def wantsFeeQuery(l: Log, a: str, h: int): bool = scopeRows(l, a).exists(e => e.hash == h and wantsFee(e))

  pure def wantsChargedFeeQuery(l: Log, a: str, h: int): bool =
    scopeRows(l, a).exists(e => e.hash == h and wantsChargedFee(e))

  /// fee_backfill (detail.rs:52-69), the FEE_BACKFILL_LIMIT cap left out.
  pure def feeBackfill(l: Log, a: str, now: int): Set[int] =
    scopeRows(l, a).filter(e => (wantsFee(e) or wantsChargedFee(e))
      and not(isObserved(e.status, e.finalized, e.submittedAt, now))
      and satSub(now, e.submittedAt) < L1_FINALITY_WINDOW_MS).map(e => e.hash)

  /// relay_pending (relay.rs:39-45).
  pure def relayPending(l: Log, a: str, nowSeconds: int): bool =
    scopeRows(l, a).exists(e => match e.relay { | NoRelay => false | RelayUntil(t) => nowSeconds < t })

  pure def listScope(l: Log, a: str): Set[Entry] = scopeRows(l, a)

  pure def syncOf(l: Log, a: str): Sync = if (scoped(a)) l.sync.get(a) else NeverSynced

  pure def walletRows(l: Log, net: str): Set[Entry] =
    allRows(l).filter(e => netOf(e.account) == net and e.origin == WalletOrigin)

  pure def paidParties(rows: Set[Entry]): Set[int] =
    rows.fold(Set(), (acc, e) => match e.counterparty {
      | NoCounterparty => acc
      | CounterpartyOf(c) => if (c != 0) acc.union(Set(c)) else acc
    })

  pure def newestFor(rows: Set[Entry], c: int): int =
    rows.filter(e => e.counterparty == CounterpartyOf(c)).fold(-1, (m, e) => maxI(m, e.submittedAt))

  /// wallet_paid_recipients (paid_recipients.rs:21-40): distinct non-zero counterparties of the
  /// network's wallet-origin rows, newest first, at most cap.
  pure def walletPaidRecipients(l: Log, net: str, cap: int): List[int] = {
    val rows = walletRows(l, net)
    val parties = paidParties(rows)
    ITER.fold(List(), (acc, i) => {
      val left = parties.filter(c => not(acc.indices().exists(j => acc.nth(j) == c)))
      if (acc.length() >= cap or left.size() == 0) acc
      else acc.append(left.fold(-1, (b, c) => if (b == -1 or newestFor(rows, c) > newestFor(rows, b)) c else b))
    })
  }

  /// bramble failure_notice_message (activity/mod.rs:55-62), abstracted to its three classes.
  pure def failureNoticeMessage(s: Status): str =
    if (s == Reverted) "reverted" else if (s == Rejected) "dropped" else "could not confirm"

  // ---------------------------------------------------------------- history merge (activity_rules.rs, activity.rs, feed.rs)

  /// is_activity_entry, abstracted to the row's validity.
  pure def isActivityEntry(e: Entry): bool = e.valid

  /// without_planted_rows (activity_rules.rs:181-202); "Sent " summaries are DirOut.
  pure def withoutPlanted(rows: Set[Entry]): Set[Entry] =
    rows.filter(e => e.kind != KTransfer or e.origin == WalletOrigin
                       or (not(e.zeroAmount) and not(e.untracked and e.direction == DirOut)))
        .map(e => if (e.kind == KTransfer and e.origin != WalletOrigin and e.untracked)
                    e.with("counterparty", NoCounterparty)
                  else e)

  /// merge_activity: local rows own their transaction's chain legs.
  pure def mergeActivity(local: Set[Entry], chain: Set[Entry]): Set[Entry] =
    local.union(chain.filter(c => not(local.exists(x => x.hash == c.hash))))

  /// ActivityLog::merge (feed.rs:60-80).
  pure def mergeInto(l: Log, a: str, chain: Set[Entry], now: int): Log = {
    val merged = mergeActivity(withoutPlanted(l.scopes.get(a)), chain)
    val stored = keepBest(merged.filter(e => e.account == a and isActivityEntry(e)), MAX_ROWS)
    { scopes: withinScopeLimit(l.scopes.set(a, stored), a),
      sync: l.sync.set(a, Synced({ at: now, unavailable: false })) }
  }

  pure def rowsFor(rows: Set[Entry], a: str): Set[Entry] =
    rows.map(e => if (e.account == "SELF") e.with("account", a) else e)

  /// HistoryScan::finish produces only tracked nonzero transfers for this account.
  pure def scanOutput(rows: Set[Entry], a: str): Set[Entry] =
    rowsFor(rows, a).filter(e => e.account == a and isActivityEntry(e) and
      e.origin == Discovered and not(e.zeroAmount) and not(e.untracked))

  /// transfers_to_activity per-row filtering (starkscan.rs:277-316).
  pure def transfersToActivity(rows: Set[Entry], a: str): Set[Entry] =
    rowsFor(rows, a)
      .filter(e => e.account == a and e.origin == Discovered and isActivityEntry(e) and not(e.zeroAmount) and not(e.untracked and e.direction == DirOut))
      .map(e => if (e.untracked) e.with("counterparty", NoCounterparty) else e)

  /// PendingMerge::new (activity_book.rs:85-116).
  pure def pendingMergeNew(l: Log, a: str, rows: Set[Entry], now: int): MergeRec = {
    val known = withoutPlanted(scopeRows(l, a)).map(e => e.hash)
    val reads =
      if (scoped(a)) rows.filter(r => r.direction == DirOut and r.status == Accepted and not(known.contains(r.hash))).map(r => r.hash)
      else Set()
    { scope: a, rows: rows, reads: reads, now: now }
  }

  /// The merge the host holds (only read when one is held).
  pure def heldMerge(slot: MergeSlot): MergeRec = match slot {
    | HeldMerge(m) => m
    | NoMerge => { scope: "X", rows: Set(), reads: Set(), now: -1 }
  }

  /// PendingMerge::requests: one status read per hash.
  pure def mergeRequests(m: MergeRec): Set[int] = m.reads

  /// cooldown_ms (starkscan.rs:115-127).
  pure def cooldownMs(status: int, ra: RetryAfter): Cooldown = {
    val cools = status == 429 or not(status >= 400 and status < 500)
    val honoured = status != 0 and not(status >= 200 and status < 300)
    val base = match ra { | NoRetryAfter => DEFAULT_COOLDOWN_MS | RetryAfterMs(ms) => if (honoured) ms else DEFAULT_COOLDOWN_MS }
    if (cools) CooldownMs(minI(base, MAX_COOLDOWN_MS)) else NoCooldown
  }

  /// ActivityBook::starkscan_request (activity_book.rs:240-243).
  pure def starkscanRequest(retry: int, a: str, trackedOnNetwork: bool, explorerAllowed: bool, now: int): bool =
    explorerAllowed and trackedOnNetwork and not(retry > now) and scoped(a)

  /// ActivityBook::history_due (activity_book.rs:211-227).
  pure def historyDue(l: Log, a: str, force: bool, now: int): bool = match syncOf(l, a) {
    | NeverSynced => true
    | Synced(r) => {
      val window = if (r.unavailable) HISTORY_RETRY_MS else HISTORY_FRESH_MS
      force or r.at > now or now - r.at >= window
        or scopeRows(l, a).exists(e => r.at < e.submittedAt and e.submittedAt <= now)
    }
  }

  /// ActivityBook::cached: the saved rows and whether history is unavailable.
  pure def cachedView(l: Log, a: str): { entries: Set[Entry], unavailable: bool } =
    if (not(scoped(a))) { entries: Set(), unavailable: false }
    else { entries: scopeRows(l, a), unavailable: match syncOf(l, a) { | NeverSynced => false | Synced(r) => r.unavailable } }

  pure def isAccountIdForNetwork(a: str, net: str): bool = scoped(a) and netOf(a) == net


  // ---------------------------------------------------------------- filter (history/filter.rs)

  pure def filterOptions(l: Log, a: str): Set[Status] = scopeRows(l, a).map(e => e.status)

  pure def reconcileFilter(u: Ui, opts: Set[Status]): Ui = match u.status {
    | AllStatuses => u
    | OnlyStatus(s) => if (opts.contains(s)) u else u.with("status", AllStatuses)
  }

  pure def filterReconciled(u: Ui, opts: Set[Status]): bool = reconcileFilter(u, opts) == u

  pure def filterActivity(rows: Set[Entry], u: Ui): Set[Entry] = match u.status {
    | AllStatuses => rows
    | OnlyStatus(s) => rows.filter(e => e.status == s)
  }

  // ---------------------------------------------------------------- history scan (events.rs, dating.rs)

  pure def freshScan(tokens: int, firstId: int): ScanRec =
    { phase: if (tokens == 0) SDone else SLatest, outstanding: Set(), nextId: firstId,
      firstId: firstId, tokens: tokens, counted: Set(), failed: Set() }

  pure def isTokenPhase(p: ScanPhase): bool = match p { | SToken(t) => true | _ => false }

  pure def slotCanEmit(slot: ScanSlot): bool = match slot {
    | NoScan => false
    | Scanning(s) => s.outstanding.size() == 0 and (s.phase == SLatest or s.phase == SDating or isTokenPhase(s.phase))
  }

  pure def emitCall(slot: ScanSlot): ScanSlot = match slot {
    | NoScan => slot
    | Scanning(s) => Scanning(s.with("outstanding", Set(s.nextId)).with("nextId", s.nextId + 1))
  }

  pure def isStale(slot: ScanSlot, r: Reply): bool = match slot {
    | NoScan => false
    | Scanning(s) => r.id >= 1 and r.id < s.firstId
  }

  pure def acceptScan(s: ScanRec, r: Reply): ScanRec =
    if (r.id >= 1 and r.id < s.firstId) s
    else if (r.result == RTransport or not(s.outstanding.contains(r.id)) or s.phase == SRestart or s.phase == SDone) {
      if (s.phase == SDone) s else s.with("phase", SRestart).with("outstanding", Set())
    } else {
      val s1 = s.with("outstanding", s.outstanding.exclude(Set(r.id)))
      match s1.phase {
        | SLatest =>
          if (r.result == ROk) s1.with("phase", SToken(0))
          else s1.with("phase", SRestart).with("outstanding", Set())
        | SToken(t) => {
          val counted = if (r.result == ROk) s1.counted.union(Set(t)) else s1.counted
          val failed = if (r.result == ROk) s1.failed else s1.failed.union(Set(t))
          val ph = if (t + 1 < s1.tokens) SToken(t + 1) else if (counted.size() > 0) SDating else SDone
          s1.with("counted", counted).with("failed", failed).with("phase", ph)
        }
        | SDating =>
          if (r.result == ROk) s1.with("phase", SDone)
          else s1.with("phase", SDone).with("counted", Set())
        | _ => s1
      }
    }

  pure def acceptReply(slot: ScanSlot, r: Reply): ScanSlot = match slot {
    | NoScan => slot
    | Scanning(s) => Scanning(acceptScan(s, r))
  }

  pure def restartScan(slot: ScanSlot): ScanSlot = match slot {
    | NoScan => slot
    | Scanning(s) => Scanning(freshScan(s.tokens, s.nextId))
  }

  pure def slotNextId(slot: ScanSlot): int = match slot { | NoScan => 1 | Scanning(s) => s.nextId }

  /// HistoryScan::finish: the counted tokens once done.
  pure def scanFinish(slot: ScanSlot): ScanResult = match slot {
    | NoScan => NotFinished
    | Scanning(s) => if (s.phase == SDone) Finished(s.counted) else NotFinished
  }

  // ---------------------------------------------------------------- log operations

  type Out = { fs: Fs, stuck: bool, op: LastOp }

  pure def canRecord(e: Entry): bool = e.valid and scoped(e.account) and (e.relay == NoRelay or e.status == Pending)

  pure def recordInto(l: Log, e: Entry): Log = {
    val rows = l.scopes.get(e.account)
    val trimmed = if (rows.size() >= MAX_ROWS) keepBest(rows, MAX_ROWS - 1) else rows
    l.with("scopes", withinScopeLimit(l.scopes.set(e.account, trimmed.union(Set(e))), e.account))
  }

  pure def applyRecord(fs: Fs, e: Entry): Out = {
    val ld = loadLog(fs)
    val rows = ld.log.scopes.get(e.account)
    if (not(canRecord(e)))
      { fs: ld.fs, stuck: ld.stuck, op: OpInvalidRecord }
    else if (rows.exists(r => r.hash == e.hash))
      { fs: ld.fs, stuck: ld.stuck, op: OpRecordHeld({ scope: e.account, hash: e.hash }) }
    else {
      val sv = saveKeeping(ld.fs, ld.stuck, recordInto(ld.log, e), KeptRow({ scope: e.account, hash: e.hash }))
      { fs: sv.fs, stuck: ld.stuck,
        op: OpRecorded({ scope: e.account, hash: e.hash, saved: sv.ok,
                         evicted: sv.ok and totalRows(view(sv.fs)) < totalRows(ld.log) + 1 }) }
    }
  }

  pure def applyIfAbsent(fs: Fs, e: Entry): Out = {
    val ld = loadLog(fs)
    if (ld.stuck)
      { fs: ld.fs, stuck: ld.stuck, op: OpIfAbsent({ scope: e.account, hash: e.hash, result: IfAbsentNone }) }
    else if (not(canRecord(e)))
      { fs: ld.fs, stuck: ld.stuck, op: OpIfAbsent({ scope: e.account, hash: e.hash, result: IfAbsentNotKeepable }) }
    else if (allRows(ld.log).exists(r => r.hash == e.hash))
      { fs: ld.fs, stuck: ld.stuck, op: OpIfAbsent({ scope: e.account, hash: e.hash, result: IfAbsentHeld }) }
    else {
      val sv = saveKeeping(ld.fs, ld.stuck, recordInto(ld.log, e), KeptRow({ scope: e.account, hash: e.hash }))
      { fs: sv.fs, stuck: ld.stuck,
        op: OpIfAbsent({ scope: e.account, hash: e.hash, result: if (sv.ok) IfAbsentWritten else IfAbsentNone }) }
    }
  }

  /// A read through load_log answering the log and book queries for the given inputs.
  pure def applyRead(fs: Fs, a: str, h: int, now: int, force: bool, explorerAllowed: bool,
                     tracked: bool, retry: int, merge: MergeSlot, scan: ScanSlot): Out = {
    val ld = loadLog(fs)
    val cached = cachedView(ld.log, a)
    { fs: ld.fs, stuck: ld.stuck,
      op: OpRead({
        rows: listScope(ld.log, a),
        unavailable: cached.unavailable,
        failedAnywhere: failedAnywhere(ld.log, h),
        wantsFee: wantsFeeQuery(ld.log, a, h),
        wantsChargedFee: wantsChargedFeeQuery(ld.log, a, h),
        feeBackfill: feeBackfill(ld.log, a, now),
        relayPending: relayPending(ld.log, a, now / 1000),
        historyDue: historyDue(ld.log, a, force, now),
        starkscanRequest: starkscanRequest(retry, a, tracked, explorerAllowed, now),
        mergeRequests: match merge { | HeldMerge(m) => mergeRequests(m) | NoMerge => Set() },
        scanFinish: scanFinish(scan)
      }) }
  }

  pure def applyPaidRecipients(fs: Fs, net: str, cap: int): Out = {
    val ld = loadLog(fs)
    { fs: ld.fs, stuck: ld.stuck,
      op: OpPaidRecipients({ net: net, cap: cap, result: walletPaidRecipients(ld.log, net, cap) }) }
  }

  pure def applyForget(fs: Fs, a: str, h: int): Out = {
    val ld = loadLog(fs)
    val rows = scopeRows(ld.log, a)
    val left = rows.filter(r => r.hash != h)
    if (left.size() == rows.size())
      { fs: ld.fs, stuck: ld.stuck, op: OpForgot({ scope: a, hash: h, saved: false }) }
    else {
      val sv = saveKeeping(ld.fs, ld.stuck, withScope(ld.log, a, left), NoKept)
      { fs: sv.fs, stuck: ld.stuck, op: OpForgot({ scope: a, hash: h, saved: sv.ok }) }
    }
  }

  pure def applyObserve(fs: Fs, a: str, h: int, o: Observation): Out = {
    val ld = loadLog(fs)
    val rows = scopeRows(ld.log, a)
    val matched = rows.filter(e => e.relay == NoRelay and e.hash == h)
    if (matched.size() == 0)
      { fs: ld.fs, stuck: ld.stuck, op: OpObserved({ scope: a, hash: h, obs: o, result: NoStatus }) }
    else {
      val nextRows = rows.map(e => if (matched.contains(e)) observeEntry(e, o) else e)
      val result = matched.fold(NoStatus, (acc, e) => match acc {
        | NoStatus => SomeStatus(observeEntry(e, o).status)
        | SomeStatus(st) => acc
      })
      // Unknown is read-only. Protect the observed hash when trimming the log.
      // A refused write returns no status, so the plan cannot report unsaved progress.
      val saved = if (o == ObsUnknown) { fs: ld.fs, ok: true }
                  else saveKeeping(ld.fs, ld.stuck, withScope(ld.log, a, nextRows), KeptRow({ scope: a, hash: h }))
      { fs: saved.fs, stuck: ld.stuck, op: OpObserved({ scope: a, hash: h, obs: o,
          result: if (saved.ok) result else NoStatus }) }
    }
  }

  pure def applyRetire(fs: Fs, a: str, now: int): Out = {
    val ld = loadLog(fs)
    val rows = scopeRows(ld.log, a)
    val due = rows.filter(e => isExpired(e.status, e.notice != NoNotice, e.submittedAt, now))
    if (due.size() == 0)
      { fs: ld.fs, stuck: ld.stuck, op: OpRetired({ scope: a, now: now, count: 0 }) }
    else {
      val nextRows = rows.map(e => if (due.contains(e)) e.with("notice", NoticePending) else e)
      val sv = saveKeeping(ld.fs, ld.stuck, withScope(ld.log, a, nextRows), NoKept)
      { fs: sv.fs, stuck: ld.stuck, op: OpRetired({ scope: a, now: now, count: if (sv.ok) due.size() else 0 }) }
    }
  }

  pure def applyDrain(fs: Fs, a: str): Out = {
    val ld = loadLog(fs)
    val rows = scopeRows(ld.log, a)
    val taken = rows.filter(e => e.notice == NoticePending)
                    .fold(Set(), (acc, e) => if (acc.size() < MAX_ALERTS_PER_DRAIN) acc.union(Set(e)) else acc)
    if (taken.size() == 0)
      { fs: ld.fs, stuck: ld.stuck, op: OpDrained({ scope: a, taken: Set(), messages: Set() }) }
    else {
      val nextRows = rows.map(e => if (taken.contains(e)) e.with("notice", NoticeDelivered) else e)
      val sv = saveKeeping(ld.fs, ld.stuck, withScope(ld.log, a, nextRows), NoKept)
      val handed = if (sv.ok) taken else Set()
      { fs: sv.fs, stuck: ld.stuck,
        op: OpDrained({ scope: a, taken: handed, messages: handed.map(e => failureNoticeMessage(e.status)) }) }
    }
  }

  pure def applySettle(fs: Fs, a: str, message: int, tx: int): Out = {
    val ld = loadLog(fs)
    val rows = scopeRows(ld.log, a)
    val target = rows.filter(e => e.relay != NoRelay and e.hash == message).fold(NoEntry, (acc, e) => match acc {
      | NoEntry => SomeEntry(e)
      | SomeEntry(x) => acc
    })
    match target {
      | NoEntry => { fs: ld.fs, stuck: ld.stuck, op: OpSettled({ scope: a, message: message, tx: tx, ok: false }) }
      | SomeEntry(t) => {
        // Settlement displaces discovered legs of the transaction, preserving wallet rows.
        val nextRows = rows.exclude(Set(t)).filter(e => e.origin == WalletOrigin or e.hash != tx)
          .union(Set(t.with("hash", tx).with("relay", NoRelay)))
        val sv = saveKeeping(ld.fs, ld.stuck, withScope(ld.log, a, nextRows), NoKept)
        { fs: sv.fs, stuck: ld.stuck, op: OpSettled({ scope: a, message: message, tx: tx, ok: sv.ok }) }
      }
    }
  }

  pure def applyRecordFee(fs: Fs, a: str, h: int, fee: int): Out = {
    val ld = loadLog(fs)
    val rows = scopeRows(ld.log, a)
    val hits = rows.filter(e => e.hash == h and wantsFee(e))
    if (hits.size() == 0)
      { fs: ld.fs, stuck: ld.stuck, op: OpFeeRecorded({ scope: a, hash: h, ok: false }) }
    else {
      val nextRows = rows.map(e => if (hits.contains(e)) e.with("feePaid", FeePaid(fee)) else e)
      val sv = saveKeeping(ld.fs, ld.stuck, withScope(ld.log, a, nextRows), NoKept)
      { fs: sv.fs, stuck: ld.stuck, op: OpFeeRecorded({ scope: a, hash: h, ok: sv.ok }) }
    }
  }

  pure def applyChargedFee(fs: Fs, a: str, h: int, charged: Charge): Out = {
    val ld = loadLog(fs)
    val rows = scopeRows(ld.log, a)
    val hits = rows.filter(e => e.hash == h and wantsChargedFee(e))
    if (hits.size() == 0)
      { fs: ld.fs, stuck: ld.stuck, op: OpFeeRecorded({ scope: a, hash: h, ok: false }) }
    else {
      val nextRows = rows.map(e => if (hits.contains(e)) mergeChargedFee(e, charged) else e)
      val sv = saveKeeping(ld.fs, ld.stuck, withScope(ld.log, a, nextRows), NoKept)
      { fs: sv.fs, stuck: ld.stuck, op: OpFeeRecorded({ scope: a, hash: h, ok: sv.ok }) }
    }
  }

  /// PendingMerge::finish (activity_book.rs:135-164) + merged_view (:55-61).
  pure def applyFinish(fs: Fs, m: MergeRec, responses: Set[int]): Out = {
    val ld = loadLog(fs)
    val reverted = responses.intersect(m.reads)
    val rows = m.rows.map(r => if (reverted.contains(r.hash)) r.with("status", Reverted) else r)
    if (m.now >= 0 and scoped(m.scope)) {
      val sv = saveKeeping(ld.fs, ld.stuck, mergeInto(ld.log, m.scope, rows, m.now), NoKept)
      { fs: sv.fs, stuck: ld.stuck, op: OpMergeFinished({ scope: m.scope, now: m.now, saved: sv.ok }) }
    } else {
      { fs: ld.fs, stuck: ld.stuck, op: OpMergeFinished({ scope: m.scope, now: m.now, saved: false }) }
    }
  }

  /// ActivityBook::mark_unavailable (activity_book.rs:305-313) + ActivityLog::mark_unavailable.
  pure def applyMarkUnavailable(fs: Fs, a: str, now: int): Out = {
    val ld = loadLog(fs)
    if (now >= 0 and scoped(a)) {
      val sv = saveKeeping(ld.fs, ld.stuck, ld.log.with("sync", ld.log.sync.set(a, Synced({ at: now, unavailable: true }))), NoKept)
      { fs: sv.fs, stuck: ld.stuck, op: OpMarkedUnavailable({ scope: a, now: now, saved: sv.ok }) }
    } else {
      { fs: ld.fs, stuck: ld.stuck, op: OpMarkedUnavailable({ scope: a, now: now, saved: false }) }
    }
  }

  pure def nextGhost(g: Ghost, f: Fs, op: LastOp): Ghost = {
    val sub = match op {
      | OpRecorded(r) => if (r.saved) g.submitted.union(Set((r.scope, r.hash))) else g.submitted
      | OpIfAbsent(r) => if (r.result == IfAbsentWritten) g.submitted.union(Set((r.scope, r.hash))) else g.submitted
      | OpSettled(r) => if (r.ok) g.submitted.union(Set((r.scope, r.tx))) else g.submitted
      | _ => g.submitted
    }
    val handed = match op {
      | OpDrained(d) => g.handedOut.union(d.taken.map(e => { scope: d.scope, hash: e.hash, leg: e.leg }))
      | _ => g.handedOut
    }
    { tick: g.tick + 1, prev: view(f), last: op, handedOut: handed, submitted: sub }
  }

  // ---------------------------------------------------------------- state

  var fs: Fs
  var stuck: bool
  var retryAt: int
  var pendingMerge: MergeSlot
  var scanSlot: ScanSlot
  var ui: Ui
  var race: Race
  var ghost: Ghost

  action keepBook: bool = all {
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    scanSlot' = scanSlot,
    ui' = ui,
    race' = race,
  }

  action commitLog(o: Out): bool = all {
    fs' = o.fs,
    stuck' = o.stuck,
    keepBook,
    ghost' = nextGhost(ghost, fs, o.op),
  }

  action keepLog(op: LastOp): bool = all {
    fs' = fs,
    stuck' = stuck,
    ghost' = nextGhost(ghost, fs, op),
  }

  // ---------------------------------------------------------------- actions: ActivityLog

  /// wallet::ActivityLog::new(storage): a fresh handle, stuck = false (store.rs:211).
  action wallet_ActivityLog_new: bool = all {
    fs' = fs,
    stuck' = false,
    keepBook,
    ghost' = nextGhost(ghost, fs, OpOther),
  }

  /// wallet::ActivityLog::record(entry) (store.rs:303-325).
  action wallet_ActivityLog_record(entry: Entry): bool = all {
    commitLog(applyRecord(fs, entry.with("birth", ghost.tick + 1))),
  }

  /// wallet::ActivityLog::record_if_absent(entry) (record_new.rs:17-36).
  action wallet_ActivityLog_record_if_absent(entry: Entry): bool = all {
    commitLog(applyIfAbsent(fs, entry.with("birth", ghost.tick + 1))),
  }

  /// wallet::ActivityLog::forget(account_id, hash) (store.rs:329-337).
  action wallet_ActivityLog_forget(account_id: str, hash: int): bool = all {
    commitLog(applyForget(fs, account_id, hash)),
  }

  /// wallet::ActivityLog::observe(account_id, hash, observation) (store.rs:342-364).
  action wallet_ActivityLog_observe(account_id: str, hash: int, observation: Observation): bool = all {
    commitLog(applyObserve(fs, account_id, hash, observation)),
  }

  /// wallet::ActivityLog::retire_expired(account_id, now_ms) (store.rs:370-393).
  action wallet_ActivityLog_retire_expired(account_id: str, now_ms: int): bool = all {
    commitLog(applyRetire(fs, account_id, now_ms)),
  }

  /// wallet::ActivityLog::take_failure_notices(account_id) (store.rs:399-419).
  action wallet_ActivityLog_take_failure_notices(account_id: str): bool = all {
    commitLog(applyDrain(fs, account_id)),
  }

  /// Every read through load_log (list, scope, sync_of, failed_anywhere, wants_fee,
  /// wants_charged_fee, fee_backfill, relay_pending, ActivityBook::cached/history_due): the load
  /// may quarantine the file and sets stuck; the answer is a def over the loaded log.
  action wallet_ActivityLog_list(account_id: str, hash: int, now_ms: int, force: bool,
                                 explorer_allowed: bool, tracked: bool): bool = all {
    commitLog(applyRead(fs, account_id, hash, now_ms, force, explorer_allowed, tracked, retryAt, pendingMerge, scanSlot)),
  }

  /// wallet::ActivityLog::record_fee(account_id, hash, fee) (detail.rs:86-100).
  action wallet_ActivityLog_record_fee(account_id: str, hash: int, fee: int): bool = all {
    commitLog(applyRecordFee(fs, account_id, hash, fee)),
  }

  /// wallet::ActivityLog::record_charged_fee(account_id, hash, charged) (charged_fee.rs:180-202),
  /// with charged_fee_for's outcome as `charged`.
  action wallet_ActivityLog_record_charged_fee(account_id: str, hash: int, charged: Charge): bool = all {
    commitLog(applyChargedFee(fs, account_id, hash, charged)),
  }

  /// wallet::ActivityLog::settle_relay(account_id, message_hash, transaction) (relay.rs:22-33).
  action wallet_ActivityLog_settle_relay(account_id: str, message_hash: int, transaction: int): bool = all {
    commitLog(applySettle(fs, account_id, message_hash, transaction)),
  }

  /// wallet::ActivityLog::wallet_paid_recipients(network_id, cap) (paid_recipients.rs:47-50).
  action wallet_ActivityLog_wallet_paid_recipients(network_id: str, cap: int): bool = all {
    commitLog(applyPaidRecipients(fs, network_id, cap)),
  }

  // ---------------------------------------------------------------- actions: ActivityBook / PendingMerge

  /// wallet::ActivityBook::new(policy): retry_at = 0 (activity_book.rs:176).
  action wallet_ActivityBook_new: bool = all {
    retryAt' = 0,
    pendingMerge' = pendingMerge,
    scanSlot' = scanSlot,
    ui' = ui,
    race' = race,
    keepLog(OpOther),
  }

  /// wallet::ActivityBook::starkscan_apply(log, account_id, network, tracked, outcome, now_ms)
  /// (activity_book.rs:250-278).
  action wallet_ActivityBook_starkscan_apply(account_id: str, outcome: Outcome, now_ms: int): bool =
    match outcome {
      | PageAnswered(rows) => {
        val ld = loadLog(fs)
        all {
          fs' = ld.fs,
          stuck' = ld.stuck,
          retryAt' = 0,
          pendingMerge' = HeldMerge(pendingMergeNew(ld.log, account_id, transfersToActivity(rows, account_id), now_ms)),
          scanSlot' = scanSlot,
          ui' = ui,
          race' = race,
          ghost' = nextGhost(ghost, fs, OpMergeStaged),
        }
      }
      | HttpFailed(h) => match cooldownMs(h.status, h.retryAfter) {
        | CooldownMs(cd) => all {
          retryAt' = maxI(retryAt, now_ms + cd),
          pendingMerge' = pendingMerge,
          scanSlot' = scanSlot,
          ui' = ui,
          race' = race,
          keepLog(OpStarkscanFailed({ now: now_ms, cooldown: cd })),
        }
        | NoCooldown => all {
          keepBook,
          keepLog(OpOther),
        }
      }
    }

  /// wallet::ActivityBook::scan_apply(log, account_id, network, rows, now_ms) (activity_book.rs:286-295).
  action wallet_ActivityBook_scan_apply(account_id: str, rows: Set[Entry], now_ms: int): bool = {
    val ld = loadLog(fs)
    all {
      fs' = ld.fs,
      stuck' = ld.stuck,
      retryAt' = retryAt,
      pendingMerge' = HeldMerge(pendingMergeNew(ld.log, account_id, scanOutput(rows, account_id), now_ms)),
      scanSlot' = scanSlot,
      ui' = ui,
      race' = race,
      ghost' = nextGhost(ghost, fs, OpMergeStaged),
    }
  }

  /// wallet::ActivityBook::mark_unavailable(log, account_id, network, now_ms).
  action wallet_ActivityBook_mark_unavailable(account_id: str, now_ms: int): bool = all {
    commitLog(applyMarkUnavailable(fs, account_id, now_ms)),
  }

  /// wallet::PendingMerge::finish(log, responses): repeatable, the merge is not consumed.
  action wallet_PendingMerge_finish(responses: Set[int]): bool = all {
    pendingMerge != NoMerge,
    commitLog(applyFinish(fs, heldMerge(pendingMerge), responses)),
  }

  // ---------------------------------------------------------------- actions: HistoryScan

  /// wallet::HistoryScan::new(account_id, network, tracked) (events.rs:276-298).
  action wallet_HistoryScan_new(account_id: str, network: str, tokens: int): bool = all {
    isAccountIdForNetwork(account_id, network),
    scanSlot' = Scanning(freshScan(tokens, 1)),
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    ui' = ui,
    race' = race,
    keepLog(OpOther),
  }

  /// wallet::HistoryScan::next_calls() (events.rs:307-348).
  action wallet_HistoryScan_next_calls: bool = all {
    slotCanEmit(scanSlot),
    scanSlot' = emitCall(scanSlot),
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    ui' = ui,
    race' = race,
    keepLog(OpOther),
  }

  /// wallet::HistoryScan::accept(reply) (events.rs:353-426).
  action wallet_HistoryScan_accept(reply: Reply): bool = all {
    scanSlot != NoScan,
    scanSlot' = acceptReply(scanSlot, reply),
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    ui' = ui,
    race' = race,
    keepLog(if (isStale(scanSlot, reply)) OpScanStale else OpOther),
  }

  /// wallet::HistoryScan::restart() (events.rs:430-435).
  action wallet_HistoryScan_restart: bool = all {
    scanSlot != NoScan,
    scanSlot' = restartScan(scanSlot),
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    ui' = ui,
    race' = race,
    keepLog(OpOther),
  }

  // ---------------------------------------------------------------- actions: bramble

  /// bramble::activity::remove(dir): unlink and enumeration must succeed before removing the vault.
  action bramble_activity_remove(remove_ok: bool, list_ok: bool): bool = all {
    fs' = fs.with("file", if (remove_ok) Missing else fs.file)
            .with("quarantined", if (remove_ok and list_ok) 0 else fs.quarantined),
    stuck' = stuck,
    keepBook,
    ghost' = nextGhost(ghost, fs, if (remove_ok and list_ok) OpRemoved else OpRemovalFailed),
  }

  /// Host chooses a filter for a scope's activity list.
  action host_choose_filter(scope: str, status: StatusFilter): bool = all {
    ui' = { scope: scope, status: status },
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    scanSlot' = scanSlot,
    race' = race,
    keepLog(OpOther),
  }

  /// bramble::history::reconcile_activity_filter(filter, options).
  action bramble_history_reconcile_activity_filter: bool = all {
    ui' = reconcileFilter(ui, filterOptions(view(fs), ui.scope)),
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    scanSlot' = scanSlot,
    race' = race,
    keepLog(OpOther),
  }

  /// bramble::history::filter_activity(...) rendering; must-enforce: the filter was reconciled.
  action bramble_history_filter_activity: bool = all {
    filterReconciled(ui, filterOptions(view(fs), ui.scope)),
    keepBook,
    keepLog(OpRendered(filterActivity(listScope(view(fs), ui.scope), ui))),
  }

  /// history::transfer_parties(keys, data); must-enforce: the caller checked the event key.
  action history_transfer_parties(event_key: int): bool = all {
    event_key == TRANSFER_EVENT_KEY,
    keepBook,
    keepLog(OpOther),
  }

  // ---------------------------------------------------------------- environment

  /// A hostile or broken writer leaves an unreadable / wrong-version file.
  action env_corrupt_file: bool = all {
    fs.file != Corrupt,
    fs' = fs.with("file", Corrupt),
    stuck' = stuck,
    keepBook,
    ghost' = nextGhost(ghost, fs, OpCorrupted),
  }

  /// Storage rename and write start or stop failing.
  action env_storage_faults(rename_ok: bool, write_ok: bool): bool = all {
    fs' = fs.with("renameOk", rename_ok).with("writeOk", write_ok),
    stuck' = stuck,
    keepBook,
    ghost' = nextGhost(ghost, fs, OpOther),
  }

  /// A planted invalid row lands in the file.
  action env_tamper_row(scope: str): bool = all {
    fs.file == Valid,
    fs' = fs.with("disk", withScope(fs.disk, scope, fs.disk.scopes.get(scope).union(Set(
            mkEntry(scope, 9, 9, Accepted, Discovered, KTransfer, DirIn, false, false, NoCounterparty, 0, NoRelay, false, NoUserFee, false))))),
    stuck' = stuck,
    keepBook,
    ghost' = nextGhost(ghost, fs, if (totalRows(fs.disk) >= MAX_FILE_ROWS) OpCorrupted else OpOther),
  }

  /// A second log user reads the file under the shared lock …
  action env_foreign_read: bool = all {
    race' = Snapshot(fs),
    fs' = fs,
    stuck' = stuck,
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    scanSlot' = scanSlot,
    ui' = ui,
    ghost' = nextGhost(ghost, fs, OpOther),
  }

  /// … and may only commit that snapshot if no intervening writer changed the file.
  action env_foreign_write_back: bool = all {
    match race { | Snapshot(s) => s.file == Valid and fs.file == Valid and s.disk == fs.disk | NoSnapshot => false },
    match race {
      | Snapshot(s) => fs' = fs.with("file", Valid).with("disk", s.disk)
      | NoSnapshot => fs' = fs
    },
    race' = NoSnapshot,
    stuck' = stuck,
    retryAt' = retryAt,
    pendingMerge' = pendingMerge,
    scanSlot' = scanSlot,
    ui' = ui,
    ghost' = nextGhost(ghost, fs, OpForeignWrite),
  }

  // ---------------------------------------------------------------- init / step

  action init: bool = all {
    fs' = { file: Missing, disk: EMPTY_LOG, quarantined: 0, renameOk: true, writeOk: true, overwroteCorrupt: false },
    stuck' = false,
    retryAt' = 0,
    pendingMerge' = NoMerge,
    scanSlot' = NoScan,
    ui' = { scope: "A", status: AllStatuses },
    race' = NoSnapshot,
    ghost' = { tick: 0, prev: EMPTY_LOG, last: OpInit, handedOut: Set(), submitted: Set() },
  }

  action step: bool = any {
    {
      nondet a = ACCOUNT_IDS.oneOf()
      nondet v = BOOLS.oneOf()
      all {
        scoped(a),
        v,
        nondet h = HASHES.oneOf()
        nondet st = STATUSES.oneOf()
        nondet org = Set(WalletOrigin, Discovered).oneOf()
        nondet kind = Set(KTransfer, KInvoke).oneOf()
        nondet relay = RELAYS.oneOf()
        nondet feeMode = Set(0, 1, 2).oneOf()
        nondet sub = RECORD_TIMES.oneOf()
        nondet party = PARTIES.oneOf()
        wallet_ActivityLog_record(mkEntry(a, h, 0, st, org, kind, if (kind == KTransfer) DirOut else DirNone,
          false, false, party, sub, relay, feeMode == 1,
          if (feeMode == 2) GaslessFee({ signed: GASLESS_CAP, amount: GASLESS_CAP }) else NoUserFee, v)),
      }
    },
    {
      nondet a = ACCOUNT_IDS.oneOf()
      nondet v = BOOLS.oneOf()
      nondet h = HASHES.oneOf()
      nondet st = STATUSES.oneOf()
      nondet org = Set(WalletOrigin, Discovered).oneOf()
      nondet relay = RELAYS.oneOf()
      nondet sub = RECORD_TIMES.oneOf()
      nondet party = PARTIES.oneOf()
      wallet_ActivityLog_record_if_absent(mkEntry(a, h, 0, st, org, KTransfer, DirOut,
        false, false, party, sub, relay, false, NoUserFee, v))
    },
    {
      nondet a = ACCOUNT_IDS.oneOf()
      nondet h = HASHES.oneOf()
      nondet o = OBSERVATIONS.oneOf()
      wallet_ActivityLog_observe(a, h, o)
    },
    {
      nondet a = ACCOUNT_IDS.oneOf()
      nondet now = TIMES.oneOf()
      wallet_ActivityLog_retire_expired(a, now)
    },
    {
      nondet a = ACCOUNT_IDS.oneOf()
      wallet_ActivityLog_take_failure_notices(a)
    },
    any {
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet h = HASHES.oneOf()
        wallet_ActivityLog_forget(a, h)
      },
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet h = HASHES.oneOf()
        nondet fee = Set(0, 16).oneOf()
        wallet_ActivityLog_record_fee(a, h, fee)
      },
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet h = HASHES.oneOf()
        nondet c = CHARGES.oneOf()
        wallet_ActivityLog_record_charged_fee(a, h, c)
      },
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet m = HASHES.oneOf()
        nondet t = HASHES.oneOf()
        wallet_ActivityLog_settle_relay(a, m, t)
      },
    },
    any {
      wallet_ActivityLog_new,
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet h = HASHES.oneOf()
        nondet now = NOW_PICKS.oneOf()
        nondet force = BOOLS.oneOf()
        nondet allowed = BOOLS.oneOf()
        nondet tracked = BOOLS.oneOf()
        wallet_ActivityLog_list(a, h, now, force, allowed, tracked)
      },
      {
        nondet n = NETWORKS.oneOf()
        nondet cap = Set(0, 1, 2).oneOf()
        wallet_ActivityLog_wallet_paid_recipients(n, cap)
      },
    },
    any {
      wallet_ActivityBook_new,
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet o = OUTCOMES.oneOf()
        nondet now = NOW_PICKS.oneOf()
        wallet_ActivityBook_starkscan_apply(a, o, now)
      },
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet rows = ROW_SETS.oneOf()
        nondet now = NOW_PICKS.oneOf()
        wallet_ActivityBook_scan_apply(a, rows, now)
      },
      {
        nondet a = ACCOUNT_IDS.oneOf()
        nondet now = NOW_PICKS.oneOf()
        wallet_ActivityBook_mark_unavailable(a, now)
      },
      all {
        pendingMerge != NoMerge,
        nondet responses = Set(Set(), Set(1), Set(2), Set(1, 3)).oneOf()
        wallet_PendingMerge_finish(responses),
      },
    },
    {
      nondet a = ACCOUNT_IDS.oneOf()
      nondet n = NETWORKS.oneOf()
      nondet tokens = 0.to(2).oneOf()
      wallet_HistoryScan_new(a, n, tokens)
    },
    wallet_HistoryScan_next_calls,
    all {
      scanSlot != NoScan,
      nondet id = 0.to(slotNextId(scanSlot)).oneOf()
      nondet res = Set(ROk, RNodeError, RTransport).oneOf()
      wallet_HistoryScan_accept({ id: id, result: res }),
    },
    wallet_HistoryScan_restart,
    any {
      {
        nondet s = SCOPES.oneOf()
        nondet f = STATUS_FILTERS.oneOf()
        host_choose_filter(s, f)
      },
      bramble_history_reconcile_activity_filter,
      bramble_history_filter_activity,
      {
        nondet k = Set(TRANSFER_EVENT_KEY, 0).oneOf()
        history_transfer_parties(k)
      },
    },
    any {
      env_corrupt_file,
      {
        nondet r = BOOLS.oneOf()
        nondet w = BOOLS.oneOf()
        env_storage_faults(r, w)
      },
      {
        nondet s = SCOPES.oneOf()
        env_tamper_row(s)
      },
      env_foreign_read,
      env_foreign_write_back,
      {
        nondet ro = BOOLS.oneOf()
        nondet lo = BOOLS.oneOf()
        bramble_activity_remove(ro, lo)
      },
    },
  }

  // ---------------------------------------------------------------- invariants

  pure def sameRow(a: Entry, b: Entry): bool = a.birth == b.birth and
    (a.birth > 0 or (a.hash == b.hash and a.leg == b.leg))

  pure def progressOk(old: Status, cur: Status): bool =
    if (isFailure(old)) cur == old else isFailure(cur) or rank(cur) >= rank(old)

  /// A stored row's status never moves backwards and a terminal failure stays; otherwise the
  /// user sees a failed or confirmed transaction turn back into pending.
  invariant status_never_regresses: bool =
    SCOPES.forall(s => ghost.prev.scopes.get(s).forall(p =>
      view(fs).scopes.get(s).forall(c => sameRow(p, c) implies progressOk(p.status, c.status))))

  /// Sighting, finality, the charged-fee read flag and a receipt fee are never lost on rewrite;
  /// otherwise fees are re-read or finality is forgotten.
  invariant row_flags_never_regress: bool =
    SCOPES.forall(s => ghost.prev.scopes.get(s).forall(p =>
      view(fs).scopes.get(s).forall(c => sameRow(p, c) implies and {
        p.seen implies c.seen,
        p.finalized implies c.finalized,
        p.chargedRead implies c.chargedRead,
        p.feePaid != NoFee implies c.feePaid != NoFee,
      })))

  /// An unreadable file that could not be quarantined is never overwritten; otherwise the user's
  /// unrecoverable history is destroyed.
  invariant unreadable_file_never_overwritten: bool = not(fs.overwroteCorrupt)

  /// Rows per scope, scopes and the byte budget stay within retention limits; otherwise the
  /// log grows past what load accepts and is quarantined wholesale.
  invariant retention_keeps_log_within_limits: bool = and {
    SCOPES.forall(s => view(fs).scopes.get(s).size() <= MAX_ROWS),
    SCOPES.filter(s => view(fs).scopes.get(s).size() > 0).size() <= MAX_SCOPES,
    totalRows(view(fs)) <= MAX_FILE_ROWS,
  }

  /// Every valid stored row lives in its own account's scope; otherwise one account shows
  /// another account's transactions.
  invariant rows_live_in_their_account_scope: bool =
    fs.file == Valid implies SCOPES.forall(s => fs.disk.scopes.get(s).forall(e => not(e.valid) or e.account == s))

  /// A repeated record of a held hash leaves the stored rows of that hash unchanged.
  invariant held_record_leaves_stored_rows_unchanged: bool = match ghost.last {
    | OpRecordHeld(r) =>
      scopeRows(view(fs), r.scope).filter(e => e.hash == r.hash) == scopeRows(ghost.prev, r.scope).filter(e => e.hash == r.hash)
    | _ => true
  }

  /// A record that reports saved holds the row just recorded; byte trimming never sheds it.
  invariant recorded_row_survives_its_own_write: bool = match ghost.last {
    | OpRecorded(r) => not(r.saved) or scopeRows(view(fs), r.scope).exists(e => e.hash == r.hash)
    | _ => true
  }

  /// A forget that reports saved removed every leg of the hash.
  invariant forgotten_hash_has_no_legs_left: bool = match ghost.last {
    | OpForgot(r) => not(r.saved) or not(scopeRows(view(fs), r.scope).exists(e => e.hash == r.hash))
    | _ => true
  }

  /// The status observe returns is the status the log holds; otherwise the wallet reports an
  /// outcome that is lost on the nextStatus launch.
  invariant observed_status_is_persisted: bool = match ghost.last {
    | OpObserved(o) => match o.result {
      | SomeStatus(st) =>
        o.obs == ObsUnknown or scopeRows(view(fs), o.scope).exists(e => e.hash == o.hash and e.relay == NoRelay and e.status == st)
      | NoStatus => true
    }
    | _ => true
  }

  /// A not-found streak rejects a row only when it was seen on chain or preconfirmed, never an
  /// accepted one; otherwise a confirmed payment is shown as dropped.
  invariant not_found_rejects_only_sighted_unaccepted_rows: bool = match ghost.last {
    | OpObserved(o) =>
      o.obs != ObsNotFound or scopeRows(ghost.prev, o.scope).forall(p =>
        scopeRows(view(fs), o.scope).forall(c =>
          (sameRow(p, c) and c.status == Rejected and p.status != Rejected)
            implies ((p.seen or p.status == Preconfirmed) and p.status != Accepted)))
    | _ => true
  }

  /// After a retirement that reports a count, no unresolved row of the scope is still expired
  /// without a notice; otherwise a stuck transaction is never reported.
  invariant retire_leaves_no_expired_row: bool = match ghost.last {
    | OpRetired(r) => r.count == 0 or scopeRows(view(fs), r.scope).forall(e =>
        not(isExpired(e.status, e.notice != NoNotice, e.submittedAt, r.now)))
    | _ => true
  }

  /// A drain hands out at most MAX_ALERTS_PER_DRAIN notices, each persisted as delivered.
  invariant drained_notices_are_capped_and_delivered: bool = match ghost.last {
    | OpDrained(d) => d.taken.size() <= MAX_ALERTS_PER_DRAIN and d.taken.forall(e =>
        scopeRows(view(fs), d.scope).exists(c => sameRow(c, e) and c.notice == NoticeDelivered))
    | _ => true
  }

  /// A notice once handed out is never owed again; otherwise the user is alerted twice.
  invariant delivered_notice_never_owed_again: bool =
    ghost.handedOut.forall(k => scopeRows(view(fs), k.scope).forall(e =>
      (e.hash == k.hash and e.leg == k.leg) implies e.notice != NoticePending))

  pure def dropAllowed(op: LastOp): bool = match op {
    | OpForgot(r) => true
    | OpSettled(r) => true
    | OpRemoved => true
    | OpRemovalFailed => true
    | OpCorrupted => true
    | _ => false
  }

  /// A write reserves its own scope and, for records, its newly inserted row.
  pure def retentionWrite(op: LastOp): (str, Kept) = match op {
    | OpRecorded(r) => if (r.saved) (r.scope, KeptRow({scope:r.scope, hash:r.hash})) else ("", NoKept)
    | OpIfAbsent(r) => if (r.result == IfAbsentWritten) (r.scope, KeptRow({scope:r.scope, hash:r.hash})) else ("", NoKept)
    | OpMergeFinished(r) => if (r.saved) (r.scope, NoKept) else ("", NoKept)
    | _ => ("", NoKept)
  }

  /// A missing owed row requires a binding limit and no weaker unprotected alternative.
  pure def atCapacity(old: Log, cur: Log, op: LastOp, p: Entry): bool = {
    val (written, kept) = retentionWrite(op)
    val here = cur.scopes.get(p.account)
    val others = SCOPES.filter(a => a != written and cur.scopes.get(a).size() > 0)
    def ranked(e: Entry): bool = isKept(kept, e.account, e) or keepScore(e) >= keepScore(p)
    written != "" and or {
      p.account != written and here.size() == 0 and others.size() == MAX_SCOPES - 1 and
        others.forall(a => scopeScore(cur.scopes.get(a)) >= scopeScore(old.scopes.get(p.account))),
      p.account == written and here.size() == MAX_ROWS and here.forall(e => ranked(e)),
      totalRows(cur) == MAX_FILE_ROWS and allRows(cur).forall(e => ranked(e)),
    }
  }

  /// Owed rows survive unless explicitly removed or outranked under a hard retention limit.
  invariant owed_rows_never_silently_dropped: bool =
    dropAllowed(ghost.last) or SCOPES.forall(s => ghost.prev.scopes.get(s).filter(p => isOwed(p)).forall(p =>
      view(fs).scopes.get(s).exists(c => sameRow(p, c)) or atCapacity(ghost.prev, view(fs), ghost.last, p)))

  /// record_if_absent writes only a hash no scope held and reports held only for a held hash.
  invariant record_if_absent_writes_only_new_hashes: bool = match ghost.last {
    | OpIfAbsent(r) => and {
        r.result == IfAbsentWritten implies (not(allRows(ghost.prev).exists(e => e.hash == r.hash))
                                             and scopeRows(view(fs), r.scope).exists(e => e.hash == r.hash)),
        r.result == IfAbsentHeld implies allRows(ghost.prev).exists(e => e.hash == r.hash),
      }
    | _ => true
  }

  /// A settled relay journal row became a transaction row under the transaction hash.
  invariant settled_relay_is_a_transaction_row: bool = match ghost.last {
    | OpSettled(r) => not(r.ok) or scopeRows(view(fs), r.scope).exists(e => e.hash == r.tx and e.relay == NoRelay)
    | _ => true
  }

  /// A relay journal row stays pending; otherwise an unexecuted signature shows as settled.
  invariant relay_rows_stay_pending: bool =
    allRows(view(fs)).forall(e => e.relay != NoRelay implies e.status == Pending)

  /// Wallet origin only marks rows this wallet recorded; otherwise planted history is trusted as
  /// the user's own payments (address book, paid recipients).
  invariant wallet_origin_only_on_recorded_rows: bool =
    SCOPES.forall(s => view(fs).scopes.get(s).forall(e => e.origin == WalletOrigin implies ghost.submitted.contains((s, e.hash))))

  pure def discoveredTransfer(e: Entry): bool = e.kind == KTransfer and e.origin != WalletOrigin

  /// No discovered zero-amount transfer is stored; otherwise address-poisoning rows appear.
  invariant no_zero_amount_discovered_transfer: bool =
    allRows(view(fs)).forall(e => discoveredTransfer(e) implies not(e.zeroAmount))

  /// No discovered outgoing untracked-token transfer is stored.
  invariant no_outgoing_untracked_discovered_transfer: bool =
    allRows(view(fs)).forall(e => discoveredTransfer(e) implies not(e.untracked and e.direction == DirOut))

  /// A discovered incoming untracked-token transfer carries no counterparty to copy from.
  invariant no_counterparty_on_incoming_untracked_transfer: bool =
    allRows(view(fs)).forall(e => (discoveredTransfer(e) and e.untracked and e.direction != DirOut) implies e.counterparty == NoCounterparty)

  /// A receipt fee sits only on wallet rows whose fee the user paid; never on sponsored or
  /// gasless rows.
  invariant receipt_fee_only_on_user_paid_wallet_rows: bool =
    allRows(view(fs)).forall(e => e.feePaid != NoFee implies (e.origin == WalletOrigin and not(e.sponsored) and e.userFee == NoUserFee))

  /// A gasless fee stays positive and never above the signed cap; otherwise the user is shown a
  /// charge larger than they authorised.
  invariant gasless_charge_within_signed_cap: bool =
    allRows(view(fs)).forall(e => match e.userFee {
      | NoUserFee => true
      | GaslessFee(f) => f.amount > 0 and f.amount <= f.signed
    })

  /// A saved merge marks the scope synced at the merge's clock.
  invariant merge_marks_scope_synced: bool = match ghost.last {
    | OpMergeFinished(m) => not(m.saved) or view(fs).sync.get(m.scope) == Synced({ at: m.now, unavailable: false })
    | _ => true
  }

  /// Marking history unavailable keeps the cached rows and records the retry state.
  invariant unavailable_history_keeps_rows: bool = match ghost.last {
    | OpMarkedUnavailable(u) => not(u.saved) or and {
        view(fs).scopes.get(u.scope) == ghost.prev.scopes.get(u.scope),
        view(fs).sync.get(u.scope) == Synced({ at: u.now, unavailable: true }),
      }
    | _ => true
  }

  /// A failed Starkscan page records a cooldown that is never shortened.
  invariant starkscan_failure_records_cooldown: bool = match ghost.last {
    | OpStarkscanFailed(f) => retryAt >= f.now + f.cooldown
    | _ => true
  }

  /// A pending merge reads status only for outgoing accepted legs it carries.
  invariant merge_reads_only_outgoing_accepted_legs: bool = match pendingMerge {
    | NoMerge => true
    | HeldMerge(m) => m.reads.forall(h => m.rows.exists(r => r.hash == h and r.direction == DirOut and r.status == Accepted))
  }

  /// The scan waits only on ids issued since the last restart, so stale replies cannot count.
  invariant scan_waits_only_on_current_ids: bool = match scanSlot {
    | NoScan => true
    | Scanning(s) => s.outstanding.forall(i => i >= s.firstId and i < s.nextId)
  }

  /// A scan that needs a restart or is done waits on nothing.
  invariant scan_idle_after_transport_or_done: bool = match scanSlot {
    | NoScan => true
    | Scanning(s) => (s.phase == SRestart or s.phase == SDone) implies s.outstanding.size() == 0
  }

  /// A token whose read failed contributes no rows.
  invariant failed_token_rows_never_counted: bool = match scanSlot {
    | NoScan => true
    | Scanning(s) => s.counted.intersect(s.failed).size() == 0
  }

  /// The paid recipients are distinct non-zero counterparties of the network's wallet rows, at
  /// most cap; otherwise the send screen trusts a planted address.
  invariant paid_recipients_are_wallet_counterparties: bool = match ghost.last {
    | OpPaidRecipients(p) => and {
        p.result.length() <= p.cap,
        p.result.indices().forall(i => p.result.indices().forall(j => i == j or p.result.nth(i) != p.result.nth(j))),
        p.result.indices().forall(i => p.result.nth(i) != 0 and allRows(view(fs)).exists(e =>
          e.origin == WalletOrigin and netOf(e.account) == p.net and e.counterparty == CounterpartyOf(p.result.nth(i)))),
      }
    | _ => true
  }

  /// Wallet deletion leaves no activity file and no quarantined copy behind; otherwise
  /// sensitive history survives deletion.
  invariant wallet_removal_leaves_no_activity_files: bool = match ghost.last {
    | OpRemoved => fs.file == Missing and fs.quarantined == 0
    | _ => true
  }

  // ---------------------------------------------------------------- observations

  /// A repeated record found its hash held and kept the existing row.
  observation record_kept_held_row: bool = match ghost.last { | OpRecordHeld(r) => true | _ => false }

  /// A saved record evicted an older row through retention.
  observation record_evicted_older_row: bool = match ghost.last { | OpRecorded(r) => r.evicted | _ => false }

  /// record_if_absent wrote a new pending row.
  observation record_if_absent_written: bool =
    match ghost.last { | OpIfAbsent(r) => r.result == IfAbsentWritten | _ => false }

  /// record_if_absent found the hash held in some scope.
  observation record_if_absent_held: bool =
    match ghost.last { | OpIfAbsent(r) => r.result == IfAbsentHeld | _ => false }

  /// record_if_absent answered None: the log was unreadable or unwritable.
  observation record_if_absent_unavailable: bool =
    match ghost.last { | OpIfAbsent(r) => r.result == IfAbsentNone | _ => false }

  /// An unreadable file was set aside as a quarantined copy.
  observation corrupt_file_quarantined: bool = fs.quarantined > 0

  /// The log is stuck: an unreadable file could not be quarantined and saves are refused.
  observation log_stuck_refusing_saves: bool = stuck

  /// A forget removed the hash's legs and saved.
  observation forget_removed_legs: bool = match ghost.last { | OpForgot(r) => r.saved | _ => false }

  /// A confirmed row turned reverted and owes a failure notice.
  observation reverted_row_owes_notice: bool =
    allRows(view(fs)).exists(e => e.status == Reverted and e.notice == NoticePending)

  /// An unresolved row outlived its window and was retired with a pending notice.
  observation unresolved_row_retired: bool = match ghost.last { | OpRetired(r) => r.count > 0 | _ => false }

  /// A failure notice was handed out and marked delivered.
  observation failure_notice_delivered: bool = allRows(view(fs)).exists(e => e.notice == NoticeDelivered)

  /// A receipt fee was recorded on a wallet row.
  observation receipt_fee_recorded: bool = allRows(view(fs)).exists(e => e.feePaid != NoFee)

  /// A relay journal row was settled into a transaction row.
  observation relay_settled_into_transaction: bool = match ghost.last { | OpSettled(r) => r.ok | _ => false }

  /// A merge synchronized a scope.
  observation scope_synced_after_merge: bool =
    SCOPES.exists(s => match view(fs).sync.get(s) { | Synced(r) => not(r.unavailable) | NeverSynced => false })

  /// A scope's history was marked unavailable.
  observation scope_marked_unavailable: bool =
    SCOPES.exists(s => match view(fs).sync.get(s) { | Synced(r) => r.unavailable | NeverSynced => false })

  /// The Starkscan book is cooling down after a failed page.
  observation starkscan_cooling_down: bool = retryAt > 0

  /// A pending merge owes status reads for new outgoing legs.
  observation merge_owes_status_reads: bool = match pendingMerge { | HeldMerge(m) => m.reads.size() > 0 | NoMerge => false }

  /// A discovered row was stored as reverted from a status reply.
  observation discovered_row_stored_reverted: bool =
    allRows(view(fs)).exists(e => e.origin == Discovered and e.status == Reverted)

  /// The scan needs a restart after a transport failure.
  observation scan_restart_required: bool = match scanSlot { | Scanning(s) => s.phase == SRestart | NoScan => false }

  /// The scan reached its done phase and finish would answer.
  observation scan_finished: bool = match scanSlot { | Scanning(s) => s.phase == SDone | NoScan => false }

  /// A stale reply from before a restart was ignored.
  observation scan_stale_reply_ignored: bool = ghost.last == OpScanStale

  /// Failed cleanup left quarantined copies for a retry.
  observation removal_left_quarantined_copies: bool = ghost.last == OpRemovalFailed and fs.quarantined > 0

  /// Paid recipients were found among wallet rows.
  observation paid_recipients_found: bool =
    match ghost.last { | OpPaidRecipients(p) => p.result.length() > 0 | _ => false }

  /// Rows were rendered under a reconciled status filter.
  observation rendered_with_status_filter: bool = match ghost.last { | OpRendered(rows) => ui.status != AllStatuses | _ => false }
}
