module wallet_relay_signature_tracking {
  // State, as the scan found it:
  //   RelaySignatureLog stores records in its configured file
  //   (crates/wallet-core/src/activity/relay_signatures.rs:178-181); RelayStatusRead holds
  //   in-flight statuses (crates/wallet-core/src/activity/relay_status.rs:46-51); each FFI
  //   RelaySignatureRefresh handle keeps dir, account, now_ms, the listed snapshot and its read
  //   (crates/bramble-core/src/ffi_relay_signatures.rs:154-160).
  //
  // Assumptions: one process whose FILE_LOCK makes each log operation atomic (one action each);
  // another process may race through a stale read-modify-write (foreign_snapshot / _writeback);
  // storage can fail; RPC replies are arbitrary; the host clock is arbitrary.

  // ---------------------------------------------------------------- types

  type HashForm = Canonical | Padded | Upper
  /// A message hash spelling: its felt value and how it is written.
  type Hash = { value: int, form: HashForm }
  type Stamp = Unchecked | CheckedAt(int)
  type Deadline = NoDeadline | Before(int)
  type Status = Signed | NonceUsed | Expired

  type Row = {
    account: str,
    network: str,
    hash: Hash,
    callCount: int,
    checkable: bool,
    checkedAt: Stamp,
    deadline: Deadline,
    originLen: int,
    signedAt: int,
    status: Status,
  }

  type Entry = Good(Row) | Malformed
  type FileContent = Missing | Garbage | Entries(List[Entry])
  type Store = { file: FileContent, tmp: bool, failing: bool }

  /// RelaySignatureInput (the log's input).
  type Input = {
    account: str,
    network: str,
    hash: Hash,
    callCount: int,
    checkable: bool,
    deadline: Deadline,
    originLen: int,
  }

  type Terms = NoTerms | HasTerms({ callCount: int, deadline: Deadline })
  /// RelayRecord (mobile wrapper input): terms come from parsing the typed data.
  type RelayRecord = {
    account: str,
    network: str,
    checkable: bool,
    hash: Hash,
    originLen: int,
    terms: Terms,
  }
  /// The parts of an approved card the signed path consults.
  type Card = { record: RelayRecord, outsideExecution: bool, hashComputed: bool }

  type ChainClock = { number: int, timestamp: int }
  type ClockOpt = NoClock | HasClock(ChainClock)
  type Phase = ClockPhase | Nonces(ClockOpt) | Done
  type Read = { batch: List[Row], phase: Phase, statuses: List[Status] }
  type ReadEntry = { hash: Hash, status: Status }
  type BlockAt = Latest | AtNumber(int)
  type Request = BlockRequest | NonceRequest({ id: int, at: BlockAt })
  /// A reply body as judged: empty (failed POST), a block, a nonce bool, or anything unusable.
  type Reply = EmptyBody | BlockBody(ClockOpt) | NonceBody(bool) | JunkBody

  type Refresh = {
    account: str,
    nowMs: int,
    listed: List[Row],
    read: Read,
    clockSeen: ClockOpt, // ghost: the clock the block reply gave
  }
  type Slot = NoRefresh | Open(Refresh)
  type ForeignCopy = NoCopy | Copy(FileContent)

  type MsgKey = { account: str, network: str, value: int }
  type Prior = Fresh | PriorMatch({ status: Status, checkedAt: Stamp })
  type RecordReport = { key: MsgKey, at: int, kept: bool, prior: Prior }
  type Corruption = WriteGarbage | AppendMalformed | LeaveTmp
  type Outcome =
    | Idle
    | Recorded(RecordReport)
    | RecordFailed
    | SiteSigned(bool)
    | RefreshOpened
    | AnswerMore
    | AnswerDone({ account: str, aborted: bool, stored: bool, rows: List[Row] })
    | Removed
    | EnvChanged

  // ---------------------------------------------------------------- constants

  /// Code: MAX_RELAY_SIGNATURES = 100; scaled down so eviction is reachable.
  pure val MAX_RELAY_SIGNATURES: int = 3
  /// Code: MAX_RELAY_READS_PER_REFRESH = 4; scaled down so batch truncation is reachable.
  pure val MAX_RELAY_READS_PER_REFRESH: int = 2
  pure val RELAY_RECHECK_MS: int = 60000
  pure val MAX_ACTIVITY_TIMESTAMP_MS: int = 8640000000000000
  pure val MAX_SAFE_INTEGER: int = 9007199254740991
  pure val MAX_ACTIVITY_ORIGIN_LENGTH: int = 80
  pure val MAX_CALL_COUNT: int = 1000
  pure val BLOCK_ID: int = 1

  pure val ACCOUNTS: Set[str] = Set("SN_SEPOLIA:0x1", "SN_MAIN:0x1", "SN_SEPOLIA:zz")
  pure val NETWORKS: Set[str] = Set("SN_SEPOLIA", "SN_MAIN", "SN_NOPE")
  pure val CATALOG: Set[str] = Set("SN_SEPOLIA", "SN_MAIN")
  /// The prefix before ':' of each account id.
  pure val ACCOUNT_PREFIX: str -> str =
    Map("SN_SEPOLIA:0x1" -> "SN_SEPOLIA", "SN_MAIN:0x1" -> "SN_MAIN", "SN_SEPOLIA:zz" -> "SN_SEPOLIA")
  /// Whether the address part of the account id parses as a felt.
  pure val ADDRESS_OK: str -> bool =
    Map("SN_SEPOLIA:0x1" -> true, "SN_MAIN:0x1" -> true, "SN_SEPOLIA:zz" -> false)

  pure val HASHES: Set[Hash] = Set(
    { value: 1, form: Canonical },
    { value: 1, form: Padded },
    { value: 2, form: Canonical },
    { value: 2, form: Upper },
    { value: 3, form: Canonical },
  )
  pure val SHAPES: Set[{ callCount: int, originLen: int }] = Set(
    { callCount: 1, originLen: 19 },
    { callCount: 12, originLen: 200 },
    { callCount: 1, originLen: 0 },
    { callCount: 1001, originLen: 19 },
  )
  pure val DEADLINES: Set[Deadline] =
    Set(NoDeadline, Before(50), Before(MAX_SAFE_INTEGER + 1))
  pure val NOW_MS: Set[int] = Set(10000, 60000, 80000, 140000, MAX_ACTIVITY_TIMESTAMP_MS + 1)
  pure val SLOTS: Set[int] = Set(0, 1)
  pure val REPLY_IDS: Set[int] = Set(1, 2, 3)
  pure val REPLIES: Set[Reply] = Set(
    EmptyBody,
    JunkBody,
    NonceBody(true),
    NonceBody(false),
    BlockBody(NoClock),
    BlockBody(HasClock({ number: 77, timestamp: 40 })),
    BlockBody(HasClock({ number: 77, timestamp: 60 })),
    BlockBody(HasClock({ number: 78, timestamp: 120 })),
  )

  // ---------------------------------------------------------------- state

  var store: Store
  var slots: int -> Slot
  var foreignCopy: ForeignCopy
  /// ghost: the highest status rank each stored message has shown
  var evidence: MsgKey -> int
  /// ghost: (message, time) pairs a completed refresh actually read
  var attempts: Set[{ key: MsgKey, at: int }]
  /// ghost: what the last action did
  var lastOutcome: Outcome

  // ---------------------------------------------------------------- pure helpers

  pure def imin(a: int, b: int): int = if (a < b) a else b
  pure def imax(a: int, b: int): int = if (a > b) a else b

  pure def rank(s: Status): int = match s {
    | Signed => 0
    | Expired => 1
    | NonceUsed => 2
  }

  pure def keyOf(r: Row): MsgKey = { account: r.account, network: r.network, value: r.hash.value }

  pure def networkOf(account: str): str = ACCOUNT_PREFIX.get(account)

  /// activity_origin: an origin longer than 80 is cut to an ellipsis and its last 79.
  pure def activityOrigin(len: int): int =
    if (len <= MAX_ACTIVITY_ORIGIN_LENGTH) len else MAX_ACTIVITY_ORIGIN_LENGTH

  pure def isTimestamp(ms: int): bool = ms <= MAX_ACTIVITY_TIMESTAMP_MS

  /// RelaySignature::is_valid
  pure def isValid(r: Row): bool = and {
    CATALOG.contains(r.network),
    ACCOUNT_PREFIX.get(r.account) == r.network,
    ADDRESS_OK.get(r.account),
    r.callCount <= MAX_CALL_COUNT,
    match r.checkedAt { | Unchecked => true | CheckedAt(t) => isTimestamp(t) },
    match r.deadline { | NoDeadline => true | Before(s) => s <= MAX_SAFE_INTEGER },
    r.hash.form != Upper,
    r.originLen >= 1,
    r.originLen <= MAX_ACTIVITY_ORIGIN_LENGTH,
    isTimestamp(r.signedAt),
  }

  /// RelaySignatureLog::read with RelaySignature::from_json: missing or malformed file reads
  /// empty, malformed or invalid rows are dropped.
  pure def validRows(f: FileContent): List[Row] = match f {
    | Missing => []
    | Garbage => []
    | Entries(es) => es.foldl([], (acc, e) => match e {
        | Good(r) => if (isValid(r)) acc.append(r) else acc
        | Malformed => acc
      })
  }

  pure def toEntries(rows: List[Row]): FileContent =
    Entries(rows.foldl([], (acc, r) => acc.append(Good(r))))

  pure def inScope(r: Row, account: str, network: str): bool =
    r.account == account and r.network == network

  /// same_message: same scope and same felt value, whatever the spelling.
  pure def sameMessage(a: Row, b: Row): bool =
    inScope(a, b.account, b.network) and a.hash.value == b.hash.value

  /// Stable sort, newest signed_at first.
  pure def newestFirst(rows: List[Row]): List[Row] =
    rows.foldl([], (sorted, r) => {
      val k = sorted.foldl(0, (n, x) => if (x.signedAt >= r.signedAt) n + 1 else n)
      sorted.slice(0, k).append(r).concat(sorted.slice(k, sorted.length()))
    })

  pure def stampKey(s: Stamp): int = match s { | Unchecked => -1 | CheckedAt(t) => t }

  /// Stable sort by checked_at ascending, never-checked first.
  pure def oldestCheckFirst(rows: List[Row]): List[Row] =
    rows.foldl([], (sorted, r) => {
      val k = sorted.foldl(0, (n, x) => if (stampKey(x.checkedAt) <= stampKey(r.checkedAt)) n + 1 else n)
      sorted.slice(0, k).append(r).concat(sorted.slice(k, sorted.length()))
    })

  /// RelaySignatureLog::list over the rows read.
  pure def list(f: FileContent, account: str, network: str): List[Row] =
    newestFirst(validRows(f).select(r => inScope(r, account, network)))

  /// FFI `listed` / WalletCore::relay_signatures: a storage error lists none.
  pure def listed(st: Store, account: str): List[Row] =
    if (st.failing) [] else list(st.file, account, networkOf(account))

  /// The row RelaySignatureLog::record builds from its input.
  pure def nextRow(input: Input, nowMs: int): Row = {
    account: input.account,
    network: input.network,
    hash: input.hash,
    callCount: input.callCount,
    checkable: input.checkable,
    checkedAt: Unchecked,
    deadline: input.deadline,
    originLen: activityOrigin(input.originLen),
    signedAt: nowMs,
    status: Signed,
  }

  /// The mobile wrapper's conversion: terms from the typed data, hash canonicalized.
  pure def toInput(rec: RelayRecord): Input = match rec.terms {
    | NoTerms => {
        account: rec.account, network: rec.network, hash: { value: rec.hash.value, form: Canonical },
        callCount: 0, checkable: rec.checkable, deadline: NoDeadline, originLen: rec.originLen,
      }
    | HasTerms(t) => {
        account: rec.account, network: rec.network, hash: { value: rec.hash.value, form: Canonical },
        callCount: t.callCount, checkable: rec.checkable, deadline: t.deadline, originLen: rec.originLen,
      }
  }

  pure def hasTerms(rec: RelayRecord): bool = rec.terms != NoTerms

  /// RelaySignatureLog::record's merge: first prior match lends status and checked time, every
  /// match is replaced, stable newest-first sort, global truncation.
  pure def applyRecord(rows: List[Row], nxt: Row): { rows: List[Row], kept: bool, prior: Prior } = {
    val matches = rows.select(r => sameMessage(r, nxt))
    val prior = if (matches.length() > 0)
      PriorMatch({ status: matches.nth(0).status, checkedAt: matches.nth(0).checkedAt })
    else Fresh
    val keptRow = match prior {
      | Fresh => nxt
      | PriorMatch(p) => { ...nxt, status: p.status, checkedAt: p.checkedAt }
    }
    val sorted = newestFirst(rows.select(r => not(sameMessage(r, keptRow))).append(keptRow))
    val out = sorted.slice(0, imin(sorted.length(), MAX_RELAY_SIGNATURES))
    { rows: out, kept: out.select(r => sameMessage(r, keptRow)).length() > 0, prior: prior }
  }

  /// next_status: nonce-used wins, expired wins only over signed, otherwise keep.
  pure def nextStatus(current: Status, read: Status): Status =
    if (read == NonceUsed) NonceUsed
    else if (read == Expired and current == Signed) Expired
    else current

  /// RelaySignatureLog::update_statuses over the rows read (all scopes kept, in order).
  pure def applyUpdate(rows: List[Row], account: str, network: str, reads: List[ReadEntry], checkedAt: int): List[Row] =
    rows.foldl([], (acc, row) => {
      val hits = reads.select(e => e.hash.value == row.hash.value)
      if (inScope(row, account, network) and hits.length() > 0 and isTimestamp(checkedAt))
        acc.append({ ...row, status: nextStatus(row.status, hits.nth(0).status), checkedAt: CheckedAt(checkedAt) })
      else acc.append(row)
    })

  /// update_statuses' return: the scope's rows newest first.
  pure def updatedScope(rows: List[Row], account: str, network: str): List[Row] =
    newestFirst(rows.select(r => inScope(r, account, network)))

  /// RelayStatusRead `due`.
  pure def due(r: Row, nowMs: int): bool = and {
    r.status == Signed,
    r.checkable,
    match r.checkedAt {
      | Unchecked => true
      | CheckedAt(at) => at > nowMs or nowMs - at >= RELAY_RECHECK_MS
    },
  }

  pure def pastDeadline(r: Row, nowMs: int): bool = match r.deadline {
    | NoDeadline => false
    | Before(s) => nowMs / 1000 >= s
  }

  /// RelayStatusRead::new (batch empty stands for None).
  pure def newRead(rows: List[Row], nowMs: int): Read = {
    val sorted = oldestCheckFirst(rows.select(r => due(r, nowMs)))
    val batch = sorted.slice(0, imin(sorted.length(), MAX_RELAY_READS_PER_REFRESH))
    {
      batch: batch,
      phase: if (batch.select(r => pastDeadline(r, nowMs)).length() > 0) ClockPhase else Nonces(NoClock),
      statuses: batch.foldl([], (acc, r) => acc.append(Signed)),
    }
  }

  /// expiring: the clock's block reached the row's deadline.
  pure def expiring(r: Row, clock: ClockOpt): bool = match clock {
    | NoClock => false
    | HasClock(c) => match r.deadline { | NoDeadline => false | Before(d) => c.timestamp >= d }
  }

  /// RelayStatusRead::requests
  pure def requests(read: Read): List[Request] = match read.phase {
    | ClockPhase => [BlockRequest]
    | Nonces(clock) =>
        read.batch.foldl([], (acc, r) => acc.append(NonceRequest({
          id: acc.length() + 1,
          at: match clock {
            | NoClock => Latest
            | HasClock(c) => if (expiring(r, clock)) AtNumber(c.number) else Latest
          },
        })))
    | Done => []
  }

  /// The ids of the last requests, which the replies must answer.
  pure def requestIds(read: Read): Set[int] =
    requests(read).foldl(Set(), (ids, q) => match q {
      | BlockRequest => ids.union(Set(BLOCK_ID))
      | NonceRequest(n) => ids.union(Set(n.id))
    })

  /// chain_clock over the block reply.
  pure def clockOf(reply: Reply): ClockOpt = match reply {
    | BlockBody(c) => c
    | _ => NoClock
  }

  /// nonce_unused: 0 = used, 1 = unused; anything else unknown.
  pure def nonceStatus(r: Row, clock: ClockOpt, reply: Reply): Status = match reply {
    | NonceBody(unused) => if (not(unused)) NonceUsed else if (expiring(r, clock)) Expired else Signed
    | _ => Signed
  }

  /// RelayStatusRead::accept
  pure def applyAccept(read: Read, responses: int -> Reply): Read = match read.phase {
    | ClockPhase =>
        if (responses.keys().contains(BLOCK_ID) and responses.get(BLOCK_ID) != EmptyBody)
          { ...read, phase: Nonces(clockOf(responses.get(BLOCK_ID))) }
        else { ...read, phase: Done }
    | Nonces(clock) => {
        ...read,
        phase: Done,
        statuses: read.batch.foldl([], (acc, r) => {
          val id = acc.length() + 1
          acc.append(if (responses.keys().contains(id)) nonceStatus(r, clock, responses.get(id)) else Signed)
        }),
      }
    | Done => read
  }

  /// RelayStatusRead::is_done
  pure def isDone(read: Read): bool = read.phase == Done

  /// RelayStatusRead::reads: every batch row with its status, done or not.
  pure def reads(read: Read): List[ReadEntry] =
    read.batch.foldl([], (acc, r) => acc.append({ hash: r.hash, status: read.statuses.nth(acc.length()) }))

  /// The ghost evidence after a write: the highest rank each stored message has shown.
  pure def nextEvidence(ev: MsgKey -> int, rows: List[Row]): MsgKey -> int = {
    val ks = rows.foldl(Set(), (s, r) => s.union(Set(keyOf(r))))
    ks.mapBy(k => {
      val now = rows.foldl(0, (m, r) => if (keyOf(r) == k) imax(m, rank(r.status)) else m)
      if (ev.keys().contains(k)) imax(ev.get(k), now) else now
    })
  }

  /// The refresh in a slot (a placeholder for an empty slot, which every caller guards out).
  pure def refreshIn(sl: Slot): Refresh = match sl {
    | Open(r) => r
    | NoRefresh => {
        account: "", nowMs: 0, listed: [], clockSeen: NoClock,
        read: { batch: [], phase: Done, statuses: [] },
      }
  }

  pure def copyIn(c: ForeignCopy): FileContent = match c { | Copy(f) => f | NoCopy => Missing }

  // ---------------------------------------------------------------- actions

  /// The shared commit of a record: storage failure loses it, else merge and write.
  action commitRecord(nxt: Row, siteSigned: bool): bool =
    if (store.failing) all {
      store' = store,
      evidence' = evidence,
      lastOutcome' = if (siteSigned) SiteSigned(false) else RecordFailed,
    } else {
      val res = applyRecord(validRows(store.file), nxt)
      all {
        store' = { ...store, file: toEntries(res.rows) },
        evidence' = nextEvidence(evidence, res.rows),
        lastOutcome' = if (siteSigned) SiteSigned(res.kept)
          else Recorded({ key: keyOf(nxt), at: nxt.signedAt, kept: res.kept, prior: res.prior }),
      }
    }

  /// models RelaySignatureLog::record(input, now_ms)
  action RelaySignatureLog_record(input: Input, nowMs: int): bool = all {
    isValid(nextRow(input, nowMs)),
    commitRecord(nextRow(input, nowMs), false),
    slots' = slots,
    foreignCopy' = foreignCopy,
    attempts' = attempts,
  }

  /// models record(dir, record, now_ms): parse terms, canonicalize, record under the lock.
  action record(rec: RelayRecord, nowMs: int): bool = all {
    hasTerms(rec),
    isValid(nextRow(toInput(rec), nowMs)),
    commitRecord(nextRow(toInput(rec), nowMs), false),
    slots' = slots,
    foreignCopy' = foreignCopy,
    attempts' = attempts,
  }

  /// models Approved::signed(self, dir, signature): best-effort record, signature always answered.
  action Approved_signed(card: Card, approvedAtMs: int): bool = all {
    if (card.outsideExecution and card.hashComputed and hasTerms(card.record)
        and isValid(nextRow(toInput(card.record), approvedAtMs)))
      commitRecord(nextRow(toInput(card.record), approvedAtMs), true)
    else all {
      store' = store,
      evidence' = evidence,
      lastOutcome' = SiteSigned(false),
    },
    slots' = slots,
    foreignCopy' = foreignCopy,
    attempts' = attempts,
  }

  /// models WalletCore::relay_signature_refresh(account_id, now_ms) with RelayStatusRead::new.
  action WalletCore_relay_signature_refresh(slot: int, accountId: str, nowMs: int): bool = {
    val rows = listed(store, accountId)
    val read = newRead(rows, nowMs)
    all {
      ADDRESS_OK.get(accountId),
      rows.indices().forall(i => inScope(rows.nth(i), accountId, networkOf(accountId))),
      read.batch.length() > 0,
      slots' = slots.set(slot, Open({
        account: accountId, nowMs: nowMs, listed: rows, read: read, clockSeen: NoClock,
      })),
      store' = store,
      foreignCopy' = foreignCopy,
      evidence' = evidence,
      attempts' = attempts,
      lastOutcome' = RefreshOpened,
    }
  }

  /// models RelaySignatureRefresh::answer(&self, responses): accept, then on Done update the log.
  action RelaySignatureRefresh_answer(slot: int, responses: int -> Reply): bool = {
    val r = refreshIn(slots.get(slot))
    val nextRead = applyAccept(r.read, responses)
    val seen = if (r.read.phase == ClockPhase and responses.keys().contains(BLOCK_ID))
      clockOf(responses.get(BLOCK_ID))
    else r.clockSeen
    val nextRefresh = { ...r, read: nextRead, clockSeen: seen }
    val aborted = r.read.phase == ClockPhase
    val rows = applyUpdate(validRows(store.file), r.account, networkOf(r.account), reads(nextRead), r.nowMs)
    all {
      slots.get(slot) != NoRefresh,
      not(isDone(r.read)),
      responses.keys() == requestIds(r.read),
      slots' = slots.set(slot, Open(nextRefresh)),
      foreignCopy' = foreignCopy,
      if (not(isDone(nextRead))) all {
        store' = store,
        evidence' = evidence,
        attempts' = attempts,
        lastOutcome' = AnswerMore,
      } else if (store.failing) all {
        store' = store,
        evidence' = evidence,
        attempts' = attempts,
        lastOutcome' = AnswerDone({ account: r.account, aborted: aborted, stored: false, rows: r.listed }),
      } else all {
        store' = { ...store, file: toEntries(rows) },
        evidence' = nextEvidence(evidence, rows),
        attempts' = if (isTimestamp(r.nowMs))
          attempts.union(r.read.batch.foldl(Set(), (s, b) => s.union(Set({ key: keyOf(b), at: r.nowMs }))))
        else attempts,
        lastOutcome' = AnswerDone({
          account: r.account, aborted: aborted, stored: true,
          rows: updatedScope(rows, r.account, networkOf(r.account)),
        }),
      },
    }
  }

  /// models remove(dir): both deletes attempted, errors ignored.
  action remove(failMain: bool, failTmp: bool): bool = {
    val file = if (failMain) store.file else Missing
    all {
      store' = { ...store, file: file, tmp: if (failTmp) store.tmp else false },
      evidence' = nextEvidence(evidence, validRows(file)),
      slots' = slots,
      foreignCopy' = foreignCopy,
      attempts' = attempts,
      lastOutcome' = Removed,
    }
  }

  /// Environment: storage starts or stops failing.
  action storage_fault(failing: bool): bool = all {
    store' = { ...store, failing: failing },
    evidence' = evidence,
    slots' = slots,
    foreignCopy' = foreignCopy,
    attempts' = attempts,
    lastOutcome' = EnvChanged,
  }

  /// Environment: the file is corrupted or a write leaves its temporary behind.
  action corrupt_file(kind: Corruption): bool = {
    val file = match kind {
      | WriteGarbage => Garbage
      | AppendMalformed => match store.file {
          | Entries(es) => Entries(es.append(Malformed))
          | _ => Entries([Malformed])
        }
      | LeaveTmp => store.file
    }
    all {
      store' = { ...store, file: file, tmp: store.tmp or kind == LeaveTmp },
      evidence' = nextEvidence(evidence, validRows(file)),
      slots' = slots,
      foreignCopy' = foreignCopy,
      attempts' = attempts,
      lastOutcome' = EnvChanged,
    }
  }

  /// Environment: another process reads the file for its own read-modify-write.
  action foreign_snapshot: bool = all {
    foreignCopy' = Copy(store.file),
    store' = store,
    evidence' = evidence,
    slots' = slots,
    attempts' = attempts,
    lastOutcome' = EnvChanged,
  }

  /// Environment: the other process writes back what it read, outside this process's lock.
  action foreign_writeback: bool = {
    val f = copyIn(foreignCopy)
    all {
      foreignCopy != NoCopy,
      store' = { ...store, file: f },
      evidence' = nextEvidence(evidence, validRows(f)),
      foreignCopy' = NoCopy,
      slots' = slots,
      attempts' = attempts,
      lastOutcome' = EnvChanged,
    }
  }

  action init = all {
    store' = { file: Missing, tmp: false, failing: false },
    slots' = SLOTS.mapBy(_ => NoRefresh),
    foreignCopy' = NoCopy,
    evidence' = Map(),
    attempts' = Set(),
    lastOutcome' = Idle,
  }

  action step = any {
    {
      nondet account = ACCOUNTS.oneOf()
      nondet network = NETWORKS.oneOf()
      nondet hash = HASHES.oneOf()
      nondet shape = SHAPES.oneOf()
      nondet checkable = Set(true, false).oneOf()
      nondet deadline = DEADLINES.oneOf()
      nondet nowMs = NOW_MS.oneOf()
      nondet termsOk = Set(true, false).oneOf()
      nondet outsideExecution = Set(true, false).oneOf()
      nondet hashComputed = Set(true, false).oneOf()
      val input = {
        account: account, network: network, hash: hash, callCount: shape.callCount,
        checkable: checkable, deadline: deadline, originLen: shape.originLen,
      }
      val rec = {
        account: account, network: network, checkable: checkable, hash: hash,
        originLen: shape.originLen,
        terms: if (termsOk) HasTerms({ callCount: shape.callCount, deadline: deadline }) else NoTerms,
      }
      any {
        RelaySignatureLog_record(input, nowMs),
        record(rec, nowMs),
        Approved_signed({ record: rec, outsideExecution: outsideExecution, hashComputed: hashComputed }, nowMs),
      }
    },
    {
      nondet slot = SLOTS.oneOf()
      nondet accountId = ACCOUNTS.oneOf()
      nondet nowMs = NOW_MS.oneOf()
      WalletCore_relay_signature_refresh(slot, accountId, nowMs)
    },
    {
      nondet slot = SLOTS.oneOf()
      all {
        slots.get(slot) != NoRefresh,
        // the last requests' ids, plus id sets that answer something else (a foreign id, too many)
        nondet ids = Set(requestIds(refreshIn(slots.get(slot)).read), Set(2), REPLY_IDS).oneOf()
        nondet responses = ids.setOfMaps(REPLIES).oneOf()
        RelaySignatureRefresh_answer(slot, responses),
      }
    },
    // wallet deletion and the environment's faults, one choice among the callers' operations
    any {
      {
        nondet failMain = Set(true, false).oneOf()
        nondet failTmp = Set(true, false).oneOf()
        remove(failMain, failTmp)
      },
      {
        nondet failing = Set(true, false).oneOf()
        storage_fault(failing)
      },
      {
        nondet kind = Set(WriteGarbage, AppendMalformed, LeaveTmp).oneOf()
        corrupt_file(kind)
      },
      foreign_snapshot,
      foreign_writeback,
    },
  }

  // ---------------------------------------------------------------- invariants

  val logRows: List[Row] = validRows(store.file)

  /// Breaks if record forgets to truncate: the log grows without bound on the device.
  invariant log_within_capacity: bool = logRows.length() <= MAX_RELAY_SIGNATURES

  /// Breaks if re-recording appends instead of replacing: the user sees the same message twice.
  invariant messages_unique_per_scope: bool =
    logRows.indices().forall(i => logRows.indices().forall(j =>
      i < j implies not(sameMessage(logRows.nth(i), logRows.nth(j)))))

  /// Breaks if a write leaves rows unsorted: eviction then drops a newer row instead of the oldest.
  invariant log_stored_newest_first: bool =
    logRows.indices().forall(i => i + 1 < logRows.length() implies logRows.nth(i).signedAt >= logRows.nth(i + 1).signedAt)

  /// Breaks if a write downgrades a stored message's status: the user is told a used or expired
  /// message is still runnable.
  invariant status_never_downgrades: bool =
    logRows.indices().forall(i => {
      val k = keyOf(logRows.nth(i))
      evidence.keys().contains(k) implies rank(logRows.nth(i).status) >= evidence.get(k)
    })

  /// Breaks if a row is marked expired without a deadline: the user is told a message expired
  /// that never could.
  invariant expired_rows_have_deadline: bool =
    logRows.indices().forall(i => logRows.nth(i).status == Expired implies logRows.nth(i).deadline != NoDeadline)

  /// Breaks if an uncheckable record gets chain evidence or a check stamp.
  invariant uncheckable_rows_never_read: bool =
    logRows.indices().forall(i => not(logRows.nth(i).checkable) implies
      (logRows.nth(i).status == Signed and logRows.nth(i).checkedAt == Unchecked))

  /// Breaks if a row is stamped at a time no read of it happened: the recheck throttle misfires.
  invariant checked_rows_were_read: bool =
    logRows.indices().forall(i => match logRows.nth(i).checkedAt {
      | Unchecked => true
      | CheckedAt(t) => attempts.contains({ key: keyOf(logRows.nth(i)), at: t })
    })

  /// Breaks if record reports a different answer from what the log holds: a gasless send posts
  /// with no relay row, or refuses with one.
  invariant record_reports_membership: bool = match lastOutcome {
    | Recorded(o) => o.kept == logRows.indices().exists(i => keyOf(logRows.nth(i)) == o.key)
    | _ => true
  }

  /// Breaks if a recorded row loses its time or its prior chain evidence.
  invariant recorded_row_carries_evidence: bool = match lastOutcome {
    | Recorded(o) => logRows.indices().forall(i => keyOf(logRows.nth(i)) == o.key implies and {
        logRows.nth(i).signedAt == o.at,
        match o.prior {
          | Fresh => logRows.nth(i).status == Signed and logRows.nth(i).checkedAt == Unchecked
          | PriorMatch(p) => logRows.nth(i).status == p.status and logRows.nth(i).checkedAt == p.checkedAt
        },
      })
    | _ => true
  }

  /// Breaks if a fresh record is dropped while the log has room.
  invariant dropped_record_only_at_capacity: bool = match lastOutcome {
    | Recorded(o) => not(o.kept) implies logRows.length() == MAX_RELAY_SIGNATURES
    | _ => true
  }

  /// Breaks if a refresh reads a record not due or too many: chain reads for nothing.
  invariant refresh_batch_selects_due_rows: bool =
    SLOTS.forall(s => match slots.get(s) {
      | NoRefresh => true
      | Open(r) => and {
          r.read.batch.length() <= MAX_RELAY_READS_PER_REFRESH,
          r.read.batch.length() == r.read.statuses.length(),
          r.read.batch.indices().forall(i => and {
            due(r.read.batch.nth(i), r.nowMs),
            r.listed.indices().exists(j => r.listed.nth(j) == r.read.batch.nth(i)),
          }),
        }
    })

  /// Breaks if a recently read row is chosen over a never or long-ago read one: rows starve.
  invariant refresh_prioritizes_least_recently_read: bool =
    SLOTS.forall(s => match slots.get(s) {
      | NoRefresh => true
      | Open(r) =>
          r.listed.indices().forall(j =>
            (due(r.listed.nth(j), r.nowMs) and not(r.read.batch.indices().exists(i => r.read.batch.nth(i) == r.listed.nth(j))))
            implies r.read.batch.indices().forall(i =>
              stampKey(r.read.batch.nth(i).checkedAt) <= stampKey(r.listed.nth(j).checkedAt)))
    })

  /// Breaks if expiry is decided without a block whose timestamp reached the deadline.
  invariant refresh_expiry_has_clock_evidence: bool =
    SLOTS.forall(s => match slots.get(s) {
      | NoRefresh => true
      | Open(r) => r.read.statuses.indices().forall(i =>
          r.read.statuses.nth(i) == Expired implies expiring(r.read.batch.nth(i), r.clockSeen))
    })

  /// Breaks if the latest block is read when no deadline may have passed.
  invariant block_read_only_when_deadline_passed: bool =
    SLOTS.forall(s => match slots.get(s) {
      | NoRefresh => true
      | Open(r) => r.read.phase == ClockPhase implies
          r.read.batch.indices().exists(i => pastDeadline(r.read.batch.nth(i), r.nowMs))
    })

  /// Breaks if a nonce read is pinned to a block other than the clock's, or for a row whose
  /// deadline the clock did not reach: expiry is judged against the wrong chain state.
  invariant pinned_reads_only_for_expiring_rows: bool =
    SLOTS.forall(s => match slots.get(s) {
      | NoRefresh => true
      | Open(r) => requests(r.read).indices().forall(q => match requests(r.read).nth(q) {
          | BlockRequest => r.read.phase == ClockPhase
          | NonceRequest(n) => match n.at {
              | Latest => true
              | AtNumber(b) => and {
                  expiring(r.read.batch.nth(n.id - 1), r.clockSeen),
                  r.clockSeen == HasClock({ number: b, timestamp: match r.clockSeen { | HasClock(c) => c.timestamp | NoClock => -1 } }),
                }
            }
        })
    })

  /// Breaks if a refresh reports done while reads remain, or asks for reads once done: the host
  /// either stops early or loops.
  invariant done_exactly_when_nothing_to_request: bool =
    SLOTS.forall(s => match slots.get(s) {
      | NoRefresh => true
      | Open(r) => isDone(r.read) == (requests(r.read).length() == 0)
    })

  /// Breaks if reads leaves out a batch row (a failed or unmade read): that row is never stamped.
  invariant reads_cover_every_batch_row: bool =
    SLOTS.forall(s => match slots.get(s) {
      | NoRefresh => true
      | Open(r) => and {
          reads(r.read).length() == r.read.batch.length(),
          reads(r.read).indices().forall(i => reads(r.read).nth(i).hash == r.read.batch.nth(i).hash),
        }
    })

  /// Breaks if a completed refresh shows another account's rows or a misordered list.
  invariant refresh_returns_scope_newest_first: bool = match lastOutcome {
    | AnswerDone(d) => and {
        d.rows.indices().forall(i => inScope(d.rows.nth(i), d.account, networkOf(d.account))),
        d.rows.indices().forall(i => i + 1 < d.rows.length() implies d.rows.nth(i).signedAt >= d.rows.nth(i + 1).signedAt),
      }
    | _ => true
  }

  // ---------------------------------------------------------------- observations

  /// A message was recorded again and its row replaced.
  observation message_rerecorded: bool = match lastOutcome {
    | Recorded(o) => o.prior != Fresh and o.kept
    | _ => false
  }

  /// A record did not survive the global cap.
  observation record_dropped_by_capacity: bool = match lastOutcome {
    | Recorded(o) => not(o.kept)
    | _ => false
  }

  /// A record was lost to a storage failure.
  observation record_lost_to_storage_failure: bool = lastOutcome == RecordFailed

  /// A site signature was answered though nothing was recorded.
  observation site_signature_answered_unrecorded: bool = lastOutcome == SiteSigned(false)

  /// A site signature was answered and recorded.
  observation site_signature_recorded: bool = lastOutcome == SiteSigned(true)

  /// The log holds a nonce-used message.
  observation nonce_used_stored: bool = logRows.indices().exists(i => logRows.nth(i).status == NonceUsed)

  /// The log holds an expired message.
  observation expiry_stored: bool = logRows.indices().exists(i => logRows.nth(i).status == Expired)

  /// A refresh waits for the latest block.
  observation refresh_awaits_block_clock: bool =
    SLOTS.exists(s => match slots.get(s) { | Open(r) => r.read.phase == ClockPhase | _ => false })

  /// An unusable block reply left the nonce reads with no clock.
  observation nonce_reads_without_clock: bool =
    SLOTS.exists(s => match slots.get(s) {
      | Open(r) => r.read.phase == Nonces(NoClock)
          and r.read.batch.indices().exists(i => pastDeadline(r.read.batch.nth(i), r.nowMs))
      | _ => false
    })

  /// A failed block POST ended a refresh, and its rows were still stamped.
  observation refresh_aborted_after_failed_block_post: bool = match lastOutcome {
    | AnswerDone(d) => d.aborted and d.stored
    | _ => false
  }

  /// A refresh completed and stored its reads.
  observation refresh_stored_reads: bool = match lastOutcome {
    | AnswerDone(d) => not(d.aborted) and d.stored
    | _ => false
  }

  /// A refresh completed on a storage error and fell back to its snapshot.
  observation refresh_fell_back_to_snapshot: bool = match lastOutcome {
    | AnswerDone(d) => not(d.stored)
    | _ => false
  }

  /// A refresh left due rows for later because of the per-refresh cap.
  observation refresh_batch_truncated: bool =
    SLOTS.exists(s => match slots.get(s) {
      | Open(r) => r.listed.select(x => due(x, r.nowMs)).length() > r.read.batch.length()
      | _ => false
    })

  /// A row checked in the future (clock regressed) was treated as due.
  observation future_check_treated_as_due: bool =
    SLOTS.exists(s => match slots.get(s) {
      | Open(r) => r.read.batch.indices().exists(i => stampKey(r.read.batch.nth(i).checkedAt) > r.nowMs)
      | _ => false
    })

  /// Removal left the log or its temporary behind.
  observation log_left_behind_after_remove: bool =
    lastOutcome == Removed and (store.file != Missing or store.tmp)
}
