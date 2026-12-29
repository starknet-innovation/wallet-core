module proof_submission_maturity {
  // Proof submission maturity journal, live-send registry, resolver, maturity wait and relay journal.
  // State as the scan found it: the MATURITY_FILE rows (maturity_store.rs:27, 328-330), the set-aside
  // UNREADABLE_FILE (maturity_unlock.rs:26), the process FILE_LOCK and per-directory LiveSends
  // registries (bramble maturity.rs:15-29, wallet maturity.rs:186), and one MaturityWait instance
  // (maturity_wait.rs:50-56) with its Resolver (maturity_resolve.rs:207) or ProvingWait (proof_invoke.rs:142).

  // ---------------------------------------------------------------- types

  type Route = NoRoute | AccountRoute | RelayRoute
  type OptSlots = NoSlots | WithSlots(List[int])
  type OptHash = NoHash | WithHash(int)
  type OptBlock = NoBlock | AtBlock(int)
  type OptAttempt = NoAttempt | WithAttempt(int)

  type SignedClaim = { hash: int, nonce: int }
  type RelayClaim = { attempt: int, callHash: int, slots: List[int], txHash: OptHash }
  type UnsignedClaim = { route: Route, slots: OptSlots }
  type Claim = Signed(SignedClaim) | Relay(RelayClaim) | Unsigned(UnsignedClaim)

  type SubmittedRec = { hash: int, block: OptBlock }
  type Record = Submitting(Claim) | Submitted(SubmittedRec) | Released(int)
  type OptRecord = NoRecord | SomeRecord(Record)
  type OptRelayClaim = NoRelayClaim | SomeRelayClaim(RelayClaim)

  type ValidRow = { scope: int, record: Record }
  type Row = Valid(ValidRow) | MalformedScoped(int) | MalformedUnknown
  // Garbled: the file is over the size cap or not a JSON array (maturity_store.rs:346-351).
  type Journal = Rows(List[Row]) | Garbled

  type StoreErr = ErrUnreadable | ErrStorage | ErrInvalid
  type FindResult = FindErr(StoreErr) | Found(OptRecord)
  type MutateDone = { rows: List[Row], evicted: bool }
  type MutateOutcome = MErr(StoreErr) | MSkip | MDone(MutateDone)

  // The `decide` closures the code passes to MaturityStore::mutate.
  type Decide =
    | Always
    | NamesHash(int)
    | UnsignedAccount
    | RelayClaimWith(List[int])
    | EqualsExpected(Record)
    | NotSubmitting
    | RelayAttemptIs(int)
    | RelayAttemptNoHash(int)

  type Refusal = Unresolved | Stranded | ServiceUnavailable | WaitExceeded

  type AttemptFloor = { attempt: int, block: int }
  type SlotFloor = { slots: List[int], block: int }
  type Resolution =
    | Refused(Refusal)
    | Dropped(int)
    | Landed(int)
    | InFlight(int)
    | UnsignedRes
    | RelayAttemptFloor(AttemptFloor)
    | RelayFloor(SlotFloor)

  // Evidence a resolver gathered (ghost, carried with the resolver).
  type Ev = EvNotFound | EvRejected | EvNonceSpent | EvNotFoundAgain | EvTrace | EvReceipt
          | EvReceiptSlot | EvFinal | EvFinalSlot

  type SlotsAt = { block: int, index: int }
  type Phase =
    | FirstLookup
    | SettledBlock
    | NonceP
    | SecondLookup
    | RelayTrace
    | RelayReceipt
    | RelayReceiptSlot(int)
    | Ceiling
    | Search(int)          // Top + bounded binary search over [0, ceiling], abstracted to one read
    | Slots(SlotsAt)

  type ResolverSt = { claim: Claim, owned: bool, depth: int, phase: Phase, ev: Set[Ev] }
  type Done = { res: Resolution, ev: Set[Ev] }
  type RStep = RRead(ResolverSt) | RDone(Done)

  // Chain answers, abstracted from JSON-RPC replies; NoAnswer is "no usable reply".
  type TxSt = TxNotFound | TxRejected | TxAcceptedSucceeded | TxAcceptedReverted | TxPending | TxPreconfirmed
  type Rcpt = ReceiptOk(int) | ReceiptReverted | ReceiptBad
  type Fin = FinalAt(int) | NoneFinal | ProbesExhausted
  type Answer =
    | NoAnswer
    | StatusAns(TxSt)
    | BlockAns(int)
    | NonceAns(int)
    | TraceAns(bool)
    | ReceiptAns(Rcpt)
    | FinalityAns(Fin)
    | SlotAns(int)
  type AnsKind = KNone | KStatus | KBlock | KNonce | KTrace | KReceipt | KFinality | KSlot

  type Prior = NoPrior | PriorAccepted(int) | PriorSubmitted(int)
  type WaitRead = ReadStatus(int) | ReadReceipt(int) | ReadBlock
  type ProvingSt = { prior: Prior, reading: WaitRead, reads: int }
  type ReadyInfo = { block: int, latest: int }
  type PStep = PRead | PPause(int) | PReady(ReadyInfo) | PFailed | PReverted
  type POut = { wait: ProvingSt, step: PStep }

  type Maturity = { depth: int, maxPolls: int, statusReads: int, pauseMs: int, budget: int }
  type Mode = Neither | Resolving(ResolverSt) | Proving(ProvingSt)
  type Step = SRead | SPause(int) | SReady(int) | SRefused(Refusal)
  type WaitSt = { scope: int, maturity: Maturity, startBoot: int, startMs: int, mode: Mode, last: Step }
  type OptWait = NoWait | Waiting(WaitSt)

  type SettleResult = SErr(Refusal) | SOk(Prior)
  type SettleOut = { journal: Journal, result: SettleResult, wrote: bool, evicted: bool, cleared: bool }
  type SettleRec = {
    scope: int, claim: Claim, owned: bool, res: Resolution, ev: Set[Ev],
    before: FindResult, after: FindResult, wrote: bool,
  }
  type OptSettle = NoSettle | SomeSettle(SettleRec)
  type OptReadyOut = NoReadyOut | ReadyOut(ReadyInfo)
  type WaitOut = { ws: WaitSt, journal: Journal, settle: OptSettle, ready: OptReadyOut, evicted: bool, cleared: bool }
  type FailOut = { refusal: Refusal, journal: Journal, evicted: bool }

  type ReadyRec = { scope: int, block: int, latest: int, floorThen: OptBlock }
  type OptReady = NoReady | ReadyAt(ReadyRec)
  type StoreOp = { scope: int, decide: Decide, nextRec: OptRecord, before: OptRecord, beforeJ: Journal, afterJ: List[Row] }
  type OptStoreOp = NoStoreOp | SomeStoreOp(StoreOp)
  type UnlockRec = { scope: int, before: Journal, after: Journal, liveThen: Set[int] }
  type OptUnlock = NoUnlock | SomeUnlock(UnlockRec)

  type Dir = CanonicalDir | AliasDir
  type FileKey = MaturityFileKey | UnreadableFileKey | OtherKey
  type Holder = { reg: int, scope: int }
  type PendingRelay = { reg: int, scope: int, attempt: int }
  type RelayPayload = { shapeOk: bool, callHash: int, slots: List[int] }
  type AttemptSlots = { scope: int, attempt: int, slots: List[int] }
  type TypedWindow = { executeAfter: int, executeBefore: int, hash: int }
  type Clock = { boot: int, ms: int }

  type Disk = { journal: Journal, unreadable: Journal, ioFailing: bool, staleCopy: Journal }
  type Registry = {
    fileLock: bool,
    accessReg: int,
    live: int -> Set[int],
    holders: Set[Holder],
    relays: Set[PendingRelay],
  }
  type Ghost = {
    floorSeen: int -> OptBlock,
    waitFloor: int -> OptBlock,
    attemptSlots: Set[AttemptSlots],
    lastStoreOp: OptStoreOp,
    lastSettle: OptSettle,
    lastReady: OptReady,
    lastUnlock: OptUnlock,
    evicted: bool,
    clearedMeanwhile: bool,
    removeFailed: bool,
    foreignClaimUsed: bool,
  }

  // ---------------------------------------------------------------- constants

  pure val SCOPES: Set[int] = Set(1, 2, 3)
  pure val REGS: Set[int] = Set(0, 1)
  /// Former row threshold, scaled down to observe retention across three scopes.
  pure val MAX_RECORDS: int = 2
  pure val MAX_RELAY_CLAIM_SLOTS: int = 64
  pure val MAX_SAFE_INTEGER: int = 9007199254740991
  /// PROVING_BLOCK_DEPTH is 10; scaled down with the block domain.
  pure val WALLET_DEPTH: int = 2
  pure val SIGN_LIFETIME_SECONDS: int = 10
  pure val HASHES: Set[int] = Set(0, 1, 2)
  pure val ATTEMPTS: Set[int] = Set(1, 2)
  pure val BLOCKS: Set[int] = Set(0, 1, 2, 3, 4, 5, 6)
  pure val DIRS: Set[Dir] = Set(CanonicalDir, AliasDir)
  pure val KEYS: Set[FileKey] = Set(MaturityFileKey, UnreadableFileKey, OtherKey)
  pure val EMPTY: Journal = Rows(List())

  pure val UNIT_MATURITY: Maturity = { depth: WALLET_DEPTH, maxPolls: 2, statusReads: 2, pauseMs: 1, budget: 6 }
  pure val MATURITIES: Set[Maturity] = Set(UNIT_MATURITY, { ...UNIT_MATURITY, depth: WALLET_DEPTH + 1 })

  pure val SLOT_LISTS: Set[List[int]] = Set(List(1), List(1, 2), List(2, 1), List())
  pure val PAYLOADS: Set[RelayPayload] =
    Set(true, false).map(ok => SLOT_LISTS.map(sl => { shapeOk: ok, callHash: 5, slots: sl })).flatten()

  pure val RECORDS: Set[Record] = Set(
    Submitting(Signed({ hash: 1, nonce: 1 })),
    Submitting(Signed({ hash: 0, nonce: 1 })),
    Submitting(Unsigned({ route: AccountRoute, slots: NoSlots })),
    Submitting(Unsigned({ route: RelayRoute, slots: WithSlots(List(1, 2)) })),
    Submitting(Unsigned({ route: NoRoute, slots: NoSlots })),
    Submitted({ hash: 1, block: NoBlock }),
    Submitted({ hash: 1, block: AtBlock(1) }),
    Released(1),
    Released(3),
    Released(MAX_SAFE_INTEGER + 1),
  )
  pure val NEXT_RECORDS: Set[OptRecord] = RECORDS.map(r => SomeRecord(r)).union(Set(NoRecord))
  pure val DECIDES: Set[Decide] = Set(
    Always, NamesHash(1), NamesHash(2), UnsignedAccount, RelayClaimWith(List(1, 2)), RelayClaimWith(List(1)),
  )
  pure val RAW_CONTENTS: Set[Journal] = Set(
    Garbled,
    Rows(List(MalformedUnknown)),
    Rows(List(MalformedScoped(1), Valid({ scope: 2, record: Released(1) }))),
    Rows(List(Valid({ scope: 1, record: Submitted({ hash: 1, block: AtBlock(1) }) }),
              Valid({ scope: 2, record: Submitted({ hash: 2, block: AtBlock(2) }) }))),
    Rows(List(Valid({ scope: 1, record: Submitting(Signed({ hash: 1, nonce: 1 })) }))),
    Rows(List(Valid({ scope: 1, record: Released(1) }), Valid({ scope: 1, record: Released(3) }))),
  )
  /// Journals the tests seed in memory before driving the store and the wait.
  pure val SEED_JOURNALS: Set[Journal] = RAW_CONTENTS.union(Set(
    EMPTY,
    Rows(List(Valid({ scope: 1, record: Submitting(Unsigned({ route: AccountRoute, slots: NoSlots })) }))),
    Rows(List(Valid({ scope: 1, record: Submitting(Unsigned({ route: RelayRoute, slots: WithSlots(List(1, 2)) })) }))),
    Rows(List(Valid({ scope: 1, record: Submitting(Relay({ attempt: 1, callHash: 5, slots: List(1), txHash: WithHash(2) })) }))),
    Rows(List(Valid({ scope: 1, record: Submitting(Relay({ attempt: 1, callHash: 5, slots: List(1), txHash: NoHash })) }))),
    Rows(List(Valid({ scope: 1, record: Submitted({ hash: 1, block: NoBlock }) }),
              Valid({ scope: 2, record: Released(3) }))),
    Rows(List(Valid({ scope: 1, record: Submitting(Unsigned({ route: RelayRoute, slots: WithSlots(List(1, 2)) })) }),
              Valid({ scope: 2, record: Submitting(Relay({ attempt: 1, callHash: 5, slots: List(1), txHash: WithHash(2) })) }),
              Valid({ scope: 3, record: Submitting(Relay({ attempt: 2, callHash: 5, slots: List(1, 2), txHash: NoHash })) }))),
    Rows(List(Valid({ scope: 1, record: Submitting(Signed({ hash: 1, nonce: 1 })) }),
              Valid({ scope: 2, record: Submitting(Signed({ hash: 2, nonce: 0 })) }),
              Valid({ scope: 3, record: Submitting(Unsigned({ route: AccountRoute, slots: NoSlots })) }))),
    Rows(List(Valid({ scope: 1, record: Submitting(Signed({ hash: 2, nonce: 1 })) }),
              Valid({ scope: 2, record: Submitting(Signed({ hash: 1, nonce: 1 })) }),
              Valid({ scope: 3, record: Submitting(Signed({ hash: 1, nonce: 0 })) }))),
  ))

  pure val ANSWERS: Set[Answer] =
    Set(NoAnswer)
      .union(Set(TxNotFound, TxRejected, TxAcceptedSucceeded, TxAcceptedReverted, TxPending, TxPreconfirmed)
               .map(s => StatusAns(s)))
      .union(BLOCKS.map(b => BlockAns(b)))
      .union(Set(0, 1, 2).map(n => NonceAns(n)))
      .union(Set(TraceAns(true), TraceAns(false)))
      .union(Set(ReceiptAns(ReceiptOk(1)), ReceiptAns(ReceiptOk(3)), ReceiptAns(ReceiptReverted), ReceiptAns(ReceiptBad)))
      .union(Set(FinalityAns(FinalAt(0)), FinalityAns(FinalAt(2)), FinalityAns(FinalAt(4)),
                 FinalityAns(NoneFinal), FinalityAns(ProbesExhausted)))
      .union(Set(SlotAns(0), SlotAns(1)))
  pure val WINDOWS: Set[TypedWindow] = Set(
    { executeAfter: 0, executeBefore: 30, hash: 1 },
    { executeAfter: 0, executeBefore: 25, hash: 1 },
  )

  // ---------------------------------------------------------------- record predicates (maturity.rs)

  /// MaturityRecord::names_hash (maturity.rs:143-151): a Relay claim never names its hash.
  pure def namesHash(r: Record, h: int): bool = match r {
    | Submitting(c) => match c { | Signed(sc) => sc.hash == h | Relay(rc) => false | Unsigned(uc) => false }
    | Submitted(x) => x.hash == h
    | Released(b) => false
  }

  /// MaturityRecord::is_unsigned_account_claim.
  pure def isUnsignedAccountClaim(r: Record): bool = match r {
    | Submitting(c) => match c {
        | Unsigned(uc) => uc.route == AccountRoute and uc.slots == NoSlots
        | Signed(sc) => false
        | Relay(rc) => false
      }
    | Submitted(x) => false
    | Released(b) => false
  }

  /// MaturityRecord::is_relay_claim_with (maturity.rs:165-173): only the legacy Unsigned relay form.
  pure def isRelayClaimWith(r: Record, sl: List[int]): bool = match r {
    | Submitting(c) => match c {
        | Unsigned(uc) => uc.route == RelayRoute and uc.slots == WithSlots(sl)
        | Signed(sc) => false
        | Relay(rc) => false
      }
    | Submitted(x) => false
    | Released(b) => false
  }

  pure def isSubmittingRecord(r: Record): bool = match r {
    | Submitting(c) => true
    | Submitted(x) => false
    | Released(b) => false
  }

  pure def storedRelay(o: OptRecord): OptRelayClaim = match o {
    | NoRecord => NoRelayClaim
    | SomeRecord(r) => match r {
        | Submitting(c) => match c { | Relay(rc) => SomeRelayClaim(rc) | Signed(sc) => NoRelayClaim | Unsigned(uc) => NoRelayClaim }
        | Submitted(x) => NoRelayClaim
        | Released(b) => NoRelayClaim
      }
  }

  pure def optNamesHash(o: OptRecord, h: int): bool = match o { | NoRecord => false | SomeRecord(r) => namesHash(r, h) }

  pure def decideOk(d: Decide, cur: OptRecord): bool = match d {
    | Always => true
    | NamesHash(h) => optNamesHash(cur, h)
    | UnsignedAccount => match cur { | NoRecord => false | SomeRecord(r) => isUnsignedAccountClaim(r) }
    | RelayClaimWith(sl) => match cur { | NoRecord => false | SomeRecord(r) => isRelayClaimWith(r, sl) }
    | EqualsExpected(e) => cur == SomeRecord(e)
    | NotSubmitting => match cur { | NoRecord => true | SomeRecord(r) => not(isSubmittingRecord(r)) }
    | RelayAttemptIs(a) => match storedRelay(cur) { | NoRelayClaim => false | SomeRelayClaim(rc) => rc.attempt == a }
    | RelayAttemptNoHash(a) => match storedRelay(cur) {
        | NoRelayClaim => false
        | SomeRelayClaim(rc) => rc.attempt == a and rc.txHash == NoHash
      }
  }

  /// LiveClaim::is_for: key comparison only.
  pure def claimIsFor(claim: Holder, scope: int): bool = claim.scope == scope
  /// LiveClaim::is_held_by: registry identity.
  pure def claimHeldBy(claim: Holder, reg: int): bool = claim.reg == reg

  /// StoreError::refusal.
  pure def refusalOf(e: StoreErr): Refusal = match e {
    | ErrUnreadable => Stranded
    | ErrStorage => ServiceUnavailable
    | ErrInvalid => ServiceUnavailable
  }

  // ---------------------------------------------------------------- store (maturity_store.rs)

  pure def slotsValid(sl: List[int]): bool = and {
    sl.length() >= 1,
    sl.length() <= MAX_RELAY_CLAIM_SLOTS,
    sl.indices().forall(i => sl.nth(i) > 0),
    sl.indices().forall(i => i == 0 or sl.nth(i - 1) < sl.nth(i)),
  }

  pure def blockOk(b: OptBlock): bool = match b { | NoBlock => true | AtBlock(x) => x >= 0 and x <= MAX_SAFE_INTEGER }

  /// The round-trip validity a record needs to be written (record_of / parse_row, :95-311).
  pure def recordValid(r: Record): bool = match r {
    | Submitting(c) => match c {
        | Signed(sc) => sc.hash != 0
        | Relay(rc) => rc.attempt != 0 and rc.callHash != 0 and slotsValid(rc.slots) and rc.txHash != WithHash(0)
        | Unsigned(uc) => match uc.slots { | NoSlots => true | WithSlots(sl) => uc.route == RelayRoute and slotsValid(sl) }
      }
    | Submitted(x) => x.hash != 0 and blockOk(x.block)
    | Released(b) => b >= 0 and b <= MAX_SAFE_INTEGER
  }

  pure def nextValid(n: OptRecord): bool = match n { | NoRecord => true | SomeRecord(r) => recordValid(r) }

  pure def rowIsOf(row: Row, s: int): bool = match row {
    | Valid(v) => v.scope == s
    | MalformedScoped(x) => x == s
    | MalformedUnknown => false
  }

  pure def rowBlocks(row: Row, s: int): bool = match row {
    | Valid(v) => false
    | MalformedScoped(x) => x == s
    | MalformedUnknown => true
  }

  pure def firstValid(rs: List[Row], s: int): OptRecord =
    rs.foldl(NoRecord, (acc, row) =>
      if (acc != NoRecord) acc
      else match row {
        | Valid(v) => if (v.scope == s) SomeRecord(v.record) else NoRecord
        | MalformedScoped(x) => NoRecord
        | MalformedUnknown => NoRecord
      })

  /// MaturityStore::read / find (maturity_store.rs:337-372).
  pure def findRecord(j: Journal, io: bool, s: int): FindResult =
    if (io) FindErr(ErrStorage)
    else match j {
      | Garbled => FindErr(ErrUnreadable)
      | Rows(rs) =>
          if (rs.select(row => rowBlocks(row, s)).length() > 0 or
              rs.select(row => rowIsOf(row, s)).length() > 1) FindErr(ErrUnreadable)
          else Found(firstValid(rs, s))
    }

  pure def foundOpt(f: FindResult): OptRecord = match f { | FindErr(e) => NoRecord | Found(o) => o }

  /// One scope per write. The byte limit rejects oversized saves atomically.
  pure def applyMutate(rs: List[Row], s: int, nextRec: OptRecord): MutateDone = {
    val filtered = rs.select(row => not(rowIsOf(row, s)))
    val appended = match nextRec { | NoRecord => filtered | SomeRecord(rec) => filtered.append(Valid({ scope: s, record: rec })) }
    { rows: appended, evicted: false }
  }

  /// MaturityStore::mutate (maturity_store.rs:377-424).
  pure def mutateOutcome(j: Journal, io: bool, s: int, d: Decide, nextRec: OptRecord): MutateOutcome =
    match findRecord(j, io, s) {
      | FindErr(e) => MErr(e)
      | Found(cur) =>
          if (not(decideOk(d, cur))) MSkip
          else if (not(nextValid(nextRec))) MErr(ErrInvalid)
          else match j {
            | Garbled => MErr(ErrUnreadable)
            | Rows(rs) => MDone(applyMutate(rs, s, nextRec))
          }
    }

  pure def mutateWrites(m: MutateOutcome): bool = match m { | MDone(o) => true | MSkip => false | MErr(e) => false }
  pure def doneRows(m: MutateOutcome, j: Journal): Journal = match m { | MDone(o) => Rows(o.rows) | MSkip => j | MErr(e) => j }
  pure def doneEvicted(m: MutateOutcome): bool = match m { | MDone(o) => o.evicted | MSkip => false | MErr(e) => false }
  pure def rowsOf(j: Journal): List[Row] = match j { | Rows(rs) => rs | Garbled => List() }

  /// set_aside (maturity_unlock.rs:14-28): filter-and-save when only this scope's rows are bad,
  /// otherwise rename the whole file aside.
  pure def setAside(j: Journal, unreadable: Journal, s: int): { journal: Journal, unreadable: Journal } = match j {
    | Garbled => { journal: EMPTY, unreadable: j }
    | Rows(rs) =>
        if (rs.select(row => row == MalformedUnknown).length() > 0) { journal: EMPTY, unreadable: j }
        else { journal: Rows(rs.select(row => not(rowIsOf(row, s)))), unreadable: unreadable }
  }

  /// Which release_pending_write branches change state (maturity_unlock.rs:48-52).
  pure def unlockChanges(f: FindResult): bool = match f {
    | FindErr(e) => e == ErrUnreadable
    | Found(o) => match o { | NoRecord => false | SomeRecord(r) => isSubmittingRecord(r) }
  }

  pure def unlockOut(j: Journal, unreadable: Journal, s: int, f: FindResult): { journal: Journal, unreadable: Journal } =
    match f {
      | FindErr(e) => setAside(j, unreadable, s)
      | Found(o) => match o {
          | NoRecord => { journal: j, unreadable: unreadable }
          | SomeRecord(seen) => {
              journal: doneRows(mutateOutcome(j, false, s, EqualsExpected(seen), NoRecord), j),
              unreadable: unreadable,
            }
        }
    }

  /// PendingRelay::record_hash (proof_relay_journal.rs:139-168): records only a nonzero hash for
  /// the same attempt still without a hash, keeping its slots and call hash.
  pure def recordHashJournal(j: Journal, io: bool, p: PendingRelay, hash: int): Journal =
    match storedRelay(foundOpt(findRecord(j, io, p.scope))) {
      | NoRelayClaim => j
      | SomeRelayClaim(rc) =>
          if (rc.txHash == NoHash and rc.attempt == p.attempt and hash != 0)
            doneRows(mutateOutcome(j, io, p.scope, RelayAttemptNoHash(p.attempt),
                                   SomeRecord(Submitting(Relay({ ...rc, txHash: WithHash(hash) })))), j)
          else j
    }

  pure def relayPayloadValid(p: RelayPayload): bool = p.shapeOk and slotsValid(p.slots)

  // ---------------------------------------------------------------- floors (ghost)

  pure def maxOpt(a: OptBlock, b: OptBlock): OptBlock = match a {
    | NoBlock => b
    | AtBlock(x) => match b { | NoBlock => a | AtBlock(y) => if (x >= y) a else b }
  }

  pure def recordFloor(r: Record): OptBlock = match r {
    | Released(b) => AtBlock(b)
    | Submitted(x) => x.block
    | Submitting(c) => NoBlock
  }

  pure def journalFloor(j: Journal, s: int): OptBlock = match j {
    | Garbled => NoBlock
    | Rows(rs) => rs.foldl(NoBlock, (acc, row) => match row {
        | Valid(v) => if (v.scope == s) maxOpt(acc, recordFloor(v.record)) else acc
        | MalformedScoped(x) => acc
        | MalformedUnknown => acc
      })
  }

  pure def raiseFloors(f: int -> OptBlock, j: Journal): int -> OptBlock =
    SCOPES.mapBy(s => maxOpt(f.get(s), journalFloor(j, s)))

  pure def withJournal(g: Ghost, j: Journal): Ghost = { ...g, floorSeen: raiseFloors(g.floorSeen, j) }

  // ---------------------------------------------------------------- resolver (maturity_resolve.rs)

  pure def unresolved(ev: Set[Ev]): RStep = RDone({ res: Refused(Unresolved), ev: ev })

  /// Resolver::start (maturity_resolve.rs:244-266), from a fresh Resolver::new.
  pure def resolverStart(claim: Claim, owned: bool, depth: int): RStep = {
    val r0: ResolverSt = { claim: claim, owned: owned, depth: depth, phase: FirstLookup, ev: Set() }
    val none: Set[Ev] = Set()
    match claim {
      | Signed(sc) => RRead(r0)
      | Relay(rc) =>
          if (owned) unresolved(none)
          else match rc.txHash { | WithHash(h) => RRead({ ...r0, phase: RelayTrace }) | NoHash => RRead({ ...r0, phase: Ceiling }) }
      | Unsigned(uc) =>
          if (owned) unresolved(none)
          else if (uc.route == RelayRoute and uc.slots != NoSlots) RRead({ ...r0, phase: Ceiling })
          else if (uc.route == AccountRoute) RDone({ res: UnsignedRes, ev: none })
          else RDone({ res: Refused(Stranded), ev: none })
    }
  }

  type Lookup = LDropped | LRejected | LLanded | LInFlight | LUnknown

  pure def lookupOf(a: Answer): Lookup = match a {
    | StatusAns(s) =>
        if (s == TxNotFound) LDropped
        else if (s == TxRejected) LRejected
        else if (s == TxAcceptedSucceeded or s == TxAcceptedReverted) LLanded
        else LInFlight
    | _ => LUnknown
  }

  pure def verdict(l: Lookup, h: int, ev: Set[Ev]): RStep = match l {
    | LDropped => RDone({ res: Dropped(h), ev: ev.union(Set(EvNotFoundAgain)) })
    | LRejected => RDone({ res: Dropped(h), ev: ev.union(Set(EvRejected)) })
    | LLanded => RDone({ res: Landed(h), ev: ev })
    | LInFlight => RDone({ res: InFlight(h), ev: ev })
    | LUnknown => unresolved(ev)
  }

  pure def signedReply(r: ResolverSt, sc: SignedClaim, a: Answer): RStep =
    if (r.phase == FirstLookup) {
      val l = lookupOf(a)
      if (l == LDropped) RRead({ ...r, phase: SettledBlock, ev: r.ev.union(Set(EvNotFound)) })
      else verdict(l, sc.hash, r.ev)
    } else if (r.phase == SettledBlock) {
      match a {
        | BlockAns(n) => if (n <= MAX_SAFE_INTEGER and n >= r.depth) RRead({ ...r, phase: NonceP }) else unresolved(r.ev)
        | _ => unresolved(r.ev)
      }
    } else if (r.phase == NonceP) {
      match a {
        | NonceAns(n) => if (n > sc.nonce) RRead({ ...r, phase: SecondLookup, ev: r.ev.union(Set(EvNonceSpent)) }) else unresolved(r.ev)
        | _ => unresolved(r.ev)
      }
    } else if (r.phase == SecondLookup) verdict(lookupOf(a), sc.hash, r.ev)
    else unresolved(r.ev)

  pure def floorFor(att: OptAttempt, slots: List[int], b: int): Resolution = match att {
    | WithAttempt(x) => RelayAttemptFloor({ attempt: x, block: b })
    | NoAttempt => RelayFloor({ slots: slots, block: b })
  }

  pure def enterSlots(r: ResolverSt, slots: List[int], b: int, i: int): RStep =
    if (i < slots.length()) RRead({ ...r, phase: Slots({ block: b, index: i }) }) else unresolved(r.ev)

  /// on_relay_reply: finalized ceiling, bounded finality search, slot reads (:340-434).
  pure def relaySlotsReply(r: ResolverSt, slots: List[int], att: OptAttempt, a: Answer): RStep = match r.phase {
    | Ceiling => match a {
        | BlockAns(n) => if (n >= r.depth and n <= MAX_SAFE_INTEGER) RRead({ ...r, phase: Search(n - r.depth) }) else unresolved(r.ev)
        | _ => unresolved(r.ev)
      }
    | Search(c) => match a {
        | FinalityAns(f) => match f {
            | FinalAt(b) => if (b >= 0 and b <= c) enterSlots({ ...r, ev: r.ev.union(Set(EvFinal)) }, slots, b, 0) else unresolved(r.ev)
            | NoneFinal => unresolved(r.ev)
            | ProbesExhausted => unresolved(r.ev)
          }
        | _ => unresolved(r.ev)
      }
    | Slots(s) => match a {
        | SlotAns(v) =>
            if (v != 0) RDone({ res: floorFor(att, slots, s.block), ev: r.ev.union(Set(EvFinalSlot)) })
            else enterSlots(r, slots, s.block, s.index + 1)
        | _ => unresolved(r.ev)
      }
    | _ => unresolved(r.ev)
  }

  /// on_relay_hash_reply (maturity_relay_receipt.rs:20-60): any failed check falls back to Ceiling.
  pure def relayHashReply(r: ResolverSt, rc: RelayClaim, a: Answer): RStep = {
    val fallback = RRead({ ...r, phase: Ceiling })
    match r.phase {
      | RelayTrace => match a {
          | TraceAns(m) => if (m) RRead({ ...r, phase: RelayReceipt, ev: r.ev.union(Set(EvTrace)) }) else fallback
          | _ => fallback
        }
      | RelayReceipt => match a {
          | ReceiptAns(rcpt) => match rcpt {
              | ReceiptOk(b) =>
                  if (b >= 0 and b <= MAX_SAFE_INTEGER and rc.slots.length() > 0)
                    RRead({ ...r, phase: RelayReceiptSlot(b), ev: r.ev.union(Set(EvReceipt)) })
                  else fallback
              | ReceiptReverted => fallback
              | ReceiptBad => fallback
            }
          | _ => fallback
        }
      | RelayReceiptSlot(b) => match a {
          | SlotAns(v) =>
              if (v != 0) RDone({ res: RelayAttemptFloor({ attempt: rc.attempt, block: b }), ev: r.ev.union(Set(EvReceiptSlot)) })
              else fallback
          | _ => fallback
        }
      | _ => relaySlotsReply(r, rc.slots, WithAttempt(rc.attempt), a)
    }
  }

  /// Resolver::on_reply (maturity_resolve.rs:269-330).
  pure def resolverReply(r: ResolverSt, a: Answer): RStep = match r.claim {
    | Signed(sc) => signedReply(r, sc, a)
    | Unsigned(uc) => match uc.slots {
        | WithSlots(sl) => relaySlotsReply(r, sl, NoAttempt, a)
        | NoSlots => unresolved(r.ev)
      }
    | Relay(rc) => match rc.txHash {
        | WithHash(h) => relayHashReply(r, rc, a)
        | NoHash => relaySlotsReply(r, rc.slots, WithAttempt(rc.attempt), a)
      }
  }

  /// One conditional settle write and its cleared_meanwhile re-read (maturity_resolve.rs:439-447).
  pure def condWrite(j: Journal, io: bool, s: int, d: Decide, nextRec: OptRecord, okPrior: Prior): SettleOut =
    match mutateOutcome(j, io, s, d, nextRec) {
      | MDone(o) => { journal: Rows(o.rows), result: SOk(okPrior), wrote: true, evicted: o.evicted, cleared: false }
      | MSkip =>
          if (findRecord(j, io, s) == Found(NoRecord))
            { journal: j, result: SOk(NoPrior), wrote: false, evicted: false, cleared: true }
          else { journal: j, result: SErr(Unresolved), wrote: false, evicted: false, cleared: false }
      | MErr(e) => { journal: j, result: SErr(Unresolved), wrote: false, evicted: false, cleared: false }
    }

  /// settle (maturity_resolve.rs:451-496).
  pure def settleResolution(j: Journal, io: bool, s: int, res: Resolution): SettleOut = match res {
    | Refused(rf) => { journal: j, result: SErr(rf), wrote: false, evicted: false, cleared: false }
    | InFlight(h) => { journal: j, result: SOk(PriorSubmitted(h)), wrote: false, evicted: false, cleared: false }
    | Dropped(h) => condWrite(j, io, s, NamesHash(h), NoRecord, NoPrior)
    | Landed(h) => condWrite(j, io, s, NamesHash(h), SomeRecord(Submitted({ hash: h, block: NoBlock })), PriorSubmitted(h))
    | UnsignedRes => condWrite(j, io, s, UnsignedAccount, NoRecord, NoPrior)
    | RelayAttemptFloor(x) => condWrite(j, io, s, RelayAttemptIs(x.attempt), SomeRecord(Released(x.block)), PriorAccepted(x.block))
    | RelayFloor(x) => condWrite(j, io, s, RelayClaimWith(x.slots), SomeRecord(Released(x.block)), PriorAccepted(x.block))
  }

  // ---------------------------------------------------------------- proving wait (proof_invoke.rs)

  /// proving_block (proof_invoke.rs:90-94).
  pure def provingBlock(latest: int, prior: OptBlock, depth: int): OptBlock = {
    val cand = if (latest > depth) latest - depth else 0
    match prior { | NoBlock => AtBlock(cand) | AtBlock(f) => if (f < cand) AtBlock(cand) else NoBlock }
  }

  pure def priorAcceptedBlock(p: ProvingSt): OptBlock = match p.prior { | PriorAccepted(b) => AtBlock(b) | _ => NoBlock }
  pure def submittedHash(p: ProvingSt): OptHash = match p.prior { | PriorSubmitted(h) => WithHash(h) | _ => NoHash }

  /// ProvingWait::read: counts reads of the current kind, restarting at a new kind.
  pure def provingRead(p: ProvingSt, r: WaitRead): ProvingSt =
    if (r != p.reading) { ...p, reading: r, reads: 1 } else { ...p, reads: p.reads + 1 }

  /// ProvingWait::new followed by start.
  pure def provingStart(prior: Prior): ProvingSt = {
    val reading = match prior { | PriorSubmitted(h) => ReadStatus(h) | _ => ReadBlock }
    provingRead({ prior: prior, reading: reading, reads: 0 }, reading)
  }

  pure def isAcceptedFinality(a: Answer): bool = a == StatusAns(TxAcceptedSucceeded) or a == StatusAns(TxAcceptedReverted)

  /// ProvingWait::on_reply (proof_invoke.rs:194-230).
  pure def provingReply(p: ProvingSt, a: Answer, mat: Maturity): POut = match p.reading {
    | ReadStatus(h) =>
        if (isAcceptedFinality(a)) { wait: provingRead(p, ReadReceipt(h)), step: PRead }
        else if (a == StatusAns(TxRejected)) { wait: p, step: PFailed }
        else if (p.reads >= mat.statusReads) { wait: p, step: PFailed }
        else { wait: p, step: PPause(mat.pauseMs) }
    | ReadReceipt(h) => match a {
        | ReceiptAns(rcpt) => match rcpt {
            | ReceiptOk(b) =>
                if (b >= 0 and b <= MAX_SAFE_INTEGER) { wait: provingRead({ ...p, prior: PriorAccepted(b) }, ReadBlock), step: PRead }
                else { wait: p, step: PFailed }
            | ReceiptReverted => { wait: p, step: PReverted }
            | ReceiptBad => { wait: p, step: PFailed }
          }
        | _ => { wait: p, step: PFailed }
      }
    | ReadBlock => match a {
        | BlockAns(n) => match provingBlock(n, priorAcceptedBlock(p), mat.depth) {
            | AtBlock(b) => { wait: p, step: PReady({ block: b, latest: n }) }
            | NoBlock => if (p.reads > mat.maxPolls) { wait: p, step: PFailed } else { wait: p, step: PPause(mat.pauseMs) }
          }
        | _ => { wait: p, step: PFailed }
      }
  }

  /// ProvingWait::not_ready (proof_invoke.rs:241-246): writes nothing.
  pure def provingNotReady(p: ProvingSt, mat: Maturity): POut =
    if (p.reading != ReadBlock or p.reads > mat.maxPolls) { wait: p, step: PFailed }
    else { wait: p, step: PPause(mat.pauseMs) }

  // ---------------------------------------------------------------- maturity wait (maturity_wait.rs)

  /// MaturityWait::deadline_ms.
  pure def deadlineMs(ws: WaitSt): int = ws.startMs + ws.maturity.budget

  /// MaturityWait::within_budget: same boot, clock not gone back, elapsed strictly below budget.
  pure def withinBudget(ws: WaitSt, clk: Clock): bool = and {
    ws.startBoot == clk.boot,
    clk.ms >= ws.startMs,
    clk.ms < deadlineMs(ws),
  }

  pure def outOnly(ws: WaitSt, j: Journal): WaitOut =
    { ws: ws, journal: j, settle: NoSettle, ready: NoReadyOut, evicted: false, cleared: false }

  /// wait_failed (maturity_wait.rs:212-238).
  pure def waitFailed(s: int, p: ProvingSt, reverted: bool, j: Journal, io: bool): FailOut =
    match submittedHash(p) {
      | NoHash => { refusal: ServiceUnavailable, journal: j, evicted: false }
      | WithHash(h) =>
          if (reverted) {
            val m = mutateOutcome(j, io, s, NamesHash(h), NoRecord)
            { refusal: ServiceUnavailable, journal: doneRows(m, j), evicted: doneEvicted(m) }
          } else if (optNamesHash(foundOpt(findRecord(j, io, s)), h)) { refusal: Unresolved, journal: j, evicted: false }
          else { refusal: ServiceUnavailable, journal: j, evicted: false }
    }

  /// proving (maturity_wait.rs:199-210).
  pure def proveOut(ws: WaitSt, p: ProvingSt, step: PStep, j: Journal, evicted: bool, io: bool, ms: int): WaitOut = {
    val ws2 = { ...ws, mode: Proving(p) }
    match step {
      | PRead => { ws: { ...ws2, last: SRead }, journal: j, settle: NoSettle, ready: NoReadyOut, evicted: evicted, cleared: false }
      | PPause(d) => { ws: { ...ws2, last: SPause(ms + d) }, journal: j, settle: NoSettle, ready: NoReadyOut, evicted: evicted, cleared: false }
      | PReady(x) => { ws: { ...ws2, last: SReady(x.block) }, journal: j, settle: NoSettle, ready: ReadyOut(x), evicted: evicted, cleared: false }
      | PFailed => {
          val f = waitFailed(ws.scope, p, false, j, io)
          { ws: { ...ws2, last: SRefused(f.refusal) }, journal: f.journal, settle: NoSettle, ready: NoReadyOut, evicted: evicted or f.evicted, cleared: false }
        }
      | PReverted => {
          val f = waitFailed(ws.scope, p, true, j, io)
          { ws: { ...ws2, last: SRefused(f.refusal) }, journal: f.journal, settle: NoSettle, ready: NoReadyOut, evicted: evicted or f.evicted, cleared: false }
        }
    }
  }

  /// next_wait (maturity_wait.rs:177-197): records the receipt block while the record names the hash.
  pure def nextWait(ws: WaitSt, p: ProvingSt, po: POut, j: Journal, io: bool, ms: int): WaitOut =
    match submittedHash(p) {
      | NoHash => proveOut(ws, po.wait, po.step, j, false, io, ms)
      | WithHash(h) => match priorAcceptedBlock(po.wait) {
          | NoBlock => proveOut(ws, po.wait, po.step, j, false, io, ms)
          | AtBlock(b) => match mutateOutcome(j, io, ws.scope, NamesHash(h), SomeRecord(Submitted({ hash: h, block: AtBlock(b) }))) {
              | MDone(o) => proveOut(ws, po.wait, po.step, Rows(o.rows), o.evicted, io, ms)
              | MSkip => outOnly({ ...ws, last: SRefused(Unresolved) }, j)
              | MErr(e) => outOnly({ ...ws, last: SRefused(Unresolved) }, j)
            }
        }
    }

  /// resolving Done (maturity_wait.rs:156-170): drop the resolver, re-check the budget, settle.
  pure def resolveDone(ws: WaitSt, claim: Claim, owned: bool, d: Done, j: Journal, io: bool, budgetOk: bool): WaitOut = {
    val ws1 = { ...ws, mode: Neither }
    if (not(budgetOk)) outOnly({ ...ws1, last: SRefused(WaitExceeded) }, j)
    else {
      val so = settleResolution(j, io, ws.scope, d.res)
      val rec = SomeSettle({
        scope: ws.scope, claim: claim, owned: owned, res: d.res, ev: d.ev,
        before: findRecord(j, false, ws.scope), after: findRecord(so.journal, false, ws.scope), wrote: so.wrote,
      })
      match so.result {
        | SErr(rf) => { ws: { ...ws1, last: SRefused(rf) }, journal: so.journal, settle: rec, ready: NoReadyOut, evicted: so.evicted, cleared: so.cleared }
        | SOk(prior) => { ws: { ...ws1, mode: Proving(provingStart(prior)), last: SRead }, journal: so.journal, settle: rec, ready: NoReadyOut, evicted: so.evicted, cleared: so.cleared }
      }
    }
  }

  /// MaturityWait::start (maturity_wait.rs:63-96).
  pure def waitStart(scope: int, mat: Maturity, owned: bool, j: Journal, io: bool, clk: Clock): WaitOut = {
    val ws0: WaitSt = { scope: scope, maturity: mat, startBoot: clk.boot, startMs: clk.ms, mode: Neither, last: SRead }
    def startWait(prior: Prior): WaitOut = { ws: { ...ws0, mode: Proving(provingStart(prior)), last: SRead }, journal: j, settle: NoSettle, ready: NoReadyOut, evicted: false, cleared: false }
    match findRecord(j, io, scope) {
      | FindErr(e) => outOnly({ ...ws0, last: SRefused(refusalOf(e)) }, j)
      | Found(cur) => match cur {
          | NoRecord => startWait(NoPrior)
          | SomeRecord(rec) => match rec {
              | Submitting(c) => match resolverStart(c, owned, mat.depth) {
                  | RRead(r) => outOnly({ ...ws0, mode: Resolving(r), last: SRead }, j)
                  | RDone(d) => resolveDone(ws0, c, owned, d, j, io, withinBudget(ws0, clk))
                }
              | Submitted(x) => match x.block {
                  | AtBlock(b) => startWait(PriorAccepted(b))
                  | NoBlock => startWait(PriorSubmitted(x.hash))
                }
              | Released(b) => startWait(PriorAccepted(b))
            }
        }
    }
  }

  /// MaturityWait::on_reply (maturity_wait.rs:108-118).
  pure def onReplyOut(ws: WaitSt, a: Answer, j: Journal, io: bool, clk: Clock): WaitOut =
    if (not(withinBudget(ws, clk))) outOnly({ ...ws, last: SRefused(WaitExceeded) }, j)
    else match ws.mode {
      | Resolving(r) => match resolverReply(r, a) {
          | RRead(r2) => outOnly({ ...ws, mode: Resolving(r2), last: SRead }, j)
          | RDone(d) => resolveDone(ws, r.claim, r.owned, d, j, io, withinBudget(ws, clk))
        }
      | Proving(p) => nextWait(ws, p, provingReply(p, a, ws.maturity), j, io, clk.ms)
      | Neither => outOnly({ ...ws, last: SRefused(ServiceUnavailable) }, j)
    }

  /// MaturityWait::after_pause (maturity_wait.rs:121-127).
  pure def afterPauseOut(ws: WaitSt, j: Journal, io: bool, clk: Clock): WaitOut =
    if (not(withinBudget(ws, clk))) outOnly({ ...ws, last: SRefused(WaitExceeded) }, j)
    else match ws.mode {
      | Proving(p) => nextWait(ws, p, { wait: provingRead(p, p.reading), step: PRead }, j, io, clk.ms)
      | _ => outOnly({ ...ws, last: SRefused(ServiceUnavailable) }, j)
    }

  /// MaturityWait::not_ready (maturity_wait.rs:130-136).
  pure def notReadyOut(ws: WaitSt, j: Journal, io: bool, clk: Clock): WaitOut =
    if (not(withinBudget(ws, clk))) outOnly({ ...ws, last: SRefused(WaitExceeded) }, j)
    else match ws.mode {
      | Proving(p) => nextWait(ws, p, provingNotReady(p, ws.maturity), j, io, clk.ms)
      | _ => outOnly({ ...ws, last: SRefused(ServiceUnavailable) }, j)
    }

  pure def phaseKind(ph: Phase): AnsKind = match ph {
    | FirstLookup => KStatus
    | SettledBlock => KBlock
    | NonceP => KNonce
    | SecondLookup => KStatus
    | RelayTrace => KTrace
    | RelayReceipt => KReceipt
    | RelayReceiptSlot(b) => KSlot
    | Ceiling => KBlock
    | Search(c) => KFinality
    | Slots(s) => KSlot
  }

  pure def readKind(mode: Mode): AnsKind = match mode {
    | Neither => KNone
    | Resolving(r) => phaseKind(r.phase)
    | Proving(p) => match p.reading { | ReadStatus(h) => KStatus | ReadReceipt(h) => KReceipt | ReadBlock => KBlock }
  }

  pure def answerKind(a: Answer): AnsKind = match a {
    | NoAnswer => KNone
    | StatusAns(s) => KStatus
    | BlockAns(b) => KBlock
    | NonceAns(n) => KNonce
    | TraceAns(t) => KTrace
    | ReceiptAns(r) => KReceipt
    | FinalityAns(f) => KFinality
    | SlotAns(v) => KSlot
  }

  /// RPC bodies are untrusted. A response unusable for the requested read is
  /// dispatched as NoAnswer, so its refusal or retry remains reachable.
  pure def decodeForRead(mode: Mode, a: Answer): Answer =
    if (answerKind(a) == readKind(mode)) a else NoAnswer

  pure def pauseElapsed(last: Step, clk: Clock): bool = match last { | SPause(until) => clk.ms >= until | _ => false }

  pure val DEFAULT_WAIT: WaitSt = { scope: 1, maturity: UNIT_MATURITY, startBoot: 0, startMs: 0, mode: Neither, last: SRead }
  pure def waitOf(w: OptWait): WaitSt = match w { | NoWait => DEFAULT_WAIT | Waiting(ws) => ws }

  def absorb(g: Ghost, out: WaitOut): Ghost = {
    val g1 = withJournal(g, out.journal)
    val s = out.ws.scope
    // Include a block learned by this wait when it settles or records a receipt.
    val expected = if (out.journal == disk.journal) g.waitFloor.get(s)
      else maxOpt(g.waitFloor.get(s), journalFloor(out.journal, s))
    {
      ...g1,
      waitFloor: g.waitFloor.put(s, expected),
      lastSettle: if (out.settle == NoSettle) g.lastSettle else out.settle,
      lastReady: match out.ready {
        | NoReadyOut => g.lastReady
        | ReadyOut(x) => ReadyAt({ scope: out.ws.scope, block: x.block, latest: x.latest, floorThen: expected })
      },
      evicted: g.evicted or out.evicted,
      clearedMeanwhile: g.clearedMeanwhile or out.cleared,
    }
  }

  pure def allLive(live: int -> Set[int]): Set[int] = REGS.fold(Set(), (acc, r) => acc.union(live.get(r)))

  /// Window::is_live (proof_relay_typed.rs:140-145).
  pure def signWindowLive(now: int, w: TypedWindow): bool = and {
    now < 9007199254740992,
    w.executeAfter < now,
    now < w.executeBefore,
    w.executeBefore - now >= SIGN_LIFETIME_SECONDS,
  }

  // ---------------------------------------------------------------- state

  var disk: Disk
  var reg: Registry
  var waits: int -> OptWait
  var clock: Clock
  var ghost: Ghost

  /// LiveSends::is_live (maturity.rs:209) on the access's registry.
  def isLive(scope: int): bool = reg.live.get(reg.accessReg).contains(scope)

  /// The owned_by_live_send a caller must pass for a submitting record (maturity_wait.rs:60-62).
  def ownedFlagHonest(scope: int, ownedByLiveSend: bool, callerHoldsClaim: bool): bool =
    match foundOpt(findRecord(disk.journal, disk.ioFailing, scope)) {
      | NoRecord => true
      | SomeRecord(r) =>
          isSubmittingRecord(r) implies ownedByLiveSend == (isLive(scope) and not(callerHoldsClaim))
    }

  /// MaturityWait::prior_accepted_block.
  def waitPriorAcceptedBlock(scope: int): OptBlock = match waits.get(scope) {
    | NoWait => NoBlock
    | Waiting(ws) => match ws.mode { | Proving(p) => priorAcceptedBlock(p) | _ => NoBlock }
  }

  // ---------------------------------------------------------------- actions

  action keepAll: bool = all { disk' = disk, reg' = reg, waits' = waits, clock' = clock, ghost' = ghost }

  /// lock_file(): the process-wide FILE_LOCK (bramble maturity.rs:15-19).
  action lock_file: bool = all {
    not(reg.fileLock),
    reg' = { ...reg, fileLock: true },
    disk' = disk, waits' = waits, clock' = clock, ghost' = ghost,
  }

  /// The FILE_LOCK guard is dropped at the end of a plan step.
  action unlock_file: bool = all {
    reg.fileLock,
    reg' = { ...reg, fileLock: false },
    disk' = disk, waits' = waits, clock' = clock, ghost' = ghost,
  }

  /// Single existing wallet directory. Both spellings canonicalize to the same path.
  /// Failed canonicalization and multiple processes are outside this host contract.
  action MaturityAccess_new(dir: Dir): bool = all {
    reg' = { ...reg, accessReg: match dir { | CanonicalDir => 0 | AliasDir => 0 } },
    disk' = disk, waits' = waits, clock' = clock, ghost' = ghost,
  }

  /// MaturityAccess::host(): the caller holds the maturity file lock for the plan step.
  action MaturityAccess_host: bool = all {
    reg.fileLock,
    keepAll,
  }

  /// Storage::write for the host directory (bramble maturity.rs:68-73): raw file contents.
  action MaturityAccess_write(key: FileKey, value: Journal): bool = all {
    key == MaturityFileKey,
    disk' = { ...disk, journal: value },
    ghost' = withJournal(ghost, value),
    reg' = reg, waits' = waits, clock' = clock,
  }

  /// Storage::rename (bramble maturity.rs:75-80).
  action MaturityAccess_rename(fromKey: FileKey, toKey: FileKey): bool = all {
    fromKey == MaturityFileKey,
    toKey == UnreadableFileKey,
    disk' = { ...disk, journal: EMPTY, unreadable: disk.journal },
    reg' = reg, waits' = waits, clock' = clock, ghost' = ghost,
  }

  /// remove(dir): deletes the journal files, ignoring every error (bramble maturity.rs:94-101).
  action remove(removeErrors: bool): bool = all {
    disk' = { ...disk, journal: if (removeErrors) disk.journal else EMPTY, unreadable: EMPTY },
    // Deletion ends outstanding waits. Only a failed deletion retains the old floors.
    ghost' = { ...ghost, removeFailed: ghost.removeFailed or removeErrors,
      floorSeen: if (removeErrors) ghost.floorSeen else SCOPES.mapBy(s => NoBlock) },
    reg' = reg, waits' = SCOPES.mapBy(s => NoWait), clock' = clock,
  }

  /// LiveSends::claim (maturity.rs:196-204), on the access's registry.
  action LiveSends_claim(scope: int): bool = all {
    not(reg.live.get(reg.accessReg).contains(scope)),
    reg' = {
      ...reg,
      live: reg.live.put(reg.accessReg, reg.live.get(reg.accessReg).union(Set(scope))),
      holders: reg.holders.union(Set({ reg: reg.accessReg, scope: scope })),
    },
    disk' = disk, waits' = waits, clock' = clock, ghost' = ghost,
  }

  /// LiveClaim::drop (maturity.rs:226-229): frees the key; a PendingRelay owning it goes with it.
  action LiveClaim_drop(claim: Holder): bool = all {
    reg.holders.contains(claim),
    reg' = {
      ...reg,
      live: reg.live.put(claim.reg, reg.live.get(claim.reg).exclude(Set(claim.scope))),
      holders: reg.holders.exclude(Set(claim)),
      relays: reg.relays.filter(p => p.reg != claim.reg or p.scope != claim.scope),
    },
    disk' = disk, waits' = waits, clock' = clock, ghost' = ghost,
  }

  action storeWrite(scope: int, decide: Decide, nextRec: OptRecord, m: MutateOutcome): bool = {
    val after = doneRows(m, disk.journal)
    all {
      disk' = { ...disk, journal: after },
      ghost' = {
        ...withJournal(ghost, after),
        // Only the intended row is superseded. Preserve every other expected floor.
        floorSeen: ghost.floorSeen.put(scope, journalFloor(after, scope)),
        lastStoreOp: SomeStoreOp({
          scope: scope, decide: decide, nextRec: nextRec,
          before: foundOpt(findRecord(disk.journal, false, scope)),
          beforeJ: disk.journal, afterJ: rowsOf(after),
        }),
        evicted: ghost.evicted or doneEvicted(m),
      },
      reg' = reg, waits' = waits, clock' = clock,
    }
  }

  /// MaturityStore::mutate (and write / replace_if_current_hash / release_unsigned /
  /// release_relay_claim, which only pick its decide and next).
  action MaturityStore_mutate(scope: int, decide: Decide, nextRecord: OptRecord): bool = {
    val m = mutateOutcome(disk.journal, disk.ioFailing, scope, decide, nextRecord)
    all {
      reg.fileLock,
      mutateWrites(m),
      storeWrite(scope, decide, nextRecord, m),
    }
  }

  /// MaturityStore::release_submitting (maturity_store.rs:473-482).
  action MaturityStore_release_submitting(scope: int, expected: Record): bool = {
    val m = mutateOutcome(disk.journal, disk.ioFailing, scope, EqualsExpected(expected), NoRecord)
    all {
      reg.fileLock,
      isSubmittingRecord(expected),
      mutateWrites(m),
      storeWrite(scope, EqualsExpected(expected), NoRecord, m),
    }
  }

  /// release_pending_write (maturity_unlock.rs:32-55).
  action release_pending_write(scope: int, explicitUserAction: bool): bool = {
    val f = findRecord(disk.journal, disk.ioFailing, scope)
    val out = unlockOut(disk.journal, disk.unreadable, scope, f)
    all {
      reg.fileLock,
      explicitUserAction,
      not(reg.live.get(reg.accessReg).contains(scope)),
      unlockChanges(f),
      // A file-wide override requires exclusive ownership. Scope-local recovery does not.
      (match disk.journal {
        | Garbled => true
        | Rows(rs) => rs.select(row => row == MalformedUnknown).length() > 0
      }) implies allLive(reg.live) == Set(),
      disk' = { ...disk, journal: out.journal, unreadable: out.unreadable },
      ghost' = {
        ...withJournal(ghost, out.journal),
        // Explicit recovery discards only the history the user released.
        floorSeen: SCOPES.mapBy(s => if (s == scope or out.unreadable != disk.unreadable)
          journalFloor(out.journal, s) else ghost.floorSeen.get(s)),
        lastUnlock: SomeUnlock({ scope: scope, before: disk.journal, after: out.journal, liveThen: allLive(reg.live) }),
      },
      reg' = reg, waits' = waits, clock' = clock,
    }
  }

  action applyWaitOut(out: WaitOut): bool = all {
    waits' = waits.put(out.ws.scope, Waiting(out.ws)),
    disk' = { ...disk, journal: out.journal },
    ghost' = absorb(ghost, out),
    reg' = reg,
    clock' = clock,
  }

  /// MaturityWait::start (with Resolver::new/start, settle and ProvingWait::new/start inside).
  action MaturityWait_start(scope: int, maturity: Maturity, ownedByLiveSend: bool, callerHoldsClaim: bool): bool = all {
    reg.fileLock,
    maturity.depth == WALLET_DEPTH,
    ownedFlagHonest(scope, ownedByLiveSend, callerHoldsClaim),
    applyWaitOut(waitStart(scope, maturity, ownedByLiveSend, disk.journal, disk.ioFailing, clock)),
  }

  /// MaturityWait::on_reply (Resolver::on_reply, settle, ProvingWait::on_reply inside).
  action MaturityWait_on_reply(scope: int, answer: Answer): bool = {
    val ws = waitOf(waits.get(scope))
    all {
      reg.fileLock,
      waits.get(scope) != NoWait,
      ws.last == SRead,
      applyWaitOut(onReplyOut(ws, decodeForRead(ws.mode, answer), disk.journal, disk.ioFailing, clock)),
    }
  }

  /// MaturityWait::after_pause (ProvingWait::after_pause inside).
  action MaturityWait_after_pause(scope: int): bool = {
    val ws = waitOf(waits.get(scope))
    all {
      reg.fileLock,
      waits.get(scope) != NoWait,
      pauseElapsed(ws.last, clock),
      applyWaitOut(afterPauseOut(ws, disk.journal, disk.ioFailing, clock)),
    }
  }

  /// MaturityWait::not_ready (ProvingWait::not_ready inside).
  action MaturityWait_not_ready(scope: int): bool = {
    val ws = waitOf(waits.get(scope))
    all {
      reg.fileLock,
      waits.get(scope) != NoWait,
      applyWaitOut(notReadyOut(ws, disk.journal, disk.ioFailing, clock)),
    }
  }

  /// PendingRelay::begin / begin_invoke / begin_deposit (proof_relay_journal.rs:35-131).
  action PendingRelay_begin(scope: int, claim: Holder, payload: RelayPayload, attempt: int): bool = {
    val rec = Submitting(Relay({ attempt: attempt, callHash: payload.callHash, slots: payload.slots, txHash: NoHash }))
    val m = mutateOutcome(disk.journal, disk.ioFailing, scope, NotSubmitting, SomeRecord(rec))
    val after = doneRows(m, disk.journal)
    all {
      reg.fileLock,
      reg.holders.contains(claim),
      not(reg.relays.exists(p => p.reg == claim.reg and p.scope == claim.scope)),
      relayPayloadValid(payload),
      claimIsFor(claim, scope),
      mutateWrites(m),
      disk' = { ...disk, journal: after },
      ghost' = {
        ...withJournal(ghost, after),
        attemptSlots: ghost.attemptSlots.union(Set({ scope: scope, attempt: attempt, slots: payload.slots })),
        evicted: ghost.evicted or doneEvicted(m),
        foreignClaimUsed: ghost.foreignClaimUsed or not(claimHeldBy(claim, reg.accessReg)),
      },
      reg' = { ...reg, relays: reg.relays.union(Set({ reg: claim.reg, scope: scope, attempt: attempt })) },
      waits' = waits, clock' = clock,
    }
  }

  /// PendingRelay::record_hash: consumes the PendingRelay (its claim is freed on every path).
  action PendingRelay_record_hash(p: PendingRelay, hash: int): bool = {
    val after = recordHashJournal(disk.journal, disk.ioFailing, p, hash)
    all {
      reg.fileLock,
      reg.relays.contains(p),
      disk' = { ...disk, journal: after },
      ghost' = withJournal(ghost, after),
      reg' = {
        ...reg,
        relays: reg.relays.exclude(Set(p)),
        holders: reg.holders.exclude(Set({ reg: p.reg, scope: p.scope })),
        live: reg.live.put(p.reg, reg.live.get(p.reg).exclude(Set(p.scope))),
      },
      waits' = waits, clock' = clock,
    }
  }

  /// SignedInvoke::sign (proof_relay_typed.rs:152-175): pure; window first, then hash, then signer.
  action SignedInvoke_sign(typed: TypedWindow, stored: int, now: int, signerOk: bool): bool = all {
    signWindowLive(now, typed),
    typed.hash == stored,
    signerOk,
    keepAll,
  }

  // ---- environment

  /// Host storage starts or stops failing reads and writes.
  action storageFault(failing: bool): bool = all {
    disk' = { ...disk, ioFailing: failing },
    reg' = reg, waits' = waits, clock' = clock, ghost' = ghost,
  }

  /// Another process (or a writer without the lock) reads the journal ...
  action concurrentRead: bool = all {
    disk' = { ...disk, staleCopy: disk.journal },
    reg' = reg, waits' = waits, clock' = clock, ghost' = ghost,
  }

  /// ... and later writes its stale copy back: a lost update.
  action concurrentWriteBack: bool = all {
    disk.staleCopy != disk.journal,
    disk' = { ...disk, journal: disk.staleCopy },
    ghost' = withJournal(ghost, disk.staleCopy),
    reg' = reg, waits' = waits, clock' = clock,
  }

  action clockAdvance(delta: int): bool = all {
    clock' = { ...clock, ms: clock.ms + delta },
    disk' = disk, reg' = reg, waits' = waits, ghost' = ghost,
  }

  action clockReboot: bool = all {
    clock' = { boot: clock.boot + 1, ms: 0 },
    disk' = disk, reg' = reg, waits' = waits, ghost' = ghost,
  }

  /// The relay attempts already journaled in a seeded file, with the slots they began with.
  pure def seededAttempts(j: Journal): Set[AttemptSlots] =
    rowsOf(j).foldl(Set(), (acc, row) => match row {
      | Valid(v) => match storedRelay(SomeRecord(v.record)) {
          | NoRelayClaim => acc
          | SomeRelayClaim(rc) => acc.union(Set({ scope: v.scope, attempt: rc.attempt, slots: rc.slots }))
        }
      | MalformedScoped(x) => acc
      | MalformedUnknown => acc
    })

  action initWith(seed: Journal, locked: bool): bool = all {
    disk' = { journal: seed, unreadable: EMPTY, ioFailing: false, staleCopy: EMPTY },
    reg' = { fileLock: locked, accessReg: 0, live: REGS.mapBy(r => Set()), holders: Set(), relays: Set() },
    waits' = SCOPES.mapBy(s => NoWait),
    clock' = { boot: 0, ms: 0 },
    ghost' = {
      floorSeen: raiseFloors(SCOPES.mapBy(s => NoBlock), seed),
      waitFloor: SCOPES.mapBy(s => NoBlock),
      attemptSlots: seededAttempts(seed),
      lastStoreOp: NoStoreOp,
      lastSettle: NoSettle,
      lastReady: NoReady,
      lastUnlock: NoUnlock,
      evicted: false,
      clearedMeanwhile: false,
      removeFailed: false,
      foreignClaimUsed: false,
    },
  }

  action init: bool = {
    nondet seed = SEED_JOURNALS.oneOf()
    nondet locked = Set(true, false).oneOf()
    initWith(seed, locked)
  }

  /// Raw file replacement, rename and stale writeback are fault injections.
  /// Keep them callable for negative tests, outside the serialized wallet driver.
  action storageInterference: bool = any {
      { nondet key = KEYS.oneOf()
        nondet value = RAW_CONTENTS.oneOf()
        MaturityAccess_write(key, value) },
      { nondet fromKey = KEYS.oneOf()
        nondet toKey = KEYS.oneOf()
        MaturityAccess_rename(fromKey, toKey) },
      concurrentRead,
      concurrentWriteBack,
  }

  /// A pending relay owns its claim until record_hash or drop. Independent
  /// store clients cannot write under that claim or drive its wait.
  def relayOwns(s: int): bool = reg.relays.exists(p => p.scope == s)

  action step: bool = any {
    // the lock, the host, the directory registry and live claims
    any {
      lock_file,
      unlock_file,
      MaturityAccess_host,
      { nondet dir = DIRS.oneOf() MaturityAccess_new(dir) },
      { nondet scope = SCOPES.oneOf() LiveSends_claim(scope) },
      all {
        reg.holders != Set(),
        nondet claim = reg.holders.oneOf()
        LiveClaim_drop(claim),
      },
    },
    // store operations and the explicit unlock
    all {
      reg.fileLock,
      nondet scope = SCOPES.oneOf()
      any {
        {
          nondet decide = DECIDES.oneOf()
          nondet nextRecord = NEXT_RECORDS.oneOf()
          all { not(relayOwns(scope)), MaturityStore_mutate(scope, decide, nextRecord) }
        },
        { nondet expected = RECORDS.oneOf() all { not(relayOwns(scope)), MaturityStore_release_submitting(scope, expected) } },
        { nondet explicitUserAction = Set(true, false).oneOf() release_pending_write(scope, explicitUserAction) },
      },
    },
    // the maturity wait
    all {
      reg.fileLock,
      nondet scope = SCOPES.oneOf()
      nondet maturity = MATURITIES.oneOf()
      nondet ownedByLiveSend = Set(true, false).oneOf()
      nondet callerHoldsClaim = Set(true, false).oneOf()
      all {
        not(relayOwns(scope)) or not(callerHoldsClaim),
        MaturityWait_start(scope, maturity, ownedByLiveSend, callerHoldsClaim),
      },
    },
    all {
      reg.fileLock,
      nondet scope = SCOPES.oneOf()
      all {
        waits.get(scope) != NoWait,
        nondet answer = ANSWERS.oneOf()
        MaturityWait_on_reply(scope, answer),
      },
    },
    {
      nondet scope = SCOPES.oneOf()
      any { MaturityWait_after_pause(scope), MaturityWait_not_ready(scope) }
    },
    // the relay journal and typed signing
    any {
      all {
        reg.fileLock,
        reg.holders != Set(),
        nondet scope = SCOPES.oneOf()
        nondet claim = reg.holders.oneOf()
        nondet payload = PAYLOADS.oneOf()
        nondet attempt = ATTEMPTS.oneOf()
        PendingRelay_begin(scope, claim, payload, attempt),
      },
      all {
        reg.fileLock,
        reg.relays != Set(),
        nondet p = reg.relays.oneOf()
        nondet hash = HASHES.oneOf()
        PendingRelay_record_hash(p, hash),
      },
      {
        nondet typed = WINDOWS.oneOf()
        nondet stored = HASHES.oneOf()
        nondet now = Set(0, 5, 15, 16, 30).oneOf()
        nondet signerOk = Set(true, false).oneOf()
        SignedInvoke_sign(typed, stored, now, signerOk)
      },
    },
    // Deletion ends the wallet session. Storage errors remain possible at any step.
    any {
      { nondet removeErrors = Set(true, false).oneOf()
        all { reg.holders == Set(), reg.fileLock, remove(removeErrors) } },
      { nondet failing = Set(true, false).oneOf() storageFault(failing) },
      { nondet delta = Set(-1, 1, 2).oneOf() clockAdvance(delta) },
      clockReboot,
    },
  }

  // ---------------------------------------------------------------- invariants

  /// Two live sends on one scope (e.g. through an aliased directory registry) can both submit,
  /// and the user's second proof conflicts with or double-spends the first.
  invariant one_live_send_per_scope: bool =
    SCOPES.forall(s => reg.holders.filter(h => h.scope == s).size() <= 1)

  /// A registry key without a claim (or a claim without its key) leaves a scope locked forever or
  /// open to a second send.
  invariant live_registry_matches_claims: bool =
    REGS.forall(r => reg.live.get(r) == reg.holders.filter(h => h.reg == r).map(h => h.scope))

  /// A relay handed off without its Submitting marker reads as a clean scope, so the user may send
  /// a second proof while the first may still land.
  invariant live_relay_marker_kept: bool =
    reg.relays.forall(p => match storedRelay(foundOpt(findRecord(disk.journal, false, p.scope))) {
      | NoRelayClaim => false
      | SomeRelayClaim(rc) => rc.attempt == p.attempt
    })

  /// A relay attempt whose slots changed after the hash came back can be settled on the wrong
  /// storage evidence, releasing a floor the user's write never set.
  invariant relay_hash_keeps_slots: bool =
    rowsOf(disk.journal).foldl(true, (ok, row) => ok and match row {
      | Valid(v) => match storedRelay(SomeRecord(v.record)) {
          | NoRelayClaim => true
          | SomeRelayClaim(rc) =>
              rc.txHash == NoHash
              or ghost.attemptSlots.contains({ scope: v.scope, attempt: rc.attempt, slots: rc.slots })
        }
      | MalformedScoped(x) => true
      | MalformedUnknown => true
    })

  /// A ready block not past the prior floor at wait start or learned during that wait targets state
  /// that predates their prior write, which the pool rejects or double-counts.
  invariant ready_block_past_prior_floor: bool = match ghost.lastReady {
    | NoReady => true
    | ReadyAt(x) => and {
        x.block == (if (x.latest > WALLET_DEPTH) x.latest - WALLET_DEPTH else 0),
        match x.floorThen { | NoBlock => true | AtBlock(f) => x.block > f },
      }
  }

  /// A settle that changes a record other than the one it resolved erases a newer send's marker,
  /// so the user's newer write may land unnoticed.
  invariant settle_changes_only_observed_record: bool = match ghost.lastSettle {
    | NoSettle => true
    | SomeSettle(x) => {
        val b = foundOpt(x.before)
        val a = foundOpt(x.after)
        if (not(x.wrote)) x.before == x.after
        else match x.res {
          | Dropped(h) => optNamesHash(b, h) and a == NoRecord
          | Landed(h) => optNamesHash(b, h) and a == SomeRecord(Submitted({ hash: h, block: NoBlock }))
          | UnsignedRes => decideOk(UnsignedAccount, b) and a == NoRecord
          | RelayAttemptFloor(y) => decideOk(RelayAttemptIs(y.attempt), b) and a == SomeRecord(Released(y.block))
          | RelayFloor(y) => decideOk(RelayClaimWith(y.slots), b) and a == SomeRecord(Released(y.block))
          | InFlight(h) => false
          | Refused(rf) => false
        }
      }
  }

  /// A resolution not backed by chain evidence releases a write that may still land, and the
  /// user's next proof collides with it.
  invariant resolution_backed_by_evidence: bool = match ghost.lastSettle {
    | NoSettle => true
    | SomeSettle(x) => {
        val signedClaim = match x.claim { | Signed(sc) => true | Relay(rc) => false | Unsigned(uc) => false }
        and {
          (x.owned and not(signedClaim)) implies match x.res { | Refused(rf) => true | _ => false },
          match x.res {
            | Dropped(h) => x.ev.contains(EvRejected) or x.ev.contains(EvNotFound) and x.ev.contains(EvNonceSpent) and x.ev.contains(EvNotFoundAgain)
            | UnsignedRes => match x.claim { | Unsigned(uc) => uc.route == AccountRoute | _ => false }
            | RelayAttemptFloor(y) =>
                (x.ev.contains(EvTrace) and x.ev.contains(EvReceipt) and x.ev.contains(EvReceiptSlot))
                or (x.ev.contains(EvFinal) and x.ev.contains(EvFinalSlot))
            | RelayFloor(y) => x.ev.contains(EvFinal) and x.ev.contains(EvFinalSlot)
            | _ => true
          },
        }
      }
  }

  /// A conditional store write that fires on a record its condition rejects clears or overwrites
  /// another send's marker.
  invariant conditional_write_matches_decision: bool = match ghost.lastStoreOp {
    | NoStoreOp => true
    | SomeStoreOp(o) => and {
        decideOk(o.decide, o.before),
        firstValid(o.afterJ, o.scope) == o.nextRec,
        match o.nextRec {
          | NoRecord => true
          | SomeRecord(r) => o.afterJ.length() > 0 and o.afterJ.nth(o.afterJ.length() - 1) == Valid({ scope: o.scope, record: r })
        },
      }
  }

  /// A write to one scope that drops another scope's settled record loses that scope's floor, so
  /// its next proof may target a block before its prior write.
  invariant store_write_preserves_other_scopes: bool = match ghost.lastStoreOp {
    | NoStoreOp => true
    | SomeStoreOp(o) =>
        SCOPES.forall(s => s == o.scope or findRecord(o.beforeJ, false, s) == findRecord(Rows(o.afterJ), false, s))
  }

  /// An unlock that clears a scope some send holds lets that send's earlier write land after a
  /// new one, so the user's funds or nullifiers conflict.
  invariant unlock_preserves_live_markers: bool = match ghost.lastUnlock {
    | NoUnlock => true
    | SomeUnlock(u) => u.liveThen.forall(s => findRecord(u.before, false, s) == findRecord(u.after, false, s))
  }

  // ---------------------------------------------------------------- observations

  /// A relay request is journaled and its live claim held.
  observation relay_journaled: bool = reg.relays != Set()

  /// A relay attempt's record carries the hash the relay reported.
  observation relay_hash_recorded: bool =
    rowsOf(disk.journal).foldl(false, (acc, row) => acc or match row {
      | Valid(v) => match storedRelay(SomeRecord(v.record)) { | NoRelayClaim => false | SomeRelayClaim(rc) => rc.txHash != NoHash }
      | MalformedScoped(x) => false
      | MalformedUnknown => false
    })

  pure def settledWith(s: OptSettle, pred: (Resolution) => bool): bool = match s {
    | NoSettle => false
    | SomeSettle(x) => pred(x.res)
  }

  /// A signed write was resolved as landed and recorded as submitted.
  observation signed_write_landed: bool = settledWith(ghost.lastSettle, r => match r { | Landed(h) => true | _ => false })

  /// A pending signed write is followed without rewriting its marker.
  observation signed_write_in_flight: bool = settledWith(ghost.lastSettle, r => match r { | InFlight(h) => true | _ => false })

  /// A legacy relay claim with exactly the supplied slots was replaced by a released floor.
  observation relay_claim_released_to_floor: bool = match ghost.lastStoreOp {
    | NoStoreOp => false
    | SomeStoreOp(o) => match o.decide { | RelayClaimWith(sl) => true | _ => false }
  }

  /// An unsigned account claim was released.
  observation unsigned_claim_released: bool = settledWith(ghost.lastSettle, r => r == UnsignedRes)

  /// The wait returned a ready proving block.
  observation proving_block_ready: bool = ghost.lastReady != NoReady

  /// The wait refused because its monotonic budget lapsed or the clock could not tell.
  observation wait_budget_exceeded: bool =
    SCOPES.exists(s => waits.get(s) != NoWait and waitOf(waits.get(s)).last == SRefused(WaitExceeded))

  /// The wait refused as unresolved.
  observation wait_refused_unresolved: bool =
    SCOPES.exists(s => waits.get(s) != NoWait and waitOf(waits.get(s)).last == SRefused(Unresolved))

  /// The wait followed a prior write to its receipt and recorded the accepted block.
  observation receipt_block_recorded: bool = SCOPES.exists(s => match waitPriorAcceptedBlock(s) {
    | NoBlock => false
    | AtBlock(b) => match foundOpt(findRecord(disk.journal, false, s)) {
        | SomeRecord(r) => match r { | Submitted(x) => x.block == AtBlock(b) | _ => false }
        | NoRecord => false
      }
  })

  /// An explicit unlock set the whole journal aside.
  observation journal_set_aside: bool = disk.unreadable != EMPTY

  /// Observe a regression if a write drops another scope's accepted row.
  observation settled_row_evicted: bool = match ghost.lastStoreOp {
    | NoStoreOp => false
    | SomeStoreOp(o) => SCOPES.exists(s => s != o.scope and
        journalFloor(o.beforeJ, s) != NoBlock and journalFloor(Rows(o.afterJ), s) == NoBlock)
  }

  /// A write crossed the former cap and retained all scopes.
  observation retained_past_legacy_cap: bool = rowsOf(disk.journal).length() > MAX_RECORDS

  /// One scope is claimed live in two directory registries at once.
  observation alias_scope_double_claimed: bool =
    SCOPES.exists(s => reg.holders.filter(h => h.scope == s).size() > 1)

  /// A relay was journaled under a live claim from a registry other than the host's.
  observation relay_begun_with_foreign_registry_claim: bool = ghost.foreignClaimUsed

  /// Wallet deletion left the journal behind after a removal error.
  observation remove_left_journal: bool = ghost.removeFailed and disk.journal != EMPTY

}
