module wallet_allowance_management {
  // Wallet allowance management: the persisted allowance log (store.rs, retention.rs,
  // record.rs), submitted-call recording (calls.rs), revoke preparation and outcome
  // collection (revoke.rs), the discovery scan (scan.rs), the tracked reads (tracked.rs),
  // the merge and listing helpers (discovery.rs) and Bramble's mobile listing
  // (bramble-core/src/allowances.rs).
  //
  // Assumptions:
  // * One log in one storage, serialised by FILE_LOCK; a second independent instance is the
  //   environment (independent_log_load / independent_log_save).
  // * One listing object at a time; its discovery scan and tracked read are its inner machines.
  // * RPC replies are arbitrary (forged, stale, malformed); ids are picked from 0..nextId.
  // * Account ids carry their network: A lives on MAIN, B on SEP; any other id is unknown.
  // * Felts are opaque names; "BAD" stands for a non-felt or zero token. Hash spellings:
  //   "H1p" is a padded spelling of "H1", "0x0" is the zero felt, "nope" is not a felt.
  // * Amounts are 0..UINT_MAX; UNLIMITED_AT stands for 2^128-1 (inclusive).
  // * The discovery scan's owner read, Latest and legacy windows are abstracted into one
  //   paged events read per token, with a page budget and a spender cap.

  // ---------------------------------------------------------------- constants
  pure val ACCOUNTS: Set[str] = Set("A", "B")
  pure val LISTING_ACCOUNTS: Set[str] = Set("A", "B", "Z")
  pure val NETWORKS: Set[str] = Set("MAIN", "SEP")
  pure val INPUT_TOKENS: Set[str] = Set("T1", "T2", "NFT", "BAD")
  pure val SPENDERS: Set[str] = Set("S1", "S2")
  pure val HASH_INPUTS: Set[str] = Set("H1", "H1p", "H2", "0x0", "nope")
  pure val CANON_HASHES: Set[str] = Set("H1", "H2")
  pure val UINT_MAX: int = 4
  pure val UNLIMITED_AT: int = 3
  pure val AMOUNTS: Set[int] = 0.to(UINT_MAX)
  pure val ENTRIES_PER_SCOPE: int = 2
  pure val ENTRIES_TOTAL: int = 3
  pure val MAX_TRACKED_PAIRS: int = 2
  pure val EVENT_PAGES: int = 2
  pure val MAX_SPENDERS: int = 1
  pure val ENTRYPOINTS: Set[str] = Set(
    "approve", "increase_allowance", "increaseAllowance",
    "decrease_allowance", "decreaseAllowance", "transfer", "Approve"
  )

  pure def accountNet(acct: str): str =
    if (acct == "A") "MAIN" else if (acct == "B") "SEP" else "NONE"

  type Known = { tokens: Set[str], nfts: Set[str] }

  /// The account's trusted tokens and watched collections on a network.
  pure def knownOf(net: str): Known =
    if (net == "MAIN") { tokens: Set("T1"), nfts: Set("NFT") }
    else if (net == "SEP") { tokens: Set("T1", "T2"), nfts: Set() }
    else { tokens: Set(), nfts: Set() }

  pure def validFelt(t: str): bool = t != "BAD"

  // ---------------------------------------------------------------- types
  type MaybeStr = NoStr | SomeStr(str)
  type MaybeInt = NoInt | SomeInt(int)
  type TxHash = NoHash | WithHash(str)
  type Revocation = Unmarked | AwaitingOutcome(str) | AwaitingZero

  type GrantId = { acct: str, token: str, spender: str }
  type Grant = {
    acct: str, net: str, token: str, spender: str,
    amount: int, lowerBound: bool, rev: Revocation,
  }
  type MaybeGrant = NoGrant | SomeGrant(Grant)
  type Input = { acct: str, net: str, token: str, spender: str, amount: int, lowerBound: bool }
  type Direction = Add | Subtract
  type Delta = { direction: Direction, input: Input, hash: TxHash }
  type ChangeKind = KSet | KIncrease | KDecrease
  type MaybeKind = NoKind | SomeKind(ChangeKind)
  type Change = { kind: ChangeKind, input: Input }
  type Call = { contract: str, entrypoint: str, spender: str, amount: int, wellFormed: bool }
  type RankToken = { net: str, token: str, decimals: int }
  type MaybeDec = NoDec | SomeDec(int)

  type Reading = { id: GrantId, amount: int }
  type RevokeStatus = Accepted | Failed
  type MaybeStatus = NoStatus | SomeStatus(RevokeStatus)
  type Outcome = { hash: str, status: RevokeStatus }
  type TxStatus = TxAccepted | TxRejected | TxReverted | TxPending | TxPreconfirmed
  type Row = { acct: str, net: str, hash: str, status: TxStatus, wallet: bool }

  type ReplyBody =
    | RTransport
    | RSemantic
    | RNull
    | RNonArray
    | RAmount(int)
    | REvents({ spenders: Set[str], more: bool, malformed: bool })
  type Reply = { id: int, body: ReplyBody }

  type ExtAllowance = { token: str, spender: str, amount: int }
  type ScanPhase = SEvents(int) | SReads({ spenders: List[str], pos: int }) | SRestartRequired | SDone
  type Outstanding = NoCall | AwaitingReply(int)
  type Scan = {
    tokens: List[str], token: int, phase: ScanPhase,
    nextId: int, firstId: int, outstanding: Outstanding,
    found: List[str], truncated: bool, tokenComplete: bool,
    tokenAllowances: List[ExtAllowance], allowances: List[ExtAllowance], complete: bool,
    // ghost: tokens of this attempt that a semantic error skipped
    skipped: Set[str],
  }
  type ScanResult = { allowances: List[ExtAllowance], complete: bool }
  type ReadState = Ready(int) | AwaitingRead({ index: int, id: int }) | TRestartRequired | TDone
  type Tracked = { pairs: List[GrantId], state: ReadState, nextId: int, firstId: int, readings: List[Reading] }
  type ListPhase = LExternal | LTracked | LDone
  type Rowless = { id: GrantId, hash: str }
  type Listing = {
    acct: str, net: str, trusted: Set[str],
    stored: List[Grant], scoped: List[Grant], outcomes: List[Outcome], rowless: List[Rowless],
    multisigUnread: bool, phase: ListPhase,
    scan: Scan, scanned: ScanResult, tracked: Tracked, readings: List[Reading],
  }
  type ListingSlot = NoListing | Active(Listing)

  type Source = SrcWallet | SrcExternal
  type View = { id: GrantId, amount: int, lowerBound: bool, revoking: bool, source: Source, unconfirmed: bool }
  type Notice = ScanIncomplete | MultisigUnread | RetentionFull
  type ListResult = { views: List[View], notices: List[Notice] }
  type ListSlot = NoList | Listed(ListResult)

  type RevokeId = MalformedId | WellFormedId(GrantId)
  type Target = { owner: str, id: GrantId, token: str, spender: str }
  type MaybeTarget = NoTarget | SomeTarget(Target)

  type WriteEvent =
    | NoWrite
    | WroteRecord({ before: List[Grant], input: Input, hash: TxHash, pool: List[Grant], rk: Set[RankToken], after: List[Grant] })
    | WroteDelta({ before: List[Grant], delta: Delta, pool: List[Grant], rk: Set[RankToken], after: List[Grant] })
    | WroteBatch({ before: List[Grant], calls: List[Call], submitted: bool, changes: List[Change], failing: Set[int], hash: str, after: List[Grant] })
  type SettleEvent = NoSettle | Settled({ before: List[Grant], readings: List[Reading], outcomes: List[Outcome], after: List[Grant] })
  type RevokeEvent = NoRevoke | Built({ target: Target, acct: str, storedOwner: MaybeStr, readings: Set[GrantId] })
  type Snapshot = NoSnapshot | Loaded(List[Grant])

  type Env = { unlocked: bool, activity: Set[Row], snapshot: Snapshot }
  type Ghost = {
    lastWrite: WriteEvent, lastSettle: SettleEvent, lastRevoke: RevokeEvent, lastList: ListSlot,
    evicted: bool, writeSkipped: bool, inputDropped: bool, logWiped: bool, lostUpdate: bool,
    discoveryGivenUp: bool,
  }

  // ---------------------------------------------------------------- state
  /// The log under AllowancePolicy.store_key, oldest first (store.rs:214-248).
  var log: List[Grant]
  /// The mobile listing, with its discovery scan and tracked read (allowances.rs:156-171).
  var listing: ListingSlot
  /// What the environment owns: the session lock, the activity rows, a racing log instance.
  var env: Env
  /// Ghost state for the properties.
  var ghost: Ghost

  // ---------------------------------------------------------------- generic helpers
  pure def listHas(l: List[a], x: a): bool = l.select(y => y == x).length() > 0
  pure def setToList(s: Set[a]): List[a] = s.fold([], (acc, x) => acc.append(x))
  pure def reverse(l: List[a]): List[a] = l.foldl([], (acc, x) => [x].concat(acc))
  pure def minInt(a: int, b: int): int = if (a < b) a else b
  pure def maxInt(a: int, b: int): int = if (a > b) a else b
  pure def cmpInt(a: int, b: int): int = if (a > b) 1 else if (a < b) -1 else 0

  // ---------------------------------------------------------------- record.rs
  pure def idOf(r: Grant): GrantId = { acct: r.acct, token: r.token, spender: r.spender }
  pure def inputId(i: Input): GrantId = { acct: i.acct, token: i.token, spender: i.spender }
  pure def sameScope(a: Grant, b: Grant): bool = a.acct == b.acct and a.net == b.net
  pure def isUnlimited(amount: int): bool = amount >= UNLIMITED_AT

  /// canonical_felt over a transaction hash spelling.
  pure def canonFelt(h: str): MaybeStr =
    if (h == "H1" or h == "H1p") SomeStr("H1")
    else if (h == "H2") SomeStr("H2")
    else if (h == "0x0") SomeStr("0x0")
    else NoStr

  /// canonical_felt(hash).filter(is_canonical_hash): a zero or non-felt hash is none.
  pure def canonHash(h: str): MaybeStr =
    match canonFelt(h) {
      | SomeStr(c) => if (c == "0x0") NoStr else SomeStr(c)
      | NoStr => NoStr
    }

  /// The mark an exact zero writes (store.rs:94-101).
  pure def markOf(h: TxHash): Revocation =
    match h {
      | NoHash => AwaitingZero
      | WithHash(s) =>
        match canonHash(s) {
          | SomeStr(c) => AwaitingOutcome(c)
          | NoStr => AwaitingZero
        }
    }

  /// AllowanceRecord::from_input (record.rs:166-178).
  pure def fromInput(i: Input): MaybeGrant =
    if (validFelt(i.token) and SPENDERS.contains(i.spender) and i.net == accountNet(i.acct))
      SomeGrant({ acct: i.acct, net: i.net, token: i.token, spender: i.spender,
                amount: i.amount, lowerBound: i.lowerBound, rev: Unmarked })
    else NoGrant

  pure def findRec(entries: List[Grant], gid: GrantId): MaybeGrant =
    entries.foldl(NoGrant, (acc, r) => match acc {
      | NoGrant => if (idOf(r) == gid) SomeGrant(r) else NoGrant
      | SomeGrant(_) => acc
    })

  pure def hasRec(entries: List[Grant], gid: GrantId): bool = entries.select(r => idOf(r) == gid).length() > 0

  // ---------------------------------------------------------------- retention.rs
  /// Ranking::new: decimals per (network, token); a later duplicate wins.
  pure def decimalsOf(rk: Set[RankToken], r: Grant): MaybeDec =
    rk.fold(NoDec, (acc, t) => if (t.net == r.net and t.token == r.token) SomeDec(t.decimals) else acc)

  pure def tier(r: Grant, d: MaybeDec): int =
    if (isUnlimited(r.amount)) 2 else match d { | NoDec => 0 | SomeDec(_) => 1 }

  /// compare_risk: 1 when l is riskier (retention.rs:62-78).
  pure def compareRisk(rk: Set[RankToken], l: Grant, r: Grant): int = {
    val dl = decimalsOf(rk, l)
    val dr = decimalsOf(rk, r)
    val tl = tier(l, dl)
    val tr = tier(r, dr)
    if (tl != tr) cmpInt(tl, tr)
    else if (tl == 1)
      match dl {
        | SomeDec(da) =>
          match dr {
            | SomeDec(db) => cmpInt(l.amount * 10^db, r.amount * 10^da)
            | NoDec => cmpInt(l.amount, r.amount)
          }
        | NoDec => cmpInt(l.amount, r.amount)
      }
    else cmpInt(l.amount, r.amount)
  }

  pure def keepPosition(rk: Set[RankToken], recs: List[Grant], i: int): int =
    range(0, recs.length()).foldl(0, (c, j) => {
      val o = compareRisk(rk, recs.nth(j), recs.nth(i))
      if (j != i and (o > 0 or (o == 0 and j > i))) c + 1 else c
    })

  /// keep_largest: the limit riskiest kept, newer wins a tie (retention.rs:100-111).
  pure def keepLargest(recs: List[Grant], limit: int, rk: Set[RankToken]): List[bool] =
    range(0, recs.length()).foldl([], (acc, i) =>
      acc.append(recs.length() <= limit or keepPosition(rk, recs, i) < limit))

  pure def rankWithin(recs: List[Grant], i: int): int =
    range(0, i).foldl(0, (c, j) => if (sameScope(recs.nth(j), recs.nth(i))) c + 1 else c)

  /// The writer's own scope trimmed to its cap (store.rs:123-136).
  pure def trimScope(recs: List[Grant], scope: Grant, limit: int, rk: Set[RankToken]): List[Grant] = {
    val mask = keepLargest(recs.select(r => sameScope(r, scope)), limit, rk)
    range(0, recs.length()).foldl([], (acc, i) =>
      if (not(sameScope(recs.nth(i), scope)) or mask.nth(rankWithin(recs, i))) acc.append(recs.nth(i)) else acc)
  }

  /// scope_budgets: level down every tallest scope each round (retention.rs:115-128).
  pure def scopeBudgets(counts: List[int], limit: int): List[int] = {
    val total = counts.foldl(0, (s, c) => s + c)
    val final = range(0, total).foldl({ b: counts, total: total }, (st, _) =>
      if (st.total <= limit) st
      else {
        val tallest = st.b.foldl(0, (m, c) => maxInt(m, c))
        range(0, st.b.length()).foldl(st, (s2, k) =>
          if (s2.b.nth(k) == tallest and s2.total > limit)
            { b: s2.b.replaceAt(k, s2.b.nth(k) - 1), total: s2.total - 1 }
          else s2)
      })
    final.b
  }

  /// trim_to_total (retention.rs:132-162).
  pure def trimToTotal(entries: List[Grant], limit: int, rk: Set[RankToken]): List[Grant] =
    if (entries.length() <= limit) entries
    else {
      val scopes = entries.foldl([], (acc, e) =>
        if (acc.select(s => sameScope(s, e)).length() == 0) acc.append(e) else acc)
      val counts = scopes.foldl([], (acc, s) => acc.append(entries.select(e => sameScope(e, s)).length()))
      val budgets = scopeBudgets(counts, limit)
      range(0, entries.length()).foldl([], (acc, i) => {
        val k = range(0, scopes.length()).foldl(0, (m, j) => if (sameScope(scopes.nth(j), entries.nth(i))) j else m)
        val mask = keepLargest(entries.select(e => sameScope(e, entries.nth(i))), budgets.nth(k), rk)
        if (mask.nth(rankWithin(entries, i))) acc.append(entries.nth(i)) else acc
      })
    }

  // ---------------------------------------------------------------- store.rs
  /// recorded_entry (store.rs:85-102).
  pure def recordedEntry(entries: List[Grant], pos: Grant, hash: TxHash): MaybeGrant =
    if (pos.amount != 0 or pos.lowerBound) SomeGrant(pos)
    else match findRec(entries, idOf(pos)) {
      | NoGrant => NoGrant
      | SomeGrant(t) => SomeGrant({ ...t, rev: markOf(hash) })
    }

  pure def poolFor(entries: List[Grant], rec: Grant): List[Grant] =
    entries.select(r => idOf(r) != idOf(rec)).append(rec)

  /// The candidates a write competes among (with_next), or the log when nothing is written.
  pure def poolAfter(entries: List[Grant], pos: Grant, hash: TxHash): List[Grant] =
    match recordedEntry(entries, pos, hash) {
      | NoGrant => entries
      | SomeGrant(rec) => poolFor(entries, rec)
    }

  /// after_record (store.rs:106-139).
  pure def afterRecord(entries: List[Grant], pos: Grant, hash: TxHash, rk: Set[RankToken]): List[Grant] =
    match recordedEntry(entries, pos, hash) {
      | NoGrant => entries
      | SomeGrant(rec) => trimToTotal(trimScope(poolFor(entries, rec), rec, ENTRIES_PER_SCOPE, rk), ENTRIES_TOTAL, rk)
    }

  /// AllowanceLog::record (store.rs:260-271).
  pure def applyRecord(entries: List[Grant], input: Input, hash: TxHash, rk: Set[RankToken]): List[Grant] =
    match fromInput(input) {
      | NoGrant => entries
      | SomeGrant(n) => afterRecord(entries, n, hash, rk)
    }

  pure def recordPool(entries: List[Grant], input: Input, hash: TxHash): List[Grant] =
    match fromInput(input) {
      | NoGrant => entries
      | SomeGrant(n) => poolAfter(entries, n, hash)
    }

  /// applied_delta (store.rs:145-156).
  pure def appliedDelta(entries: List[Grant], d: Delta): Input = {
    val tracked = if (validFelt(d.input.token)) findRec(entries, inputId(d.input)) else NoGrant
    val base = match tracked { | NoGrant => 0 | SomeGrant(r) => r.amount }
    val amount = match d.direction {
      | Add => minInt(base + d.input.amount, UINT_MAX)
      | Subtract => maxInt(base - d.input.amount, 0)
    }
    val lb = match tracked { | NoGrant => true | SomeGrant(r) => r.lowerBound }
    { ...d.input, amount: amount, lowerBound: lb }
  }

  /// AllowanceLog::apply_delta (store.rs:274-289).
  pure def applyDelta(entries: List[Grant], d: Delta, rk: Set[RankToken]): List[Grant] =
    applyRecord(entries, appliedDelta(entries, d), d.hash, rk)

  pure def deltaPool(entries: List[Grant], d: Delta): List[Grant] =
    recordPool(entries, appliedDelta(entries, d), d.hash)

  pure def applyChange(entries: List[Grant], c: Change, h: TxHash, rk: Set[RankToken]): List[Grant] =
    match c.kind {
      | KSet => applyRecord(entries, c.input, h, rk)
      | KIncrease => applyDelta(entries, { direction: Add, input: c.input, hash: h }, rk)
      | KDecrease => applyDelta(entries, { direction: Subtract, input: c.input, hash: h }, rk)
    }

  /// record_changes: each change filed alone; a failed storage call is swallowed (calls.rs:170-192).
  pure def recordChanges(entries: List[Grant], changes: List[Change], hash: str, rk: Set[RankToken], failing: Set[int]): List[Grant] =
    range(0, changes.length()).foldl(entries, (l, i) =>
      if (failing.contains(i)) l else applyChange(l, changes.nth(i), WithHash(hash), rk))

  pure def removeId(entries: List[Grant], gid: GrantId): List[Grant] = entries.select(r => idOf(r) != gid)

  pure def isZeroed(readings: List[Reading], gid: GrantId): bool =
    readings.select(r => r.id == gid and r.amount == 0).length() > 0

  pure def lastNonZero(readings: List[Reading], gid: GrantId): MaybeInt =
    readings.foldl(NoInt, (acc, r) => if (r.id == gid and r.amount != 0) SomeInt(r.amount) else acc)

  /// by_hash: a failed outcome is sticky (store.rs:318-323).
  pure def statusFor(outcomes: List[Outcome], h: str): MaybeStatus =
    outcomes.foldl(NoStatus, (acc, o) =>
      if (o.hash != h) acc else if (acc == SomeStatus(Failed)) acc else SomeStatus(o.status))

  /// settled_entry (store.rs:177-210).
  pure def settledEntry(r: Grant, readings: List[Reading], outcomes: List[Outcome]): MaybeGrant = {
    val zero = isZeroed(readings, idOf(r))
    val removable = match r.rev { | Unmarked => r.amount == 0 and r.lowerBound | _ => true }
    if (zero and removable) NoGrant
    else {
      val outcome = match r.rev { | AwaitingOutcome(h) => statusFor(outcomes, h) | _ => NoStatus }
      match outcome {
        | NoStatus => SomeGrant(r)
        | SomeStatus(s) =>
          if (s == Failed) SomeGrant({ ...r, rev: Unmarked })
          else match lastNonZero(readings, idOf(r)) {
            | SomeInt(a) => SomeGrant({ ...r, amount: a, lowerBound: false, rev: AwaitingZero })
            | NoInt => SomeGrant(r)
          }
      }
    }
  }

  /// AllowanceLog::settle_revocations (store.rs:301-334).
  pure def settleLog(entries: List[Grant], readings: List[Reading], outcomes: List[Outcome]): List[Grant] =
    entries.foldl([], (acc, r) => match settledEntry(r, readings, outcomes) {
      | NoGrant => acc
      | SomeGrant(x) => acc.append(x)
    })

  /// retention_full (store.rs:72-79).
  pure def retentionFull(stored: List[Grant], acct: str): bool =
    stored.length() >= ENTRIES_TOTAL or stored.select(r => r.acct == acct).length() >= ENTRIES_PER_SCOPE

  // ---------------------------------------------------------------- calls.rs
  /// change_kind: exact spellings, approve first (calls.rs:81-91).
  pure def changeKind(e: str): MaybeKind =
    if (e == "approve") SomeKind(KSet)
    else if (e == "increase_allowance" or e == "increaseAllowance") SomeKind(KIncrease)
    else if (e == "decrease_allowance" or e == "decreaseAllowance") SomeKind(KDecrease)
    else NoKind

  /// allowance_changes (calls.rs:118-146).
  pure def allowanceChanges(calls: List[Call], acct: str): List[Change] =
    calls.foldl([], (acc, c) =>
      if (not(c.wellFormed)) acc
      else match changeKind(c.entrypoint) {
        | NoKind => acc
        | SomeKind(k) =>
          if ((k != KSet and c.amount == 0) or knownOf(accountNet(acct)).nfts.contains(c.contract)) acc
          else acc.append({ kind: k, input: { acct: acct, net: accountNet(acct), token: c.contract,
                                               spender: c.spender, amount: c.amount, lowerBound: false } })
      })

  /// Ranking::new may only be given tokens the account trusts (must-enforce 8ce46b57).
  pure def rankedOnlyTrusted(rk: Set[RankToken]): bool =
    rk.forall(t => knownOf(t.net).tokens.contains(t.token))

  // ---------------------------------------------------------------- revoke.rs
  /// RevokeTarget::resolve (revoke.rs:94-134).
  pure def resolveTarget(entries: List[Grant], id: RevokeId, acct: str): MaybeTarget =
    match id {
      | MalformedId => NoTarget
      | WellFormedId(gid) =>
        if (not(ACCOUNTS.contains(acct))) NoTarget
        else match findRec(entries, gid) {
          | SomeGrant(r) =>
            if (r.acct != acct or r.net != accountNet(acct)) NoTarget
            else if (knownOf(accountNet(acct)).nfts.contains(r.token)) NoTarget
            else SomeTarget({ owner: acct, id: gid, token: r.token, spender: r.spender })
          | NoGrant =>
            if (gid.acct != acct or not(validFelt(gid.token))) NoTarget
            else if (knownOf(accountNet(acct)).nfts.contains(gid.token)) NoTarget
            else SomeTarget({ owner: acct, id: gid, token: gid.token, spender: gid.spender })
        }
    }

  pure def canResolveTarget(entries: List[Grant], id: RevokeId, acct: str): bool =
    resolveTarget(entries, id, acct) != NoTarget

  /// RevokeTarget::invoke's own checks (revoke.rs:175-184).
  pure def canInvokeTarget(t: MaybeTarget, invokeAcct: str, contextNet: str, readings: Set[GrantId]): bool =
    match t {
      | NoTarget => false
      | SomeTarget(x) =>
        invokeAcct == x.owner
        and not(knownOf(contextNet).nfts.contains(x.token))
        and (knownOf(contextNet).tokens.contains(x.token) or readings.contains(x.id))
    }

  /// The review context belongs to the target account's network (must-enforce 274d6ddf).
  pure def contextOnTargetNetwork(t: MaybeTarget, contextNet: str): bool =
    match t { | NoTarget => false | SomeTarget(x) => contextNet == accountNet(x.owner) }

  type MaybePair = NoPair | SomePair(GrantId)

  /// approved_asset_kind is Fungible: on the token list and not a watched collection (calls.rs:105-113).
  pure def isFungible(known: Known, token: str): bool =
    not(known.nfts.contains(token)) and known.tokens.contains(token)

  /// RevokeTarget::confirmation_pair: the pair a tracked read must confirm, none for a fungible
  /// token (revoke.rs:143-152).
  pure def confirmationPair(t: Target, known: Known): MaybePair =
    if (isFungible(known, t.token)) NoPair else SomePair(t.id)

  pure def storedOwnerOf(entries: List[Grant], id: RevokeId): MaybeStr =
    match id {
      | MalformedId => NoStr
      | WellFormedId(gid) => match findRec(entries, gid) { | NoGrant => NoStr | SomeGrant(r) => SomeStr(r.acct) }
    }

  pure def revokeEvent(entries: List[Grant], id: RevokeId, acct: str, readings: Set[GrantId], prev: RevokeEvent): RevokeEvent =
    match resolveTarget(entries, id, acct) {
      | NoTarget => prev
      | SomeTarget(x) => Built({ target: x, acct: acct, storedOwner: storedOwnerOf(entries, id), readings: readings })
    }

  pure def txOutcome(s: TxStatus): MaybeStatus =
    match s {
      | TxAccepted => SomeStatus(Accepted)
      | TxRejected => SomeStatus(Failed)
      | TxReverted => SomeStatus(Failed)
      | TxPending => NoStatus
      | TxPreconfirmed => NoStatus
    }

  /// revoke_outcomes (revoke.rs:208-233).
  pure def revokeOutcomes(records: List[Grant], net: str, rows: Set[Row]): List[Outcome] = {
    val pending = records.foldl(Set(), (acc, r) => match r.rev {
      | AwaitingOutcome(h) => acc.union(Set((r.acct, h)))
      | _ => acc
    })
    val outs = rows.fold(Set(), (acc, w) =>
      if (not(w.wallet) or w.net != net) acc
      else match canonFelt(w.hash) {
        | NoStr => acc
        | SomeStr(c) =>
          if (not(pending.contains((w.acct, c)))) acc
          else match txOutcome(w.status) {
            | NoStatus => acc
            | SomeStatus(s) => acc.union(Set({ hash: c, status: s }))
          }
      })
    setToList(outs)
  }

  // ---------------------------------------------------------------- scan.rs
  pure def scanFresh(tokens: List[str], nextId: int): Scan = {
    tokens: tokens, token: 0, phase: if (tokens.length() == 0) SDone else SEvents(0),
    nextId: nextId, firstId: nextId, outstanding: NoCall,
    found: [], truncated: false, tokenComplete: true,
    tokenAllowances: [], allowances: [], complete: true, skipped: Set(),
  }

  pure def isScanDone(s: Scan): bool = match s.phase { | SDone => true | _ => false }
  pure def isScanRestartRequired(s: Scan): bool = match s.phase { | SRestartRequired => true | _ => false }

  pure def canIssueScan(s: Scan): bool =
    s.outstanding == NoCall and match s.phase { | SEvents(_) => true | SReads(_) => true | _ => false }

  /// ExternalAllowanceScan::next_calls (scan.rs:186-207).
  pure def scanNext(s: Scan): Scan =
    if (canIssueScan(s)) { ...s, nextId: s.nextId + 1, outstanding: AwaitingReply(s.nextId) } else s

  /// ExternalAllowanceScan::restart (scan.rs:178-183).
  pure def scanRestart(s: Scan): Scan = scanFresh(s.tokens, s.nextId)

  pure def finishToken(s: Scan): Scan = {
    val t = s.token + 1
    { ...s, allowances: s.allowances.concat(s.tokenAllowances), complete: s.complete and s.tokenComplete,
      found: [], truncated: false, tokenComplete: true, tokenAllowances: [], token: t,
      phase: if (t < s.tokens.length()) SEvents(0) else SDone }
  }

  pure def skipToken(s: Scan): Scan =
    finishToken({ ...s, tokenAllowances: [], tokenComplete: false, skipped: s.skipped.union(Set(s.tokens.nth(s.token))) })

  pure def distinct(l: List[str]): List[str] = l.foldl([], (acc, x) => if (listHas(acc, x)) acc else acc.append(x))

  /// start_reads: distinct spenders, capped (scan.rs:395-410).
  pure def startReads(s: Scan): Scan = {
    val sp = distinct(s.found)
    val tc = not(s.truncated) and sp.length() <= MAX_SPENDERS
    val capped = sp.slice(0, minInt(sp.length(), MAX_SPENDERS))
    if (capped.length() == 0) finishToken({ ...s, tokenComplete: tc })
    else { ...s, tokenComplete: tc, phase: SReads({ spenders: capped, pos: 0 }) }
  }

  type Judged = { scan: Scan, transport: bool }

  pure def pageWith(s: Scan, page: int, spenders: Set[str], more: bool): Judged = {
    val s1 = { ...s, found: s.found.concat(setToList(spenders)) }
    if (more and page + 1 < EVENT_PAGES) { scan: { ...s1, phase: SEvents(page + 1) }, transport: false }
    else { scan: startReads({ ...s1, truncated: more }), transport: false }
  }

  /// accept_page (scan.rs:294-334), owner filtering and windows abstracted.
  pure def acceptPage(s: Scan, page: int, body: ReplyBody): Judged =
    match body {
      | RNull => { scan: s, transport: true }
      | REvents(e) => if (e.malformed) { scan: s, transport: true } else pageWith(s, page, e.spenders, e.more)
      | _ => pageWith(s, page, Set(), false)
    }

  pure def advanceRead(s: Scan, spenders: List[str], pos: int): Scan =
    if (pos + 1 < spenders.length()) { ...s, phase: SReads({ spenders: spenders, pos: pos + 1 }) }
    else finishToken(s)

  /// accept_read (scan.rs:413-433).
  pure def acceptRead(s: Scan, spenders: List[str], pos: int, body: ReplyBody): Judged =
    match body {
      | RNull => { scan: s, transport: true }
      | RAmount(a) =>
        if (a != 0)
          { scan: advanceRead({ ...s, tokenAllowances: s.tokenAllowances.append(
              { token: s.tokens.nth(s.token), spender: spenders.nth(pos), amount: a }) }, spenders, pos), transport: false }
        else { scan: advanceRead(s, spenders, pos), transport: false }
      | _ => { scan: advanceRead(s, spenders, pos), transport: false }
    }

  pure def scanResultBody(s: Scan, body: ReplyBody): Judged =
    match s.phase {
      | SEvents(page) => acceptPage(s, page, body)
      | SReads(rd) => acceptRead(s, rd.spenders, rd.pos, body)
      | _ => { scan: s, transport: true }
    }

  /// accept_current (scan.rs:258-292).
  pure def scanAcceptCurrent(s: Scan, reply: Reply): Judged =
    match s.outstanding {
      | NoCall => { scan: s, transport: true }
      | AwaitingReply(id) =>
        if (id != reply.id) { scan: s, transport: true }
        else {
          val s1 = { ...s, outstanding: NoCall }
          match reply.body {
            | RTransport => { scan: s1, transport: true }
            | RSemantic => { scan: skipToken(s1), transport: false }
            | _ => scanResultBody(s1, reply.body)
          }
        }
    }

  /// ExternalAllowanceScan::accept (scan.rs:246-256).
  pure def scanAccept(s: Scan, reply: Reply): Scan =
    if (reply.id >= 1 and reply.id < s.firstId) s
    else {
      val j = scanAcceptCurrent(s, reply)
      if (j.transport and not(isScanDone(j.scan))) { ...j.scan, phase: SRestartRequired, outstanding: NoCall }
      else j.scan
    }

  /// ExternalAllowanceScan::finish succeeds only when every call was answered (scan.rs:465).
  pure def scanFinish(s: Scan): bool = isScanDone(s)

  // ---------------------------------------------------------------- tracked.rs
  /// tracked_pairs: lower bounds first, stable (tracked.rs:53-66).
  pure def trackedPairs(scoped: List[Grant]): List[GrantId] =
    scoped.select(r => r.lowerBound).concat(scoped.select(r => not(r.lowerBound))).foldl([], (acc, r) => acc.append(idOf(r)))

  pure def trackedRestart(t: Tracked): Tracked =
    { ...t, state: if (t.pairs.length() == 0) TDone else Ready(0), firstId: t.nextId, readings: [] }

  /// TrackedAllowanceRead::new: the cap applies first (tracked.rs:92-114).
  pure def trackedNew(pairs: List[GrantId]): Tracked =
    trackedRestart({ pairs: pairs.slice(0, minInt(pairs.length(), MAX_TRACKED_PAIRS)), state: TDone,
                     nextId: 1, firstId: 1, readings: [] })

  pure def isTrackedDone(t: Tracked): bool = match t.state { | TDone => true | _ => false }
  pure def isTrackedRestartRequired(t: Tracked): bool = match t.state { | TRestartRequired => true | _ => false }
  pure def canIssueTracked(t: Tracked): bool = match t.state { | Ready(_) => true | _ => false }

  /// TrackedAllowanceRead::next_calls (tracked.rs:130-139).
  pure def trackedNext(t: Tracked): Tracked =
    match t.state {
      | Ready(i) => { ...t, state: AwaitingRead({ index: i, id: t.nextId }), nextId: t.nextId + 1 }
      | _ => t
    }

  pure def advanceTracked(t: Tracked, i: int): Tracked =
    { ...t, state: if (i + 1 == t.pairs.length()) TDone else Ready(i + 1) }

  /// TrackedAllowanceRead::accept (tracked.rs:142-173).
  pure def trackedAccept(t: Tracked, reply: Reply): Tracked =
    if (reply.id >= 1 and reply.id < t.firstId) t
    else match t.state {
      | Ready(_) => { ...t, state: TRestartRequired }
      | AwaitingRead(a) =>
        if (reply.id != a.id) { ...t, state: TRestartRequired }
        else match reply.body {
          | RTransport => { ...t, state: TRestartRequired }
          | RNull => { ...t, state: TRestartRequired }
          | RAmount(x) => advanceTracked({ ...t, readings: t.readings.append({ id: t.pairs.nth(a.index), amount: x }) }, a.index)
          | _ => advanceTracked(t, a.index)
        }
      | _ => t
    }

  /// TrackedAllowanceRead::finish succeeds only when every pair was answered (tracked.rs:180).
  pure def trackedFinish(t: Tracked): bool = isTrackedDone(t)

  // ---------------------------------------------------------------- discovery.rs
  pure def viewOf(r: Grant): View =
    { id: idOf(r), amount: r.amount, lowerBound: r.lowerBound, revoking: r.rev != Unmarked,
      source: SrcWallet, unconfirmed: false }

  /// with_on_chain_amount (discovery.rs:134-143).
  pure def withOnChain(v: View, oc: MaybeInt): View =
    match oc {
      | NoInt => v
      | SomeInt(a) =>
        if (a >= v.amount or v.revoking) { ...v, amount: a, lowerBound: false, revoking: v.revoking and a != 0 }
        else v
    }

  pure def onChain(acct: str, external: List[ExtAllowance], readings: List[Reading], gid: GrantId): MaybeInt = {
    val fromExt = external.foldl(NoInt, (acc, e) =>
      if ({ acct: acct, token: e.token, spender: e.spender } == gid) SomeInt(e.amount) else acc)
    readings.foldl(fromExt, (acc, r) => if (r.id == gid) SomeInt(r.amount) else acc)
  }

  /// merge_allowance_views with no multisig records (discovery.rs:176-211).
  pure def mergeViews(acct: str, net: str, inWallet: List[Grant], external: List[ExtAllowance], readings: List[Reading]): List[View] = {
    val walletViews = inWallet.foldl([], (acc, r) => acc.append(withOnChain(viewOf(r), onChain(acct, external, readings, idOf(r)))))
    val seen = inWallet.foldl(Set(), (acc, r) => acc.union(Set(idOf(r))))
    val merged = external.foldl({ views: walletViews, seen: seen }, (st, e) => {
      val gid = { acct: acct, token: e.token, spender: e.spender }
      if (e.amount != 0 and accountNet(acct) == net and not(st.seen.contains(gid)))
        { views: st.views.append({ id: gid, amount: e.amount, lowerBound: false, revoking: false,
                                   source: SrcExternal, unconfirmed: false }),
          seen: st.seen.union(Set(gid)) }
      else st
    })
    merged.views
  }

  /// outstanding_allowances (discovery.rs:216-232).
  pure def outstandingViews(views: List[View], trusted: Set[str], readings: List[Reading]): List[View] =
    views.select(v => v.amount != 0 or v.lowerBound).foldl([], (acc, v) =>
      acc.append({ ...v, unconfirmed: not(trusted.contains(v.id.token)) and readings.select(r => r.id == v.id).length() == 0 }))

  /// listing_notices (discovery.rs:47-54).
  pure def listingNotices(scanComplete: bool, multisigUnread: bool, full: bool): List[Notice] = {
    val a = if (not(scanComplete)) List(ScanIncomplete) else List()
    val b = if (multisigUnread) a.append(MultisigUnread) else a
    if (full) b.append(RetentionFull) else b
  }

  // ---------------------------------------------------------------- bramble allowances.rs
  pure def newListing(entries: List[Grant], rows: Set[Row], acct: str, multisigUnread: bool): Listing = {
    val net = accountNet(acct)
    val stored = reverse(entries)
    val scoped = stored.select(r => r.net == net and r.acct == acct)
    val mine = rows.filter(w => w.acct == acct)
    val rowless = scoped.foldl([], (acc, r) => match r.rev {
      | AwaitingOutcome(h) => if (mine.exists(w => canonFelt(w.hash) == SomeStr(h))) acc else acc.append({ id: idOf(r), hash: h })
      | _ => acc
    })
    val trusted = knownOf(net).tokens
    {
      acct: acct, net: net, trusted: trusted, stored: stored, scoped: scoped,
      outcomes: revokeOutcomes(scoped, net, mine), rowless: rowless, multisigUnread: multisigUnread,
      phase: LExternal, scan: scanFresh(setToList(trusted), 1),
      scanned: { allowances: [], complete: false }, tracked: trackedNew(trackedPairs(scoped)), readings: [],
    }
  }

  pure def trackedStage(L: Listing): Listing =
    if (canIssueTracked(L.tracked)) { ...L, tracked: trackedNext(L.tracked) }
    else if (trackedFinish(L.tracked)) { ...L, readings: L.tracked.readings, phase: LDone }
    else L

  /// Listing::next_calls (allowances.rs:189-217).
  pure def listingNext(L: Listing): Listing =
    match L.phase {
      | LExternal =>
        if (canIssueScan(L.scan)) { ...L, scan: scanNext(L.scan) }
        else if (scanFinish(L.scan)) trackedStage({ ...L, scanned: { allowances: L.scan.allowances, complete: L.scan.complete }, phase: LTracked })
        else L
      | LTracked => trackedStage(L)
      | LDone => L
    }

  /// Listing::advance (allowances.rs:173-187).
  pure def listingAdvance(L: Listing): Listing = {
    val L1 = match L.phase {
      | LExternal => if (scanFinish(L.scan)) { ...L, scanned: { allowances: L.scan.allowances, complete: L.scan.complete }, phase: LTracked } else L
      | _ => L
    }
    match L1.phase {
      | LTracked => if (trackedFinish(L1.tracked)) { ...L1, readings: L1.tracked.readings, phase: LDone } else L1
      | _ => L1
    }
  }

  pure def listingDone(L: Listing): bool = match L.phase { | LDone => true | _ => false }

  pure def listingAccept(L: Listing, reply: Reply): Listing =
    match L.phase {
      | LExternal => { ...L, scan: scanAccept(L.scan, reply) }
      | LTracked => { ...L, tracked: trackedAccept(L.tracked, reply) }
      | LDone => L
    }

  pure def listingRestart(L: Listing): Listing =
    match L.phase {
      | LExternal => { ...L, scan: scanRestart(L.scan) }
      | LTracked => { ...L, tracked: trackedRestart(L.tracked) }
      | LDone => L
    }

  pure def listingGiveUp(L: Listing): Listing =
    match L.phase {
      | LExternal => { ...L, scanned: { allowances: [], complete: false }, phase: LTracked }
      | LTracked => { ...L, readings: [], phase: LDone }
      | LDone => L
    }

  /// The outcomes finish settles by: the snapshot's plus each rowless revoke with a reading, failed.
  pure def finishOutcomes(L: Listing): List[Outcome] =
    L.outcomes.concat(L.rowless.foldl([], (acc, rw) =>
      if (L.readings.select(r => r.id == rw.id).length() > 0) acc.append({ hash: rw.hash, status: Failed }) else acc))

  pure def logAfterFinish(entries: List[Grant], L: Listing, ioFails: bool): List[Grant] =
    if (ioFails) entries else settleLog(entries, L.readings, finishOutcomes(L))

  /// Listing::finish's list (allowances.rs:218-284).
  pure def listResult(L: Listing, settledLog: List[Grant], ioFails: bool): ListResult = {
    val outs = finishOutcomes(L)
    val scopedIds = L.scoped.foldl(Set(), (acc, r) => acc.union(Set(idOf(r))))
    val settled =
      if (outs.length() == 0) L.scoped
      else (if (ioFails) L.stored else reverse(settledLog)).select(e => scopedIds.contains(idOf(e)))
    val views = mergeViews(L.acct, L.net, settled, L.scanned.allowances, L.readings)
    { views: outstandingViews(views, L.trusted, L.readings),
      notices: listingNotices(L.scanned.complete, L.multisigUnread, retentionFull(L.stored, L.acct)) }
  }

  pure def isActive(s: ListingSlot): bool = match s { | NoListing => false | Active(_) => true }

  pure def listingOf(s: ListingSlot, default: Listing): Listing = match s { | NoListing => default | Active(L) => L }

  pure val EMPTY_LISTING: Listing = newListing([], Set(), "A", false)

  pure def awaitedId(L: Listing): int =
    match L.phase {
      | LExternal => match L.scan.outstanding { | AwaitingReply(i) => i | NoCall => L.scan.nextId }
      | LTracked => match L.tracked.state { | AwaitingRead(a) => a.id | _ => L.tracked.nextId }
      | LDone => 1
    }

  pure def nextIdOf(L: Listing): int =
    match L.phase { | LExternal => L.scan.nextId | LTracked => L.tracked.nextId | LDone => 1 }

  // ---------------------------------------------------------------- actions
  action init = all {
    log' = [],
    listing' = NoListing,
    env' = { unlocked: true, activity: Set(), snapshot: NoSnapshot },
    ghost' = { lastWrite: NoWrite, lastSettle: NoSettle, lastRevoke: NoRevoke, lastList: NoList,
               evicted: false, writeSkipped: false, inputDropped: false, logWiped: false,
               lostUpdate: false, discoveryGivenUp: false },
  }

  /// models AllowanceLog::record(&mut self, input, transaction_hash, ranking)
  action AllowanceLog_record(input: Input, transaction_hash: TxHash, ranking: Set[RankToken]): bool = {
    val after = applyRecord(log, input, transaction_hash, ranking)
    val pool = recordPool(log, input, transaction_hash)
    all {
      rankedOnlyTrusted(ranking),
      log' = after,
      listing' = listing,
      env' = env,
      ghost' = { ...ghost,
        lastWrite: WroteRecord({ before: log, input: input, hash: transaction_hash, pool: pool, rk: ranking, after: after }),
        evicted: ghost.evicted or pool.length() > after.length(),
        inputDropped: ghost.inputDropped or fromInput(input) == NoGrant },
    }
  }

  /// models AllowanceLog::apply_delta(&mut self, delta, ranking)
  action AllowanceLog_apply_delta(delta: Delta, ranking: Set[RankToken]): bool = {
    val after = applyDelta(log, delta, ranking)
    val pool = deltaPool(log, delta)
    all {
      rankedOnlyTrusted(ranking),
      log' = after,
      listing' = listing,
      env' = env,
      ghost' = { ...ghost,
        lastWrite: WroteDelta({ before: log, delta: delta, pool: pool, rk: ranking, after: after }),
        evicted: ghost.evicted or pool.length() > after.length(),
        inputDropped: ghost.inputDropped or fromInput(appliedDelta(log, delta)) == NoGrant },
    }
  }

  /// models record_changes(log, changes, transaction_hash, ranking); `failing` names the
  /// changes whose storage call errs (the error is swallowed).
  action record_changes(changes: List[Change], transaction_hash: str, ranking: Set[RankToken], failing: Set[int]): bool = {
    val after = recordChanges(log, changes, transaction_hash, ranking, failing)
    all {
      rankedOnlyTrusted(ranking),
      log' = after,
      listing' = listing,
      env' = env,
      ghost' = { ...ghost,
        lastWrite: WroteBatch({ before: log, calls: [], submitted: false, changes: changes, failing: failing,
                                hash: transaction_hash, after: after }),
        writeSkipped: ghost.writeSkipped or failing.exists(i => i < changes.length()) },
    }
  }

  /// models record_submitted(log, calls, owner, known, transaction_hash, ranking): the calls'
  /// changes (allowance_changes) filed through record_changes.
  action record_submitted(calls: List[Call], owner: str, transaction_hash: str, ranking: Set[RankToken], failing: Set[int]): bool = {
    val changes = allowanceChanges(calls, owner)
    val after = recordChanges(log, changes, transaction_hash, ranking, failing)
    all {
      rankedOnlyTrusted(ranking),
      log' = after,
      listing' = listing,
      env' = env,
      ghost' = { ...ghost,
        lastWrite: WroteBatch({ before: log, calls: calls, submitted: true, changes: changes, failing: failing,
                                hash: transaction_hash, after: after }),
        writeSkipped: ghost.writeSkipped or failing.exists(i => i < changes.length()) },
    }
  }

  /// models AllowanceLog::remove(&mut self, id)
  action AllowanceLog_remove(id: GrantId): bool = all {
    log' = removeId(log, id),
    listing' = listing,
    env' = env,
    ghost' = ghost,
  }

  /// models AllowanceLog::settle_revocations(&mut self, readings, outcomes)
  action AllowanceLog_settle_revocations(readings: List[Reading], outcomes: List[Outcome]): bool = {
    val after = settleLog(log, readings, outcomes)
    all {
      log' = after,
      listing' = listing,
      env' = env,
      ghost' = { ...ghost, lastSettle: Settled({ before: log, readings: readings, outcomes: outcomes, after: after }) },
    }
  }

  /// models RevokeTarget::resolve then RevokeTarget::invoke: a query whose refusals disable it;
  /// the built target is kept in a ghost.
  action RevokeTarget_invoke(id: RevokeId, account: str, invokeAccount: str, contextNet: str,
                             readings: Set[GrantId], reviewRefuses: bool): bool = all {
    canResolveTarget(log, id, account),
    canInvokeTarget(resolveTarget(log, id, account), invokeAccount, contextNet, readings),
    not(reviewRefuses),
    contextOnTargetNetwork(resolveTarget(log, id, account), contextNet),
    log' = log,
    listing' = listing,
    env' = env,
    ghost' = { ...ghost, lastRevoke: revokeEvent(log, id, account, readings, ghost.lastRevoke) },
  }

  /// models WalletCore::allowance_listing(&self, account_id, tokens): snapshots the log, the
  /// revoke outcomes and the rowless revokes, and starts discovery.
  action WalletCore_allowance_listing(account_id: str, multisigUnread: bool): bool = all {
    env.unlocked,
    ACCOUNTS.contains(account_id),
    listing' = Active(newListing(log, env.activity, account_id, multisigUnread)),
    log' = log,
    env' = env,
    ghost' = { ...ghost, lastList: NoList, discoveryGivenUp: false },
  }

  /// models AllowanceListing::next_calls(&self)
  action AllowanceListing_next_calls: bool = all {
    isActive(listing),
    listing' = Active(listingNext(listingOf(listing, EMPTY_LISTING))),
    log' = log,
    env' = env,
    ghost' = ghost,
  }

  /// models AllowanceListing::accept(&self, reply)
  action AllowanceListing_accept(reply: Reply): bool = all {
    isActive(listing),
    listing' = Active(listingAccept(listingOf(listing, EMPTY_LISTING), reply)),
    log' = log,
    env' = env,
    ghost' = ghost,
  }

  /// models AllowanceListing::restart(&self)
  action AllowanceListing_restart: bool = all {
    isActive(listing),
    listing' = Active(listingRestart(listingOf(listing, EMPTY_LISTING))),
    log' = log,
    env' = env,
    ghost' = ghost,
  }

  /// models AllowanceListing::give_up(&self)
  action AllowanceListing_give_up: bool = {
    val L = listingOf(listing, EMPTY_LISTING)
    all {
      isActive(listing),
      listing' = Active(listingGiveUp(L)),
      log' = log,
      env' = env,
      ghost' = { ...ghost, discoveryGivenUp: ghost.discoveryGivenUp or L.phase == LExternal },
    }
  }

  /// models AllowanceListing::finish(&self); `ioFails` is a storage failure the settlement
  /// swallows.
  action AllowanceListing_finish(ioFails: bool): bool = {
    val L = listingAdvance(listingOf(listing, EMPTY_LISTING))
    val after = logAfterFinish(log, L, ioFails)
    all {
      isActive(listing),
      listingDone(L),
      listing' = Active(L),
      log' = after,
      env' = env,
      ghost' = { ...ghost,
        lastList: Listed(listResult(L, after, ioFails)),
        lastSettle: if (ioFails) ghost.lastSettle
                    else Settled({ before: log, readings: L.readings, outcomes: finishOutcomes(L), after: after }) },
    }
  }

  // ---------------------------------------------------------------- environment
  /// The wallet session locks or unlocks.
  action wallet_set_lock(unlocked: bool): bool = all {
    env' = { ...env, unlocked: unlocked },
    log' = log, listing' = listing, ghost' = ghost,
  }

  /// The activity history gains a row (another component writes it).
  action activity_row_added(row: Row): bool = all {
    env' = { ...env, activity: env.activity.union(Set(row)) },
    log' = log, listing' = listing, ghost' = ghost,
  }

  /// The stored value becomes malformed or oversized: it loads as empty, and the next write keeps
  /// only what loaded.
  action storage_corrupted: bool = all {
    log' = [],
    listing' = listing,
    env' = env,
    ghost' = { ...ghost, logWiped: ghost.logWiped or log.length() > 0 },
  }

  /// An independent AllowanceLog (another process) loads the log outside FILE_LOCK.
  action independent_log_load: bool = all {
    env' = { ...env, snapshot: Loaded(log) },
    log' = log, listing' = listing, ghost' = ghost,
  }

  /// That instance saves its stale copy back: last writer wins.
  action independent_log_save: bool = all {
    env.snapshot != NoSnapshot,
    val stale = match env.snapshot { | Loaded(l) => l | NoSnapshot => log }
    all {
      log' = stale,
      env' = { ...env, snapshot: NoSnapshot },
      listing' = listing,
      ghost' = { ...ghost, lostUpdate: ghost.lostUpdate or stale != log },
    }
  }

  // ---------------------------------------------------------------- step
  pure val RANK_SETS: Set[Set[RankToken]] = Set(
    Set(),
    Set({ net: "MAIN", token: "T1", decimals: 0 }),
    Set({ net: "MAIN", token: "T1", decimals: 1 }),
    Set({ net: "MAIN", token: "T1", decimals: 1 }, { net: "SEP", token: "T2", decimals: 0 }),
    Set({ net: "MAIN", token: "T2", decimals: 0 })
  )

  pure val REPLY_BODIES: Set[ReplyBody] =
    Set(RTransport, RSemantic, RNull, RNonArray)
      .union(AMOUNTS.map(a => RAmount(a)))
      .union(tuples(SPENDERS.powerset(), Set(true, false), Set(true, false))
        .map(((sp, more, bad)) => REvents({ spenders: sp, more: more, malformed: bad })))

  pure val KINDS: Set[ChangeKind] = Set(KSet, KIncrease, KDecrease)
  pure val TX_STATUSES: Set[TxStatus] = Set(TxAccepted, TxRejected, TxReverted, TxPending, TxPreconfirmed)

  pure val ALL_IDS: Set[GrantId] =
    tuples(ACCOUNTS, INPUT_TOKENS, SPENDERS).map(((a, t, sp)) => { acct: a, token: t, spender: sp })

  /// The ids the log holds, or every id when it holds none: a pick biased toward stored grants.
  pure def idChoices(entries: List[Grant]): Set[GrantId] =
    if (entries.length() == 0) ALL_IDS else entries.foldl(Set(), (acc, r) => acc.union(Set(idOf(r))))

  /// The pending revoke hashes the log holds, or every canonical hash when it holds none.
  pure def hashChoices(entries: List[Grant]): Set[str] = {
    val pending = entries.foldl(Set(), (acc, r) => match r.rev { | AwaitingOutcome(h) => acc.union(Set(h)) | _ => acc })
    if (pending.size() == 0) CANON_HASHES else pending
  }

  action step = any {
    // AllowanceLog::record
    {
      nondet ranking = RANK_SETS.oneOf()
      all {
        rankedOnlyTrusted(ranking),
        nondet reuse = Set(true, false).oneOf()
        nondet anyId = ALL_IDS.oneOf()
        nondet logId = idChoices(log).oneOf()
        nondet net = NETWORKS.oneOf()
        nondet amount = AMOUNTS.oneOf()
        nondet lb = Set(true, false).oneOf()
        nondet hasHash = Set(true, false).oneOf()
        nondet h = HASH_INPUTS.oneOf()
        val gid = if (reuse) logId else anyId
        AllowanceLog_record({ acct: gid.acct, net: net, token: gid.token, spender: gid.spender, amount: amount, lowerBound: lb },
                            if (hasHash) WithHash(h) else NoHash, ranking),
      }
    },
    // AllowanceLog::record
    {
      nondet ranking = RANK_SETS.oneOf()
      all {
        rankedOnlyTrusted(ranking),
        nondet reuse = Set(true, false).oneOf()
        nondet anyId = ALL_IDS.oneOf()
        nondet logId = idChoices(log).oneOf()
        nondet net = NETWORKS.oneOf()
        nondet amount = AMOUNTS.oneOf()
        nondet lb = Set(true, false).oneOf()
        nondet hasHash = Set(true, false).oneOf()
        nondet h = HASH_INPUTS.oneOf()
        val gid = if (reuse) logId else anyId
        AllowanceLog_record({ acct: gid.acct, net: net, token: gid.token, spender: gid.spender, amount: amount, lowerBound: lb },
                            if (hasHash) WithHash(h) else NoHash, ranking),
      }
    },
    // AllowanceLog::apply_delta
    {
      nondet ranking = RANK_SETS.oneOf()
      all {
        rankedOnlyTrusted(ranking),
        nondet dir = Set(Add, Subtract).oneOf()
        nondet reuse = Set(true, false).oneOf()
        nondet anyId = ALL_IDS.oneOf()
        nondet logId = idChoices(log).oneOf()
        nondet net = NETWORKS.oneOf()
        nondet amount = AMOUNTS.oneOf()
        nondet hasHash = Set(true, false).oneOf()
        nondet h = HASH_INPUTS.oneOf()
        val gid = if (reuse) logId else anyId
        AllowanceLog_apply_delta({ direction: dir,
                                   input: { acct: gid.acct, net: net, token: gid.token, spender: gid.spender, amount: amount, lowerBound: false },
                                   hash: if (hasHash) WithHash(h) else NoHash }, ranking),
      }
    },
    // record_changes
    {
      nondet ranking = RANK_SETS.oneOf()
      all {
        rankedOnlyTrusted(ranking),
        nondet k1 = KINDS.oneOf()
        nondet k2 = KINDS.oneOf()
        nondet reuse = Set(true, false).oneOf()
        nondet anyId = ALL_IDS.oneOf()
        nondet logId = idChoices(log).oneOf()
        nondet t2 = INPUT_TOKENS.oneOf()
        nondet s2 = SPENDERS.oneOf()
        nondet a1 = AMOUNTS.oneOf()
        nondet a2 = AMOUNTS.oneOf()
        nondet two = Set(true, false).oneOf()
        nondet h = HASH_INPUTS.oneOf()
        nondet failing = Set(0, 1).powerset().oneOf()
        val gid = if (reuse) logId else anyId
        val c1 = { kind: k1, input: { acct: gid.acct, net: accountNet(gid.acct), token: gid.token, spender: gid.spender, amount: a1, lowerBound: false } }
        val c2 = { kind: k2, input: { acct: gid.acct, net: accountNet(gid.acct), token: t2, spender: s2, amount: a2, lowerBound: false } }
        record_changes(if (two) List(c1, c2) else List(c1), h, ranking, failing),
      }
    },
    // record_submitted
    {
      nondet ranking = RANK_SETS.oneOf()
      all {
        rankedOnlyTrusted(ranking),
        nondet e1 = ENTRYPOINTS.oneOf()
        nondet e2 = ENTRYPOINTS.oneOf()
        nondet reuse = Set(true, false).oneOf()
        nondet anyId = ALL_IDS.oneOf()
        nondet logId = idChoices(log).oneOf()
        nondet t2 = INPUT_TOKENS.oneOf()
        nondet s2 = SPENDERS.oneOf()
        nondet a1 = AMOUNTS.oneOf()
        nondet a2 = AMOUNTS.oneOf()
        nondet w1 = Set(true, false).oneOf()
        nondet two = Set(true, false).oneOf()
        nondet h = HASH_INPUTS.oneOf()
        nondet failing = Set(0, 1).powerset().oneOf()
        val gid = if (reuse) logId else anyId
        val c1 = { contract: gid.token, entrypoint: e1, spender: gid.spender, amount: a1, wellFormed: w1 }
        val c2 = { contract: t2, entrypoint: e2, spender: s2, amount: a2, wellFormed: true }
        record_submitted(if (two) List(c1, c2) else List(c1), gid.acct, h, ranking, failing),
      }
    },
    // AllowanceLog::remove
    {
      nondet reuse = Set(true, false).oneOf()
      nondet anyId = ALL_IDS.oneOf()
      nondet logId = idChoices(log).oneOf()
      AllowanceLog_remove(if (reuse) logId else anyId)
    },
    // AllowanceLog::settle_revocations
    {
      nondet reuse = Set(true, false).oneOf()
      nondet anyId = ALL_IDS.oneOf()
      nondet logId = idChoices(log).oneOf()
      nondet a1 = AMOUNTS.oneOf()
      nondet a2 = AMOUNTS.oneOf()
      nondet nReadings = 0.to(2).oneOf()
      nondet anyHash = CANON_HASHES.oneOf()
      nondet logHash = hashChoices(log).oneOf()
      nondet st1 = Set(Accepted, Failed).oneOf()
      nondet st2 = Set(Accepted, Failed).oneOf()
      nondet nOutcomes = 0.to(2).oneOf()
      val gid = if (reuse) logId else anyId
      val h1 = if (reuse) logHash else anyHash
      AllowanceLog_settle_revocations([{ id: gid, amount: a1 }, { id: gid, amount: a2 }].slice(0, nReadings),
                                      [{ hash: h1, status: st1 }, { hash: h1, status: st2 }].slice(0, nOutcomes))
    },
    // AllowanceLog::settle_revocations
    {
      nondet reuse = Set(true, false).oneOf()
      nondet anyId = ALL_IDS.oneOf()
      nondet logId = idChoices(log).oneOf()
      nondet a1 = AMOUNTS.oneOf()
      nondet a2 = AMOUNTS.oneOf()
      nondet nReadings = 0.to(2).oneOf()
      nondet anyHash = CANON_HASHES.oneOf()
      nondet logHash = hashChoices(log).oneOf()
      nondet st1 = Set(Accepted, Failed).oneOf()
      nondet st2 = Set(Accepted, Failed).oneOf()
      nondet nOutcomes = 0.to(2).oneOf()
      val gid = if (reuse) logId else anyId
      val h1 = if (reuse) logHash else anyHash
      AllowanceLog_settle_revocations([{ id: gid, amount: a1 }, { id: gid, amount: a2 }].slice(0, nReadings),
                                      [{ hash: h1, status: st1 }, { hash: h1, status: st2 }].slice(0, nOutcomes))
    },
    // RevokeTarget::resolve + invoke
    {
      nondet malformed = Set(true, false).oneOf()
      nondet reuse = Set(true, false).oneOf()
      nondet anyId = ALL_IDS.oneOf()
      nondet logId = idChoices(log).oneOf()
      val gid = if (reuse) logId else anyId
      val id = if (malformed) MalformedId else WellFormedId(gid)
      nondet account = ACCOUNTS.oneOf()
      all {
        canResolveTarget(log, id, account),
        nondet invokeAccount = ACCOUNTS.oneOf()
        nondet contextNet = NETWORKS.oneOf()
        nondet withReading = Set(true, false).oneOf()
        nondet reviewRefuses = Set(true, false).oneOf()
        RevokeTarget_invoke(id, account, invokeAccount, contextNet, if (withReading) Set(gid) else Set(), reviewRefuses),
      }
    },
    // environment
    any {
      {
        nondet unlocked = Set(true, false).oneOf()
        wallet_set_lock(unlocked)
      },
      {
        nondet acct = ACCOUNTS.oneOf()
        nondet net = NETWORKS.oneOf()
        nondet anyHash = HASH_INPUTS.oneOf()
        nondet logHash = hashChoices(log).oneOf()
        nondet reuse = Set(true, false).oneOf()
        nondet st = TX_STATUSES.oneOf()
        nondet wallet = Set(true, false).oneOf()
        activity_row_added({ acct: acct, net: net, hash: if (reuse) logHash else anyHash, status: st, wallet: wallet })
      },
      storage_corrupted,
    },
    independent_log_load,
    independent_log_save,
    // the listing
    {
      nondet acct = LISTING_ACCOUNTS.oneOf()
      nondet ms = Set(true, false).oneOf()
      WalletCore_allowance_listing(acct, ms)
    },
    AllowanceListing_next_calls,
    AllowanceListing_next_calls,
    AllowanceListing_next_calls,
    all {
      isActive(listing),
      nondet exact = Set(true, false).oneOf()
      nondet anyId = 0.to(nextIdOf(listingOf(listing, EMPTY_LISTING))).oneOf()
      nondet body = REPLY_BODIES.oneOf()
      AllowanceListing_accept({ id: if (exact) awaitedId(listingOf(listing, EMPTY_LISTING)) else anyId, body: body }),
    },
    all {
      isActive(listing),
      nondet exact = Set(true, false).oneOf()
      nondet anyId = 0.to(nextIdOf(listingOf(listing, EMPTY_LISTING))).oneOf()
      nondet body = REPLY_BODIES.oneOf()
      AllowanceListing_accept({ id: if (exact) awaitedId(listingOf(listing, EMPTY_LISTING)) else anyId, body: body }),
    },
    all {
      isActive(listing),
      nondet exact = Set(true, false).oneOf()
      nondet anyId = 0.to(nextIdOf(listingOf(listing, EMPTY_LISTING))).oneOf()
      nondet amt = AMOUNTS.oneOf()
      AllowanceListing_accept({ id: if (exact) awaitedId(listingOf(listing, EMPTY_LISTING)) else anyId, body: RAmount(amt) }),
    },
    all {
      isActive(listing),
      nondet exact = Set(true, false).oneOf()
      nondet anyId = 0.to(nextIdOf(listingOf(listing, EMPTY_LISTING))).oneOf()
      nondet spenders = SPENDERS.powerset().oneOf()
      nondet more = Set(true, false).oneOf()
      nondet malformed = Set(true, false).oneOf()
      AllowanceListing_accept({ id: if (exact) awaitedId(listingOf(listing, EMPTY_LISTING)) else anyId,
                                body: REvents({ spenders: spenders, more: more, malformed: malformed }) }),
    },
    AllowanceListing_next_calls,
    AllowanceListing_next_calls,
    AllowanceListing_next_calls,
    AllowanceListing_restart,
    AllowanceListing_give_up,
    AllowanceListing_give_up,
    {
      nondet ioFails = Set(true, false).oneOf()
      AllowanceListing_finish(ioFails)
    },
    {
      nondet ioFails = Set(true, false).oneOf()
      AllowanceListing_finish(ioFails)
    },
  }

  // ---------------------------------------------------------------- invariants
  pure def countScope(entries: List[Grant], acct: str): int = entries.select(r => r.acct == acct).length()

  /// A scope over its cap means the log grows without the per-account bound the notice promises.
  invariant log_within_scope_cap: bool =
    ACCOUNTS.forall(a => countScope(log, a) <= ENTRIES_PER_SCOPE)

  /// A log over its total cap means storage grows past the retention budget.
  invariant log_within_total_cap: bool = log.length() <= ENTRIES_TOTAL

  /// Two records with one id make the manager list one grant twice and settle only one copy.
  invariant log_ids_unique: bool =
    log.indices().forall(i => log.indices().forall(j =>
      i == j or idOf(log.nth(i)) != idOf(log.nth(j))))

  /// A record on a network its account does not live on would be listed and revoked on the wrong chain.
  invariant log_records_on_account_network: bool =
    log.select(r => r.net != accountNet(r.acct)).length() == 0

  /// A zero approve over a tracked grant must keep the grant at its amount, marked revoking with
  /// the canonical hash; otherwise the user loses sight of an allowance the chain may still honour.
  invariant zero_approve_marks_revoking_and_keeps_amount: bool =
    match ghost.lastWrite {
      | WroteRecord(w) =>
        (fromInput(w.input) != NoGrant and w.input.amount == 0 and not(w.input.lowerBound)) implies
          match findRec(w.before, inputId(w.input)) {
            | NoGrant => not(hasRec(w.after, inputId(w.input)))
            | SomeGrant(b) => match findRec(w.after, inputId(w.input)) {
                | NoGrant => true
                | SomeGrant(a) => a.amount == b.amount and a.lowerBound == b.lowerBound and a.rev == markOf(w.hash)
              }
          }
      | _ => true
    }

  /// A non-zero or lower-bound record must store exactly the input, unmarked; otherwise the
  /// manager shows a stale figure.
  invariant record_upsert_stores_input: bool =
    match ghost.lastWrite {
      | WroteRecord(w) =>
        (fromInput(w.input) != NoGrant and (w.input.amount != 0 or w.input.lowerBound)) implies
          match findRec(w.after, inputId(w.input)) {
            | NoGrant => true
            | SomeGrant(a) => a.amount == w.input.amount and a.lowerBound == w.input.lowerBound and a.rev == Unmarked
          }
      | _ => true
    }

  /// An increase or decrease must land relative to the tracked figure, saturating, and stay a
  /// lower bound over an unseen base; otherwise the user under- or over-estimates exposure.
  invariant delta_applied_relative_to_tracked: bool =
    match ghost.lastWrite {
      | WroteDelta(w) => {
        val gid = inputId(w.delta.input)
        val tracked = findRec(w.before, gid)
        val base = match tracked { | NoGrant => 0 | SomeGrant(b) => b.amount }
        val raw = match w.delta.direction { | Add => base + w.delta.input.amount | Subtract => base - w.delta.input.amount }
        val expected = if (raw > UINT_MAX) UINT_MAX else if (raw < 0) 0 else raw
        val expectedLb = match tracked { | NoGrant => true | SomeGrant(b) => b.lowerBound }
        (fromInput(w.delta.input) != NoGrant and (expected != 0 or expectedLb)) implies
          match findRec(w.after, gid) {
            | NoGrant => true
            | SomeGrant(a) => a.amount == expected and a.lowerBound == expectedLb
          }
      }
      | _ => true
    }

  pure def evictionSparesRiskier(pool: List[Grant], after: List[Grant], rk: Set[RankToken]): bool =
    pool.select(d => not(hasRec(after, idOf(d)))).foldl(true, (ok, d) =>
      ok and after.select(k => sameScope(k, d)).foldl(true, (ok2, k) => ok2 and compareRisk(rk, k, d) >= 0))

  /// Within a scope a write evicts only grants no riskier than every one it keeps; otherwise an
  /// unlimited approval can be dropped while dust is kept.
  invariant eviction_spares_riskier_grants: bool = {
    match ghost.lastWrite {
      | WroteRecord(w) => evictionSparesRiskier(w.pool, w.after, w.rk)
      | WroteDelta(w) => evictionSparesRiskier(w.pool, w.after, w.rk)
      | _ => true
    }
  }

  /// A revoke filed in a batch must carry the batch's transaction hash so it can settle on its
  /// outcome; otherwise the grant stays "revoking" forever.
  invariant batch_revoke_carries_transaction_hash: bool =
    match ghost.lastWrite {
      | WroteBatch(w) =>
        w.changes.indices().forall(i => {
          val c = w.changes.nth(i)
          val gid = inputId(c.input)
          val alone = w.changes.indices().forall(j => j == i or inputId(w.changes.nth(j).input) != gid)
          (c.kind == KSet and c.input.amount == 0 and not(c.input.lowerBound) and fromInput(c.input) != NoGrant
            and not(w.failing.contains(i)) and alone) implies
            match findRec(w.before, gid) {
              | NoGrant => true
              | SomeGrant(b) => match findRec(w.after, gid) {
                  | NoGrant => true
                  | SomeGrant(a) => a.rev == markOf(WithHash(w.hash)) and a.amount == b.amount
                }
            }
        })
      | _ => true
    }

  /// A submitted batch never files a watched collection or a zero increase/decrease; otherwise
  /// NFT approvals would be offered as fungible revokes.
  invariant submitted_changes_skip_collections_and_zero_deltas: bool =
    match ghost.lastWrite {
      | WroteBatch(w) =>
        w.submitted implies w.changes.foldl(true, (ok, c) =>
          ok and not(knownOf(c.input.net).nfts.contains(c.input.token)) and (c.kind == KSet or c.input.amount != 0))
      | _ => true
    }

  /// For a single well-formed call, approve sets, increase adds and decrease subtracts; otherwise
  /// the tracked figure misstates the standing allowance.
  invariant single_call_applies_entrypoint: bool =
    match ghost.lastWrite {
      | WroteBatch(w) =>
        (w.submitted and w.calls.length() == 1 and w.changes.length() == 1 and not(w.failing.contains(0))) implies {
          val c = w.calls.nth(0)
          val gid = inputId(w.changes.nth(0).input)
          val base = match findRec(w.before, gid) { | NoGrant => 0 | SomeGrant(b) => b.amount }
          match findRec(w.after, gid) {
            | NoGrant => true
            | SomeGrant(a) =>
              if (c.entrypoint == "approve") (c.amount == 0 or a.amount == c.amount)
              else if (Set("increase_allowance", "increaseAllowance").contains(c.entrypoint)) a.amount == minInt(base + c.amount, UINT_MAX)
              else if (Set("decrease_allowance", "decreaseAllowance").contains(c.entrypoint)) (a.amount == maxInt(base - c.amount, 0) or a.rev != Unmarked)
              else false
          }
        }
      | _ => true
    }

  /// Settlement deletes a record only on a zero reading; otherwise a live grant vanishes from
  /// the manager and the user never revokes it.
  invariant settle_deletes_only_on_zero_reading: bool =
    match ghost.lastSettle {
      | Settled(s) => s.before.foldl(true, (ok, r) => ok and (hasRec(s.after, idOf(r)) or isZeroed(s.readings, idOf(r))))
      | NoSettle => true
    }

  /// A failed revoke clears its mark and keeps the amount; otherwise the grant is shown as being
  /// revoked and the user is never offered to revoke it again.
  invariant failed_outcome_clears_revoke_mark: bool =
    match ghost.lastSettle {
      | Settled(s) => s.before.foldl(true, (ok, r) => ok and (
          match r.rev {
            | AwaitingOutcome(h) =>
              (s.outcomes.select(o => o.hash == h and o.status == Failed).length() > 0 and not(isZeroed(s.readings, idOf(r)))) implies
                match findRec(s.after, idOf(r)) {
                  | NoGrant => false
                  | SomeGrant(a) => a.rev == Unmarked and a.amount == r.amount
                }
            | _ => true
          }))
      | NoSettle => true
    }

  /// An accepted revoke with a non-zero reading keeps the mark at the last reading; otherwise a
  /// grant the chain still holds is either dropped or shown at a stale figure.
  invariant accepted_nonzero_keeps_mark_at_reading: bool =
    match ghost.lastSettle {
      | Settled(s) => s.before.foldl(true, (ok, r) => ok and (
          match r.rev {
            | AwaitingOutcome(h) => {
              val mine = s.outcomes.select(o => o.hash == h)
              (mine.length() > 0 and mine.select(o => o.status == Failed).length() == 0 and not(isZeroed(s.readings, idOf(r)))) implies
                match lastNonZero(s.readings, idOf(r)) {
                  | NoInt => true
                  | SomeInt(x) => match findRec(s.after, idOf(r)) {
                      | NoGrant => false
                      | SomeGrant(a) => a.amount == x and a.rev == AwaitingZero
                    }
                }
            }
            | _ => true
          }))
      | NoSettle => true
    }

  /// A revoke target belongs to the acting account, never to a record another scope owns;
  /// otherwise the user signs a revoke against someone else's grant.
  invariant revoke_target_owned_by_acting_account: bool =
    match ghost.lastRevoke {
      | Built(b) => b.target.owner == b.acct and b.target.id.acct == b.acct
                    and (b.storedOwner == NoStr or b.storedOwner == SomeStr(b.acct))
      | NoRevoke => true
    }

  /// A revoke target is never a watched collection on the account's network; otherwise approve(0)
  /// is sent to an NFT contract.
  invariant revoke_target_not_a_watched_collection: bool =
    match ghost.lastRevoke {
      | Built(b) => not(knownOf(accountNet(b.acct)).nfts.contains(b.target.token))
      | NoRevoke => true
    }

  /// approve(spender, 0) is built only for a token the account trusts on its own network or one a
  /// reading answered for; otherwise an arbitrary contract is called as if it were ERC-20.
  invariant revoke_target_fungible_or_read: bool =
    match ghost.lastRevoke {
      | Built(b) => match confirmationPair(b.target, knownOf(accountNet(b.acct))) {
          | NoPair => true
          | SomePair(p) => b.readings.contains(p)
        }
      | NoRevoke => true
    }

  /// Each snapshot outcome comes from a wallet row for a pending revoke of this scope; otherwise
  /// a foreign or discovered row settles the user's revoke.
  invariant listing_outcomes_from_own_wallet_rows: bool =
    match listing {
      | NoListing => true
      | Active(L) => L.outcomes.foldl(true, (ok, o) => ok
          and L.scoped.select(r => r.rev == AwaitingOutcome(o.hash)).length() > 0
          and env.activity.exists(w => w.wallet and w.acct == L.acct and w.net == L.net
                                       and canonFelt(w.hash) == SomeStr(o.hash) and txOutcome(w.status) == SomeStatus(o.status)))
    }

  /// A finished scan has no call in flight; otherwise a late reply could still change a result
  /// already handed out.
  invariant scan_done_has_no_call_in_flight: bool =
    match listing { | NoListing => true | Active(L) => isScanDone(L.scan) implies L.scan.outstanding == NoCall }

  /// The scan's call in flight belongs to the current attempt; otherwise a reply from before a
  /// restart is accepted into the new attempt.
  invariant scan_call_in_flight_in_current_attempt: bool =
    match listing {
      | NoListing => true
      | Active(L) => match L.scan.outstanding {
          | NoCall => true
          | AwaitingReply(i) => L.scan.firstId <= i and i < L.scan.nextId
        }
    }

  /// The tracked read's call in flight belongs to the current attempt.
  invariant tracked_call_in_flight_in_current_attempt: bool =
    match listing {
      | NoListing => true
      | Active(L) => match L.tracked.state {
          | AwaitingRead(a) => L.tracked.firstId <= a.id and a.id < L.tracked.nextId and a.index < L.tracked.pairs.length()
          | _ => true
        }
    }

  /// While discovery runs, the tracked read has issued nothing: the listing has one call out
  /// at a time; otherwise two reads race on one endpoint and replies cross.
  invariant listing_one_call_in_flight: bool =
    match listing {
      | NoListing => true
      | Active(L) => match L.phase {
          | LExternal => match L.tracked.state { | AwaitingRead(_) => false | _ => L.tracked.readings.length() == 0 }
          | _ => true
        }
    }

  /// Scan results only come from tokens this attempt finished and never from a skipped token;
  /// otherwise a restart leaks a previous endpoint's findings.
  invariant scan_results_only_from_finished_tokens: bool =
    match listing {
      | NoListing => true
      | Active(L) =>
        L.scan.allowances.foldl(true, (ok, e) => ok and e.amount != 0
          and L.scan.tokens.indices().exists(k => k < L.scan.token and L.scan.tokens.nth(k) == e.token)
          and not(L.scan.skipped.contains(e.token)))
        and (L.scan.skipped.size() > 0 implies not(L.scan.complete))
    }

  /// Tracked readings exist only for pairs answered in this attempt; otherwise a restart keeps
  /// readings from a discarded endpoint.
  invariant tracked_readings_only_for_answered_pairs: bool =
    match listing {
      | NoListing => true
      | Active(L) => {
        val answered = match L.tracked.state {
          | Ready(i) => i
          | AwaitingRead(a) => a.index
          | TRestartRequired => L.tracked.pairs.length()
          | TDone => L.tracked.pairs.length()
        }
        L.tracked.readings.length() <= answered
          and L.tracked.readings.foldl(true, (ok, r) => ok and listHas(L.tracked.pairs, r.id))
      }
    }

  /// A list is produced only after every read finished or was given up.
  invariant listing_only_after_reads_finished: bool =
    match ghost.lastList {
      | NoList => true
      | Listed(_) => match listing { | NoListing => false | Active(L) => listingDone(L) }
    }

  /// Every listed row is the listing account's; otherwise the user sees and revokes another
  /// account's grants.
  invariant listed_rows_belong_to_owner: bool =
    match ghost.lastList {
      | NoList => true
      | Listed(res) => match listing {
          | NoListing => false
          | Active(L) => res.views.foldl(true, (ok, v) => ok and v.id.acct == L.acct and (v.amount != 0 or v.lowerBound))
        }
    }

  /// A row is presented as a confirmed fungible token only if trusted or read; otherwise the
  /// manager offers an amount and a revoke for an unknown contract.
  invariant listed_rows_confirmed_or_flagged: bool =
    match ghost.lastList {
      | NoList => true
      | Listed(res) => match listing {
          | NoListing => false
          | Active(L) => res.views.foldl(true, (ok, v) => ok and
              (v.unconfirmed or L.trusted.contains(v.id.token) or L.readings.select(r => r.id == v.id).length() > 0))
        }
    }

  /// The notices say exactly what the list cannot vouch for; otherwise the manager says "none
  /// found" over a partial list.
  invariant listing_notices_match_state: bool =
    match ghost.lastList {
      | NoList => true
      | Listed(res) => match listing {
          | NoListing => false
          | Active(L) =>
            (listHas(res.notices, ScanIncomplete) iff not(L.scanned.complete))
            and (listHas(res.notices, MultisigUnread) iff L.multisigUnread)
            and (listHas(res.notices, RetentionFull) iff retentionFull(L.stored, L.acct))
        }
    }

  /// Giving up discovery lists no discovered grant and reports ScanIncomplete.
  invariant given_up_discovery_lists_no_external: bool =
    match ghost.lastList {
      | NoList => true
      | Listed(res) =>
        ghost.discoveryGivenUp implies (listHas(res.notices, ScanIncomplete)
          and res.views.select(v => v.source == SrcExternal).length() == 0)
    }

  // ---------------------------------------------------------------- observations
  /// A revoke is pending its transaction outcome.
  observation revoke_awaiting_outcome: bool =
    log.select(r => match r.rev { | AwaitingOutcome(_) => true | _ => false }).length() > 0

  /// A revoke awaits a zero reading (accepted with a non-zero reading, or filed without a hash).
  observation revoke_awaiting_zero: bool = log.select(r => r.rev == AwaitingZero).length() > 0

  /// A decrease floored a lower bound at zero: still tracked.
  observation zero_lower_bound_tracked: bool = log.select(r => r.amount == 0 and r.lowerBound).length() > 0

  /// An unlimited grant is tracked.
  observation unlimited_grant_tracked: bool = log.select(r => isUnlimited(r.amount)).length() > 0

  /// Retention evicted a stored grant.
  observation retention_evicted_grant: bool = ghost.evicted

  /// Settlement removed a grant on a zero reading.
  observation settle_removed_grant: bool =
    match ghost.lastSettle {
      | Settled(s) => s.before.select(r => not(hasRec(s.after, idOf(r)))).length() > 0
      | NoSettle => false
    }

  /// Settlement cleared a failed revoke's mark.
  observation settle_cleared_failed_revoke: bool =
    match ghost.lastSettle {
      | Settled(s) => s.before.select(r => match r.rev {
          | AwaitingOutcome(_) => match findRec(s.after, idOf(r)) { | SomeGrant(a) => a.rev == Unmarked | NoGrant => false }
          | _ => false
        }).length() > 0
      | NoSettle => false
    }

  /// A change in a batch was lost to a swallowed storage error.
  observation batch_change_lost_to_storage_error: bool = ghost.writeSkipped

  /// An input failing the field rules was silently dropped.
  observation invalid_input_dropped: bool = ghost.inputDropped

  /// A corrupt stored value loaded as empty and lost the grants.
  observation corrupt_log_read_as_empty: bool = ghost.logWiped

  /// A racing log instance overwrote a newer log.
  observation concurrent_writer_lost_update: bool = ghost.lostUpdate

  /// The discovery scan needs a restart after a transport-class reply.
  observation scan_needs_restart: bool =
    match listing { | NoListing => false | Active(L) => isScanRestartRequired(L.scan) }

  /// The tracked read needs a restart.
  observation tracked_needs_restart: bool =
    match listing { | NoListing => false | Active(L) => isTrackedRestartRequired(L.tracked) }

  /// Discovery skipped a token after a semantic (JSON-RPC) error.
  observation scan_skipped_token: bool =
    match listing { | NoListing => false | Active(L) => L.scan.skipped.size() > 0 }

  /// The tracked read collected a live reading.
  observation live_reading_collected: bool =
    match listing { | NoListing => false | Active(L) => L.tracked.readings.length() > 0 }

  /// A listing finished with complete discovery.
  observation listing_finished_complete: bool =
    match ghost.lastList { | Listed(res) => not(listHas(res.notices, ScanIncomplete)) | NoList => false }

  /// A listing finished and reported incomplete discovery.
  observation listing_reported_scan_incomplete: bool =
    match ghost.lastList { | Listed(res) => listHas(res.notices, ScanIncomplete) | NoList => false }

  /// A listing started over a log at a retention cap (its list will carry RetentionFull).
  observation listing_started_at_retention_cap: bool =
    match listing { | NoListing => false | Active(L) => retentionFull(L.stored, L.acct) }

  /// Discovery is reading the allowance of a spender it discovered in the events.
  observation discovery_reading_discovered_spender: bool =
    match listing { | NoListing => false | Active(L) => match L.scan.phase { | SReads(_) => true | _ => false } }

  /// A listing showed a tracked grant of a contract not confirmed fungible.
  observation unconfirmed_token_listed: bool =
    match ghost.lastList { | Listed(res) => res.views.select(v => v.unconfirmed).length() > 0 | NoList => false }

  /// A listing snapshot holds a grant still being revoked, to settle on finish.
  observation listing_holds_pending_revoke: bool =
    match listing { | NoListing => false | Active(L) => L.scoped.select(r => r.rev != Unmarked).length() > 0 }

  /// A revoke call was built.
  observation revoke_target_built: bool = ghost.lastRevoke != NoRevoke
}
