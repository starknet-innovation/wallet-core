module nostr_relay_coordination {
  // Sans-IO relay coordination (crates/wallet-core/src/nostr/relay.rs, sync.rs): the host owns
  // sockets and timers and hands frames to a PublishJudge, a PublishMany or a SyncJudge. Text
  // (JSON, URLs, hex keys) is abstracted: an event is a record of the fields the judges look at,
  // a URL is an id with a validity predicate, a key is an int (negative = non-canonical).

  // ---------------------------------------------------------------- constants

  /// MAX_BATCH_ITEMS (crates/wallet-core/src/nostr.rs:30) is 50; scaled to 2 so that pages fill
  /// and page caps are reachable in sampled traces. Every use goes through this value.
  pure val MAX_BATCH_ITEMS: int = 2
  /// GIFT_WRAP_KIND (nostr.rs:24).
  pure val GIFT_WRAP_KIND: int = 1059
  /// MAX_SAFE_INTEGER (nostr.rs:32) is 2^53-1; scaled above every model timestamp.
  pure val MAX_SAFE_INTEGER: int = 9
  /// i64::MAX, the initial not_after (sync.rs:98); above every model timestamp.
  pure val I64_MAX: int = 1000
  /// The URL id standing for a string `is_nostr_relay_url` rejects (e.g. ws://relay.example).
  pure val INVALID_URL: int = 3

  // ---------------------------------------------------------------- types

  type Event = {
    id: int,
    createdAt: int,
    kind: int,
    ptags: Set[int],
    wellFormed: bool,
    authentic: bool,
  }

  type Delivery = { event: Event, recipient: int }

  type Limits = { maxRelays: int, maxSyncPages: int }

  type RelayStep = StepContinue | StepFinish(bool) | StepNextPage(int)

  // publish
  type Msg = NoMsg | DupLower | DupMixed | DupNotPrefix | OtherMsg
  type OkFrame = { id: int, accepted: bool, message: Msg }
  type PubFrame = POk(OkFrame) | PIgnored
  type Ack = Pending | Decided(bool)
  type Judge = { events: List[Event], acks: List[Ack] }
  type JudgeSlot = NoJudge | ActiveJudge(Judge)
  type JudgeLast = NoJudgeFrame | JudgedFrame({ frame: PubFrame, before: Judge, step: RelayStep })
  type Many = { relays: List[int], judges: List[Judge] }
  type ManySlot = NoPublish | Publishing(Many)
  type ManyLast = NoManyFrame | ManyFrame({ relay: int, frame: PubFrame, before: Many, step: RelayStep })
  type BatchResult = BatchOk(List[Event]) | InvalidGiftWrapBatch | InvalidGiftWrap
  type CountsResult = CountsOk(List[int]) | CountsUnavailable

  // sync
  type RState = Open | Finished | Failed
  type Until = NoUntil | UntilAt(int)
  type RelaySync = {
    state: RState,
    sequence: int,
    pages: int,
    until: Until,
    frames: int,
    events: List[Event],
    unseen: List[Event],
  }
  type SyncJudge = {
    recipient: int,
    since: int,
    relays: List[int],
    seen: Set[int],
    maxSyncPages: int,
    notAfter: int,
    syncs: List[RelaySync],
  }
  type SyncSlot = NoSync | Syncing(SyncJudge)
  type SyncFrame = SEvent({ sub: int, event: Event }) | SEose(int) | SClosed(int) | SGarbage | SNotice(int)
  type CandResult = NotAsked | CandUnavailable | Candidates({ events: List[Event], notAfter: int })
  type Retry = NoRetry | RetryAt(int)
  type Lookbacks = { lookbackSeconds: int, incrementalLookbackSeconds: int }
  type Window = {
    now: int,
    oldest: Retry,
    lookbacks: Lookbacks,
    syncedAt: int,
    oldestPastRetry: bool,
    nextSince: int,
  }
  type WindowSlot = NoWindow | Checkpointed(Window)

  // ---------------------------------------------------------------- state

  /// A standalone PublishJudge (relay.rs:128-131).
  var judge: JudgeSlot
  /// The last frame handed to it, the judge before it, and the step returned (ghost).
  var judgeLast: JudgeLast
  /// A PublishMany (relay.rs:202-205).
  var many: ManySlot
  /// The last frame handed to it (ghost).
  var manyLast: ManyLast
  /// A SyncJudge (sync.rs:56-64).
  var sync: SyncSlot
  /// The last result of SyncJudge::candidates (ghost).
  var candidatesResult: CandResult
  /// Latch: a page closed by the EVENT budget held fewer wraps than frames.
  var budgetClosedWithInvalid: bool
  /// Latch: a page of future-dated wraps advanced straight to not_after.
  var steppedToBound: bool
  /// The host's last sync-window checkpoint, computed with the sync_window queries (ghost).
  var window: WindowSlot

  // ---------------------------------------------------------------- generic helpers

  pure def idxs(n: int): Set[int] = range(0, n).foldl(Set(), (s, i) => s.union(Set(i)))
  pure def minInt(a: int, b: int): int = if (a < b) a else b
  pure def maxInt(a: int, b: int): int = if (a > b) a else b

  // ---------------------------------------------------------------- grammar (abstracted)

  /// is_public_key (nostr.rs:54): canonical 64-digit lowercase hex; negative ids are not.
  pure def is_public_key(k: int): bool = k >= 0

  /// safe_non_negative_integer (nostr.rs:77).
  pure def safe_non_negative_integer(v: int): bool = v >= 0 and v <= MAX_SAFE_INTEGER

  /// has_recipient_tag (nostr.rs:161).
  pure def has_recipient_tag(e: Event, recipient: int): bool = e.ptags.contains(recipient)

  /// verify_event (nostr.rs:257) and bramble is_authentic (bramble nostr.rs:39): kind gate plus
  /// signature/id verification, independent of structure and recipient.
  pure def verify_event(e: Event): bool = e.kind == GIFT_WRAP_KIND and e.authentic

  /// is_nostr_relay_url (relay_url.rs:82), abstracted to a validity predicate on URL ids.
  pure def is_nostr_relay_url(u: int): bool = u >= 0 and u != INVALID_URL

  /// valid_relay_urls (relay.rs:60-73).
  pure def valid_relay_urls(urls: List[int], maxRelays: int): bool = and {
    urls.length() >= 1,
    urls.length() <= maxRelays,
    urls.indices().forall(i => range(0, i).select(k => urls.nth(k) == urls.nth(i)).length() == 0),
    urls.indices().forall(i => is_nostr_relay_url(urls.nth(i))),
  }

  pure def distinctIds(events: List[Event]): bool =
    events.indices().forall(i => range(0, i).select(k => events.nth(k).id == events.nth(i).id).length() == 0)

  /// parsed_gift_wraps (relay.rs:95-122): batch size, then each wrap, then distinct ids.
  pure def parsed_gift_wraps(ds: List[Delivery]): BatchResult =
    if (ds.length() == 0 or ds.length() > MAX_BATCH_ITEMS) InvalidGiftWrapBatch
    else if (ds.indices().exists(i => not(and {
      ds.nth(i).event.wellFormed,
      is_public_key(ds.nth(i).recipient),
      ds.nth(i).event.kind == GIFT_WRAP_KIND,
      has_recipient_tag(ds.nth(i).event, ds.nth(i).recipient),
    }))) InvalidGiftWrap
    else {
      val events = ds.foldl(List(), (l, d) => l.append(d.event))
      if (distinctIds(events)) BatchOk(events) else InvalidGiftWrapBatch
    }

  /// The documented precondition of PublishJudge::new: validated, distinct gift wraps.
  pure def validDistinctWraps(events: List[Event]): bool = and {
    events.indices().forall(i => and {
      events.nth(i).wellFormed,
      events.nth(i).kind == GIFT_WRAP_KIND,
      events.nth(i).ptags.exists(r => is_public_key(r)),
    }),
    distinctIds(events),
  }

  // ---------------------------------------------------------------- publish judging

  pure def isPending(a: Ack): bool = match a { | Pending => true | Decided(_) => false }
  pure def ackValue(a: Ack): bool = match a { | Pending => false | Decided(b) => b }

  /// The lowercase message starts with "duplicate:" (relay.rs:152-155).
  pure def isDuplicateMessage(m: Msg): bool = match m {
    | DupLower => true
    | DupMixed => true
    | _ => false
  }

  /// The position the first event with this id occupies (`position`, relay.rs:161).
  pure def firstIndex(events: List[Event], id: int): Set[int] =
    events.indices().filter(i => events.nth(i).id == id and range(0, i).select(k => events.nth(k).id == id).length() == 0)

  pure def newJudge(events: List[Event]): Judge =
    { events: events, acks: events.foldl(List(), (l, e) => l.append(Pending)) }

  /// get_or_insert at the first matching slot (relay.rs:161-163).
  pure def judgeOk(j: Judge, o: OkFrame): Judge = {
    val at = firstIndex(j.events, o.id)
    {
      ...j,
      acks: range(0, j.acks.length()).foldl(j.acks, (a, i) =>
        if (at.contains(i) and isPending(a.nth(i))) a.replaceAt(i, Decided(o.accepted or isDuplicateMessage(o.message)))
        else a),
    }
  }

  pure def judgeAccept(j: Judge, f: PubFrame): Judge = match f {
    | POk(o) => judgeOk(j, o)
    | PIgnored => j
  }

  pure def allDecided(j: Judge): bool = j.acks.indices().forall(i => not(isPending(j.acks.nth(i))))

  /// The step after every frame, ignored ones included (relay.rs:166-170).
  pure def judgeStep(j: Judge): RelayStep = if (allDecided(j)) StepFinish(false) else StepContinue

  /// PublishJudge::event_frames (relay.rs:141): one EVENT frame per event, in order.
  pure def PublishJudge_event_frames(j: Judge): List[Event] = j.events

  /// PublishJudge::accepted (relay.rs:175): unacknowledged counts as not accepted.
  pure def PublishJudge_accepted(j: Judge): List[bool] = j.acks.foldl(List(), (l, a) => l.append(ackValue(a)))

  /// publish_counts (relay.rs:182-197): width of the first row; missing positions count false.
  pure def publish_counts(rows: List[List[bool]]): CountsResult = {
    val width = if (rows.length() == 0) 0 else rows.nth(0).length()
    val counts = range(0, width).foldl(List(), (c, i) =>
      c.append(rows.select(r => i < r.length() and r.nth(i)).length()))
    if (counts.indices().forall(i => counts.nth(i) == 0)) CountsUnavailable else CountsOk(counts)
  }

  /// PublishMany::relay_urls (relay.rs:224).
  pure def PublishMany_relay_urls(m: Many): List[int] = m.relays

  /// PublishMany::event_frames (relay.rs:229): the first judge's frames, empty if none.
  pure def PublishMany_event_frames(m: Many): List[Event] =
    if (m.judges.length() == 0) List() else PublishJudge_event_frames(m.judges.nth(0))

  /// PublishMany::durable (relay.rs:246-253).
  pure def PublishMany_durable(m: Many): bool = {
    val width = if (m.judges.length() == 0) 0 else m.judges.nth(0).acks.length()
    idxs(width).forall(i => m.judges.indices().exists(k =>
      i < m.judges.nth(k).acks.length() and m.judges.nth(k).acks.nth(i) == Decided(true)))
  }

  /// PublishMany::acknowledgements (relay.rs:257-260).
  pure def PublishMany_acknowledgements(m: Many): CountsResult =
    publish_counts(m.judges.foldl(List(), (rows, j) => rows.append(PublishJudge_accepted(j))))

  /// PublishMany::accept_frame (relay.rs:237-242): out-of-range relay finishes without mutation.
  pure def manyAccept(m: Many, relay: int, f: PubFrame): { many: Many, step: RelayStep } =
    if (relay < m.judges.length()) {
      val j2 = judgeAccept(m.judges.nth(relay), f)
      { many: { ...m, judges: m.judges.replaceAt(relay, j2) }, step: judgeStep(j2) }
    } else { many: m, step: StepFinish(false) }

  // ---------------------------------------------------------------- sync judging

  pure def newRelaySync: RelaySync = {
    state: Open, sequence: 1, pages: 1, until: NoUntil, frames: 0, events: List(), unseen: List(),
  }

  pure def newSyncJudge(recipient: int, since: int, urls: List[int], seen: Set[int], limits: Limits): SyncJudge = {
    recipient: recipient,
    since: since,
    relays: urls,
    seen: seen,
    maxSyncPages: limits.maxSyncPages,
    notAfter: I64_MAX,
    syncs: urls.foldl(List(), (l, u) => l.append(newRelaySync)),
  }

  /// SyncJudge::relay_urls (sync.rs:157).
  pure def SyncJudge_relay_urls(j: SyncJudge): List[int] = j.relays

  /// SyncJudge::open_frame (sync.rs:173): always sequence 1, no until; no relay argument.
  pure def SyncJudge_open_frame(j: SyncJudge): { sequence: int, recipient: int, since: int, until: Until } =
    { sequence: 1, recipient: j.recipient, since: j.since, until: NoUntil }

  pure def oldestAt(events: List[Event]): int =
    events.foldl(I64_MAX, (m, e) => minInt(m, e.createdAt))

  /// next_page_until (sync.rs:130-146).
  pure def nextPageUntil(events: List[Event], until: Until, since: int, notAfter: int): Until =
    if (events.length() == 0) NoUntil
    else {
      val oldest = oldestAt(events)
      val stepped = match until {
        | NoUntil => oldest
        | UntilAt(u) => if (oldest >= u) u - 1 else oldest
      }
      val nextUntil = minInt(stepped, notAfter)
      if (nextUntil >= since) UntilAt(nextUntil) else NoUntil
    }

  /// add_unseen (sync.rs:177-185): drain the page; keep dated, unseen, first sightings.
  pure def addUnseen(seen: Set[int], notAfter: int, s: RelaySync): RelaySync = {
    ...s,
    events: List(),
    unseen: s.events.foldl(s.unseen, (u, e) =>
      if (e.createdAt <= notAfter and not(seen.contains(e.id)) and u.select(k => k.id == e.id).length() == 0)
        u.append(e)
      else u),
  }

  /// page_ended (sync.rs:190-214).
  pure def pageEnded(j: SyncJudge, relay: int): { judge: SyncJudge, step: RelayStep, bound: bool } = {
    val s = j.syncs.nth(relay)
    val full = s.events.length() >= MAX_BATCH_ITEMS
    val nextPage = nextPageUntil(s.events, s.until, j.since, j.notAfter)
    val drained = addUnseen(j.seen, j.notAfter, s)
    val advance = full and drained.unseen.length() < MAX_BATCH_ITEMS and drained.pages < j.maxSyncPages
    val finished = {
      judge: { ...j, syncs: j.syncs.replaceAt(relay, { ...drained, state: Finished }) },
      step: StepFinish(true),
      bound: false,
    }
    match nextPage {
      | NoUntil => finished
      | UntilAt(u) =>
        if (advance) {
          judge: { ...j, syncs: j.syncs.replaceAt(relay, {
            ...drained,
            until: UntilAt(u),
            sequence: drained.sequence + 1,
            pages: drained.pages + 1,
            frames: 0,
          }) },
          step: StepNextPage(u),
          bound: u == j.notAfter and oldestAt(s.events) > j.notAfter,
        } else finished
    }
  }

  /// end (sync.rs:253-263): an empty open page fails the relay, earlier pages included.
  pure def endRelay(j: SyncJudge, relay: int): SyncJudge =
    if (relay < j.syncs.length() and j.syncs.nth(relay).state == Open) {
      val s = j.syncs.nth(relay)
      if (s.events.length() == 0) { ...j, syncs: j.syncs.replaceAt(relay, { ...s, state: Failed }) }
      else { ...j, syncs: j.syncs.replaceAt(relay, { ...addUnseen(j.seen, j.notAfter, s), state: Finished }) }
    } else j

  pure def acceptsWrap(e: Event, recipient: int): bool =
    e.wellFormed and e.kind == GIFT_WRAP_KIND and has_recipient_tag(e, recipient)

  /// SyncJudge::accept_frame (sync.rs:217-249).
  pure def syncAccept(j: SyncJudge, relay: int, f: SyncFrame): { judge: SyncJudge, step: RelayStep, budgetInvalid: bool, bound: bool } = {
    val cont = { judge: j, step: StepContinue, budgetInvalid: false, bound: false }
    if (relay >= j.syncs.length()) { judge: j, step: StepFinish(false), budgetInvalid: false, bound: false }
    else if (j.syncs.nth(relay).state != Open) { judge: j, step: StepFinish(false), budgetInvalid: false, bound: false }
    else {
      val s = j.syncs.nth(relay)
      match f {
        | SGarbage => cont
        | SNotice(sub) => cont
        | SEose(sub) =>
          if (sub != s.sequence) cont
          else {
            val p = pageEnded(j, relay)
            { judge: p.judge, step: p.step, budgetInvalid: false, bound: p.bound }
          }
        | SClosed(sub) =>
          if (sub != s.sequence) cont
          else { judge: endRelay(j, relay), step: StepFinish(false), budgetInvalid: false, bound: false }
        | SEvent(ev) =>
          if (ev.sub != s.sequence) cont
          else {
            val s2 = {
              ...s,
              frames: s.frames + 1,
              events: if (acceptsWrap(ev.event, j.recipient)) s.events.append(ev.event) else s.events,
            }
            val j2 = { ...j, syncs: j.syncs.replaceAt(relay, s2) }
            if (s2.frames >= MAX_BATCH_ITEMS) {
              val p = pageEnded(j2, relay)
              { judge: p.judge, step: p.step, budgetInvalid: s2.events.length() < s2.frames, bound: p.bound }
            } else { judge: j2, step: StepContinue, budgetInvalid: false, bound: false }
          }
      }
    }
  }

  /// The round-robin selection of candidates (sync.rs:288-303).
  pure def roundRobin(lists: List[List[Event]]): List[Event] =
    range(0, MAX_BATCH_ITEMS).foldl(List(), (acc, i) =>
      lists.foldl(acc, (a, l) => if (a.length() < MAX_BATCH_ITEMS and i < l.length()) a.append(l.nth(i)) else a))

  /// Newest first, then id ascending (sync.rs:304-310).
  pure def before(a: Event, b: Event): bool =
    a.createdAt > b.createdAt or (a.createdAt == b.createdAt and a.id < b.id)

  pure def insertSorted(l: List[Event], e: Event): List[Event] = {
    val r = l.foldl({ out: List(), placed: false }, (acc, x) =>
      if (not(acc.placed) and before(e, x)) { out: acc.out.append(e).append(x), placed: true }
      else { out: acc.out.append(x), placed: acc.placed })
    if (r.placed) r.out else r.out.append(e)
  }

  /// A stable sort, as `sort_by`.
  pure def sortCandidates(l: List[Event]): List[Event] = l.foldl(List(), (s, e) => insertSorted(s, e))

  /// SyncJudge::candidates (sync.rs:275-312): ends every relay, then selects and sorts.
  pure def candidatesOf(j: SyncJudge): { judge: SyncJudge, result: CandResult } = {
    val ended = range(0, j.syncs.length()).foldl(j, (acc, r) => endRelay(acc, r))
    val lists = ended.syncs.foldl(List(), (ls, s) => if (s.state == Finished) ls.append(s.unseen) else ls)
    if (lists.length() == 0) { judge: ended, result: CandUnavailable }
    else { judge: ended, result: Candidates({ events: sortCandidates(roundRobin(lists)), notAfter: ended.notAfter }) }
  }

  // ---------------------------------------------------------------- sync window queries

  /// retryable_synced_at (sync_window.rs:18-28).
  pure def retryable_synced_at(nowSeconds: int, oldest: Retry, lb: Lookbacks): int = match oldest {
    | NoRetry => nowSeconds
    | RetryAt(o) => minInt(nowSeconds, o + lb.incrementalLookbackSeconds)
  }

  /// nostr_sync_since (sync_window.rs:32-41).
  pure def nostr_sync_since(nowSeconds: int, syncedAt: Retry, lb: Lookbacks): int = {
    val since = match syncedAt {
      | RetryAt(s) => if (s <= nowSeconds) s - lb.incrementalLookbackSeconds else nowSeconds - lb.lookbackSeconds
      | NoRetry => nowSeconds - lb.lookbackSeconds
    }
    maxInt(since, 0)
  }

  /// is_wrap_past_retry (sync_window.rs:47-50): strict comparison.
  pure def is_wrap_past_retry(createdAt: int, nowSeconds: int, lb: Lookbacks): bool =
    createdAt < nowSeconds - lb.lookbackSeconds

  // ---------------------------------------------------------------- slot accessors

  pure val EMPTY_JUDGE: Judge = { events: List(), acks: List() }
  pure val EMPTY_MANY: Many = { relays: List(), judges: List() }
  pure val EMPTY_SYNC: SyncJudge = {
    recipient: 0, since: 0, relays: List(), seen: Set(), maxSyncPages: 0, notAfter: I64_MAX, syncs: List(),
  }

  pure def hasJudge(s: JudgeSlot): bool = match s { | NoJudge => false | ActiveJudge(_) => true }
  pure def judgeOf(s: JudgeSlot): Judge = match s { | NoJudge => EMPTY_JUDGE | ActiveJudge(j) => j }
  pure def hasMany(s: ManySlot): bool = match s { | NoPublish => false | Publishing(_) => true }
  pure def manyOf(s: ManySlot): Many = match s { | NoPublish => EMPTY_MANY | Publishing(m) => m }
  pure def isSyncing(s: SyncSlot): bool = match s { | NoSync => false | Syncing(_) => true }
  pure def syncOf(s: SyncSlot): SyncJudge = match s { | NoSync => EMPTY_SYNC | Syncing(j) => j }

  // ---------------------------------------------------------------- actions

  action PublishJudge_new(events: List[Event]): bool = all {
    validDistinctWraps(events),
    judge' = ActiveJudge(newJudge(events)),
    judgeLast' = NoJudgeFrame,
    many' = many,
    manyLast' = manyLast,
    sync' = sync,
    candidatesResult' = candidatesResult,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  action PublishJudge_accept_frame(frame: PubFrame): bool = all {
    hasJudge(judge),
    val j2 = judgeAccept(judgeOf(judge), frame)
    all {
      judge' = ActiveJudge(j2),
      judgeLast' = JudgedFrame({ frame: frame, before: judgeOf(judge), step: judgeStep(j2) }),
    },
    many' = many,
    manyLast' = manyLast,
    sync' = sync,
    candidatesResult' = candidatesResult,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  action publish_many_nostr_gift_wraps(gift_wraps: List[Delivery], relay_urls: List[int], limits: Limits): bool = all {
    parsed_gift_wraps(gift_wraps) != InvalidGiftWrapBatch,
    parsed_gift_wraps(gift_wraps) != InvalidGiftWrap,
    valid_relay_urls(relay_urls, limits.maxRelays),
    val events = match parsed_gift_wraps(gift_wraps) { | BatchOk(es) => es | _ => List() }
    many' = Publishing({ relays: relay_urls, judges: relay_urls.foldl(List(), (l, u) => l.append(newJudge(events))) }),
    manyLast' = NoManyFrame,
    judge' = judge,
    judgeLast' = judgeLast,
    sync' = sync,
    candidatesResult' = candidatesResult,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  action PublishMany_accept_frame(relay: int, frame: PubFrame): bool = all {
    hasMany(many),
    val r = manyAccept(manyOf(many), relay, frame)
    all {
      many' = Publishing(r.many),
      manyLast' = ManyFrame({ relay: relay, frame: frame, before: manyOf(many), step: r.step }),
    },
    judge' = judge,
    judgeLast' = judgeLast,
    sync' = sync,
    candidatesResult' = candidatesResult,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  action sync_nostr_gift_wraps(recipient_public_key: int, since: int, relay_urls: List[int], seen_event_ids: Set[int], limits: Limits): bool = all {
    is_public_key(recipient_public_key),
    safe_non_negative_integer(since),
    limits.maxSyncPages != 0,
    valid_relay_urls(relay_urls, limits.maxRelays),
    sync' = Syncing(newSyncJudge(recipient_public_key, since, relay_urls, seen_event_ids, limits)),
    candidatesResult' = NotAsked,
    judge' = judge,
    judgeLast' = judgeLast,
    many' = many,
    manyLast' = manyLast,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  action SyncJudge_not_after(latest: int): bool = all {
    isSyncing(sync),
    // Refilter drained pages and keep open events for paging. The previous
    // candidates result described the old bound, so query again for the new one.
    val j = syncOf(sync)
    val relays = j.syncs.foldl(List(), (acc, s) =>
      acc.append({ ...s, unseen: s.unseen.select(e => e.createdAt <= latest) }))
    all {
      sync' = Syncing({ ...j, notAfter: latest, syncs: relays }),
      candidatesResult' = NotAsked,
    },
    judge' = judge,
    judgeLast' = judgeLast,
    many' = many,
    manyLast' = manyLast,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  action SyncJudge_accept_frame(relay: int, frame: SyncFrame): bool = all {
    isSyncing(sync),
    val r = syncAccept(syncOf(sync), relay, frame)
    all {
      sync' = Syncing(r.judge),
      budgetClosedWithInvalid' = (budgetClosedWithInvalid or r.budgetInvalid),
      steppedToBound' = (steppedToBound or r.bound),
    },
    window' = window,
    candidatesResult' = candidatesResult,
    judge' = judge,
    judgeLast' = judgeLast,
    many' = many,
    manyLast' = manyLast,
  }

  action SyncJudge_relay_ended(relay: int): bool = all {
    isSyncing(sync),
    sync' = Syncing(endRelay(syncOf(sync), relay)),
    candidatesResult' = candidatesResult,
    judge' = judge,
    judgeLast' = judgeLast,
    many' = many,
    manyLast' = manyLast,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  action SyncJudge_candidates: bool = all {
    isSyncing(sync),
    val r = candidatesOf(syncOf(sync))
    all {
      sync' = Syncing(r.judge),
      candidatesResult' = r.result,
    },
    judge' = judge,
    judgeLast' = judgeLast,
    many' = many,
    manyLast' = manyLast,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
    window' = window,
  }

  /// The host's checkpoint after a sync (sync_window.rs): where the next sync may start given
  /// the oldest wrap it still retries, whether that wrap is past retry, and the next since.
  action sync_window_checkpoint(now_seconds: int, oldest_retryable_at: Retry, lookbacks: Lookbacks): bool = all {
    val syncedAt = retryable_synced_at(now_seconds, oldest_retryable_at, lookbacks)
    window' = Checkpointed({
      now: now_seconds,
      oldest: oldest_retryable_at,
      lookbacks: lookbacks,
      syncedAt: syncedAt,
      oldestPastRetry: match oldest_retryable_at {
        | NoRetry => false
        | RetryAt(o) => is_wrap_past_retry(o, now_seconds, lookbacks)
      },
      nextSince: nostr_sync_since(now_seconds, RetryAt(syncedAt), lookbacks),
    }),
    judge' = judge,
    judgeLast' = judgeLast,
    many' = many,
    manyLast' = manyLast,
    sync' = sync,
    candidatesResult' = candidatesResult,
    budgetClosedWithInvalid' = budgetClosedWithInvalid,
    steppedToBound' = steppedToBound,
  }

  // ---------------------------------------------------------------- domains

  /// Wallet policy uses nonnegative durations. Include zero and full-window overlap.
  pure val LOOKBACKS: Set[Lookbacks] = Set(
    { lookbackSeconds: 6, incrementalLookbackSeconds: 2 },
    { lookbackSeconds: 6, incrementalLookbackSeconds: 0 },
    { lookbackSeconds: 6, incrementalLookbackSeconds: 6 },
    { lookbackSeconds: 0, incrementalLookbackSeconds: 0 },
  )
  pure val RETRIES: Set[Retry] = Set(NoRetry, RetryAt(0), RetryAt(4), RetryAt(8), RetryAt(12))

  /// Event shapes: 0 valid for key 0, 1 valid for key 1, 2 forged for key 0 (structure fine,
  /// signature bad), 3 kind 1 for key 0, 4 malformed (event_from_value fails), 5 valid with p
  /// tags for both keys.
  pure def mkEvent(id: int, at: int, shape: int): Event = {
    id: id,
    createdAt: at,
    kind: if (shape == 3) 1 else GIFT_WRAP_KIND,
    ptags: if (shape == 1) Set(1) else if (shape == 5) Set(0, 1) else Set(0),
    wellFormed: shape != 4,
    authentic: shape != 2 and shape != 4,
  }

  pure val IDS: Set[int] = 0.to(1)
  pure val TIMES: Set[int] = 0.to(3)
  pure val EVENTS: Set[Event] =
    tuples(IDS, TIMES, 0.to(5)).map(t => mkEvent(t._1, t._2, t._3))

  pure val PUB_FRAMES: Set[PubFrame] =
    tuples(0.to(2), Set(true, false), Set(NoMsg, DupLower, DupMixed, DupNotPrefix, OtherMsg))
      .map(t => POk({ id: t._1, accepted: t._2, message: t._3 }))
      .union(Set(PIgnored))

  pure val JUDGE_BATCHES: Set[List[Event]] = Set(
    List(),
    List(mkEvent(0, 1, 0)),
    List(mkEvent(0, 1, 0), mkEvent(1, 2, 1)),
    List(mkEvent(0, 1, 0), mkEvent(0, 1, 0)),
    List(mkEvent(0, 1, 3)),
  )

  pure val PUBLISH_BATCHES: Set[List[Delivery]] = Set(
    List(),
    List({ event: mkEvent(0, 1, 0), recipient: 0 }),
    List({ event: mkEvent(0, 1, 0), recipient: 0 }, { event: mkEvent(1, 2, 1), recipient: 1 }),
    List({ event: mkEvent(0, 1, 0), recipient: 0 }, { event: mkEvent(0, 1, 0), recipient: 0 }),
    List({ event: mkEvent(0, 1, 0), recipient: 0 }, { event: mkEvent(1, 2, 1), recipient: 1 }, { event: mkEvent(2, 1, 0), recipient: 0 }),
    List({ event: mkEvent(0, 1, 0), recipient: 0 }, { event: mkEvent(1, 1, 0), recipient: -1 }),
    List({ event: mkEvent(0, 1, 1), recipient: 0 }),
    List({ event: mkEvent(0, 1, 3), recipient: 0 }),
    List({ event: mkEvent(0, 1, 2), recipient: 0 }),
  )

  pure val URL_LISTS: Set[List[int]] = Set(
    List(), List(0), List(0, 1), List(0, 0), List(0, INVALID_URL), List(0, 1, 2),
  )

  pure val SINCES: Set[int] = Set(-1, 0, 1, 2, MAX_SAFE_INTEGER + 1)
  pure val SEEN_SETS: Set[Set[int]] = Set(Set(), Set(0), Set(0, 1))

  /// Frames for a relay whose open page is subscription `sub`: every EVENT payload on it, EOSE,
  /// CLOSED, NOTICE and garbage, and frames for the previous (stale) subscription.
  pure def framesFor(sub: int): Set[SyncFrame] =
    EVENTS.map(e => SEvent({ sub: sub, event: e }))
      .union(Set(SEose(sub), SClosed(sub), SGarbage, SNotice(sub)))
      .union(Set(SEose(sub - 1), SClosed(sub - 1), SEvent({ sub: sub - 1, event: mkEvent(0, 1, 0) })))

  pure def subTop(j: SyncJudge, relay: int): int =
    if (relay < j.syncs.length()) j.syncs.nth(relay).sequence else 1

  // ---------------------------------------------------------------- init / step

  action init = all {
    judge' = NoJudge,
    judgeLast' = NoJudgeFrame,
    many' = NoPublish,
    manyLast' = NoManyFrame,
    sync' = NoSync,
    candidatesResult' = NotAsked,
    budgetClosedWithInvalid' = false,
    steppedToBound' = false,
    window' = NoWindow,
  }

  action step = any {
    // the publishing host and the sync-window checkpoint, one group beside the sync host
    any {
      nondet events = JUDGE_BATCHES.oneOf()
      PublishJudge_new(events),
      all {
        hasJudge(judge),
        nondet frame = PUB_FRAMES.oneOf()
        PublishJudge_accept_frame(frame),
      },
      nondet gift_wraps = PUBLISH_BATCHES.oneOf()
      nondet relay_urls = URL_LISTS.oneOf()
      nondet maxRelays = 0.to(2).oneOf()
      nondet maxSyncPages = 0.to(3).oneOf()
      publish_many_nostr_gift_wraps(gift_wraps, relay_urls, { maxRelays: maxRelays, maxSyncPages: maxSyncPages }),
      all {
        hasMany(many),
        nondet relay = 0.to(manyOf(many).judges.length()).oneOf()
        nondet frame = PUB_FRAMES.oneOf()
        PublishMany_accept_frame(relay, frame),
      },
      nondet now_seconds = Set(0, 10).oneOf()
      nondet oldest = RETRIES.oneOf()
      nondet lookbacks = LOOKBACKS.oneOf()
      sync_window_checkpoint(now_seconds, oldest, lookbacks),
    },
    // the sync host's lifecycle calls: start, not_after, a relay ending, candidates
    any {
      nondet recipient = (-1).to(1).oneOf()
      nondet since = SINCES.oneOf()
      nondet relay_urls = URL_LISTS.oneOf()
      nondet seen = SEEN_SETS.oneOf()
      nondet maxRelays = 0.to(2).oneOf()
      nondet maxSyncPages = 0.to(3).oneOf()
      sync_nostr_gift_wraps(recipient, since, relay_urls, seen, { maxRelays: maxRelays, maxSyncPages: maxSyncPages }),
      all {
        isSyncing(sync),
        nondet latest = 0.to(4).oneOf()
        SyncJudge_not_after(latest),
      },
      all {
        isSyncing(sync),
        nondet relay = 0.to(syncOf(sync).syncs.length()).oneOf()
        SyncJudge_relay_ended(relay),
      },
      SyncJudge_candidates,
    },
    // a relay delivers a frame
    all {
      isSyncing(sync),
      nondet relay = 0.to(syncOf(sync).syncs.length()).oneOf()
      nondet frame = framesFor(subTop(syncOf(sync), relay)).oneOf()
      SyncJudge_accept_frame(relay, frame),
    },
  }

  // ---------------------------------------------------------------- invariants: publish

  /// A decided acknowledgement never changes on a later frame; otherwise a relay's late
  /// contradictory OK would flip a wrap's delivery status.
  invariant first_ok_decides: bool = and {
    match judgeLast {
      | NoJudgeFrame => true
      | JudgedFrame(r) => r.before.acks.indices().forall(i =>
          not(isPending(r.before.acks.nth(i))) implies judgeOf(judge).acks.nth(i) == r.before.acks.nth(i))
    },
    match manyLast {
      | NoManyFrame => true
      | ManyFrame(r) => r.before.judges.indices().forall(k =>
          r.before.judges.nth(k).acks.indices().forall(i =>
            not(isPending(r.before.judges.nth(k).acks.nth(i))) implies manyOf(many).judges.nth(k).acks.nth(i) == r.before.judges.nth(k).acks.nth(i)))
    },
  }

  /// An OK for a pending event decides exactly that event's first slot, true when accepted or
  /// the message starts with "duplicate:" in any case; otherwise a saved wrap reads as refused.
  invariant ok_decides_its_slot: bool = match judgeLast {
    | NoJudgeFrame => true
    | JudgedFrame(r) => match r.frame {
        | PIgnored => judgeOf(judge).acks == r.before.acks
        | POk(o) => r.before.acks.indices().forall(i =>
            if (firstIndex(r.before.events, o.id).contains(i) and isPending(r.before.acks.nth(i)))
              judgeOf(judge).acks.nth(i) == Decided(o.accepted or o.message == DupLower or o.message == DupMixed)
            else judgeOf(judge).acks.nth(i) == r.before.acks.nth(i))
      }
  }

  /// A Finish from a judge means every event is acknowledged; otherwise the host closes the
  /// socket while wraps are still waiting for an answer.
  invariant judge_finish_means_all_acknowledged: bool = and {
    match judgeLast {
      | NoJudgeFrame => true
      | JudgedFrame(r) => r.step == StepFinish(false) implies allDecided(judgeOf(judge))
    },
    match manyLast {
      | NoManyFrame => true
      | ManyFrame(r) => r.step == StepFinish(false) implies
          (r.relay >= manyOf(many).judges.length() or allDecided(manyOf(many).judges.nth(r.relay)))
    },
  }

  /// Every relay gets a judge over the same batch with one slot per event; otherwise relay
  /// indices or event frames would refer to the wrong relay or batch.
  invariant judges_share_batch: bool = match many {
    | NoPublish => true
    | Publishing(m) => and {
        PublishMany_relay_urls(m).length() == m.judges.length(),
        m.judges.indices().forall(k => and {
          PublishJudge_event_frames(m.judges.nth(k)) == PublishMany_event_frames(m),
          m.judges.nth(k).acks.length() == m.judges.nth(k).events.length(),
        }),
      }
  }

  /// Acknowledgement counts are the number of relays with a positive OK per wrap, and the
  /// unavailable error means no relay accepted any wrap; and therefore the user is told a wrap
  /// was delivered only when some relay holds it.
  invariant counts_match_positive_acks: bool = match many {
    | NoPublish => true
    | Publishing(m) => match PublishMany_acknowledgements(m) {
        | CountsOk(c) => and {
            c.length() == m.judges.nth(0).events.length(),
            c.indices().forall(i => c.nth(i) == m.judges.select(j => j.acks.nth(i) == Decided(true)).length()),
          }
        | CountsUnavailable =>
            m.judges.indices().forall(k => m.judges.nth(k).acks.indices().forall(i => m.judges.nth(k).acks.nth(i) != Decided(true)))
      }
  }

  /// Durable exactly when every wrap has a positive count; otherwise the host stops waiting
  /// while a wrap is on no relay.
  invariant durable_iff_every_wrap_counted: bool = match many {
    | NoPublish => true
    | Publishing(m) =>
        m.judges.nth(0).events.length() > 0 implies
          (PublishMany_durable(m) iff (match PublishMany_acknowledgements(m) {
            | CountsOk(c) => c.indices().forall(i => c.nth(i) > 0)
            | CountsUnavailable => false
          }))
  }

  /// One publish or sync handles at most MAX_BATCH_ITEMS wraps and selects a valid relay list.
  invariant batch_and_relays_bounded: bool = and {
    match many {
      | NoPublish => true
      | Publishing(m) => and {
          m.judges.indices().forall(k => m.judges.nth(k).events.length() <= MAX_BATCH_ITEMS),
          m.relays.length() >= 1,
          m.relays.indices().forall(i => is_nostr_relay_url(m.relays.nth(i))),
          m.relays.indices().forall(i => m.relays.indices().forall(k => i < k implies m.relays.nth(i) != m.relays.nth(k))),
        }
    },
    match sync {
      | NoSync => true
      | Syncing(j) => and {
          SyncJudge_relay_urls(j).length() == j.syncs.length(),
          j.relays.length() >= 1,
          j.relays.indices().forall(i => is_nostr_relay_url(j.relays.nth(i))),
          j.relays.indices().forall(i => j.relays.indices().forall(k => i < k implies j.relays.nth(i) != j.relays.nth(k))),
        }
    },
    match candidatesResult {
      | Candidates(c) => c.events.length() <= MAX_BATCH_ITEMS
      | _ => true
    },
  }

  // ---------------------------------------------------------------- invariants: sync

  /// Each relay reads at most max_sync_pages pages, its subscription counter tracking the page;
  /// otherwise a flooding relay keeps the sync paging.
  invariant pages_within_cap: bool = match sync {
    | NoSync => true
    | Syncing(j) => j.syncs.indices().forall(r => and {
        j.syncs.nth(r).pages >= 1,
        j.syncs.nth(r).pages <= j.maxSyncPages,
        j.syncs.nth(r).sequence == j.syncs.nth(r).pages,
      })
  }

  /// An open page has used fewer than MAX_BATCH_ITEMS EVENT frames and holds no more wraps than
  /// frames; otherwise invalid frames would not count toward the close.
  invariant open_page_under_budget: bool = match sync {
    | NoSync => true
    | Syncing(j) => j.syncs.indices().forall(r =>
        j.syncs.nth(r).state == Open implies and {
          j.syncs.nth(r).frames < MAX_BATCH_ITEMS,
          j.syncs.nth(r).events.length() <= j.syncs.nth(r).frames,
        })
  }

  /// A closed relay holds no undrained page; otherwise a page's wraps would be lost or counted
  /// after the relay ended.
  invariant ended_relays_are_drained: bool = match sync {
    | NoSync => true
    | Syncing(j) => j.syncs.indices().forall(r => j.syncs.nth(r).state != Open implies j.syncs.nth(r).events == List())
  }

  /// A relay's unseen wraps are distinct and never in the caller's seen set; otherwise seen
  /// wraps crowd out unseen ones.
  invariant unseen_excludes_seen: bool = match sync {
    | NoSync => true
    | Syncing(j) => j.syncs.indices().forall(r => j.syncs.nth(r).unseen.indices().forall(i => and {
        not(j.seen.contains(j.syncs.nth(r).unseen.nth(i).id)),
        range(0, i).select(k => j.syncs.nth(r).unseen.nth(k).id == j.syncs.nth(r).unseen.nth(i).id).length() == 0,
      }))
  }

  /// A relay still on its first page is subscribed with exactly open_frame's request, the same
  /// for every relay; otherwise its frames would be judged against the wrong subscription.
  invariant first_page_matches_open_frame: bool = match sync {
    | NoSync => true
    | Syncing(j) => j.syncs.indices().forall(r =>
        j.syncs.nth(r).pages == 1 implies and {
          j.syncs.nth(r).sequence == SyncJudge_open_frame(j).sequence,
          j.syncs.nth(r).until == SyncJudge_open_frame(j).until,
        })
  }

  /// A wrap still retryable (not past retry) never holds the next sync start beyond the
  /// first-sync lookback, and the start is never in the future; otherwise a sender pins the scan
  /// with wraps retried forever.
  invariant window_hold_within_lookback: bool = match window {
    | NoWindow => true
    | Checkpointed(w) => and {
        w.syncedAt <= w.now,
        match w.oldest {
          | NoRetry => w.syncedAt == w.now
          | RetryAt(o) => not(w.oldestPastRetry) implies w.syncedAt >= w.now - w.lookbacks.lookbackSeconds
        },
        w.nextSince >= 0 and w.nextSince <= w.now,
      }
  }

  /// A requested older page never starts below since; otherwise paging walks past the window.
  invariant until_not_below_since: bool = match sync {
    | NoSync => true
    | Syncing(j) => j.syncs.indices().forall(r => match j.syncs.nth(r).until {
        | NoUntil => true
        | UntilAt(u) => u >= j.since
      })
  }

  /// Candidates are well-formed recipient-tagged gift wraps the caller has not seen, from a
  /// relay that finished; otherwise the wallet opens foreign or failed-relay wraps.
  invariant candidates_are_unseen_recipient_wraps: bool = match candidatesResult {
    | Candidates(c) => c.events.indices().forall(i => and {
        acceptsWrap(c.events.nth(i), syncOf(sync).recipient),
        not(syncOf(sync).seen.contains(c.events.nth(i).id)),
        syncOf(sync).syncs.indices().exists(r =>
          syncOf(sync).syncs.nth(r).state == Finished and
          syncOf(sync).syncs.nth(r).unseen.indices().exists(k => syncOf(sync).syncs.nth(r).unseen.nth(k) == c.events.nth(i))),
      })
    | _ => true
  }

  /// No candidate is dated after not_after as it stood when candidates ran; otherwise a sender
  /// can push wraps ahead of the newest-first window.
  invariant candidates_within_not_after: bool = match candidatesResult {
    | Candidates(c) => c.events.indices().forall(i => c.events.nth(i).createdAt <= c.notAfter)
    | _ => true
  }

  /// Candidates are newest first then by id, and fill the batch from the finished relays'
  /// unseen wraps; otherwise the wallet processes wraps in a nondeterministic or short order.
  invariant candidates_ordered_and_filled: bool = match candidatesResult {
    | Candidates(c) => and {
        c.events.indices().forall(i => i + 1 < c.events.length() implies not(before(c.events.nth(i + 1), c.events.nth(i)))),
        c.events.length() == minInt(MAX_BATCH_ITEMS,
          syncOf(sync).syncs.foldl(0, (n, s) => if (s.state == Finished) n + s.unseen.length() else n)),
      }
    | _ => true
  }

  /// Once candidates ran no relay is open, and the unavailable error comes exactly when every
  /// relay failed; otherwise the wallet reports an outage while a relay answered.
  invariant unavailable_iff_all_failed: bool = match candidatesResult {
    | NotAsked => true
    | CandUnavailable => syncOf(sync).syncs.indices().forall(r => syncOf(sync).syncs.nth(r).state == Failed)
    | Candidates(_) => and {
        syncOf(sync).syncs.indices().forall(r => syncOf(sync).syncs.nth(r).state != Open),
        syncOf(sync).syncs.indices().exists(r => syncOf(sync).syncs.nth(r).state == Finished),
      }
  }

  // ---------------------------------------------------------------- observations

  /// A standalone judge saw every event of a non-empty batch acknowledged and finished.
  observation judge_fully_acknowledged: bool = match judgeLast {
    | JudgedFrame(r) => r.step == StepFinish(false) and judgeOf(judge).events.length() > 0
    | NoJudgeFrame => false
  }

  /// A relay refused an event outright.
  observation judge_refusal_recorded: bool =
    judgeOf(judge).acks.indices().exists(i => judgeOf(judge).acks.nth(i) == Decided(false))

  /// A false OK with a "duplicate:" message decided a pending event as accepted.
  observation duplicate_refusal_accepted: bool = match judgeLast {
    | JudgedFrame(r) => match r.frame {
        | POk(o) => not(o.accepted) and isDuplicateMessage(o.message) and
            firstIndex(r.before.events, o.id).exists(i => isPending(r.before.acks.nth(i)))
        | PIgnored => false
      }
    | NoJudgeFrame => false
  }

  /// A contradictory later OK arrived for an already decided event.
  observation contradictory_ok_ignored: bool = match judgeLast {
    | JudgedFrame(r) => match r.frame {
        | POk(o) => firstIndex(r.before.events, o.id).exists(i =>
            r.before.acks.nth(i) == Decided(not(o.accepted or isDuplicateMessage(o.message))))
        | PIgnored => false
      }
    | NoJudgeFrame => false
  }

  /// Every wrap of a publish has been accepted by some relay.
  observation publish_durable: bool = match many {
    | Publishing(m) => m.judges.nth(0).events.length() > 0 and PublishMany_durable(m)
    | NoPublish => false
  }

  /// Some wrap is counted while another has no positive acknowledgement yet.
  observation publish_partially_counted: bool = match many {
    | Publishing(m) => match PublishMany_acknowledgements(m) {
        | CountsOk(c) => c.indices().exists(i => c.nth(i) == 0)
        | CountsUnavailable => false
      }
    | NoPublish => false
  }

  /// Every relay decided every wrap and none accepted any: the publish is unavailable.
  observation publish_relays_unavailable: bool = match many {
    | Publishing(m) => m.judges.nth(0).events.length() > 0 and
        m.judges.indices().forall(k => allDecided(m.judges.nth(k))) and
        PublishMany_acknowledgements(m) == CountsUnavailable
    | NoPublish => false
  }

  /// A frame for a relay index outside the selection finished it without effect.
  observation stray_relay_frame_finished: bool = match manyLast {
    | ManyFrame(r) => r.relay >= r.before.judges.length()
    | NoManyFrame => false
  }

  /// A relay advanced to a second page.
  observation sync_page_advanced: bool = match sync {
    | Syncing(j) => j.syncs.indices().exists(r => j.syncs.nth(r).pages > 1)
    | NoSync => false
  }

  /// A relay finished at the page cap after paging.
  observation page_cap_reached: bool = match sync {
    | Syncing(j) => j.maxSyncPages > 1 and
        j.syncs.indices().exists(r => j.syncs.nth(r).state == Finished and j.syncs.nth(r).pages == j.maxSyncPages)
    | NoSync => false
  }

  /// A relay finished successfully with no unseen wraps (an empty EOSE).
  observation relay_finished_empty: bool = match sync {
    | Syncing(j) => j.syncs.indices().exists(r => j.syncs.nth(r).state == Finished and j.syncs.nth(r).unseen == List())
    | NoSync => false
  }

  /// A relay failed on an empty page although earlier pages had found unseen wraps.
  observation relay_failed_despite_earlier_pages: bool = match sync {
    | Syncing(j) => j.syncs.indices().exists(r => j.syncs.nth(r).state == Failed and j.syncs.nth(r).unseen.length() > 0)
    | NoSync => false
  }

  /// A relay failed outright.
  observation relay_failed: bool = match sync {
    | Syncing(j) => j.syncs.indices().exists(r => j.syncs.nth(r).state == Failed)
    | NoSync => false
  }

  /// The EVENT budget closed a page that held fewer wraps than frames.
  observation budget_closed_with_invalid_frames: bool = budgetClosedWithInvalid

  /// A page of future-dated wraps advanced straight to not_after.
  observation future_wraps_stepped_to_bound: bool = steppedToBound

  /// Candidates were returned.
  observation candidates_returned: bool = match candidatesResult {
    | Candidates(c) => c.events.length() > 0
    | _ => false
  }

  /// Candidates failed because every relay failed.
  observation candidates_unavailable: bool = candidatesResult == CandUnavailable

  /// The same id came back from two relays and took two candidate slots.
  observation cross_relay_duplicate_candidate: bool = match candidatesResult {
    | Candidates(c) => c.events.indices().exists(i => c.events.indices().exists(k => i < k and c.events.nth(i).id == c.events.nth(k).id))
    | _ => false
  }

  /// The host checkpoint held the sync window back for a retryable wrap.
  observation window_held_back: bool = match window {
    | Checkpointed(w) => w.syncedAt < w.now and not(w.oldestPastRetry)
    | NoWindow => false
  }

  /// The oldest retryable wrap had aged past retry.
  observation wrap_past_retry: bool = match window {
    | Checkpointed(w) => w.oldestPastRetry
    | NoWindow => false
  }

  /// A structurally valid but forged wrap was returned as a candidate.
  observation forged_candidate_returned: bool = match candidatesResult {
    | Candidates(c) => c.events.indices().exists(i => not(verify_event(c.events.nth(i))))
    | _ => false
  }
}
