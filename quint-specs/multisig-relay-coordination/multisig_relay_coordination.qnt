module multisig_relay_coordination {
  // One wallet directory. Integers stand for opaque identities (relays, Nostr keys, Stark signer
  // GUIDs, accounts, intents, event ids), never for signatures. Frame and package shapes abstract
  // the JSON decoder and the signature checks: text is not parsed here.

  // ---------------------------------------------------------------- constants (code values)
  pure val DAY = 86400
  pure val NOW = 1750000000
  pure val LOOKBACK = 30 * DAY             // NOSTR_SYNC_LOOKBACK_SECONDS
  pure val INCREMENTAL = 3 * DAY           // NOSTR_INCREMENTAL_LOOKBACK_SECONDS
  pure val FUTURE_SKEW = 3600              // NOSTR_WRAP_FUTURE_SKEW_SECONDS
  pure val MAX_BATCH_ITEMS = 50
  pure val MAX_CHECKPOINTS = 20            // generated/multisig.json maxCheckpoints
  pure val MAX_SEEN_EVENT_IDS = 200        // generated/multisig.json maxSeenEventIds
  pure val MAX_SYNC_SECONDS = 4102444800   // generated/multisig.json maxSyncSeconds
  pure val MAX_REMOVED_ACCOUNTS = 20
  pure val MAX_REMOVED_INTENTS = 100
  pure val APPLICATION_DATA_LIMIT = 32768
  pure val DEFAULT_RELAYS = List(0, 1)     // wss://relay.primal.net, wss://nos.lol
  pure val CUSTOM_RELAY = 2                // wss://relay.team.example
  pure val NET = 0                         // the multisig's network
  pure val OWN_KEY = 0                     // the wallet's own Nostr key
  pure val SLOTS = Set(0, 1)               // two sync plans a host may hold at once
  pure val ACCOUNTS = Set(0, 1)            // stored multisig records
  pure val INTENTS = Set(0, 1, 2, 3)

  // ---------------------------------------------------------------- generic helpers
  pure def imin(a: int, b: int): int = if (a < b) a else b
  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def inList(l: List[int], v: int): bool = l.foldl(false, (b, x) => b or x == v)
  pure def listSet(l: List[int]): Set[int] = l.foldl(Set(), (acc, x) => acc.union(Set(x)))
  /// Stable first-occurrence dedup, then truncate (record_sync, record_removed_intent).
  pure def uniqCap(xs: List[int], cap: int): List[int] = {
    val u = xs.foldl(List(), (a, x) => if (inList(a, x)) a else a.append(x))
    u.slice(0, imin(cap, u.length()))
  }
  pure def isUnique(xs: List[int]): bool = xs.foldl(List(), (a, x) => if (inList(a, x)) a else a.append(x)) == xs

  // ---------------------------------------------------------------- relay preference
  type RelayPref = Defaults | Custom(int)
  /// coordination_relay_urls: one custom relay replaces the defaults.
  pure def coordination_relay_urls(pref: RelayPref): List[int] = match pref {
    | Defaults => DEFAULT_RELAYS
    | Custom(r) => List(r)
  }
  /// The host's raw relay text, abstracted to the classes normalize_relay_url tells apart.
  type RawUrl = RawEmpty | RawBlank | RawCanonical | RawPadded | RawInsecureWs | RawMalformed
  /// normalize_relay_url accepts these; ws:// and noncanonical spellings are refused.
  pure def normalize_ok(raw: RawUrl): bool = match raw {
    | RawInsecureWs => false
    | RawMalformed => false
    | _ => true
  }
  /// The preference normalize_relay_url returns: empty after js_trim resets the defaults.
  pure def normalize_relay_url(raw: RawUrl): RelayPref = match raw {
    | RawEmpty => Defaults
    | RawBlank => Defaults
    | _ => Custom(CUSTOM_RELAY)
  }
  /// is_relay_url / secure: the selected relays are canonical wss endpoints.
  pure def is_relay_url(r: int): bool = r == 0 or r == 1 or r == CUSTOM_RELAY

  // ---------------------------------------------------------------- coordination file
  type CP = { acct: int, ids: List[int], urls: List[int], at: int }
  type Removed = { acct: int, ids: List[int] }
  type Disk = { relay: RelayPref, cps: List[CP], held: List[int], removals: List[Removed] }

  /// is_checkpoint: valid account, unique bounded ids, 1-2 distinct valid relays, bounded time.
  pure def is_checkpoint(c: CP): bool = and {
    ACCOUNTS.contains(c.acct),
    c.ids.length() <= MAX_SEEN_EVENT_IDS,
    isUnique(c.ids),
    c.ids.foldl(true, (b, x) => b and x >= 0),
    c.urls.length() >= 1,
    c.urls.length() <= 2,
    isUnique(c.urls),
    c.urls.foldl(true, (b, r) => b and is_relay_url(r)),
    c.at >= 0,
    c.at <= MAX_SYNC_SECONDS,
  }
  /// checkpoint: the first entry for exactly this account and ordered relay list.
  pure def checkpoint(f: Disk, a: int, rs: List[int]): List[CP] = {
    val m = f.cps.select(c => c.acct == a and c.urls == rs)
    m.slice(0, imin(1, m.length()))
  }
  /// record_sync: merge old ids only when the account's FIRST checkpoint has the same relays.
  pure def record_sync(f: Disk, c: CP): Disk = {
    val old = f.cps.select(x => x.acct == c.acct)
    val ids = if (old.length() > 0 and old.nth(0).urls == c.urls) c.ids.concat(old.nth(0).ids) else c.ids
    val cps = List({ ...c, ids: uniqCap(ids, MAX_SEEN_EVENT_IDS) }).concat(f.cps.select(x => x.acct != c.acct))
    if (is_checkpoint(c)) { ...f, cps: cps.slice(0, imin(MAX_CHECKPOINTS, cps.length())) } else f
  }
  /// record_removed_intent: intent first in its account list, account first, both capped.
  pure def apply_removed_intent(f: Disk, a: int, id: int): Disk = {
    val prior = f.removals.select(x => x.acct == a)
    val olds = if (prior.length() > 0) prior.nth(0).ids.select(x => x != id) else List()
    val entry = { acct: a, ids: List(id).concat(olds).slice(0, imin(MAX_REMOVED_INTENTS, 1 + olds.length())) }
    val rs = List(entry).concat(f.removals.select(x => x.acct != a))
    { ...f, removals: rs.slice(0, imin(MAX_REMOVED_ACCOUNTS, rs.length())) }
  }
  pure def can_record_removed_intent(a: int, id: int): bool = ACCOUNTS.contains(a) and INTENTS.contains(id)
  pure def is_removed_intent(f: Disk, a: int, id: int): bool =
    f.removals.foldl(false, (b, e) => b or (e.acct == a and inList(e.ids, id)))

  // ---------------------------------------------------------------- contacts and trust
  type Card = { key: int, net: int, guid: int, no: int }   // guid -1: no Stark key
  pure val CONTACTS: List[Card] = List(
    { key: 0, net: 0, guid: 1, no: 0 },    // a card for the wallet's own key
    { key: 1, net: 0, guid: 1, no: 1 },    // co-signer
    { key: 2, net: 0, guid: 2, no: 2 },    // saved contact signing only in some snapshots
    { key: 1, net: 0, guid: 1, no: 3 },    // second card for the co-signer's key
    { key: 3, net: 1, guid: 1, no: 4 },    // co-signer on another network
    { key: 5, net: 0, guid: -1, no: 5 },   // saved contact without a Stark key
  )
  /// is_saved_nostr_contact
  pure def is_saved_nostr_contact(cs: List[Card], sender: int, n: int): bool =
    cs.foldl(false, (b, c) => b or (c.net == n and c.key == sender))
  /// is_saved_signer / is_coordination_signer: one card matches network, key and signer set.
  pure def is_saved_signer(cs: List[Card], sender: int, n: int, gs: Set[int]): bool =
    cs.foldl(false, (b, c) => b or (c.net == n and c.key == sender and c.guid >= 0 and gs.contains(c.guid)))
  /// coordination_recipients: first position per key, last card's value.
  pure def coordination_recipients(cs: List[Card], n: int, own: int, gs: Set[int]): List[Card] =
    cs.select(c => c.net == n and c.key != own and c.guid >= 0 and gs.contains(c.guid))
      .foldl(List(), (l, c) =>
        if (l.foldl(false, (b, x) => b or x.key == c.key))
          l.indices().fold(l, (acc, i) => if (l.nth(i).key == c.key) acc.replaceAt(i, c) else acc)
        else l.append(c))
  /// cosigner_recipients: the recipients' Nostr keys.
  pure def cosigner_recipients(n: int, gs: Set[int]): List[int] =
    coordination_recipients(CONTACTS, n, OWN_KEY, gs).foldl(List(), (l, c) => l.append(c.key))
  type AuthorityOpt = NoAuthority | Authority(Set[int])
  /// The stored multisig authority of each record (account 0 has one, account 1 none).
  pure def stored_authority(a: int): AuthorityOpt = if (a == 0) Authority(Set(1)) else NoAuthority

  // ---------------------------------------------------------------- relay events
  type Ident = IdMultisig | IdKey | IdMalformed
  type Pkg = { ident: Ident, sender: int, acct: int, intent: int, guids: Set[int], signer: int, proof: bool }
  type Auth = Forged | Unopenable | Opens(Pkg)
  type Event = { id: int, at: int, toMe: bool, auth: Auth }
  type Frame = Eose | Closed | Junk | EventFrame(Event)
  type LaneState = LOpen | LFinished | LFailed
  type Lane = { st: LaneState, page: List[Event], unseen: List[Event] }

  // ---------------------------------------------------------------- sync plan
  type OptInt = NoTime | Time(int)
  type Package = PIntent(Pkg) | PKey(Pkg)
  type Queued = { id: int, at: int, pkg: Package }
  type Pending = NoRead | Awaiting({ item: Queued, ticket: int })
  pure val noQueued: Queued = { id: -1, at: 0, pkg: PKey({ ident: IdMalformed, sender: -1, acct: -1, intent: -1, guids: Set(), signer: -1, proof: false }) }
  pure def awaited(pd: Pending): { item: Queued, ticket: int } = match pd { | NoRead => { item: noQueued, ticket: -1 } | Awaiting(w) => w }
  type Imp = { gen: int, queue: List[Queued], pending: Pending, receipted: List[int],
               unopened: List[int], intentIds: List[int], oldest: OptInt }
  type Stage = Unused | Relays | Importing | StDone | StAborted
  type Plan = { stage: Stage, acct: int, rs: List[int], now: int, since: int, seen: Set[int],
                notAfter: int, lanes: List[Lane], imp: Imp, wrote: List[CP] }
  pure val emptyImp: Imp = { gen: 0, queue: List(), pending: NoRead, receipted: List(),
                             unopened: List(), intentIds: List(), oldest: NoTime }
  pure val emptyPlan: Plan = { stage: Unused, acct: 0, rs: List(), now: 0, since: 0, seen: Set(),
                               notAfter: 0, lanes: List(), imp: emptyImp, wrote: List() }
  type Session = Locked | Unlocked(int)
  // sessGen/planGen: ghosts, the session generation at the last sync write and the generation of the plan that wrote it
  type StoredIntent = Absent | Present({ acct: int, guids: Set[int], signers: Set[int], bytes: int, viaSync: bool,
                                         sessGen: int, planGen: int })
  pure def session_gen(s: Session): int = match s { | Locked => -1 | Unlocked(g) => g }
  type ReadResult = ROk | RFinal | RRetry | RLocked
  type Read = { ticket: int, finished: bool, result: ReadResult }

  // ---------------------------------------------------------------- publish plan
  type Ack = NoAck | Acked(bool)
  type Report = NoReport | Reported({ recipients: int, relays: int, total: int })
  type Pub = { active: bool, time: int, wraps: List[int], guids: Set[int], rs: List[int],
               acks: List[List[Ack]], mark: bool, markRecorded: bool, report: Report }
  type PubFrame = POk({ wrap: int, accepted: bool, duplicate: bool }) | PJunk
  pure val noPub: Pub = { active: false, time: 0, wraps: List(), guids: Set(), rs: List(), acks: List(),
                          mark: false, markRecorded: false, report: NoReport }

  // ---------------------------------------------------------------- state
  var disk: Disk
  var plans: int -> Plan
  var session: Session
  var storeOk: bool                     // the wallet's stores read and write
  var intents: int -> StoredIntent
  var nextTicket: int                   // fresh identity of each handed-out read (Arc)
  var pub: Pub
  // ghosts
  type Delivery = { expected: Set[int], seenFrames: Set[(int, int)], acceptedWraps: Set[int] }
  pure def pending_delivery(recipients: List[int]): Delivery =
    { expected: recipients.indices(), seenFrames: Set(), acceptedWraps: Set() }
  var delivery: Delivery
  var everRemoved: Set[(int, int)]      // every (account, intent) ever recorded removed
  var resurrected: bool                 // a sync imported an intent once recorded removed
  type CheckpointExpectation = NoSyncYet | Written(CP) | WriteFailed(Disk)
  var expectedCheckpoint: CheckpointExpectation
  var ignoredLane: bool                 // a frame for a relay index outside the plan
  var merged: bool                      // a sync added a signer to an intent already stored
  var removedRefused: bool              // a sync settled a package because its intent was removed

  // ---------------------------------------------------------------- queries
  pure def relay_policy(f: Disk): (List[int], bool) = (coordination_relay_urls(f.relay), f.relay != Defaults)
  pure def sync_lookbacks: (int, int) = (LOOKBACK, INCREMENTAL)
  /// nostr_sync_since: a future checkpoint is ignored, never below zero.
  pure def sync_since(now: int, cp: List[CP]): int =
    imax(0, if (cp.length() > 0 and cp.nth(0).at <= now) cp.nth(0).at - sync_lookbacks._2 else now - sync_lookbacks._1)
  /// retryable_synced_at
  pure def retryable_synced_at(now: int, oldest: OptInt): int = match oldest {
    | NoTime => now
    | Time(o) => imin(now, o + INCREMENTAL)
  }

  // ---------------------------------------------------------------- relay judge (SyncJudge)
  /// add_unseen: keep dated, unseen wraps not already kept on this lane.
  pure def add_unseen(seen: Set[int], notAfter: int, ln: Lane): Lane =
    { ...ln, page: List(), unseen: ln.page.foldl(ln.unseen, (u, e) =>
        if (e.at <= notAfter and not(seen.contains(e.id)) and not(u.foldl(false, (b, k) => b or k.id == e.id))) u.append(e) else u) }
  /// end: an open lane keeps its page if it has one, and fails if it has none.
  pure def end_lane(seen: Set[int], notAfter: int, ln: Lane): Lane =
    if (ln.st != LOpen) ln
    else if (ln.page.length() == 0) { ...ln, st: LFailed }
    else { ...add_unseen(seen, notAfter, ln), st: LFinished }
  /// accept_frame on one lane (pages are never full in this model: the next page needs 50 events).
  pure def accept_lane(p: Plan, relay: int, f: Frame): Plan =
    if (relay < 0 or relay >= p.lanes.length()) p
    else {
      val ln = p.lanes.nth(relay)
      if (ln.st != LOpen) p
      else match f {
        | Junk => p
        | Eose => { ...p, lanes: p.lanes.replaceAt(relay, { ...add_unseen(p.seen, p.notAfter, ln), st: LFinished }) }
        | Closed => { ...p, lanes: p.lanes.replaceAt(relay, end_lane(p.seen, p.notAfter, ln)) }
        | EventFrame(e) => if (e.toMe) { ...p, lanes: p.lanes.replaceAt(relay, { ...ln, page: ln.page.append(e) }) } else p
      }
    }
  pure def relay_ended(p: Plan, relay: int): Plan =
    if (relay < 0 or relay >= p.lanes.length()) p
    else { ...p, lanes: p.lanes.replaceAt(relay, end_lane(p.seen, p.notAfter, p.lanes.nth(relay))) }
  pure def end_all(p: Plan): Plan = { ...p, lanes: p.lanes.foldl(List(), (l, ln) => l.append(end_lane(p.seen, p.notAfter, ln))) }
  /// candidates fails only when every relay failed.
  pure def candidates_ok(p: Plan): bool = p.lanes.foldl(false, (b, ln) => b or ln.st == LFinished)
  /// candidates: round-robin over finished lanes, up to 50 (newest-first sort not modeled).
  pure def candidates(p: Plan): List[Event] = {
    val most = p.lanes.foldl(0, (m, ln) => imax(m, ln.unseen.length()))
    range(0, most).foldl(List(), (acc, i) => p.lanes.foldl(acc, (a, ln) =>
      if (ln.st == LFinished and i < ln.unseen.length() and a.length() < MAX_BATCH_ITEMS) a.append(ln.unseen.nth(i)) else a))
  }

  // ---------------------------------------------------------------- sync import pure parts
  /// Importing::note: final or past retry is receipted once; otherwise holds back the checkpoint.
  pure def note(im: Imp, now: int, id: int, at: int, isFinal: bool): Imp =
    if (isFinal or at < now - LOOKBACK) { ...im, receipted: if (inList(im.receipted, id)) im.receipted else im.receipted.append(id) }
    else { ...im, oldest: match im.oldest { | NoTime => Time(at) | Time(o) => Time(imin(o, at)) } }
  type Triage = Settled(bool) | Enqueue(Package)
  /// triage / triage_intent
  pure def triage(acct: int, pkg: Pkg): Triage = match pkg.ident {
    | IdKey => if (is_saved_nostr_contact(CONTACTS, pkg.sender, NET) and pkg.acct == acct) Enqueue(PKey(pkg)) else Settled(true)
    | IdMalformed => Settled(true)
    | IdMultisig =>
        if (pkg.acct != acct or not(is_saved_signer(CONTACTS, pkg.sender, NET, pkg.guids))) Settled(true)
        else match stored_authority(acct) {
          | Authority(gs) => if (is_saved_signer(CONTACTS, pkg.sender, NET, gs)) Enqueue(PIntent(pkg)) else Settled(false)
          | NoAuthority => Enqueue(PIntent(pkg))
        }
  }
  pure def isKey(q: Queued): bool = match q.pkg { | PKey(_) => true | PIntent(_) => false }
  /// The open loop over unseen authentic candidates.
  pure def open_candidates(p: Plan, gen: int): Imp = {
    val im = candidates(p).foldl({ ...emptyImp, gen: gen }, (im, e) =>
      if (p.seen.contains(e.id)) im
      else match e.auth {
        | Forged => im
        | Unopenable => { ...im, unopened: im.unopened.append(e.id) }
        | Opens(pkg) => match triage(p.acct, pkg) {
            | Settled(fin) => note(im, p.now, e.id, e.at, fin)
            | Enqueue(pk) => { ...im, queue: im.queue.append({ id: e.id, at: e.at, pkg: pk }) }
          }
      })
    { ...im, queue: im.queue.select(q => isKey(q)).concat(im.queue.select(q => not(isKey(q)))) }
  }
  /// has_update over signer key sets (stored intents are collecting or ready here).
  pure def has_update(cur: StoredIntent, pkg: Pkg): bool = match cur {
    | Absent => true
    | Present(r) => not(r.signers.contains(pkg.signer))
  }
  pure def is_present(cur: StoredIntent): bool = match cur { | Absent => false | Present(_) => true }
  pure def snapshot_guids(cur: StoredIntent): Set[int] = match cur { | Absent => Set() | Present(r) => r.guids }
  pure def intent_bytes(cur: StoredIntent): int = match cur { | Absent => 0 | Present(r) => r.bytes }
  type Adv = { im: Imp, stopped: bool, ticket: int, removedHit: bool }
  /// advance_sync's queue loop: settle what needs no read, hand out the next read.
  pure def advance_queue(im0: Imp, now: int, ok: bool, f: Disk, ints: int -> StoredIntent, ticket: int): Adv =
    im0.queue.foldl({ im: { ...im0, queue: List() }, stopped: false, ticket: ticket, removedHit: false }, (s, q) =>
      if (s.stopped) { ...s, im: { ...s.im, queue: s.im.queue.append(q) } }
      else match q.pkg {
        | PKey(_) => { ...s, stopped: true, ticket: s.ticket + 1, im: { ...s.im, pending: Awaiting({ item: q, ticket: s.ticket }) } }
        | PIntent(pkg) =>
            if (not(ok)) { ...s, im: note(s.im, now, q.id, q.at, false) }
            else {
              val cur = ints.get(pkg.intent)
              val removed = not(is_present(cur)) and is_removed_intent(f, pkg.acct, pkg.intent)
              if (removed) { ...s, removedHit: true, im: note(s.im, now, q.id, q.at, true) }
              else if (not(pkg.proof) and not(has_update(cur, pkg))) { ...s, im: note(s.im, now, q.id, q.at, true) }
              else { ...s, stopped: true, ticket: s.ticket + 1, im: { ...s.im, pending: Awaiting({ item: q, ticket: s.ticket }) } }
            }
      })
  /// The checkpoint a finished sync writes: receipted then unseen unopened ids.
  pure def finish_checkpoint(p: Plan, im: Imp): CP =
    { acct: p.acct, ids: im.unopened.foldl(im.receipted, (l, x) => if (inList(l, x)) l else l.append(x)),
      urls: p.rs, at: imax(0, retryable_synced_at(p.now, im.oldest)) }
  /// The import of one dispatched package: (final?, intents after, aborted by lock?).
  pure def import_result(pkg: Package, r: ReadResult, ok: bool, f: Disk, ints: int -> StoredIntent, sessGen: int, planGen: int): { fin: bool, ints: int -> StoredIntent, locked: bool, imported: bool } =
    match pkg {
      | PKey(_) => match r {
          | RLocked => { fin: false, ints: ints, locked: true, imported: false }
          | ROk => { fin: ok, ints: ints, locked: false, imported: false }
          | _ => { fin: false, ints: ints, locked: false, imported: false }
        }
      | PIntent(p) =>
          if (not(ok)) { fin: false, ints: ints, locked: false, imported: false }
          else {
            val cur = ints.get(p.intent)
            if (not(is_present(cur)) and is_removed_intent(f, p.acct, p.intent)) { fin: true, ints: ints, locked: false, imported: false }
            else match r {
              | RLocked => { fin: false, ints: ints, locked: true, imported: false }
              | RFinal => { fin: true, ints: ints, locked: false, imported: false }
              | RRetry => { fin: false, ints: ints, locked: false, imported: false }
              | ROk => {
                  fin: not(p.proof),
                  ints: ints.set(p.intent, match cur {
                    | Absent => Present({ acct: p.acct, guids: p.guids, signers: Set(p.signer), bytes: 100, viaSync: true,
                                          sessGen: sessGen, planGen: planGen })
                    | Present(c) => Present({ ...c, signers: c.signers.union(Set(p.signer)), sessGen: sessGen, planGen: planGen })
                  }),
                  locked: false, imported: true }
            }
          }
    }

  // ---------------------------------------------------------------- publish pure parts
  pure def fresh_acks(nRelays: int, nWraps: int): List[List[Ack]] =
    range(0, nRelays).foldl(List(), (l, _r) => l.append(range(0, nWraps).foldl(List(), (w, _i) => w.append(NoAck))))
  /// NostrPublishPlan::wrap: one wrap per recipient, one judge per relay.
  pure def wrap_plan(recipients: List[int], gs: Set[int], rs: List[int], now: int, keyShared: bool): Pub =
    { active: true, time: now, wraps: recipients, guids: gs, rs: rs, acks: fresh_acks(rs.length(), recipients.length()),
      mark: keyShared, markRecorded: false, report: NoReport }
  /// PublishJudge::accept_frame: the first OK per wrap per relay wins; "duplicate:" counts as accepted.
  pure def accept_publish(p: Pub, relay: int, f: PubFrame): Pub =
    if (relay < 0 or relay >= p.acks.length()) p
    else match f {
      | PJunk => p
      | POk(o) =>
          if (o.wrap < 0 or o.wrap >= p.wraps.length()) p
          else {
            val row = p.acks.nth(relay)
            if (row.nth(o.wrap) != NoAck) p
            else { ...p, acks: p.acks.replaceAt(relay, row.replaceAt(o.wrap, Acked(o.accepted or o.duplicate))) }
          }
    }
  // Independent history of the first valid OK for each relay/wrap pair.
  // Read the input frame, never the judge's acknowledgement matrix.
  pure def track_frame(before: Delivery, rs: List[int], relay: int, frame: PubFrame): Delivery =
    match frame {
      | PJunk => before
      | POk(o) => {
        val pair = (relay, o.wrap)
        if (not(rs.indices().contains(relay)) or not(before.expected.contains(o.wrap))
            or before.seenFrames.contains(pair)) before
        else { ...before, seenFrames: before.seenFrames.union(Set(pair)),
               acceptedWraps: if (o.accepted or o.duplicate) before.acceptedWraps.union(Set(o.wrap))
                              else before.acceptedWraps }
      }
    }

  /// publish_counts: accepted acknowledgements per wrap.
  pure def ack_counts(p: Pub): List[int] =
    range(0, p.wraps.length()).foldl(List(), (l, i) => l.append(p.acks.foldl(0, (n, row) => if (row.nth(i) == Acked(true)) n + 1 else n)))
  pure def durable(p: Pub): bool =
    range(0, p.wraps.length()).foldl(true, (b, i) => b and p.acks.foldl(false, (a, row) => a or row.nth(i) == Acked(true)))
  pure def acknowledgements_ok(p: Pub): bool = ack_counts(p).foldl(false, (b, n) => b or n > 0)
  pure def outcome_report(p: Pub): Report = {
    val c = ack_counts(p)
    Reported({ recipients: c.foldl(0, (n, x) => if (x > 0) n + 1 else n), relays: c.foldl(0, (n, x) => n + x), total: c.length() })
  }

  // ---------------------------------------------------------------- actions
  action unchanged_ghosts = all {
    everRemoved' = everRemoved, resurrected' = resurrected, expectedCheckpoint' = expectedCheckpoint,
    ignoredLane' = ignoredLane, merged' = merged, removedRefused' = removedRefused,
  }

  /// WalletCore::coordination_sync_begin (SyncJudge::new + not_after).
  action WalletCore_coordination_sync_begin(slot: int, multisig_id: int, now: int): bool = all {
    session != Locked,
    ACCOUNTS.contains(multisig_id),
    storeOk,
    val rs = coordination_relay_urls(disk.relay)
    val cp = checkpoint(disk, multisig_id, rs)
    plans' = plans.set(slot, { ...emptyPlan, stage: Relays, acct: multisig_id, rs: rs, now: now,
                               since: sync_since(now, cp),
                               seen: cp.foldl(Set(), (acc, c) => acc.union(listSet(c.ids))),
                               notAfter: now + FUTURE_SKEW,
                               lanes: rs.foldl(List(), (l, _r) => l.append({ st: LOpen, page: List(), unseen: List() })) }),
    disk' = disk, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
    unchanged_ghosts,
  }

  /// NostrSyncPlan::accept_frame (delegates to SyncJudge::accept_frame); no stage or index check.
  action NostrSyncPlan_accept_frame(slot: int, relay: int, frame: Frame): bool = all {
    plans.get(slot).stage != Unused,
    plans' = plans.set(slot, accept_lane(plans.get(slot), relay, frame)),
    ignoredLane' = (ignoredLane or relay < 0 or relay >= plans.get(slot).lanes.length()),
    disk' = disk, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
    everRemoved' = everRemoved, resurrected' = resurrected, expectedCheckpoint' = expectedCheckpoint,
    merged' = merged, removedRefused' = removedRefused,
  }

  /// NostrSyncPlan::relay_ended (delegates to SyncJudge::relay_ended).
  action NostrSyncPlan_relay_ended(slot: int, relay: int): bool = all {
    plans.get(slot).stage != Unused,
    plans' = plans.set(slot, relay_ended(plans.get(slot), relay)),
    disk' = disk, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
    unchanged_ghosts,
  }

  /// The end of an advance: hand a read, or finish and write the checkpoint (errors ignored).
  action settle(slot: int, p: Plan, im: Imp, ints: int -> StoredIntent, mergedNow: bool, resurrectedNow: bool): bool = {
    val adv = advance_queue(im, p.now, storeOk, disk, ints, nextTicket)
    val done = not(adv.stopped)
    val cp = finish_checkpoint(p, adv.im)
    all {
      plans' = plans.set(slot, { ...p, stage: if (done) StDone else Importing, imp: adv.im,
                                 wrote: if (done and storeOk) List(cp) else p.wrote }),
      nextTicket' = adv.ticket,
      disk' = (if (done and storeOk) { ...record_sync(disk, cp), held: List() } else disk),
      expectedCheckpoint' = if (not(done)) expectedCheckpoint
                            else if (storeOk) Written(cp) else WriteFailed(disk),
      removedRefused' = (removedRefused or adv.removedHit),
      intents' = ints,
      merged' = (merged or mergedNow),
      resurrected' = (resurrected or resurrectedNow),
      session' = session, storeOk' = storeOk, pub' = pub, delivery' = delivery,
      everRemoved' = everRemoved, ignoredLane' = ignoredLane,
    }
  }

  /// WalletCore::coordination_sync_open: candidates() ends every lane even when it then fails.
  action WalletCore_coordination_sync_open(slot: int): bool = {
    val p = plans.get(slot)
    val ended = end_all(p)
    all {
      p.stage == Relays,
      match session {
        | Unlocked(g) =>
            if (candidates_ok(ended) and storeOk)
              settle(slot, { ...ended, stage: Importing }, open_candidates(ended, g), intents, false, false)
            else all {
              plans' = plans.set(slot, ended),
              disk' = disk, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
              unchanged_ghosts,
            }
        | Locked => all {
            plans' = plans.set(slot, ended),
            disk' = disk, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
            unchanged_ghosts,
          }
      },
    }
  }

  /// WalletCore::coordination_sync_import: only the exact pending read, driven to its end.
  action WalletCore_coordination_sync_import(slot: int, read: Read): bool = all {
    plans.get(slot).stage == Importing,
    plans.get(slot).imp.pending != NoRead,
    val p = plans.get(slot)
    val w = awaited(p.imp.pending)
    // A foreign read is refused first. For the right handle, a stale session
    // terminates even an unfinished read. A live caller may finish and retry it.
    if (read.ticket != w.ticket or (session == Unlocked(p.imp.gen) and not(read.finished))) all {
      plans' = plans, disk' = disk, session' = session, storeOk' = storeOk,
      intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery, unchanged_ghosts,
    } else apply_import(slot, p, w, read),
  }

  // The import of the accepted read's package: session check, import, note, then advance.
  action apply_import(slot: int, p: Plan, w: { item: Queued, ticket: int }, read: Read): bool = {
    val im = { ...p.imp, pending: NoRead }
    val res = import_result(w.item.pkg, read.result, storeOk, disk, intents, session_gen(session), im.gen)
    if (session != Unlocked(im.gen) or res.locked) all {
      plans' = plans.set(slot, { ...p, stage: StAborted, imp: im }),
      disk' = disk, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
      unchanged_ghosts,
    } else {
      val ids = match w.item.pkg {
        | PIntent(pk) => if (res.imported and not(inList(im.intentIds, pk.intent))) im.intentIds.append(pk.intent) else im.intentIds
        | PKey(_) => im.intentIds
      }
      val wasPresent = match w.item.pkg { | PIntent(pk) => is_present(intents.get(pk.intent)) | PKey(_) => false }
      val wasRemoved = match w.item.pkg { | PIntent(pk) => everRemoved.contains((pk.acct, pk.intent)) | PKey(_) => false }
      settle(slot, p, note({ ...im, intentIds: ids }, p.now, w.item.id, w.item.at, res.fin), res.ints,
             res.imported and wasPresent, res.imported and not(wasPresent) and wasRemoved)
    }
  }

  /// record_removed_intent under coordination::update (store failure leaves the file).
  action record_removed_intent(account_id: int, intent_id: int): bool = all {
    can_record_removed_intent(account_id, intent_id),
    storeOk,
    disk' = apply_removed_intent(disk, account_id, intent_id),
    everRemoved' = everRemoved.union(Set((account_id, intent_id))),
    plans' = plans, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
    resurrected' = resurrected, expectedCheckpoint' = expectedCheckpoint, ignoredLane' = ignoredLane,
    merged' = merged, removedRefused' = removedRefused,
  }

  /// WalletCore::set_nostr_relay_url
  action WalletCore_set_nostr_relay_url(raw: RawUrl): bool = all {
    session != Locked,
    normalize_ok(raw),
    storeOk,
    disk' = { ...disk, relay: normalize_relay_url(raw) },
    plans' = plans, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
    unchanged_ghosts,
  }

  /// WalletCore::share_multisig_intent: wraps the stored intent for its snapshot's co-signers.
  action WalletCore_share_multisig_intent(intent_id: int, now: int): bool = all {
    intent_id >= 0,                                 // nonempty and within MAX_INTENT_ID_LENGTH
    session != Locked,
    INTENTS.contains(intent_id),
    is_present(intents.get(intent_id)),
    cosigner_recipients(NET, snapshot_guids(intents.get(intent_id))).length() > 0,
    intent_bytes(intents.get(intent_id)) <= APPLICATION_DATA_LIMIT,
    delivery' = pending_delivery(cosigner_recipients(NET, snapshot_guids(intents.get(intent_id)))),
    pub' = wrap_plan(cosigner_recipients(NET, snapshot_guids(intents.get(intent_id))),
                     snapshot_guids(intents.get(intent_id)), coordination_relay_urls(disk.relay), now, false),
    disk' = disk, plans' = plans, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket,
    unchanged_ghosts,
  }

  /// NostrPublishPlan::wrap as key-share callers use it, with a key-share mark.
  action NostrPublishPlan_wrap(guids: Set[int], now: int, key_shared: bool): bool = {
    val recipients = cosigner_recipients(NET, guids)
    all {
      session != Locked,
      recipients.length() > 0,
      delivery' = pending_delivery(recipients),
      pub' = wrap_plan(recipients, guids, coordination_relay_urls(disk.relay), now, key_shared),
      disk' = disk, plans' = plans, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket,
      unchanged_ghosts,
    }
  }

  /// NostrPublishPlan::accept_frame
  action NostrPublishPlan_accept_frame(relay: int, frame: PubFrame): bool = all {
    pub.active,
    pub' = accept_publish(pub, relay, frame),
    delivery' = track_frame(delivery, pub.rs, relay, frame),
    disk' = disk, plans' = plans, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket,
    unchanged_ghosts,
  }

  /// NostrPublishPlan::outcome: repeatable; does not require durable; a key share records its mark.
  action NostrPublishPlan_outcome: bool = all {
    pub.active,
    acknowledgements_ok(pub),
    not(pub.mark) or storeOk,
    delivery' = delivery,
    pub' = { ...pub, report: outcome_report(pub), markRecorded: pub.markRecorded or pub.mark },
    disk' = disk, plans' = plans, session' = session, storeOk' = storeOk, intents' = intents, nextTicket' = nextTicket,
    unchanged_ghosts,
  }

  /// The wallet locks, or unlocks into a new session.
  action session_change(unlock: bool): bool = all {
    session' = if (unlock) match session { | Locked => Unlocked(nextTicket + 100) | Unlocked(g) => Unlocked(g + 1) } else Locked,
    nextTicket' = nextTicket + 1,
    disk' = disk, plans' = plans, storeOk' = storeOk, intents' = intents, pub' = pub, delivery' = delivery,
    unchanged_ghosts,
  }

  /// The stores become unreadable or full, or recover.
  action store_health(ok: bool): bool = all {
    storeOk' = ok,
    disk' = disk, plans' = plans, session' = session, intents' = intents, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
    unchanged_ghosts,
  }

  /// Another component deletes a stored intent (its removal path records the removal separately).
  action intent_deleted(intent_id: int): bool = all {
    intents' = intents.set(intent_id, Absent),
    disk' = disk, plans' = plans, session' = session, storeOk' = storeOk, nextTicket' = nextTicket, pub' = pub, delivery' = delivery,
    unchanged_ghosts,
  }

  action init = all {
    disk' = { relay: Defaults, cps: List(), held: List(7), removals: List() },
    plans' = SLOTS.mapBy(_s => emptyPlan),
    session' = Unlocked(1),
    storeOk' = true,
    intents' = Map(
      0 -> Present({ acct: 0, guids: Set(1), signers: Set(9), bytes: 100, viaSync: false, sessGen: 0, planGen: 0 }),
      1 -> Present({ acct: 1, guids: Set(1, 2), signers: Set(9), bytes: 100, viaSync: false, sessGen: 0, planGen: 0 }),
      2 -> Absent,
      3 -> Present({ acct: 1, guids: Set(1), signers: Set(9), bytes: 40000, viaSync: false, sessGen: 0, planGen: 0 })),
    nextTicket' = 10,
    pub' = noPub, delivery' = pending_delivery(List()),
    everRemoved' = Set(), resurrected' = false, expectedCheckpoint' = NoSyncYet, ignoredLane' = false,
    merged' = false, removedRefused' = false,
  }

  pure val PKGS: Set[Pkg] = Set(
    { ident: IdMultisig, sender: 1, acct: 0, intent: 2, guids: Set(1), signer: 1, proof: false },     // new, trusted
    { ident: IdMultisig, sender: 1, acct: 0, intent: 0, guids: Set(1), signer: 1, proof: false },     // adds a signer
    { ident: IdMultisig, sender: 1, acct: 0, intent: 2, guids: Set(1), signer: 7, proof: false },     // carries another signature
    { ident: IdMultisig, sender: 2, acct: 0, intent: 2, guids: Set(1, 2), signer: 2, proof: false },  // fails stored authority
    { ident: IdMultisig, sender: 2, acct: 0, intent: 2, guids: Set(1), signer: 2, proof: false },     // names a non-signer
    { ident: IdMultisig, sender: 4, acct: 0, intent: 2, guids: Set(1), signer: 4, proof: false },     // unknown sender
    { ident: IdMultisig, sender: 1, acct: 1, intent: 1, guids: Set(1, 2), signer: 1, proof: true },   // ready with proof
    { ident: IdMultisig, sender: 2, acct: 1, intent: 2, guids: Set(1, 2), signer: 2, proof: false },  // no stored authority
    { ident: IdKey, sender: 2, acct: 0, intent: 0, guids: Set(), signer: 2, proof: false },           // key offer
    { ident: IdKey, sender: 4, acct: 0, intent: 0, guids: Set(), signer: 4, proof: false },           // key from stranger
    { ident: IdMalformed, sender: 1, acct: 0, intent: 0, guids: Set(), signer: 1, proof: false },
  )
  pure val AUTHS: Set[Auth] = PKGS.map(p => Opens(p)).union(Set(Forged, Unopenable))
  pure val TIMES = Set(NOW - 31 * DAY, NOW - 5 * DAY, NOW + 10, NOW + FUTURE_SKEW, NOW + FUTURE_SKEW + 1)

  action step = any {
    nondet slot = SLOTS.oneOf()
    nondet a = (-1).to(1).oneOf()
    nondet t = Set(NOW, NOW + 60).oneOf()
    WalletCore_coordination_sync_begin(slot, a, t),
    nondet slot = SLOTS.oneOf()
    all {
      plans.get(slot).stage != Unused,
      nondet relay = (-1).to(2).oneOf()
      nondet ctl = Set(Eose, Closed, Junk, EventFrame({ id: 0, at: NOW, toMe: false, auth: Forged })).oneOf()
      NostrSyncPlan_accept_frame(slot, relay, ctl),
    },
    nondet slot = SLOTS.oneOf()
    all {
      plans.get(slot).stage != Unused,
      // out-of-range lanes are exercised by the control-frame arm: the index check precedes parsing
      nondet relay = 0.to(1).oneOf()
      nondet id = 0.to(2).oneOf()
      nondet at = TIMES.oneOf()
      nondet auth = AUTHS.oneOf()
      NostrSyncPlan_accept_frame(slot, relay, EventFrame({ id: id, at: at, toMe: true, auth: auth })),
    },
    nondet slot = SLOTS.oneOf()
    nondet relay = (-1).to(2).oneOf()
    NostrSyncPlan_relay_ended(slot, relay),
    nondet slot = SLOTS.oneOf()
    WalletCore_coordination_sync_open(slot),
    nondet slot = SLOTS.oneOf()
    all {
      plans.get(slot).stage == Importing,
      nondet tk = (nextTicket - 2).to(nextTicket).oneOf()
      nondet fin = Bool.oneOf()
      nondet res = Set(ROk, RFinal, RRetry, RLocked).oneOf()
      WalletCore_coordination_sync_import(slot, { ticket: tk, finished: fin, result: res }),
    },
    // Settings, publishing and the environment, offered together beside the sync host's calls.
    any {
      nondet a = (-1).to(1).oneOf()
      nondet id = (-1).to(3).oneOf()
      record_removed_intent(a, id),
      nondet raw = Set(RawEmpty, RawBlank, RawCanonical, RawPadded, RawInsecureWs, RawMalformed).oneOf()
      WalletCore_set_nostr_relay_url(raw),
      nondet id = (-1).to(3).oneOf()
      nondet t = Set(NOW, NOW + 60).oneOf()
      WalletCore_share_multisig_intent(id, t),
      nondet gs = Set(Set(1), Set(1, 2), Set(7)).oneOf()
      nondet ks = Bool.oneOf()
      nondet t = Set(NOW, NOW + 60).oneOf()
      NostrPublishPlan_wrap(gs, t, ks),
      all {
        pub.active,
        nondet relay = (-1).to(2).oneOf()
        nondet w = (-1).to(2).oneOf()
        nondet acc = Bool.oneOf()
        nondet dup = Bool.oneOf()
        nondet junk = Bool.oneOf()
        NostrPublishPlan_accept_frame(relay, if (junk) PJunk else POk({ wrap: w, accepted: acc, duplicate: dup })),
      },
      NostrPublishPlan_outcome,
      nondet u = Bool.oneOf()
      session_change(u),
      nondet ok = Bool.oneOf()
      store_health(ok),
      nondet i = INTENTS.oneOf()
      intent_deleted(i),
    },
  }

  // ---------------------------------------------------------------- invariants
  /// A receipt for an id only a forged wrap carried would make every later sync skip the genuine share.
  invariant forged_wraps_never_receipted: bool =
    SLOTS.forall(sl => {
      val p = plans.get(sl)
      listSet(p.imp.receipted).forall(id =>
        p.lanes.foldl(false, (b, ln) => b or ln.unseen.foldl(false, (c, e) => c or (e.id == id and e.auth != Forged))))
    })

  /// A read handed out for a package from a non-signer, another account, or outside stored authority lets strangers drive chain reads and imports.
  invariant reads_follow_trust: bool =
    SLOTS.forall(sl => {
      val p = plans.get(sl)
      match p.imp.pending {
        | NoRead => true
        | Awaiting(w) => match w.item.pkg {
            | PIntent(k) => k.acct == p.acct and is_saved_signer(CONTACTS, k.sender, NET, k.guids)
                and (match stored_authority(p.acct) { | NoAuthority => true | Authority(gs) => is_saved_signer(CONTACTS, k.sender, NET, gs) })
            | PKey(k) => k.acct == p.acct and is_saved_nostr_contact(CONTACTS, k.sender, NET)
          }
      }
    })

  /// An intent the person removed must not come back through a relay, or they see a deleted proposal reappear.
  invariant removed_intents_stay_out: bool = not(resurrected)

  /// Done is terminal even on write failure. Preserve the prior checkpoint and held
  /// entries on failure. On success, check the last write independently of later relay settings.
  invariant done_sync_recorded_checkpoint: bool = match expectedCheckpoint {
    | NoSyncYet => true
    | WriteFailed(previous) => disk.cps == previous.cps and disk.held == previous.held
    | Written(c) => disk.held == List() and disk.cps.length() > 0 and {
      val saved = disk.cps.head()
      saved.acct == c.acct and saved.at == c.at and saved.urls == c.urls
        and listSet(c.ids).subseteq(listSet(saved.ids))
    }
  }

  /// Stored checkpoints are valid and one per account, or a sync would resume from another account's window.
  invariant checkpoints_valid_and_unique: bool =
    disk.cps.foldl(true, (b, c) => b and is_checkpoint(c)) and
    disk.cps.indices().forall(i => disk.cps.indices().forall(j => i == j or disk.cps.nth(i).acct != disk.cps.nth(j).acct))

  /// A failed relay holds no events; a lane that dropped its events on ending would lose genuine shares.
  invariant failed_relays_hold_nothing: bool =
    SLOTS.forall(sl => plans.get(sl).lanes.foldl(true, (b, ln) =>
      b and (ln.st != LFailed or (ln.page.length() == 0 and ln.unseen.length() == 0))))

  /// Kept candidates are unseen and not dated past the skew, or far-future junk would crowd out real shares.
  invariant kept_candidates_unseen_and_dated: bool =
    SLOTS.forall(sl => {
      val p = plans.get(sl)
      p.lanes.foldl(true, (b, ln) => b and ln.unseen.foldl(true, (c, e) => c and e.at <= p.now + FUTURE_SKEW and not(p.seen.contains(e.id))))
    })

  /// A share wrapped for the own key, a duplicate key, another network or a non-signer leaks the package or overcounts deliveries.
  invariant share_recipients_eligible: bool =
    pub.wraps.indices().forall(i => {
      val k = pub.wraps.nth(i)
      k != OWN_KEY and is_saved_signer(CONTACTS, k, NET, pub.guids) and
        pub.wraps.indices().forall(j => i == j or pub.wraps.nth(j) != k)
    })

  /// A reported recipient without a relay acknowledgement tells the person a co-signer received a share it never did.
  invariant reported_recipients_acknowledged: bool = match pub.report {
    | NoReport => true
    | Reported(r) => r.recipients <= pub.wraps.indices().fold(0, (n, i) =>
        if (pub.acks.foldl(false, (a, row) => a or row.nth(i) == Acked(true))) n + 1 else n)
        and r.total == pub.wraps.length()
  }

  /// A sync that wrote intents into a session other than the one it opened in imports on behalf of a different unlock (e.g. after lock and re-unlock).
  invariant imports_bound_to_opening_session: bool =
    INTENTS.forall(i => match intents.get(i) {
      | Absent => true
      | Present(r) => r.sessGen == r.planGen
    })

  /// A custom relay must replace the defaults; an expanded selection would broadcast to relays the person opted out of.
  invariant relay_selection_never_expands: bool =
    SLOTS.forall(sl => {
      val rs = plans.get(sl).rs
      plans.get(sl).stage == Unused or rs == DEFAULT_RELAYS or rs == List(CUSTOM_RELAY)
    }) and (not(pub.active) or pub.rs == DEFAULT_RELAYS or pub.rs == List(CUSTOM_RELAY))

  /// Reporting durable while some wrap has no accepting relay lets the host close relays before a co-signer's share is stored.
  invariant durable_counts_every_wrap: bool =
    durable(pub) == (delivery.acceptedWraps == delivery.expected)

  /// A checkpoint written past a retryable wrap's window would make the next sync skip that wrap for good.
  invariant retry_window_covers_oldest: bool =
    SLOTS.forall(sl => {
      val p = plans.get(sl)
      match p.imp.oldest {
        | NoTime => true
        | Time(o) => p.stage != StDone or p.wrote.foldl(true, (b, c) => b and sync_since(p.now, List(c)) <= o)
      }
    })

  /// A key-share mark recorded with no relay acceptance marks a key shared that no co-signer holds.
  invariant key_mark_needs_acceptance: bool =
    not(pub.markRecorded) or pub.acks.foldl(false, (b, row) => b or row.foldl(false, (c, x) => c or x == Acked(true)))

  // ---------------------------------------------------------------- observations
  /// A custom relay replaced the defaults.
  observation custom_relay_selected: bool = relay_policy(disk)._2
  /// A sync handed the host a read to drive.
  observation read_awaited: bool = SLOTS.exists(sl => plans.get(sl).imp.pending != NoRead)
  /// A sync finished with a retryable package holding the checkpoint back.
  observation retry_held_back: bool = SLOTS.exists(sl => plans.get(sl).stage == StDone and plans.get(sl).imp.oldest != NoTime)
  /// A sync finished having receipted an authentic wrap that does not open.
  observation unopened_receipted: bool = SLOTS.exists(sl => plans.get(sl).stage == StDone and plans.get(sl).imp.unopened.length() > 0)
  /// A session change or lock stopped an importing sync.
  observation sync_aborted: bool = SLOTS.exists(sl => plans.get(sl).stage == StAborted)
  /// Every relay failed, so the sync cannot open.
  observation all_relays_failed: bool = SLOTS.exists(sl => {
    val p = plans.get(sl)
    p.stage == Relays and p.lanes.length() > 0 and p.lanes.foldl(true, (b, ln) => b and ln.st == LFailed)
  })
  /// A sync imported a new intent.
  observation new_intent_imported: bool = INTENTS.exists(i => match intents.get(i) { | Present(r) => r.viaSync | Absent => false })
  /// A sync added a signer to an intent already stored.
  observation signer_merged: bool = merged
  /// A sync settled a package because its intent had been removed.
  observation removed_intent_refused: bool = removedRefused
  /// A sync completed and its checkpoint is on disk.
  observation checkpoint_recorded: bool = disk.cps.length() > 0
  /// A frame for a relay index outside the plan was ignored.
  observation invalid_relay_ignored: bool = ignoredLane
  /// Some, but not all, wraps were accepted.
  observation partial_delivery: bool = pub.active and acknowledgements_ok(pub) and not(durable(pub))
  /// Every wrap was accepted by at least one relay.
  observation durable_delivery: bool = pub.active and pub.wraps.length() > 0 and durable(pub)
  /// A key-share mark was recorded before every wrap was accepted.
  observation key_mark_on_partial: bool = pub.markRecorded and not(durable(pub))
}
