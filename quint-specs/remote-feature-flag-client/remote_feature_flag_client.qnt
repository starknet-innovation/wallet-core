module remote_feature_flag_client {
  // Model of the signed remote feature-flag client (crates/wallet-core/src/flags/*,
  // crates/bramble-core/src/ffi_flags.rs). Two `FlagClient` instances (the FFI builds one per
  // `FeatureFlags::new`) share one storage directory: the state file and the bucket file
  // (mod.rs:65-67). The host supplies the clock, storage faults, HTTP outcomes and draws.
  //
  // Abstractions:
  //  * time is an integer clock in abstract units, keeping the order of the real constants:
  //    HTTP deadline 15 s < clock skew 5 min < refresh 30 min (client.rs:111-114, verify.rs:18).
  //  * a document text is a structural record of the facts verification inspects; JSON,
  //    base64url and Ed25519 are summarized as booleans (envelopeOk, sigOk, contractOk).
  //  * versions are integers; an unparseable target version is `BadVersion`.

  // ---------------------------------------------------------------- types
  type Rollout = NoRollout | RolloutAt(int)
  type Chains = AllChains | OnlyChains(Set[str])
  type VBound = NoBound | Bound(int)
  type Rule = { enabled: bool, chains: Chains, minVersion: VBound, maxVersion: VBound, rollout: Rollout }
  type OptRule = NoRule | SomeRule(Rule)
  type Payload = { channel: str, issued: int, expires: int, rules: str -> Rule, sequence: int }
  type OptPayload = NoPayload | SomePayload(Payload)
  type Doc = {
    name: str, keyId: str, envelopeOk: bool, sigOk: bool, schema: int, contractOk: bool,
    bytes: int, payload: Payload
  }
  type OptDoc = NoDoc | SomeDoc(Doc)
  type Verification = VOk(Payload) | VStale((str, Payload)) | VRejected(str)
  type OptVerification = NoVerdict | SomeVerdict(Verification)
  type State = { checkedAt: int, document: OptDoc, sequence: int }
  type LoadedRec = { accepted: OptPayload, payload: OptPayload, state: State }
  type LoadedOpt = NotLoaded | Loaded(LoadedRec)
  type BucketCache = Unread | ReadNone | ReadSome(int)
  type BucketOpt = NoBucket | SomeBucket(int)
  type Pending = Idle | PendingSince(int)
  type Client = { keys: Set[str], loaded: LoadedOpt, bucket: BucketCache, pending: Pending }
  type StateFile = SAbsent | SGarbage | SRecord(State)
  type BucketFile = BAbsent | BGarbage | BValue(int)
  type Faults = { stateRead: bool, stateWrite: bool, bucketRead: bool, bucketWrite: bool }
  type Body = NoBody | SomeBody(Doc)
  type Outcome = { status: int, body: Body }
  type TargetChain = NoChain | OnChain(str)
  type TargetVersion = NoVersion | BadVersion | Ver(int)
  type Targeting = { bucket: BucketOpt, chain: TargetChain, version: TargetVersion }
  type RemoteMode = KillOnly | Toggle
  type Known = { key: str, enabled: bool, mode: RemoteMode, localOverride: bool }
  type FlagValue = { key: str, on: bool }
  type SeqOpt = NoSeq | SomeSeq(int)
  type Source = Bundled | Remote
  type Snapshot = { flags: List[FlagValue], killed: Set[str], sequence: SeqOpt, source: Source }
  type SnapInfo = {
    snap: Snapshot, now: int, targeting: Targeting, applied: OptPayload, accepted: OptPayload,
    cacheBefore: BucketCache, fileBefore: BucketFile, readFailed: bool, draw: Draw,
    keys: Set[str], loadedAfter: bool
  }
  type SnapRec = NoSnap | Snap(SnapInfo)
  type BundledKey = { id: str, wellFormed: bool }
  type Policy = { trustedKeys: List[BundledKey] }
  type AnswerInfo = { result: str, floorBefore: int, docBefore: OptDoc, docAfter: OptDoc, seqAfter: int }
  type AnswerRec = NoAnswer | Answered(AnswerInfo)
  type VerdictInfo = { doc: Doc, minSeq: int, now: int, keys: Set[str], result: Verification }
  type VerdictRec = NoVerdictRec | VerdictSeen(VerdictInfo)
  type IssueInfo = { at: int, force: bool, checkedAt: int, pendingBefore: Pending }
  type IssueRec = NoIssue | Issued(IssueInfo)
  type Draw = NoDraw | Drew(int)
  type AnswerStep = { loaded: LoadedRec, result: str, verdict: OptVerification }
  type BucketStep = { cache: BucketCache, bucket: BucketOpt, file: BucketFile }

  // ---------------------------------------------------------------- constants
  pure val MAX_ROLLOUT: int = 10000                 // contract.rs:13
  pure val UNBIASED_LIMIT: int = 4294960000         // evaluate.rs:12
  pure val MAX_DRAWS: int = 64                      // evaluate.rs:14
  pure val MAX_BYTES: int = 16384                   // bramble-core flags.rs:52
  pure val CHANNEL: str = "production"              // bramble-core flags.rs:48
  pure val SCHEMA: int = 1
  pure val DEADLINE: int = 1                        // HTTP_DEADLINE_MS, abstract units
  pure val SKEW: int = 2                            // MAX_CLOCK_SKEW_MS, abstract units
  pure val REFRESH: int = 4                         // refresh_ms, abstract units
  pure val CLIENTS: Set[str] = Set("A", "B")
  pure val TIMES: Set[int] = 0.to(12)

  pure val CATALOG: List[Known] = [
    { key: "test.kill", enabled: true, mode: KillOnly, localOverride: false },
    { key: "test.local", enabled: true, mode: KillOnly, localOverride: true },
    { key: "test.toggle", enabled: false, mode: Toggle, localOverride: false },
    { key: "test.off", enabled: false, mode: KillOnly, localOverride: false },
  ]
  pure val CATALOG_KEYS: Set[str] = CATALOG.foldl(Set(), (s, k) => s.union(Set(k.key)))
  pure val LOCAL_KEYS: Set[str] =
    CATALOG.foldl(Set(), (s, k) => if (k.localOverride) s.union(Set(k.key)) else s)

  pure val PROD_POLICY: Policy = { trustedKeys: [{ id: "flags-test", wellFormed: true }] }
  pure val BROKEN_POLICY: Policy =
    { trustedKeys: [{ id: "flags-test", wellFormed: true }, { id: "Upper", wellFormed: false }] }
  pure val POLICIES: Set[Policy] = Set(PROD_POLICY, BROKEN_POLICY)

  pure val PLAIN: Rule = { enabled: true, chains: AllChains, minVersion: NoBound, maxVersion: NoBound, rollout: NoRollout }
  pure val KILL: Rule = { ...PLAIN, enabled: false }
  pure val P5: Payload = {
    channel: "production", issued: 1, expires: 8, sequence: 5,
    rules: Map("test.kill" -> KILL, "test.local" -> KILL,
               "test.toggle" -> { ...PLAIN, rollout: RolloutAt(5000) }, "x.unknown" -> PLAIN),
  }
  pure val P3: Payload = {
    channel: "production", issued: 0, expires: 5, sequence: 3,
    rules: Map("test.toggle" -> { ...PLAIN, chains: OnlyChains(Set("SN_SEPOLIA")) },
               "test.kill" -> { ...PLAIN, minVersion: Bound(2) }),
  }
  pure val P6: Payload = {
    channel: "production", issued: 6, expires: 12, sequence: 6,
    rules: Map("test.toggle" -> PLAIN, "test.local" -> KILL,
               "test.kill" -> { ...PLAIN, rollout: RolloutAt(0) }),
  }
  pure val PBETA: Payload = { channel: "beta", issued: 0, expires: 12, sequence: 7, rules: Map() }
  pure val GOOD: Doc = {
    name: "d5", keyId: "flags-test", envelopeOk: true, sigOk: true, schema: 1, contractOk: true,
    bytes: 900, payload: P5,
  }
  pure val D5: Doc = GOOD
  pure val D3: Doc = { ...GOOD, name: "d3", payload: P3 }
  pure val D6: Doc = { ...GOOD, name: "d6", payload: P6 }
  pure val D6_TAMPERED: Doc = { ...D6, name: "d6-tampered", sigOk: false }
  pure val D5_OTHER_KEY: Doc = { ...GOOD, name: "d5-other-key", keyId: "flags-other" }
  pure val D_BETA: Doc = { ...GOOD, name: "beta", payload: PBETA }
  pure val D_SCHEMA2: Doc = { ...D6, name: "schema2", schema: 2 }
  pure val D_INVALID: Doc = { ...D6, name: "invalid", contractOk: false }
  pure val D_BIG: Doc = { ...D6, name: "big", bytes: 16385 }
  pure val D_MALFORMED: Doc = { ...D6, name: "malformed", envelopeOk: false }
  pure val DOCS: Set[Doc] =
    Set(D5, D3, D6, D6_TAMPERED, D5_OTHER_KEY, D_BETA, D_SCHEMA2, D_INVALID, D_BIG, D_MALFORMED,
        { ...GOOD, name: "toggle-killed", payload: { ...P5, rules: Map("test.toggle" -> KILL, "test.off" -> PLAIN) } })

  pure val OUTCOMES: Set[Outcome] =
    tuples(Set(0, 200, 404), Set(NoBody).union(DOCS.map(d => SomeBody(d))))
      .map(t => { status: t._1, body: t._2 })
  pure val CHAIN_TARGETS: Set[TargetChain] = Set(NoChain, OnChain("SN_MAIN"), OnChain("SN_SEPOLIA"))
  pure val VERSION_TARGETS: Set[TargetVersion] = Set(NoVersion, BadVersion, Ver(1), Ver(3))
  pure val WORD_STREAMS: Set[List[int]] =
    Set([], [10000], [4294960000, 7], [4294967295, 4294960000, 12345], [4294967295])
  pure val DRAWS: Set[Draw] =
    Set(NoDraw, Drew(1), Drew(42), Drew(9999), Drew(10000)).union(WORD_STREAMS.map(w => drawBucket(w)))
  pure val TAMPERED_STATES: Set[StateFile] = Set(
    SAbsent, SGarbage,
    SRecord({ checkedAt: 12, document: NoDoc, sequence: 9 }),
    SRecord({ checkedAt: 0, document: SomeDoc(D5), sequence: 0 }),
    SRecord({ checkedAt: 0, document: SomeDoc(D6_TAMPERED), sequence: 6 }),
    SRecord({ checkedAt: 0, document: SomeDoc(D3), sequence: 3 }),
  )
  pure val TAMPERED_BUCKETS: Set[BucketFile] = Set(BAbsent, BGarbage, BValue(3), BValue(10000))
  pure val FAULTS: Set[Faults] =
    tuples(Set(false, true), Set(false, true), Set(false, true), Set(false, true))
      .map(t => { stateRead: t._1, stateWrite: t._2, bucketRead: t._3, bucketWrite: t._4 })

  pure val EMPTY_STATE: State = { checkedAt: 0, document: NoDoc, sequence: 0 }
  pure val EMPTY_LOADED: LoadedRec = { accepted: NoPayload, payload: NoPayload, state: EMPTY_STATE }

  // ---------------------------------------------------------------- state
  var clients: str -> Client          // FlagClient per FFI instance, client.rs:79-87
  var stateFile: StateFile            // policy.state_file
  var bucketFile: BucketFile          // policy.bucket_file
  var faults: Faults                  // host storage behaviour
  // ghosts
  var snaps: str -> SnapRec           // last snapshot each client returned
  var answers: str -> AnswerRec       // last answer each client handled with loaded state
  var verdicts: str -> VerdictRec     // last verify_document verdict each client produced
  var issues: str -> IssueRec         // last request each client handed out
  var ownHigh: str -> int             // highest sequence each client (since construction) accepted
  var durableFloor: SeqOpt            // sequence expected from the last successful file write
  var acceptedHigh: int               // highest sequence any client ever accepted
  var highBeforeLast: int             // acceptedHigh just before the latest acceptance
  var lastAcceptedSeq: int            // sequence of the latest acceptance

  // ---------------------------------------------------------------- pure helpers
  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def imin(a: int, b: int): int = if (a < b) a else b

  /// TrustedKeys::import (verify.rs:73-78): any malformed entry drops the whole set.
  pure def importKeys(policy: Policy): Set[str] =
    if (policy.trustedKeys.foldl(true, (ok, k) => ok and k.wellFormed))
      policy.trustedKeys.foldl(Set(), (s, k) => s.union(Set(k.id)))
    else Set()

  /// FlagClient::new (client.rs:90-98).
  pure def newClient(policy: Policy): Client =
    { keys: importKeys(policy), loaded: NotLoaded, bucket: Unread, pending: Idle }

  /// The signature checks parse_payload's caller must have passed (verify.rs:179-209).
  pure def signatureVerified(trusted: Set[str], doc: Doc): bool =
    doc.bytes <= MAX_BYTES and doc.envelopeOk and trusted.contains(doc.keyId) and doc.sigOk

  /// parse_payload (contract.rs:232-252): schema 1 and a contract-valid payload.
  pure def parsePayload(doc: Doc): OptPayload =
    if (doc.schema == SCHEMA and doc.contractOk) SomePayload(doc.payload) else NoPayload

  /// verify_document (verify.rs:164-232), in its refusal order.
  pure def verifyDocument(trusted: Set[str], channel: str, maxBytes: int, doc: Doc, minSeq: int, now: int): Verification =
    if (doc.bytes > maxBytes) VRejected("too-large")
    else if (not(doc.envelopeOk)) VRejected("malformed")
    else if (not(trusted.contains(doc.keyId))) VRejected("unknown-key")
    else if (not(doc.sigOk)) VRejected("bad-signature")
    else if (doc.schema != SCHEMA) VRejected("wrong-schema")
    else match parsePayload(doc) {
      | NoPayload => VRejected("malformed")
      | SomePayload(p) =>
        if (p.channel != channel) VRejected("wrong-channel")
        else if (p.sequence < minSeq) VRejected("rollback")
        else if (p.issued > now + SKEW) VStale(("not-yet-valid", p))
        else if (now >= p.expires) VStale(("expired", p))
        else VOk(p)
    }

  /// read_state + state_of (client.rs:305-343) when the read succeeds.
  pure def stateOf(file: StateFile, now: int): State = match file {
    | SAbsent => EMPTY_STATE
    | SGarbage => EMPTY_STATE
    | SRecord(s) =>
      val tooLong = match s.document { | NoDoc => false | SomeDoc(d) => d.bytes > MAX_BYTES }
      if (tooLong) EMPTY_STATE else { ...s, checkedAt: imin(s.checkedAt, now) }
  }

  /// current's verification of the stored copy (client.rs:276-298).
  pure def loadedFrom(trusted: Set[str], st: State, now: int): LoadedRec = match st.document {
    | NoDoc => { ...EMPTY_LOADED, state: st }
    | SomeDoc(d) => match verifyDocument(trusted, CHANNEL, MAX_BYTES, d, st.sequence, now) {
      | VOk(p) => { accepted: SomePayload(p), payload: SomePayload(p), state: st }
      | VStale(sp) => { accepted: SomePayload(sp._2), payload: NoPayload, state: st }
      | VRejected(r) => { ...EMPTY_LOADED, state: st }
    }
  }

  /// FlagClient::current (client.rs:273-301): load once; an unreadable store leaves it unloaded.
  pure def current(cl: Client, file: StateFile, f: Faults, now: int): Client = match cl.loaded {
    | Loaded(l) => cl
    | NotLoaded => if (f.stateRead) cl else { ...cl, loaded: Loaded(loadedFrom(cl.keys, stateOf(file, now), now)) }
  }

  pure def isLoaded(cl: Client): bool = match cl.loaded { | NotLoaded => false | Loaded(l) => true }
  pure def liveOf(cl: Client): LoadedRec = match cl.loaded { | NotLoaded => EMPTY_LOADED | Loaded(l) => l }

  /// refresh's throttle and outstanding-request test (client.rs:111-115).
  pure def canIssue(l: LoadedRec, pending: Pending, now: int, force: bool): bool =
    (force or now - l.state.checkedAt >= REFRESH) and
    match pending { | Idle => true | PendingSince(s) => now - s >= DEADLINE }

  /// answer's body filter (client.rs:145-149).
  pure def textOf(o: Outcome): Body = match o.body {
    | NoBody => NoBody
    | SomeBody(d) => if (o.status >= 200 and o.status < 300 and d.bytes <= MAX_BYTES) o.body else NoBody
  }

  /// answer's verdict handling (client.rs:150-175).
  pure def applyAnswer(l: LoadedRec, trusted: Set[str], text: Body, checkedAt: int, now: int): AnswerStep =
    val checkedOnly = { ...l, state: { ...l.state, checkedAt: checkedAt } }
    match text {
      | NoBody => { loaded: checkedOnly, result: "unreachable", verdict: NoVerdict }
      | SomeBody(d) =>
        val v = verifyDocument(trusted, CHANNEL, MAX_BYTES, d, l.state.sequence, now)
        match v {
          | VOk(p) => {
              loaded: { accepted: SomePayload(p), payload: SomePayload(p),
                        state: { checkedAt: checkedAt, document: SomeDoc(d), sequence: p.sequence } },
              result: "accepted", verdict: SomeVerdict(v) }
          | VStale(sp) => { loaded: checkedOnly, result: sp._1, verdict: SomeVerdict(v) }
          | VRejected(r) => { loaded: checkedOnly, result: r, verdict: SomeVerdict(v) }
        }
    }

  /// The record answer writes (client.rs:176-182).
  pure def recordOf(s: State): StateFile = SRecord({ ...s, checkedAt: imax(0, s.checkedAt) })

  /// draw_bucket (evaluate.rs:42-46): rejection sampling over at most 64 words.
  pure def drawBucket(words: List[int]): Draw =
    words.slice(0, imin(MAX_DRAWS, words.length())).foldl(NoDraw, (acc, w) => match acc {
      | NoDraw => if (w < UNBIASED_LIMIT) Drew(w % MAX_ROLLOUT) else NoDraw
      | Drew(b) => acc
    })

  /// install_bucket (client.rs:247-270).
  pure def installBucket(cache: BucketCache, file: BucketFile, f: Faults, draw: Draw): BucketStep =
    match cache {
      | ReadNone => { cache: cache, bucket: NoBucket, file: file }
      | ReadSome(b) => { cache: cache, bucket: SomeBucket(b), file: file }
      | Unread =>
        val stored = if (f.bucketRead) NoBucket else match file {
          | BValue(v) => if (v >= 0 and v < MAX_ROLLOUT) SomeBucket(v) else NoBucket
          | BAbsent => NoBucket
          | BGarbage => NoBucket
        }
        match stored {
          | SomeBucket(v) => { cache: ReadSome(v), bucket: stored, file: file }
          | NoBucket => match draw {
            | NoDraw => { cache: ReadNone, bucket: NoBucket, file: file }
            | Drew(b) =>
              if (b < MAX_ROLLOUT)
                { cache: ReadSome(b), bucket: SomeBucket(b), file: if (f.bucketWrite) file else BValue(b) }
              else { cache: ReadNone, bucket: NoBucket, file: file }
          }
        }
    }

  /// FlagPayload::rule (contract.rs:104-109).
  pure def ruleOf(p: Payload, key: str): OptRule =
    if (p.rules.keys().contains(key)) SomeRule(p.rules.get(key)) else NoRule

  /// flag_offset: FNV-1a over the key mod 10000, precomputed for the catalog keys.
  pure def flagOffset(key: str): int =
    if (key == "test.kill") 3381 else if (key == "test.local") 5972 else if (key == "test.toggle") 1441 else if (key == "test.off") 7334 else 0

  /// flag_bucket (evaluate.rs:36-38).
  pure def flagBucket(key: str, bucket: int): int = (bucket + flagOffset(key)) % MAX_ROLLOUT

  pure def versionMatches(r: Rule, v: TargetVersion): bool =
    if (r.minVersion == NoBound and r.maxVersion == NoBound) true
    else match v {
      | NoVersion => false
      | BadVersion => false
      | Ver(x) =>
        (match r.minVersion { | NoBound => true | Bound(m) => x >= m }) and
        (match r.maxVersion { | NoBound => true | Bound(m) => x <= m })
    }

  pure def ruleOn(key: str, r: Rule, tg: Targeting): bool =
    r.enabled and
    (match r.rollout {
      | NoRollout => true
      | RolloutAt(n) => match tg.bucket { | NoBucket => false | SomeBucket(b) => flagBucket(key, b) < n }
    }) and
    versionMatches(r, tg.version) and
    (match r.chains {
      | AllChains => true
      | OnlyChains(cs) => match tg.chain { | NoChain => false | OnChain(c) => cs.contains(c) }
    })

  pure def evalFlag(k: Known, payload: OptPayload, tg: Targeting): bool = match payload {
    | NoPayload => k.enabled
    | SomePayload(p) => match ruleOf(p, k.key) {
      | NoRule => k.enabled
      | SomeRule(r) =>
        if (r.enabled and r.rollout != NoRollout and tg.bucket == NoBucket) k.enabled
        else match k.mode {
          | Toggle => ruleOn(k.key, r, tg)
          | KillOnly => k.enabled and ruleOn(k.key, r, tg)
        }
    }
  }

  /// evaluate (evaluate.rs:80-106): every catalog flag, in catalog order.
  pure def evaluate(payload: OptPayload, tg: Targeting): List[FlagValue] =
    CATALOG.foldl([], (acc, k) => acc.append({ key: k.key, on: evalFlag(k, payload, tg) }))

  /// kills (evaluate.rs:109-120); its UTF-16 sort is not expressible over str, so it is a set.
  pure def killsOf(payload: OptPayload): Set[str] = match payload {
    | NoPayload => Set()
    | SomePayload(p) => CATALOG_KEYS.filter(key => match ruleOf(p, key) {
      | NoRule => false
      | SomeRule(r) => not(r.enabled)
    })
  }

  /// killed_defaults (evaluate.rs:124-132).
  pure def killedDefaults(ks: Set[str]): List[FlagValue] =
    CATALOG.foldl([], (acc, k) => acc.append({ key: k.key, on: k.enabled and not(ks.contains(k.key)) }))

  pure def currentPayload(payload: OptPayload, now: int): OptPayload = match payload {
    | NoPayload => NoPayload
    | SomePayload(p) => if (p.issued <= now + SKEW and now < p.expires) payload else NoPayload
  }

  /// snapshot_drawing's result (client.rs:213-242) from the loaded state and targeting.
  pure def snapshotOf(live: LoadedRec, now: int, tg: Targeting): Snapshot =
    val payload = currentPayload(live.payload, now)
    val effective = if (payload == NoPayload) live.accepted else payload
    val ks = killsOf(effective)
    {
      flags: if (payload == NoPayload) killedDefaults(ks) else evaluate(payload, tg),
      killed: LOCAL_KEYS.filter(k => ks.contains(k)),
      sequence: match payload { | NoPayload => NoSeq | SomePayload(p) => SomeSeq(p.sequence) },
      source: if (payload == NoPayload) Bundled else Remote,
    }

  // ---------------------------------------------------------------- actions
  action keepGhosts = all {
    snaps' = snaps, answers' = answers, verdicts' = verdicts, issues' = issues,
    ownHigh' = ownHigh, acceptedHigh' = acceptedHigh, highBeforeLast' = highBeforeLast,
    lastAcceptedSeq' = lastAcceptedSeq,
  }

  /// Models FlagClient::new(policy) and FeatureFlags::new(data_dir) (a client over the shared
  /// directory, restarted with empty memory).
  action FlagClient_new(c: str, policy: Policy): bool = all {
    clients' = clients.set(c, newClient(policy)),
    stateFile' = stateFile, bucketFile' = bucketFile, faults' = faults,
    snaps' = snaps.set(c, NoSnap), answers' = answers.set(c, NoAnswer),
    verdicts' = verdicts.set(c, NoVerdictRec), issues' = issues.set(c, NoIssue),
    ownHigh' = ownHigh.set(c, 0),
    durableFloor' = durableFloor, acceptedHigh' = acceptedHigh, highBeforeLast' = highBeforeLast, lastAcceptedSeq' = lastAcceptedSeq,
  }

  /// Models FlagClient::refresh(storage, now_ms, force) (client.rs:104-127).
  action FlagClient_refresh(c: str, now_ms: int, force: bool): bool = {
    val cl = current(clients.get(c), stateFile, faults, now_ms)
    val l = liveOf(cl)
    val issue = canIssue(l, cl.pending, now_ms, force)
    all {
      isLoaded(cl),
      clients' = clients.set(c, if (issue) { ...cl, pending: PendingSince(now_ms) } else cl),
      issues' = if (issue)
        issues.set(c, Issued({ at: now_ms, force: force, checkedAt: l.state.checkedAt, pendingBefore: cl.pending }))
        else issues,
      stateFile' = stateFile, bucketFile' = bucketFile, faults' = faults,
      snaps' = snaps, answers' = answers, verdicts' = verdicts, ownHigh' = ownHigh,
      durableFloor' = durableFloor, acceptedHigh' = acceptedHigh, highBeforeLast' = highBeforeLast, lastAcceptedSeq' = lastAcceptedSeq,
    }
  }

  /// Models FlagClient::answer(storage, outcome, now_ms) (client.rs:131-185).
  action FlagClient_answer(c: str, outcome: Outcome, now_ms: int): bool = {
    val cl0 = clients.get(c)
    // One serialized read, compare and write. Re-read even on failed responses.
    val cl1 = { ...cl0, pending: Idle }
    val disk = stateOf(stateFile, now_ms)
    val cached = liveOf(cl1)
    val l = if (not(isLoaded(cl1)) or disk.sequence > cached.state.sequence or
        (disk.sequence == cached.state.sequence and disk.document != cached.state.document))
      loadedFrom(cl1.keys, disk, now_ms) else cached
    val requestedAt = match cl0.pending { | Idle => now_ms | PendingSince(s) => s }
    val checkedAt = imax(requestedAt, disk.checkedAt)
    val st = applyAnswer(l, cl1.keys, textOf(outcome), checkedAt, now_ms)
    val ok = not(faults.stateRead)
    val accepted = ok and st.result == "accepted"
    val seq = st.loaded.state.sequence
    // A replacement that fails verification cannot evict a previously verified cache.
    val nextCache = if (st.loaded.accepted == NoPayload and cached.accepted != NoPayload)
      cached else st.loaded
    all {
      clients' = clients.set(c, if (ok) { ...cl1, loaded: Loaded(nextCache) } else cl1),
      stateFile' = if (ok and not(faults.stateWrite)) recordOf(st.loaded.state) else stateFile,
      bucketFile' = bucketFile, faults' = faults, snaps' = snaps,
      answers' = if (ok)
        answers.set(c, Answered({ result: st.result, floorBefore: l.state.sequence,
                                  docBefore: l.state.document, docAfter: st.loaded.state.document,
                                  seqAfter: seq }))
        else answers,
      match st.verdict {
        | NoVerdict => verdicts' = verdicts
        | SomeVerdict(v) => match textOf(outcome) {
          | NoBody => verdicts' = verdicts
          | SomeBody(d) => if (ok) verify_document(c, d, l.state.sequence, now_ms, l.state, v)
                           else verdicts' = verdicts
        }
      },
      issues' = issues,
      ownHigh' = if (accepted) ownHigh.set(c, imax(ownHigh.get(c), seq)) else ownHigh,
      durableFloor' = if (ok and not(faults.stateWrite))
        SomeSeq(match st.verdict { | SomeVerdict(v) => match v { | VOk(p) => p.sequence | _ => l.state.sequence } | NoVerdict => l.state.sequence })
        else durableFloor,
      acceptedHigh' = if (accepted) imax(acceptedHigh, seq) else acceptedHigh,
      highBeforeLast' = if (accepted) acceptedHigh else highBeforeLast,
      lastAcceptedSeq' = if (accepted) seq else lastAcceptedSeq,
    }
  }

  /// Models FlagClient::snapshot_drawing(storage, chain, version, now_ms, draw), and through
  /// `draw = drawBucket(words)` FlagClient::snapshot and FeatureFlags::snapshot (client.rs:188-270).
  action FlagClient_snapshot_drawing(c: str, chain: TargetChain, version: TargetVersion, now_ms: int, draw: Draw): bool = {
    val cl0 = clients.get(c)
    val ib = installBucket(cl0.bucket, bucketFile, faults, draw)
    val cl1 = current({ ...cl0, bucket: ib.cache }, stateFile, faults, now_ms)
    val live = liveOf(cl1)
    val tg = { bucket: ib.bucket, chain: chain, version: version }
    all {
      clients' = clients.set(c, cl1),
      bucketFile' = ib.file,
      stateFile' = stateFile, faults' = faults,
      snaps' = snaps.set(c, Snap({ snap: snapshotOf(live, now_ms, tg), now: now_ms, targeting: tg,
                                   applied: currentPayload(live.payload, now_ms), accepted: live.accepted,
                                   cacheBefore: cl0.bucket, fileBefore: bucketFile, readFailed: faults.bucketRead, draw: draw,
                                   keys: cl1.keys, loadedAfter: isLoaded(cl1) })),
      answers' = answers, verdicts' = verdicts, issues' = issues, ownHigh' = ownHigh,
      durableFloor' = durableFloor, acceptedHigh' = acceptedHigh, highBeforeLast' = highBeforeLast, lastAcceptedSeq' = lastAcceptedSeq,
    }
  }

  /// Guard on the parser call, after verification has reached the payload.
  action parse_payload(c: str, value: Doc): bool = all {
    signatureVerified(clients.get(c).keys, value),
  }

  /// Record a verification performed inside answer, using the hydrated caller state.
  action verify_document(c: str, text: Doc, min_sequence: int, now_ms: int, state: State, result: Verification): bool = all {
    min_sequence == state.sequence,
    if (signatureVerified(clients.get(c).keys, text) and text.schema == SCHEMA) parse_payload(c, text) else true,
    verdicts' = verdicts.set(c, VerdictSeen({ doc: text, minSeq: min_sequence, now: now_ms, keys: clients.get(c).keys, result: result })),
  }

  /// Host storage starts or stops failing reads or writes of either file.
  action host_storage_faults(f: Faults): bool = all {
    faults' = f,
    clients' = clients, stateFile' = stateFile, bucketFile' = bucketFile,
    durableFloor' = durableFloor, keepGhosts,
  }

  /// Something outside this client (a tamperer, another wallet build) rewrites the state file.
  action tamper_state_file(s: StateFile): bool = all {
    stateFile' = s,
    clients' = clients, bucketFile' = bucketFile, faults' = faults,
    durableFloor' = match s { | SRecord(r) => SomeSeq(r.sequence) | _ => NoSeq }, keepGhosts,
  }

  /// Something outside this client rewrites the bucket file.
  action tamper_bucket_file(b: BucketFile): bool = all {
    bucketFile' = b,
    clients' = clients, stateFile' = stateFile, faults' = faults,
    durableFloor' = durableFloor, keepGhosts,
  }

  action init = all {
    clients' = CLIENTS.mapBy(c => newClient(PROD_POLICY)),
    stateFile' = SAbsent,
    bucketFile' = BAbsent,
    faults' = { stateRead: false, stateWrite: false, bucketRead: false, bucketWrite: false },
    snaps' = CLIENTS.mapBy(c => NoSnap),
    answers' = CLIENTS.mapBy(c => NoAnswer),
    verdicts' = CLIENTS.mapBy(c => NoVerdictRec),
    issues' = CLIENTS.mapBy(c => NoIssue),
    ownHigh' = CLIENTS.mapBy(c => 0),
    durableFloor' = NoSeq, acceptedHigh' = 0,
    highBeforeLast' = 0,
    lastAcceptedSeq' = 0,
  }

  action step = {
    nondet c = CLIENTS.oneOf()
    any {
      { nondet policy = POLICIES.oneOf() FlagClient_new(c, policy) },
      { nondet now_ms = TIMES.oneOf() nondet force = Set(false, true).oneOf() FlagClient_refresh(c, now_ms, force) },
      { nondet now_ms = TIMES.oneOf() nondet outcome = OUTCOMES.oneOf() FlagClient_answer(c, outcome, now_ms) },
      { nondet now_ms = TIMES.oneOf() nondet outcome = OUTCOMES.oneOf() FlagClient_answer(c, outcome, now_ms) },
      {
        nondet chain = CHAIN_TARGETS.oneOf()
        nondet version = VERSION_TARGETS.oneOf()
        nondet now_ms = TIMES.oneOf()
        nondet draw = DRAWS.oneOf()
        FlagClient_snapshot_drawing(c, chain, version, now_ms, draw)
      },
      { nondet f = FAULTS.oneOf() host_storage_faults(f) },
      { nondet s = TAMPERED_STATES.oneOf() tamper_state_file(s) },
      { nondet b = TAMPERED_BUCKETS.oneOf() tamper_bucket_file(b) },
    }
  }

  // ---------------------------------------------------------------- invariants
  pure def killedBy(payload: OptPayload, key: str): bool = match payload {
    | NoPayload => false
    | SomePayload(p) => match ruleOf(p, key) { | NoRule => false | SomeRule(r) => not(r.enabled) }
  }

  /// A cached install bucket outside 0..9999 would put the install in a rollout cohort that does not exist.
  invariant bucket_in_range: bool =
    CLIENTS.forall(c => match clients.get(c).bucket {
      | ReadSome(b) => b >= 0 and b < MAX_ROLLOUT
      | Unread => true
      | ReadNone => true
    })

  /// Each client agrees with its own cached bucket, or with the read/draw at first use.
  invariant clients_agree_on_bucket: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) =>
        val drawn = match s.draw { | NoDraw => ReadNone | Drew(b) => if (b < MAX_ROLLOUT) ReadSome(b) else ReadNone }
        val expected = match s.cacheBefore {
          | Unread => match s.fileBefore {
            | BValue(v) => if (not(s.readFailed) and v >= 0 and v < MAX_ROLLOUT) ReadSome(v) else drawn
            | _ => drawn
          }
          | _ => s.cacheBefore
        }
        clients.get(c).bucket == expected and s.targeting.bucket ==
          (match expected { | ReadSome(b) => SomeBucket(b) | _ => NoBucket })
    })

  /// A snapshot missing a catalog flag, adding a remote one, or reordering them would hand the wallet UI wrong keys.
  invariant snapshot_has_exactly_catalog_flags: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => s.snap.flags.length() == CATALOG.length() and
                   CATALOG.indices().forall(i => s.snap.flags.nth(i).key == CATALOG.nth(i).key)
    })

  /// A kill-only flag on beyond its bundled default would let a remote document enable an unshipped feature.
  invariant kill_only_never_exceeds_default: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => s.snap.flags.length() != CATALOG.length() or CATALOG.indices().forall(i =>
          (CATALOG.nth(i).mode == KillOnly and s.snap.flags.nth(i).on) implies CATALOG.nth(i).enabled)
    })

  /// A toggle flag on without an enabled remote rule (or default) would turn a feature on that nobody decided.
  invariant toggle_on_requires_enabled_rule: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => match s.applied {
        | NoPayload => true
        | SomePayload(p) => s.snap.flags.length() != CATALOG.length() or CATALOG.indices().forall(i =>
            (CATALOG.nth(i).mode == Toggle and s.snap.flags.nth(i).on) implies
              (match ruleOf(p, CATALOG.nth(i).key) { | NoRule => CATALOG.nth(i).enabled | SomeRule(r) => r.enabled }))
      }
    })

  /// A flag without a remote rule changing under a remote document would flip features the publisher never touched.
  invariant flag_without_rule_keeps_default: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => match s.applied {
        | NoPayload => true
        | SomePayload(p) => s.snap.flags.length() != CATALOG.length() or CATALOG.indices().forall(i =>
            ruleOf(p, CATALOG.nth(i).key) == NoRule implies s.snap.flags.nth(i).on == CATALOG.nth(i).enabled)
      }
    })

  /// Without a bucket, a rollout-dependent rule leaving its default or a kill not applying would mis-target the install.
  invariant missing_bucket_keeps_default_and_kill_applies: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => match s.applied {
        | NoPayload => true
        | SomePayload(p) => s.targeting.bucket != NoBucket or s.snap.flags.length() != CATALOG.length() or
            CATALOG.indices().forall(i => match ruleOf(p, CATALOG.nth(i).key) {
              | NoRule => true
              | SomeRule(r) =>
                ((r.enabled and r.rollout != NoRollout) implies s.snap.flags.nth(i).on == CATALOG.nth(i).enabled) and
                (not(r.enabled) implies not(s.snap.flags.nth(i).on))
            })
      }
    })

  /// A Bundled snapshot other than the defaults minus the last accepted kills would lose a safety kill or invent one.
  invariant bundled_snapshot_is_killed_defaults: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => s.snap.source == Remote or s.snap.flags.length() != CATALOG.length() or
          CATALOG.indices().forall(i =>
            s.snap.flags.nth(i).on == (CATALOG.nth(i).enabled and not(killedBy(s.accepted, CATALOG.nth(i).key))))
    })

  /// A killed report that misses a locally overridable kill, or lists another flag, misleads the user's override UI.
  invariant killed_report_is_local_override_kills: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) =>
        val eff = if (s.applied == NoPayload) s.accepted else s.applied
        s.snap.killed == LOCAL_KEYS.filter(k => killedBy(eff, k))
    })

  /// A Remote snapshot from a document outside its validity window would apply an expired or future-dated document.
  invariant remote_snapshot_document_is_current: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => match s.snap.source {
        | Remote => match s.applied {
          | NoPayload => false
          | SomePayload(p) => s.snap.sequence == SomeSeq(p.sequence) and p.issued <= s.now + SKEW and s.now < p.expires
        }
        | Bundled => s.snap.sequence == NoSeq
      }
    })

  /// An applied payload that is not a verified, in-channel, size-bounded document would let an attacker set the flags.
  invariant applied_document_is_verified: bool =
    CLIENTS.forall(c => match clients.get(c).loaded {
      | NotLoaded => true
      | Loaded(l) =>
        (match l.payload { | NoPayload => true | SomePayload(p) => l.accepted == SomePayload(p) }) and
        match l.accepted {
          | NoPayload => true
          | SomePayload(p) => match l.state.document {
            | NoDoc => false
            | SomeDoc(d) => d.payload == p and d.bytes <= MAX_BYTES and d.envelopeOk and
                clients.get(c).keys.contains(d.keyId) and d.sigOk and d.schema == SCHEMA and
                d.contractOk and p.channel == CHANNEL
          }
        }
    })

  /// After this client accepts a response, its own floor must cover the installed document.
  /// Initial hydration instead takes the sequence supplied by the stored record.
  invariant floor_not_below_loaded_document: bool =
    CLIENTS.forall(c => match clients.get(c).loaded {
      | NotLoaded => true
      | Loaded(l) => ownHigh.get(c) == 0 or
          (match l.accepted { | NoPayload => false | SomePayload(p) => l.state.sequence >= p.sequence })
    })

  /// A write failure leaves the old durable floor, not the new in-memory acceptance.
  invariant persisted_floor_not_below_accepted: bool =
    durableFloor == (match stateFile { | SRecord(s) => SomeSeq(s.sequence) | _ => NoSeq })

  /// Accepting a lower sequence than one already accepted on this install is a rollback to older flags.
  invariant accepted_sequences_never_roll_back: bool = lastAcceptedSeq >= highBeforeLast

  /// A client's in-memory floor dropping below what it accepted would make it forget its own acceptance.
  invariant memory_floor_not_below_own_acceptance: bool =
    CLIENTS.forall(c => match clients.get(c).loaded {
      | NotLoaded => true
      | Loaded(l) => l.state.sequence >= ownHigh.get(c)
    })

  /// A refused or unreachable answer replacing the stored document would install unverified flags.
  invariant refused_answer_keeps_document: bool =
    CLIENTS.forall(c => match answers.get(c) {
      | NoAnswer => true
      | Answered(a) => if (a.result == "accepted") a.docAfter != NoDoc and a.seqAfter >= a.floorBefore
                       else a.docAfter == a.docBefore and a.seqAfter == a.floorBefore
    })

  pure def passedSignature(v: VerdictInfo): bool =
    v.doc.bytes <= MAX_BYTES and v.doc.envelopeOk and v.keys.contains(v.doc.keyId) and v.doc.sigOk
  pure def passedPayload(v: VerdictInfo): bool =
    passedSignature(v) and v.doc.schema == SCHEMA and v.doc.contractOk and v.doc.payload.channel == CHANNEL
  pure def passedRollback(v: VerdictInfo): bool = passedPayload(v) and v.doc.payload.sequence >= v.minSeq

  /// A verdict whose reason skips an earlier failing check would read payload fields before the signature is trusted.
  invariant verdict_follows_refusal_order: bool =
    CLIENTS.forall(c => match verdicts.get(c) {
      | NoVerdictRec => true
      | VerdictSeen(v) => match v.result {
        | VRejected(r) =>
          if (r == "too-large") v.doc.bytes > MAX_BYTES
          else if (r == "unknown-key") v.doc.bytes <= MAX_BYTES and v.doc.envelopeOk and not(v.keys.contains(v.doc.keyId))
          else if (r == "bad-signature") v.doc.bytes <= MAX_BYTES and v.doc.envelopeOk and v.keys.contains(v.doc.keyId) and not(v.doc.sigOk)
          else if (r == "wrong-schema") passedSignature(v) and v.doc.schema != SCHEMA
          else if (r == "malformed") v.doc.bytes <= MAX_BYTES and
            (not(v.doc.envelopeOk) or (passedSignature(v) and v.doc.schema == SCHEMA and not(v.doc.contractOk)))
          else if (r == "wrong-channel") passedSignature(v) and v.doc.schema == SCHEMA and v.doc.contractOk and
            v.doc.payload.channel != CHANNEL
          else if (r == "rollback") passedPayload(v) and v.doc.payload.sequence < v.minSeq
          else false
        | VStale(sp) =>
          passedRollback(v) and sp._2 == v.doc.payload and
          (if (sp._1 == "not-yet-valid") v.doc.payload.issued > v.now + SKEW
           else sp._1 == "expired" and v.doc.payload.issued <= v.now + SKEW and v.now >= v.doc.payload.expires)
        | VOk(p) => passedRollback(v) and p == v.doc.payload and
          v.doc.payload.issued <= v.now + SKEW and v.now < v.doc.payload.expires
      }
    })

  /// A request handed out inside the throttle window or while one is outstanding would hammer the flag server.
  invariant issued_refresh_respects_throttle_and_outstanding: bool =
    CLIENTS.forall(c => match issues.get(c) {
      | NoIssue => true
      | Issued(i) => (i.force or i.at - i.checkedAt >= REFRESH) and
                     match i.pendingBefore { | Idle => true | PendingSince(s) => i.at - s >= DEADLINE }
    })

  /// With no trusted keys, anything but unchanged bundled defaults means an unauthenticated document applied.
  invariant no_trusted_keys_means_bundled_defaults: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => s.keys.size() > 0 or (s.snap.source == Bundled and s.snap.killed == Set() and
          s.snap.flags.length() == CATALOG.length() and
          CATALOG.indices().forall(i => s.snap.flags.nth(i).on == CATALOG.nth(i).enabled))
    })

  /// A snapshot while the store is unreadable applying anything but defaults would act on state never read.
  invariant unloaded_client_snapshot_is_defaults: bool =
    CLIENTS.forall(c => match snaps.get(c) {
      | NoSnap => true
      | Snap(s) => s.loadedAfter or (s.snap.source == Bundled and s.snap.killed == Set() and
          s.snap.flags.length() == CATALOG.length() and
          CATALOG.indices().forall(i => s.snap.flags.nth(i).on == CATALOG.nth(i).enabled))
    })

  // ---------------------------------------------------------------- observations
  pure def answeredWith(a: AnswerRec, r: str): bool = match a { | NoAnswer => false | Answered(x) => x.result == r }

  /// An answer accepted a new signed document.
  observation document_accepted: bool =
    CLIENTS.exists(c => match answers.get(c) {
      | NoAnswer => false
      | Answered(a) => a.result == "accepted" and a.seqAfter > a.floorBefore
    })

  /// An answer re-accepted a document at the current floor (equal-sequence refetch).
  observation equal_sequence_refetch_accepted: bool =
    CLIENTS.exists(c => match answers.get(c) {
      | NoAnswer => false
      | Answered(a) => a.result == "accepted" and a.seqAfter == a.floorBefore and a.floorBefore > 0
    })

  /// An answer refused a document as a rollback.
  observation rollback_refused: bool = CLIENTS.exists(c => answeredWith(answers.get(c), "rollback"))

  /// An answer refused a signed document as expired.
  observation expired_document_refused: bool = CLIENTS.exists(c => answeredWith(answers.get(c), "expired"))

  /// An answer refused a document signed by an unknown key.
  observation unknown_key_refused: bool = CLIENTS.exists(c => answeredWith(answers.get(c), "unknown-key"))

  /// An answer had no usable body and only recorded the check.
  observation answer_unreachable: bool = CLIENTS.exists(c => answeredWith(answers.get(c), "unreachable"))

  /// A client holds an outstanding request.
  observation refresh_request_outstanding: bool =
    CLIENTS.exists(c => clients.get(c).pending != Idle)

  /// A snapshot applied a remote document.
  observation remote_snapshot_applied: bool =
    CLIENTS.exists(c => match snaps.get(c) { | NoSnap => false | Snap(s) => s.snap.source == Remote })

  /// A Bundled snapshot kept the last accepted document's kills after it stopped applying.
  observation expired_kills_retained: bool =
    CLIENTS.exists(c => match snaps.get(c) {
      | NoSnap => false
      | Snap(s) => s.snap.source == Bundled and killsOf(s.accepted) != Set()
    })

  /// A client loaded a stored copy that no longer verifies, keeping only its sequence floor.
  observation stored_copy_rejected_floor_kept: bool =
    CLIENTS.exists(c => match clients.get(c).loaded {
      | NotLoaded => false
      | Loaded(l) => l.accepted == NoPayload and l.state.document != NoDoc and l.state.sequence > 0
    })

  /// A snapshot was taken while the state file could not be read.
  observation snapshot_while_store_unreadable: bool =
    CLIENTS.exists(c => match snaps.get(c) { | NoSnap => false | Snap(s) => not(s.loadedAfter) })

  /// A client cached the absence of an install bucket for its lifetime.
  observation install_bucket_absent: bool = CLIENTS.exists(c => clients.get(c).bucket == ReadNone)

  /// Two clients on the same files hold different buckets.
  observation clients_hold_different_buckets: bool =
    CLIENTS.exists(a => CLIENTS.exists(b => match clients.get(a).bucket {
      | ReadSome(x) => match clients.get(b).bucket { | ReadSome(y) => x != y | Unread => false | ReadNone => false }
      | Unread => false
      | ReadNone => false
    }))

  /// The persisted floor fell behind a client's in-memory floor.
  observation persisted_floor_behind_memory: bool =
    CLIENTS.exists(c => match clients.get(c).loaded {
      | NotLoaded => false
      | Loaded(l) => match stateFile {
        | SRecord(s) => s.sequence < l.state.sequence
        | SAbsent => l.state.sequence > 0
        | SGarbage => l.state.sequence > 0
      }
    })

  /// A client whose bundled key set was dropped took a snapshot.
  observation untrusted_key_set_snapshot: bool =
    CLIENTS.exists(c => match snaps.get(c) { | NoSnap => false | Snap(s) => s.keys == Set() })
}
