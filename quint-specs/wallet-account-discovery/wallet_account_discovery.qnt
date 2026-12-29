module wallet_account_discovery {
  // Abstraction notes.
  // * Felts, keys, class hashes and chain ids are small ints. A derived public key is OWN_KEY,
  //   the wallet's own viewing key is OWN_VIEW_KEY; addresses encode (fingerprint, network,
  //   index, shape) injectively so a candidate names the scan key it was derived under.
  // * An RPC body is the `Body` sum: a felt result (also a single-felt array, a decimal balance,
  //   a block hash or timestamp), a length-prefixed felt array, error code 20, error code 24,
  //   another node error, or an unreadable reply.
  // * `Batch.startConfig` and `Batch.startSecret` are ghosts: the code keeps neither, but the
  //   captured must-enforce condition on `Scan::submit` names them.

  // ---------------------------------------------------------------- constants
  pure val MAX_CANDIDATES: int = 512
  pure val MAX_REQUESTS: int = 16
  pure val PINNED_READ_ATTEMPTS: int = 3
  // u64::MAX, scaled down so the Rust simulator stays within i64; only saturation matters.
  pure val U64_MAX: int = 1000000
  pure val OWN_KEY: int = 1
  pure val OWN_VIEW_KEY: int = 2
  pure val PQ_CLASS: int = 3
  pure val ARGENT_SIGNING_CLASSES: Set[int] = Set(1)
  pure val BRAAVOS_SIGNING_CLASSES: Set[int] = Set(2)
  // Krusty's Braavos deployment classes and listed Argent classes (class -> layout).
  pure val BRAAVOS_DEPLOYMENT_CLASSES: Set[int] = Set(5)
  pure val LISTED_ARGENT: int -> int = Map(4 -> 1, 6 -> 2)

  // ---------------------------------------------------------------- types
  type Family = OpenZeppelin | Argent | Braavos
  type OptFamily = NoFamily | SomeFamily(Family)
  type ArgentShape = NoShape | Listed(int) | Unlisted(int)
  type Read = Owner | OwnerType | Guardian | Signers | Deferred | PoolKey
            | EscapeAndStatus | SecurityPeriod | GuardianBackup | ExecutionDelay
  type Body = BFelt(int) | BKey({ declared: int, len: int }) | BNotFound | BBlockNotFound
            | BError | BMalformed
  type Resp = { id: int, body: Body }
  type OptInt = NoInt | SomeInt(int)
  type FeltList = { first: int, single: bool }
  type ReadVal = Unanswered | Felts(FeltList)
  type Restriction = NoRestriction | RRelease | ROwnerChanged | ROwnerType | RGuardian | RStrongSigner
  type PqPick = NoPick | Pick({ addressScheme: int, scheme: int, mode: int })
  type Found = {
    family: Family, index: int, address: int, deployed: bool, funded: bool,
    liveClass: OptInt, restriction: Restriction, privacyElsewhere: bool, pq: PqPick
  }
  type Shape = {
    family: Family, creatable: bool, ready: bool, classHash: int, argentShape: ArgentShape, code: int
  }
  type Config = {
    network: int, shapes: List[Shape], batchSize: int, defaultCount: int, maxIndex: int,
    maxScanned: int, reserved: Set[int], tokens: int, pool: bool, pqClasses: Set[int]
  }
  type Secret = { phrase: int, passphrase: bool }
  type ScanKey = NoKey | Key({ fingerprint: int, network: int })
  type Probe = { found: Found, creatable: bool, reads: Read -> ReadVal }
  type Detail = DBalance(int) | DAdvisory({ pos: int, read: Read })

  type PqPhase = PChainId | PBlock(int) | PClass({ attempt: int, pin: int })
               | PScheme({ attempt: int, pin: int }) | PMode({ attempt: int, pin: int, scheme: int })
               | PKey({ attempt: int, pin: int, scheme: int, mode: int }) | PDone
  type PqOutcome = PNoOutcome | PErr | PProtected({ scheme: int, mode: int, keyLen: int })
                 | PUnprotected | PUndeployed
  type PqRead = {
    network: int, address: int, classes: Set[int], phase: PqPhase, pending: OptInt,
    nextId: int, idsEnd: int, outcome: PqOutcome
  }
  type PqAdv = AdvPhase(PqPhase) | AdvSettle(PqOutcome) | AdvFail
  type PqReadSlot = NoRead | HasRead(PqRead)
  type PqProbe = { found: Found, addressScheme: int, read: PqReadSlot }
  type PqSlot = SlotClass(int) | SlotBalance(int) | SlotRead(int)
  type PqStage = { probes: List[PqProbe], outstanding: int -> PqSlot }
  type PqAcc = { probes: List[PqProbe], out: int -> PqSlot, nid: int, failed: bool }

  type Round = ClassHashes(int -> int) | Details(int -> Detail) | BlockTimestamp(int) | PqRound(PqStage)
  type Batch = {
    end: int, manual: bool, probes: List[Probe], round: Round, kept: List[Found],
    startConfig: Config, startSecret: Secret
  }
  type BatchSlot = NoBatch | InFlight(Batch)
  type ScanState = { key: ScanKey, candidates: List[Found], nextIndex: int, batch: BatchSlot, nextId: int }
  type NextStatus = NStarted | NIdle | NInvalidManual | NDeriveFailed | NTooMany
  type NextOutcome = { s: ScanState, status: NextStatus }
  type SubmitStatus = SubRefused | SubContinued | SubFinished | SubPaused
  type SubmitOutcome = { s: ScanState, status: SubmitStatus, replaced: bool }
  type ClassJudge = CDeployed(int) | CAbsent | CPause
  type RespMode = Exact | Reordered | Missing | Duplicate | Foreign | Stale

  type SigPhase = SgClass | SgCall(Read) | SgBlock | SgDone
  type Reply = RFelts(FeltList) | RRefused | RLost
  type Reason = ReasonRelease | ReasonUndeployed | ReasonBraavos | ReasonOwnerChanged
              | ReasonOwnerType | ReasonGuardian | ReasonStrongSigner
  type Verdict = Signs | ReadOnly({ reason: Reason, recovery: bool })
  type OptVerdict = NoVerdict | HasVerdict(Verdict)
  type SigInput = SigBody(Body) | SigLost
  type ClassValue = CVClass(int) | CVUndeployed | CVFailed
  type SigRead = {
    family: OptFamily, deployable: bool, phase: SigPhase, nextId: int, pending: OptInt,
    liveClass: OptInt, reads: Read -> ReadVal, blockTime: OptInt,
    replies: List[{ read: Read, reply: Reply }], verdict: OptVerdict
  }

  type ClassSeenT = NoClassSeen | ClassSeen(Body)
  type ScanGhost = {
    refusedSubmit: bool, advisoryIssued: bool,
    abandoned: bool, reset: bool, pausedMismatch: bool,
    committedUnmatched: bool, manualMovedCursor: bool, pausedAdvisoryOnly: bool,
    manualChecked: Set[int], lastConfig: Config
  }
  type PqGhost = {
    firstId: int, pins: int, chainProved: bool, classBody: ClassSeenT, failureSeen: bool,
    idsExhausted: bool
  }
  type SigGhost = { failedRead: bool }

  // ---------------------------------------------------------------- configuration domains
  pure val SHAPE_ARGENT: Shape =
    { family: Argent, creatable: true, ready: false, classHash: 4, argentShape: Listed(1), code: 1 }
  pure val SHAPE_ARGENT_READY: Shape = { ...SHAPE_ARGENT, ready: true }
  pure val SHAPE_BRAAVOS: Shape =
    { family: Braavos, creatable: false, ready: false, classHash: 5, argentShape: NoShape, code: 2 }
  pure val SHAPE_BRAAVOS_IMPL: Shape = { ...SHAPE_BRAAVOS, classHash: 2 }

  pure val CONFIG_A: Config = {
    network: 1, shapes: [SHAPE_ARGENT, SHAPE_BRAAVOS], batchSize: 1, defaultCount: 2,
    maxIndex: 5, maxScanned: 4, reserved: Set(), tokens: 1, pool: false, pqClasses: Set()
  }
  pure val CONFIG_B: Config =
    { ...CONFIG_A, batchSize: 1, reserved: Set(1), pool: true, pqClasses: Set(PQ_CLASS) }
  pure val CONFIG_C: Config =
    { ...CONFIG_A, network: 2, batchSize: 2, shapes: [SHAPE_ARGENT_READY, SHAPE_BRAAVOS], maxIndex: 2, tokens: 0, pool: true }
  pure val CONFIG_D: Config = { ...CONFIG_A, shapes: [SHAPE_ARGENT, SHAPE_BRAAVOS_IMPL], batchSize: 1 }
  pure val CONFIG_F: Config = {
    ...CONFIG_A,
    shapes: [{ ...SHAPE_ARGENT, argentShape: Listed(2) }, { ...SHAPE_ARGENT, argentShape: Unlisted(1), code: 3 }]
  }
  pure val CONFIG_ZERO: Config = { ...CONFIG_A, batchSize: 0 }
  pure val CONFIG_HUGE: Config = { ...CONFIG_A, batchSize: 300 }
  pure val CONFIG_EMPTY: Config = { ...CONFIG_A, shapes: List() }
  pure val CONFIGS: Set[Config] =
    Set(CONFIG_A, CONFIG_B, CONFIG_C, CONFIG_D, CONFIG_F, CONFIG_ZERO, CONFIG_HUGE, CONFIG_EMPTY)
  pure val SCAN_CEILING: int = CONFIGS.fold(0, (m, c) => imax(m, c.maxScanned))

  pure val SECRETS: Set[Secret] =
    Set({ phrase: 0, passphrase: false }, { phrase: 0, passphrase: true }, { phrase: 1, passphrase: false })
  pure val MANUALS: Set[OptInt] = Set(NoInt).union(0.to(7).map(i => SomeInt(i)))
  pure val MODES: Set[RespMode] = Set(Exact, Reordered, Missing, Duplicate, Foreign, Stale)
  pure val BODIES: Set[Body] = Set(
    BFelt(0), BFelt(1), BFelt(2), BFelt(3),
    BKey({ declared: 2, len: 2 }), BKey({ declared: 3, len: 2 }),
    BNotFound, BBlockNotFound, BError, BMalformed
  )
  pure val FAMILIES: Set[Family] = Set(OpenZeppelin, Argent, Braavos)
  pure val CLASS_HASHES: Set[int] = Set(0, 2, 4, 5, 6, 7)
  pure val ARGENT_SHAPES: Set[ArgentShape] = Set(NoShape, Listed(1), Listed(2), Unlisted(1))
  pure val READS: Set[Read] = Set(Owner, OwnerType, Guardian, Signers, Deferred, PoolKey,
    EscapeAndStatus, SecurityPeriod, GuardianBackup, ExecutionDelay)

  // ---------------------------------------------------------------- generic helpers
  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def imin(a: int, b: int): int = if (a < b) a else b

  // ---------------------------------------------------------------- mod.rs: ladders, presets

  /// The Argent part of the class preset (mod.rs:143-147, 160-178): Listed only with Krusty's
  /// layout for a listed class, Unlisted only for an unlisted class; other families take no shape.
  pure def argentShapeFits(f: Family, classHash: int, shape: ArgentShape): bool = match f {
    | Argent => match shape {
        | Listed(l) => LISTED_ARGENT.keys().contains(classHash) and LISTED_ARGENT.get(classHash) == l
        | Unlisted(_) => not(LISTED_ARGENT.keys().contains(classHash))
        | NoShape => false
      }
    | _ => shape == NoShape
  }
  /// A Braavos class must be one Krusty lists as a deployment class (mod.rs:170-172).
  pure def braavosClassListed(f: Family, classHash: int): bool =
    f != Braavos or BRAAVOS_DEPLOYMENT_CLASSES.contains(classHash)
  pure def presetOk(s: Shape): bool =
    s.classHash != 0 and argentShapeFits(s.family, s.classHash, s.argentShape)
      and braavosClassListed(s.family, s.classHash)

  // ---------------------------------------------------------------- pq.rs
  pure def knownScheme(s: int): bool = s == 1 or s == 2
  pure def knownMode(m: int): bool = m == 1 or m == 2
  /// PqScheme::public_key_felts: SlhDsa 2, Falcon 29.
  pure def schemeKeyFelts(s: int): int = if (s == 1) 2 else 29

  // ---------------------------------------------------------------- scan_rules.rs
  pure def fingerprint(s: Secret): int = s.phrase * 2 + (if (s.passphrase) 1 else 0)
  pure def keyOf(s: Secret, c: Config): ScanKey = Key({ fingerprint: fingerprint(s), network: c.network })
  pure def keyCode(s: Secret, c: Config): int = fingerprint(s) * 10 + c.network
  pure def plainAddress(code: int, index: int, shape: Shape): int = code * 10000 + index * 10 + shape.code
  pure def pqAddress(code: int, index: int, scheme: int, cls: int): int =
    code * 10000 + 5000 + index * 100 + scheme * 10 + cls
  pure def addressOwner(address: int): int = address / 10000

  /// ScanConfig::usable (scan_rules.rs:69).
  pure def usable(c: Config, i: int): bool = i <= c.maxIndex and not(c.reserved.contains(i))
  /// keep (scan_rules.rs:122).
  pure def keep(f: Found, creatable: bool, manual: bool): bool =
    f.deployed or f.funded or (creatable and (f.index == 0 or manual))
  /// scan_target (scan_rules.rs:130-143).
  pure def scanTarget(cands: List[Found], c: Config): int = {
    val reach = cands.foldl(0, (acc, f) =>
      if (f.deployed or f.funded) imax(acc, f.index + 1 + c.defaultCount) else acc)
    imin(imax(reach, c.defaultCount), c.maxScanned)
  }
  pure def validLimits(c: Config): bool =
    c.batchSize > 0 and c.shapes.length() * c.batchSize >= 1
      and c.shapes.length() * c.batchSize <= MAX_CANDIDATES

  // ---------------------------------------------------------------- advisory.rs
  /// signs_for (advisory.rs:77-89).
  pure def signsFor(f: Family, cls: int): bool = match f {
    | Argent => ARGENT_SIGNING_CLASSES.contains(cls)
    | Braavos => BRAAVOS_SIGNING_CLASSES.contains(cls)
    | OpenZeppelin => false
  }
  /// reads (advisory.rs:101-110).
  pure def advisoryReads(f: Family, cls: int, pool: bool): List[Read] = {
    val base: List[Read] =
      if (not(signsFor(f, cls))) List()
      else match f {
        | Argent => [Owner, OwnerType, Guardian]
        | Braavos => [Signers, Deferred]
        | OpenZeppelin => List()
      }
    if (pool) base.append(PoolKey) else base
  }
  pure def getRead(reads: Read -> ReadVal, r: Read): ReadVal =
    if (reads.keys().contains(r)) reads.get(r) else Unanswered
  /// braavos_signers over the abstract signer list: 0 another key first (strong), 1 own key
  /// first without a strong signer, 2 own key first with one, 3 or a longer list unparsable.
  pure def signersOwnFirst(v: ReadVal): OptInt = match v {
    | Unanswered => NoInt
    | Felts(f) => if (not(f.single) or f.first > 2) NoInt else SomeInt(f.first)
  }
  pure def isOwnFirst(code: int): bool = code == 1 or code == 2
  pure def isStrong(code: int): bool = code == 0 or code == 2
  pure def liveSigns(f: Family, lc: OptInt): bool = match lc { | SomeInt(c) => signsFor(f, c) | NoInt => false }
  /// needs_block (advisory.rs:121-134).
  pure def needsBlock(f: Family, lc: OptInt, reads: Read -> ReadVal): bool =
    f == Braavos and liveSigns(f, lc) and match signersOwnFirst(getRead(reads, Signers)) {
      | NoInt => false
      | SomeInt(code) => isOwnFirst(code) and isStrong(code) and match getRead(reads, Deferred) {
          | Unanswered => false
          | Felts(d) => d.first != 0
        }
    }
  pure def singleIs(v: ReadVal, x: int): bool = match v { | Felts(f) => f.single and f.first == x | Unanswered => false }
  pure def argentRestriction(reads: Read -> ReadVal): Restriction = {
    val o = getRead(reads, Owner)
    val t = getRead(reads, OwnerType)
    val g = getRead(reads, Guardian)
    if (o == Unanswered or t == Unanswered or g == Unanswered) NoRestriction
    else if (not(singleIs(o, OWN_KEY))) ROwnerChanged
    else if (not(singleIs(t, 0))) ROwnerType
    else if (not(singleIs(g, 0))) RGuardian
    else NoRestriction
  }
  pure def braavosRestriction(reads: Read -> ReadVal, bt: OptInt): Restriction =
    match signersOwnFirst(getRead(reads, Signers)) {
      | NoInt => NoRestriction
      | SomeInt(code) =>
          if (not(isOwnFirst(code))) ROwnerChanged
          else if (not(isStrong(code))) NoRestriction
          else match getRead(reads, Deferred) {
            | Unanswered => NoRestriction
            | Felts(d) =>
                if (d.first == 0) RStrongSigner
                else match bt { | NoInt => NoRestriction | SomeInt(t) => if (t > d.first) NoRestriction else RStrongSigner }
          }
    }
  /// restriction (advisory.rs:204-245).
  pure def restriction(f: Family, lc: OptInt, reads: Read -> ReadVal, bt: OptInt): Restriction =
    match lc {
      | NoInt => NoRestriction
      | SomeInt(c) =>
          if (f == OpenZeppelin) NoRestriction
          else if (not(signsFor(f, c))) RRelease
          else if (f == Argent) argentRestriction(reads)
          else braavosRestriction(reads, bt)
    }
  /// foreign_registration (advisory.rs:263-265).
  pure def foreignRegistration(registered: int, own: int): bool = registered != 0 and registered != own
  /// registered_elsewhere (advisory.rs:250-258); the own viewing key derivation is abstracted
  /// as always succeeding.
  pure def registeredElsewhere(reads: Read -> ReadVal): bool = match getRead(reads, PoolKey) {
    | Felts(f) => f.single and f.first != 0 and foreignRegistration(f.first, OWN_VIEW_KEY)
    | Unanswered => false
  }
  /// judge_call (advisory.rs:186-188): an error or malformed reply is no answer.
  pure def judgeCall(b: Body): ReadVal = match b {
    | BFelt(v) => Felts({ first: v, single: true })
    | BKey(k) => Felts({ first: k.declared, single: false })
    | _ => Unanswered
  }
  /// judge_block (advisory.rs:191-193).
  pure def judgeBlock(b: Body): OptInt = match b { | BFelt(t) => SomeInt(t) | _ => NoInt }
  /// settle (advisory.rs:288-310).
  pure def settle(p: Probe, bt: OptInt, c: Config): Found = {
    val r = restriction(p.found.family, p.found.liveClass, p.reads, bt)
    if (not(c.pool)) { ...p.found, restriction: r }
    else { ...p.found, restriction: r, privacyElsewhere: registeredElsewhere(p.reads) }
  }

  // ---------------------------------------------------------------- scan.rs
  /// judge_class_hash (scan.rs:55-70).
  pure def judgeClassHash(b: Body): ClassJudge = match b {
    | BFelt(c) => CDeployed(c)
    | BNotFound => CAbsent
    | _ => CPause
  }
  pure def balanceOk(b: Body): bool = match b { | BFelt(_) => true | _ => false }
  /// matched (scan.rs:448-466).
  pure def matched(ids: Set[int], rs: List[Resp]): bool =
    rs.length() == ids.size()
      and rs.indices().forall(i => ids.contains(rs.nth(i).id))
      and rs.indices().forall(i => rs.indices().forall(j => i == j or rs.nth(i).id != rs.nth(j).id))
  /// An independent recount: every outstanding id answered exactly once and nothing else.
  pure def exactlyOnce(ids: Set[int], rs: List[Resp]): bool =
    ids.forall(i => rs.select(r => r.id == i).length() == 1)
      and rs.foldl(true, (ok, r) => ok and ids.contains(r.id))
  pure def outstandingIds(b: Batch): Set[int] = match b.round {
    | ClassHashes(m) => m.keys()
    | Details(m) => m.keys()
    | BlockTimestamp(id) => Set(id)
    | PqRound(st) => st.outstanding.keys()
  }
  pure def roundMatched(b: Batch, rs: List[Resp]): bool = match b.round {
    | BlockTimestamp(id) => rs.length() == 1 and rs.nth(0).id == id
    | _ => matched(outstandingIds(b), rs)
  }
  pure def listToMap(base: int, l: List[Detail]): int -> Detail =
    range(0, l.length()).foldl(Map(), (m, k) => m.put(base + k, l.nth(k)))
  pure def mergeByAddress(cands: List[Found], f: Found): List[Found] = {
    val hits = cands.indices().filter(i => cands.nth(i).address == f.address)
    if (hits.size() == 0) cands.append(f)
    else cands.replaceAt(hits.fold(cands.length(), (m, i) => imin(m, i)), f)
  }
  /// skip loop of Scan::next (scan.rs:191-195).
  pure def skipUnusable(start: int, target: int, c: Config): int =
    range(0, imax(target, 0) + 1).foldl(start, (ni, _) =>
      if (ni < target and not(usable(c, ni))) (if (ni > c.maxIndex) target else ni + 1) else ni)

  pure def newProbe(code: int, i: int, sh: Shape): Probe = {
    found: {
      family: sh.family, index: i, address: plainAddress(code, i, sh), deployed: false,
      funded: false, liveClass: NoInt, restriction: NoRestriction, privacyElsewhere: false, pq: NoPick
    },
    creatable: sh.creatable,
    reads: Map()
  }
  pure def derivationFails(secret: Secret, c: Config, idxs: List[int]): bool =
    idxs.length() > 0 and c.shapes.foldl(false, (bad, sh) => bad or (sh.ready and secret.passphrase) or not(presetOk(sh)))

  /// The batch construction tail of Scan::next (scan.rs:200-266).
  pure def startBatch(s: ScanState, secret: Secret, c: Config, start: int, end: int, manual: bool): NextOutcome =
    if (s.candidates.length() >= MAX_CANDIDATES) { s: s, status: NTooMany }
    else {
      val idxs = range(start, end + 1).select(i => usable(c, i))
      if (derivationFails(secret, c, idxs)) { s: s, status: NDeriveFailed }
      else {
        val code = keyCode(secret, c)
        val probes = idxs.foldl(List(), (acc, i) => c.shapes.foldl(acc, (a, sh) => a.append(newProbe(code, i, sh))))
        val out = range(0, probes.length()).foldl(Map(), (m, p) => m.put(s.nextId + p, p))
        val b = {
          end: end, manual: manual, probes: probes, round: ClassHashes(out), kept: List(),
          startConfig: c, startSecret: secret
        }
        { s: { ...s, batch: InFlight(b), nextId: s.nextId + probes.length() }, status: NStarted }
      }
    }

  /// Scan::next (scan.rs:154-266), after the limit check.
  pure def nextResult(s: ScanState, secret: Secret, c: Config, manual: OptInt): NextOutcome = {
    val key = keyOf(secret, c)
    val s1: ScanState =
      if (s.key != key) { key: key, candidates: List(), nextIndex: 0, batch: NoBatch, nextId: s.nextId }
      else { ...s, batch: NoBatch }
    match manual {
      | SomeInt(i) =>
          if (not(usable(c, i))) { s: s1, status: NInvalidManual }
          else startBatch(s1, secret, c, i, i, true)
      | NoInt => {
          val target = scanTarget(s1.candidates, c)
          val ni = skipUnusable(s1.nextIndex, target, c)
          val s2 = { ...s1, nextIndex: ni }
          if (ni >= target) { s: s2, status: NIdle }
          else startBatch(s2, secret, c, ni, imin(ni + c.batchSize - 1, target - 1), false)
        }
    }
  }

  pure def pausedAt(s: ScanState, nid: int): SubmitOutcome =
    { s: { ...s, batch: NoBatch, nextId: nid }, status: SubPaused, replaced: false }
  pure def continuedWith(s: ScanState, b: Batch, nid: int): SubmitOutcome =
    { s: { ...s, batch: InFlight(b), nextId: nid }, status: SubContinued, replaced: false }
  /// Scan::finish (scan.rs:423-443).
  pure def finishBatch(s: ScanState, b: Batch, kept: List[Found], nid: int): SubmitOutcome = {
    val replaced = kept.foldl(false, (acc, f) => acc or s.candidates.foldl(false, (a, k) => a or k.address == f.address))
    {
      s: {
        ...s,
        candidates: kept.foldl(s.candidates, (cs, f) => mergeByAddress(cs, f)),
        nextIndex: if (b.manual) s.nextIndex else b.end + 1,
        batch: NoBatch,
        nextId: nid
      },
      status: SubFinished,
      replaced: replaced
    }
  }

  pure def judgeProbes(probes: List[Probe], out: int -> int, rs: List[Resp]): List[Probe] =
    rs.foldl(probes, (ps, r) => {
      val pos = out.get(r.id)
      val lc = match judgeClassHash(r.body) { | CDeployed(cl) => SomeInt(cl) | _ => NoInt }
      ps.replaceAt(pos, { ...ps.nth(pos), found: { ...ps.nth(pos).found, deployed: lc != NoInt, liveClass: lc } })
    })
  /// detail_requests (scan.rs:276-304).
  pure def detailList(probes: List[Probe], c: Config): List[Detail] =
    range(0, probes.length()).foldl(List(), (acc, p) => match probes.nth(p).found.liveClass {
      | SomeInt(cl) => acc.concat(advisoryReads(probes.nth(p).found.family, cl, c.pool).foldl(List(), (a, rd) => a.append(DAdvisory({ pos: p, read: rd }))))
      | NoInt => acc.concat(range(0, c.tokens).foldl(List(), (a, _) => a.append(DBalance(p))))
    })
  pure def detailsBad(out: int -> Detail, rs: List[Resp]): bool =
    rs.foldl(false, (bad, r) => bad or match out.get(r.id) { | DBalance(_) => not(balanceOk(r.body)) | DAdvisory(_) => false })
  pure def applyDetails(probes: List[Probe], out: int -> Detail, rs: List[Resp]): List[Probe] =
    rs.foldl(probes, (ps, r) => match out.get(r.id) {
      | DBalance(pos) => match r.body {
          | BFelt(v) => if (v != 0) ps.replaceAt(pos, { ...ps.nth(pos), found: { ...ps.nth(pos).found, funded: true } }) else ps
          | _ => ps
        }
      | DAdvisory(d) => ps.replaceAt(d.pos, { ...ps.nth(d.pos), reads: ps.nth(d.pos).reads.put(d.read, judgeCall(r.body)) })
    })
  pure def dedupAdjacent(l: List[int]): List[int] =
    l.foldl(List(), (acc, i) => if (acc.length() > 0 and acc.nth(acc.length() - 1) == i) acc else acc.append(i))
  pure def setToList(s: Set[int]): List[int] = s.fold(List(), (l, x) => l.append(x))

  /// scan_pq::start and stage (scan_pq.rs:57-115).
  pure def pqProbes(code: int, indexes: List[int], classes: List[int]): List[PqProbe] =
    indexes.foldl(List(), (acc, i) => [1, 2].foldl(acc, (a, sch) => classes.foldl(a, (a2, cl) => a2.append({
      found: {
        family: OpenZeppelin, index: i, address: pqAddress(code, i, sch, cl), deployed: false,
        funded: false, liveClass: NoInt, restriction: NoRestriction, privacyElsewhere: false, pq: NoPick
      },
      addressScheme: sch,
      read: NoRead
    }))))

  /// The tail of Scan::submit once plain reads are in (scan.rs:388-418), including
  /// advisory::settle, keep and scan_pq::start.
  pure def afterReads(s: ScanState, b: Batch, secret: Secret, c: Config, bt: OptInt, nid: int, falcon: bool): SubmitOutcome = {
    val probes = b.probes.foldl(List(), (acc, p) => acc.append(if (p.found.deployed) { ...p, found: settle(p, bt, c) } else p))
    val indexes = dedupAdjacent(probes.foldl(List(), (acc, p) => acc.append(p.found.index)))
    val kept = probes.select(p => keep(p.found, p.creatable, b.manual)).foldl(List(), (acc, p) => acc.append(p.found))
    val b2 = { ...b, probes: List(), kept: kept }
    if (c.pqClasses.size() == 0) finishBatch(s, b2, kept, nid)
    else if (not(falcon)) pausedAt(s, nid)
    else {
      val pqs = pqProbes(keyCode(secret, c), indexes, setToList(c.pqClasses))
      val out = range(0, pqs.length()).foldl(Map(), (m, k) => m.put(nid + k, SlotClass(k)))
      continuedWith(s, { ...b2, round: PqRound({ probes: pqs, outstanding: out }) }, nid + pqs.length())
    }
  }

  // ---------------------------------------------------------------- pq_read.rs
  /// PqObservationRead::starting_at (pq_read.rs:123-139); `new` is first_id = 1.
  pure def pqStartingAt(network: int, address: int, classes: Set[int], first: int): PqRead = {
    network: network, address: address, classes: classes, phase: PChainId, pending: NoInt,
    nextId: first, idsEnd: imin(first + MAX_REQUESTS, U64_MAX), outcome: PNoOutcome
  }
  /// PqObservationRead::next_request (pq_read.rs:152-181): the read and the issued id.
  pure def pqNextRequest(rd: PqRead): { read: PqRead, req: OptInt } = match rd.phase {
    | PDone => { read: rd, req: NoInt }
    | _ => match rd.pending {
        | SomeInt(id) => { read: rd, req: SomeInt(id) }
        | NoInt =>
            if (rd.nextId >= rd.idsEnd) { read: { ...rd, phase: PDone, outcome: PErr }, req: NoInt }
            else { read: { ...rd, pending: SomeInt(rd.nextId), nextId: rd.nextId + 1 }, req: SomeInt(rd.nextId) }
      }
  }
  pure def pinnedAttempt(ph: PqPhase): OptInt = match ph {
    | PClass(p) => SomeInt(p.attempt)
    | PScheme(p) => SomeInt(p.attempt)
    | PMode(p) => SomeInt(p.attempt)
    | PKey(p) => SomeInt(p.attempt)
    | _ => NoInt
  }
  /// first_number (pq_read.rs:97-102).
  pure def firstNumber(b: Body): OptInt = match b {
    | BFelt(v) => SomeInt(v)
    | BKey(k) => SomeInt(k.declared)
    | _ => NoInt
  }
  /// key_felts (pq_read.rs:105-113): the declared length must match; a felt result is the
  /// one-element array [v], valid only for v = 0.
  pure def keyFelts(b: Body): OptInt = match b {
    | BKey(k) => if (k.declared == k.len) SomeInt(k.len) else NoInt
    | BFelt(v) => if (v == 0) SomeInt(0) else NoInt
    | _ => NoInt
  }
  /// advance (pq_read.rs:202-268).
  pure def pqAdvance(ph: PqPhase, network: int, classes: Set[int], b: Body): PqAdv =
    if (b == BBlockNotFound) match pinnedAttempt(ph) {
      | SomeInt(a) => if (a + 1 < PINNED_READ_ATTEMPTS) AdvPhase(PBlock(a + 1)) else AdvFail
      | NoInt => AdvFail
    }
    else match ph {
      | PClass(p) => match b {
          | BNotFound => AdvSettle(PUndeployed)
          | BFelt(cl) =>
              if (cl == 0) AdvSettle(PUndeployed)
              else if (classes.contains(cl)) AdvPhase(PScheme(p))
              else AdvSettle(PUnprotected)
          | _ => AdvFail
        }
      | PChainId => match b { | BFelt(v) => if (v == network) AdvPhase(PBlock(0)) else AdvFail | _ => AdvFail }
      | PBlock(a) => match b { | BFelt(h) => if (h != 0) AdvPhase(PClass({ attempt: a, pin: h })) else AdvFail | _ => AdvFail }
      | PScheme(p) => match firstNumber(b) {
          | SomeInt(n) => AdvPhase(PMode({ attempt: p.attempt, pin: p.pin, scheme: n }))
          | NoInt => AdvFail
        }
      | PMode(p) => match firstNumber(b) {
          | SomeInt(m) =>
              if (knownScheme(p.scheme) and knownMode(m)) AdvPhase(PKey({ attempt: p.attempt, pin: p.pin, scheme: p.scheme, mode: m }))
              else AdvSettle(PUnprotected)
          | NoInt => AdvFail
        }
      | PKey(p) => match keyFelts(b) {
          | SomeInt(len) => AdvSettle(PProtected({ scheme: p.scheme, mode: p.mode, keyLen: len }))
          | NoInt => AdvFail
        }
      | PDone => AdvPhase(PDone)
    }
  /// accept_response (pq_read.rs:184-195), once the id matched.
  pure def pqAccept(rd: PqRead, b: Body): PqRead = {
    val rd1 = { ...rd, pending: NoInt }
    match pqAdvance(rd.phase, rd.network, rd.classes, b) {
      | AdvPhase(ph) => { ...rd1, phase: ph }
      | AdvSettle(o) => { ...rd1, phase: PDone, outcome: o }
      | AdvFail => { ...rd1, phase: PDone, outcome: PErr }
    }
  }
  /// transport_failed (pq_read.rs:271-277), once the id matched.
  pure def pqTransportFailed(rd: PqRead): PqRead = { ...rd, pending: NoInt, phase: PDone, outcome: PErr }
  pure def isPhaseClass(ph: PqPhase): bool = match ph { | PClass(_) => true | _ => false }
  pure def isPhaseBlock(ph: PqPhase): bool = match ph { | PBlock(_) => true | _ => false }

  // ---------------------------------------------------------------- scan_pq.rs: PqStage::submit
  pure def setPqProbe(acc: PqAcc, pos: int, p: PqProbe): PqAcc = { ...acc, probes: acc.probes.replaceAt(pos, p) }
  pure def pqStep(acc: PqAcc, r: Resp, slots: int -> PqSlot, c: Config): PqAcc =
    if (acc.failed) acc
    else match slots.get(r.id) {
      | SlotClass(pos) => match judgeClassHash(r.body) {
          | CPause => { ...acc, failed: true }
          | CAbsent => {
              ...acc,
              out: range(0, c.tokens).foldl(acc.out, (m, k) => m.put(acc.nid + k, SlotBalance(pos))),
              nid: acc.nid + c.tokens
            }
          | CDeployed(cl) =>
              if (c.pqClasses.contains(cl)) {
                val p = acc.probes.nth(pos)
                val p2 = {
                  ...p,
                  found: { ...p.found, liveClass: SomeInt(cl) },
                  read: HasRead(pqStartingAt(c.network, p.found.address, c.pqClasses, acc.nid))
                }
                { ...setPqProbe(acc, pos, p2), nid: acc.nid + MAX_REQUESTS }
              } else acc
        }
      | SlotBalance(pos) => match r.body {
          | BFelt(v) =>
              if (v != 0) {
                val p = acc.probes.nth(pos)
                setPqProbe(acc, pos, { ...p, found: { ...p.found, funded: true, pq: Pick({ addressScheme: p.addressScheme, scheme: p.addressScheme, mode: 1 }) } })
              } else acc
          | _ => { ...acc, failed: true }
        }
      | SlotRead(pos) => {
          val p = acc.probes.nth(pos)
          match p.read {
            | NoRead => { ...acc, failed: true }
            | HasRead(rd) =>
                if (rd.pending != SomeInt(r.id)) { ...acc, failed: true }
                else {
                  val rd2 = pqAccept(rd, r.body)
                  match rd2.outcome {
                    | PErr => { ...acc, failed: true }
                    | PProtected(o) => setPqProbe(acc, pos, {
                        ...p,
                        found: { ...p.found, deployed: true, pq: Pick({ addressScheme: p.addressScheme, scheme: o.scheme, mode: o.mode }) },
                        read: HasRead(rd2)
                      })
                    | _ => setPqProbe(acc, pos, { ...p, read: HasRead(rd2) })
                  }
                }
          }
        }
    }
  pure def pqPoll(acc: PqAcc): PqAcc =
    range(0, acc.probes.length()).foldl(acc, (a, pos) =>
      if (a.failed) a
      else match a.probes.nth(pos).read {
        | NoRead => a
        | HasRead(rd) => {
            val nr = pqNextRequest(rd)
            val a2 = setPqProbe(a, pos, { ...a.probes.nth(pos), read: HasRead(nr.read) })
            match nr.req {
              | SomeInt(id) => { ...a2, out: a2.out.put(id, SlotRead(pos)) }
              | NoInt => if (nr.read.outcome == PErr) { ...a2, failed: true } else a2
            }
          }
      })
  /// PqStage::submit (scan_pq.rs:122-216) and its effect on the scan.
  pure def pqStageSubmit(s: ScanState, b: Batch, st: PqStage, c: Config, rs: List[Resp]): SubmitOutcome =
    if (not(matched(st.outstanding.keys(), rs))) pausedAt(s, s.nextId)
    else {
      val acc0: PqAcc = { probes: st.probes, out: Map(), nid: s.nextId, failed: false }
      val acc1 = rs.foldl(acc0, (a, r) => pqStep(a, r, st.outstanding, c))
      val acc2 = if (acc1.failed) acc1 else pqPoll(acc1)
      if (acc2.failed) pausedAt(s, acc2.nid)
      else if (acc2.out.keys().size() == 0) {
        val listed = acc2.probes.select(p => p.found.pq != NoPick).foldl(List(), (l, p) => l.append(p.found))
        finishBatch(s, b, b.kept.concat(listed), acc2.nid)
      }
      else continuedWith(s, { ...b, round: PqRound({ probes: acc2.probes, outstanding: acc2.out }) }, acc2.nid)
    }

  /// Scan::submit (scan.rs:310-419) after the key check and the batch take.
  pure def submitResult(s: ScanState, b: Batch, secret: Secret, c: Config, rs: List[Resp], falcon: bool): SubmitOutcome =
    match b.round {
      | ClassHashes(out) =>
          if (not(matched(out.keys(), rs))) pausedAt(s, s.nextId)
          else if (rs.foldl(false, (bad, r) => bad or judgeClassHash(r.body) == CPause)) pausedAt(s, s.nextId)
          else {
            val probes = judgeProbes(b.probes, out, rs)
            val details = detailList(probes, c)
            if (details.length() > 0)
              continuedWith(s, { ...b, probes: probes, round: Details(listToMap(s.nextId, details)) }, s.nextId + details.length())
            else afterReads(s, { ...b, probes: probes }, secret, c, NoInt, s.nextId, falcon)
          }
      | Details(out) =>
          if (not(matched(out.keys(), rs))) pausedAt(s, s.nextId)
          else if (detailsBad(out, rs)) pausedAt(s, s.nextId)
          else {
            val probes = applyDetails(b.probes, out, rs)
            val needed = probes.foldl(false, (acc, p) => acc or needsBlock(p.found.family, p.found.liveClass, p.reads))
            if (needed) continuedWith(s, { ...b, probes: probes, round: BlockTimestamp(s.nextId) }, s.nextId + 1)
            else afterReads(s, { ...b, probes: probes }, secret, c, NoInt, s.nextId, falcon)
          }
      | BlockTimestamp(id) =>
          if (rs.length() == 1 and rs.nth(0).id == id) afterReads(s, b, secret, c, judgeBlock(rs.nth(0).body), s.nextId, falcon)
          else pausedAt(s, s.nextId)
      | PqRound(st) => pqStageSubmit(s, b, st, c, rs)
    }

  // ---------------------------------------------------------------- signability.rs
  /// SignabilityRead::new (signability.rs:122-146).
  pure def sigNew(family: OptFamily, deployable: bool): SigRead = {
    family: family, deployable: deployable,
    phase: if (family != NoFamily) SgClass else SgDone,
    nextId: 1, pending: NoInt, liveClass: NoInt, reads: Map(), blockTime: NoInt, replies: List(),
    verdict: if (family == NoFamily) HasVerdict(Signs) else NoVerdict
  }
  /// next_request (signability.rs:152-191) when no request is pending.
  pure def sigNextRequest(sr: SigRead): SigRead =
    if (sr.phase == SgDone) { ...sr, nextId: sr.nextId + 1 }
    else { ...sr, nextId: sr.nextId + 1, pending: SomeInt(sr.nextId) }
  pure def sigFinish(sr: SigRead, v: Verdict): SigRead = { ...sr, verdict: HasVerdict(v), phase: SgDone }
  pure def sigClassValue(i: SigInput): ClassValue = match i {
    | SigLost => CVFailed
    | SigBody(b) => match b {
        | BFelt(c) => if (c == 0) CVUndeployed else CVClass(c)
        | BNotFound => CVUndeployed
        | _ => CVFailed
      }
  }
  /// on_call's reply classification (signability.rs:263-270).
  pure def replyOf(i: SigInput): Reply = match i {
    | SigLost => RLost
    | SigBody(b) => match b {
        | BFelt(v) => RFelts({ first: v, single: true })
        | BKey(k) => RFelts({ first: k.declared, single: false })
        | BBlockNotFound => RLost
        | BMalformed => RLost
        | _ => RRefused
      }
  }
  pure def blockTimeOf(i: SigInput): OptInt = match i { | SigLost => NoInt | SigBody(b) => judgeBlock(b) }
  pure def isRecoveryRead(r: Read): bool =
    r == EscapeAndStatus or r == SecurityPeriod or r == GuardianBackup or r == ExecutionDelay or r == PoolKey
  pure def replyFor(rs: List[{ read: Read, reply: Reply }], r: Read): Reply =
    rs.foldl({ found: false, reply: RLost }, (acc, x) => if (not(acc.found) and x.read == r) { found: true, reply: x.reply } else acc).reply
  /// braavos_recovery (signability.rs:356-380): the execution delay must answer.
  pure def braavosRecovery(sr: SigRead): bool = match replyFor(sr.replies, ExecutionDelay) {
    | RFelts(_) => true
    | _ => false
  }
  /// argent_recovery (signability.rs:385-426), abstracted to whether a state is reported.
  pure def argentRecovery(sr: SigRead): bool =
    match replyFor(sr.replies, EscapeAndStatus) {
      | RFelts(e) => match replyFor(sr.replies, SecurityPeriod) {
          | RFelts(_) => match replyFor(sr.replies, GuardianBackup) {
              | RLost => false
              | RRefused => true
              | RFelts(bk) => bk.first != 0 or e.first != 0
            }
          | _ => false
        }
      | _ => false
    }
  pure def sigRecovered(sr: SigRead, f: Family): SigRead =
    if (f == Braavos) sigFinish(sr, ReadOnly({ reason: ReasonStrongSigner, recovery: braavosRecovery(sr) }))
    else sigFinish(sr, ReadOnly({ reason: ReasonGuardian, recovery: argentRecovery(sr) }))
  /// restricted (signability.rs:316-337).
  pure def sigRestricted(sr: SigRead, f: Family): SigRead =
    match restriction(f, sr.liveClass, sr.reads, sr.blockTime) {
      | NoRestriction => sigFinish(sr, Signs)
      | RGuardian => { ...sr, phase: SgCall(EscapeAndStatus) }
      | RStrongSigner => { ...sr, phase: SgCall(ExecutionDelay) }
      | RRelease => sigFinish(sr, ReadOnly({ reason: ReasonRelease, recovery: false }))
      | ROwnerChanged => sigFinish(sr, ReadOnly({ reason: ReasonOwnerChanged, recovery: false }))
      | ROwnerType => sigFinish(sr, ReadOnly({ reason: ReasonOwnerType, recovery: false }))
    }
  pure def sigStrong(sr: SigRead): bool = match signersOwnFirst(getRead(sr.reads, Signers)) {
    | SomeInt(code) => isOwnFirst(code) and isStrong(code)
    | NoInt => false
  }
  /// on_call (signability.rs:262-292).
  pure def sigOnCall(sr: SigRead, f: Family, rd: Read, reply: Reply): SigRead =
    if (isRecoveryRead(rd)) {
      val sr1 = { ...sr, replies: sr.replies.append({ read: rd, reply: reply }) }
      if (rd == EscapeAndStatus) { ...sr1, phase: SgCall(SecurityPeriod) }
      else if (rd == SecurityPeriod) { ...sr1, phase: SgCall(GuardianBackup) }
      else sigRecovered(sr1, f)
    } else match reply {
      | RFelts(v) => {
          val sr1 = { ...sr, reads: sr.reads.put(rd, Felts(v)) }
          if (rd == Owner) { ...sr1, phase: SgCall(OwnerType) }
          else if (rd == OwnerType) { ...sr1, phase: SgCall(Guardian) }
          else if (rd == Signers and sigStrong(sr1)) { ...sr1, phase: SgCall(Deferred) }
          else if (rd == Deferred and needsBlock(f, sr1.liveClass, sr1.reads)) { ...sr1, phase: SgBlock }
          else sigRestricted(sr1, f)
        }
      | _ => sigFinish(sr, Signs)
    }
  /// advance (signability.rs:221-258).
  pure def sigAdvance(sr: SigRead, i: SigInput): SigRead = match sr.family {
    | NoFamily => sigFinish(sr, Signs)
    | SomeFamily(f) => match sr.phase {
        | SgClass => match sigClassValue(i) {
            | CVClass(cl) =>
                if (signsFor(f, cl)) { ...sr, liveClass: SomeInt(cl), phase: SgCall(if (f == Braavos) Signers else Owner) }
                else sigFinish({ ...sr, liveClass: SomeInt(cl) }, ReadOnly({ reason: ReasonRelease, recovery: false }))
            | CVUndeployed =>
                if (f == Braavos and sr.deployable) sigFinish(sr, ReadOnly({ reason: ReasonUndeployed, recovery: false }))
                else if (f == Braavos) sigFinish(sr, ReadOnly({ reason: ReasonBraavos, recovery: false }))
                else sigFinish(sr, Signs)
            | CVFailed => sigFinish(sr, Signs)
          }
        | SgBlock => sigRestricted({ ...sr, blockTime: blockTimeOf(i) }, f)
        | SgCall(rd) => sigOnCall(sr, f, rd, replyOf(i))
        | SgDone => sr
      }
  }
  pure def isRestrictionRead(r: Read): bool =
    r == Owner or r == OwnerType or r == Guardian or r == Signers or r == Deferred
  /// Whether this input is a failed deployment or restriction read (an independent reading).
  pure def failedEarlyRead(sr: SigRead, i: SigInput): bool =
    sr.family != NoFamily and match sr.phase {
      | SgClass => match i {
          | SigLost => true
          | SigBody(b) => b == BError or b == BBlockNotFound or b == BMalformed or match b { | BKey(_) => true | _ => false }
        }
      | SgCall(rd) => isRestrictionRead(rd) and match i {
          | SigLost => true
          | SigBody(b) => match b { | BFelt(_) => false | BKey(_) => false | _ => true }
        }
      | _ => false
    }

  // ---------------------------------------------------------------- state
  var scan: ScanState
  var scanGhost: ScanGhost
  var pqRead: PqRead
  var pqGhost: PqGhost
  var sig: SigRead
  var sigGhost: SigGhost
  // Whether the build's KMS derives Falcon keys (threat-10): fixed for a run.
  var falconAvailable: bool

  pure val EMPTY_BATCH: Batch = {
    end: 0, manual: false, probes: List(), round: BlockTimestamp(0), kept: List(),
    startConfig: CONFIG_A, startSecret: { phrase: 0, passphrase: false }
  }
  pure def hasBatch(b: BatchSlot): bool = b != NoBatch
  pure def batchOrEmpty(b: BatchSlot): Batch = match b { | InFlight(x) => x | NoBatch => EMPTY_BATCH }

  action keepScan = all { scan' = scan, scanGhost' = scanGhost }
  action keepPq = all { pqRead' = pqRead, pqGhost' = pqGhost }
  action keepSig = all { sig' = sig, sigGhost' = sigGhost }
  action keepAll = all { keepScan, keepPq, keepSig, falconAvailable' = falconAvailable }

  // ---------------------------------------------------------------- Scan actions
  /// Models Scan::next(&mut self, phrase, passphrase, config, manual_index). `secret` stands for
  /// (phrase, passphrase).
  action Scan_next(secret: Secret, config: Config, manual_index: OptInt): bool = all {
    validLimits(config),
    val r = nextResult(scan, secret, config, manual_index)
    val failed = r.status == NInvalidManual or r.status == NDeriveFailed or r.status == NTooMany
    all {
      scan' = r.s,
      scanGhost' = {
        ...scanGhost,
        abandoned: scanGhost.abandoned or (failed and hasBatch(scan.batch)),
        reset: scanGhost.reset or (scan.key != NoKey and scan.key != keyOf(secret, config) and scan.candidates.length() > 0),
        lastConfig: config
      },
      keepPq, keepSig, falconAvailable' = falconAvailable,
    }
  }

  /// Models Scan::submit(&mut self, phrase, passphrase, config, responses), including
  /// detail_requests, advisory::settle, scan_pq::start, PqStage::submit and finish.
  action Scan_submit(secret: Secret, config: Config, responses: List[Resp]): bool = all {
    // A mismatch returns no_scan before taking the batch. Compare the public
    // fingerprint and network, then the complete saved configuration (#412).
    val b = batchOrEmpty(scan.batch)
    val accepts = hasBatch(scan.batch) and scan.key == keyOf(secret, config) and config == b.startConfig
    val r = if (accepts) submitResult(scan, b, secret, config, responses, falconAvailable)
            else { s: scan, status: SubRefused, replaced: false }
    val committed = r.status == SubContinued or r.status == SubFinished
    val advisoryOnly = match b.round {
      | Details(out) => r.status == SubPaused and exactlyOnce(out.keys(), responses)
          and (config.pqClasses.size() == 0 or falconAvailable)
          and responses.foldl(true, (ok, x) => ok and match out.get(x.id) { | DBalance(_) => balanceOk(x.body) | DAdvisory(_) => true })
      | _ => false
    }
    all {
      scan' = r.s,
      scanGhost' = {
        ...scanGhost,
        refusedSubmit: r.status == SubRefused,
        pausedMismatch: scanGhost.pausedMismatch or (r.status == SubPaused and not(roundMatched(b, responses))),
        committedUnmatched: scanGhost.committedUnmatched or (committed and not(exactlyOnce(outstandingIds(b), responses))),
        manualMovedCursor: scanGhost.manualMovedCursor or (r.status == SubFinished and b.manual and r.s.nextIndex != scan.nextIndex),
        pausedAdvisoryOnly: scanGhost.pausedAdvisoryOnly or advisoryOnly,
        manualChecked: if (r.status == SubFinished and b.manual) scanGhost.manualChecked.union(Set(b.end)) else scanGhost.manualChecked,
        lastConfig: if (accepts) config else scanGhost.lastConfig
      },
      keepPq, keepSig, falconAvailable' = falconAvailable,
    }
  }

  // ---------------------------------------------------------------- PqObservationRead actions
  /// Models PqObservationRead::next_request(&mut self) when it allocates an id or exhausts its
  /// range; reissuing a pending request and polling a finished read change nothing.
  action PqObservationRead_next_request: bool = all {
    pqRead.phase != PDone,
    pqRead.pending == NoInt,
    val nr = pqNextRequest(pqRead)
    all {
      pqRead' = nr.read,
      pqGhost' = { ...pqGhost, idsExhausted: pqGhost.idsExhausted or nr.read.phase == PDone },
      keepScan, keepSig, falconAvailable' = falconAvailable,
    }
  }

  /// Models PqObservationRead::accept_response(&mut self, id, body).
  action PqObservationRead_accept_response(id: int, body: Body): bool = all {
    pqRead.pending == SomeInt(id),
    val rd2 = pqAccept(pqRead, body)
    val wrongChain = pqRead.phase == PChainId and match body { | BFelt(v) => v != pqRead.network | _ => false }
    all {
      pqRead' = rd2,
      pqGhost' = {
        ...pqGhost,
        pins: pqGhost.pins + (if (isPhaseBlock(pqRead.phase) and isPhaseClass(rd2.phase)) 1 else 0),
        chainProved: pqGhost.chainProved or (pqRead.phase == PChainId and rd2.phase == PBlock(0)),
        classBody: if (isPhaseClass(pqRead.phase)) ClassSeen(body) else pqGhost.classBody,
        failureSeen: pqGhost.failureSeen or body == BError or body == BMalformed or wrongChain
      },
      keepScan, keepSig, falconAvailable' = falconAvailable,
    }
  }

  /// Models PqObservationRead::transport_failed(&mut self, id); another id is ignored.
  action PqObservationRead_transport_failed(id: int): bool = all {
    pqRead.pending == SomeInt(id),
    pqRead' = pqTransportFailed(pqRead),
    pqGhost' = { ...pqGhost, failureSeen: true },
    keepScan, keepSig, falconAvailable' = falconAvailable,
  }

  // ---------------------------------------------------------------- SignabilityRead actions
  /// Models SignabilityRead::next_request(&mut self) when no request is pending (a pending one
  /// is reissued with no write).
  action SignabilityRead_next_request: bool = all {
    sig.pending == NoInt,
    sig' = sigNextRequest(sig),
    sigGhost' = sigGhost,
    keepScan, keepPq, falconAvailable' = falconAvailable,
  }

  /// Models SignabilityRead::accept_response(&mut self, id, body).
  action SignabilityRead_accept_response(id: int, body: Body): bool = all {
    sig.pending == SomeInt(id),
    sig' = sigAdvance({ ...sig, pending: NoInt }, SigBody(body)),
    sigGhost' = { failedRead: sigGhost.failedRead or failedEarlyRead(sig, SigBody(body)) },
    keepScan, keepPq, falconAvailable' = falconAvailable,
  }

  /// Models SignabilityRead::transport_failed(&mut self, id); another id is ignored.
  action SignabilityRead_transport_failed(id: int): bool = all {
    sig.pending == SomeInt(id),
    sig' = sigAdvance({ ...sig, pending: NoInt }, SigLost),
    sigGhost' = { failedRead: sigGhost.failedRead or failedEarlyRead(sig, SigLost) },
    keepScan, keepPq, falconAvailable' = falconAvailable,
  }

  // ---------------------------------------------------------------- guarded queries
  /// Models family_address(family, class_hash, argent_shape, salt, public_key): it answers an
  /// address only when these checks pass; the salt only feeds the address arithmetic.
  action family_address(family: Family, class_hash: int, argent_shape: ArgentShape, public_key: int): bool = all {
    public_key != 0,
    class_hash != 0,
    argentShapeFits(family, class_hash, argent_shape),
    braavosClassListed(family, class_hash),
    keepAll,
  }

  /// Models accounts::constructor_calldata(family, class_hash, argent_shape, public_key): it
  /// answers calldata only when the shared preset accepts the class.
  action constructor_calldata(family: Family, class_hash: int, argent_shape: ArgentShape, public_key: int): bool = all {
    braavosClassListed(family, class_hash),
    argentShapeFits(family, class_hash, argent_shape),
    class_hash != 0,
    public_key != 0,
    keepAll,
  }

  /// Models advisory::request(id, read, address, pool): the id and address only shape the body.
  action advisory_request(read: Read, pool: int): bool = all {
    // Zero omits just this optional pool read, with no outstanding reply.
    scan' = scan,
    scanGhost' = { ...scanGhost, advisoryIssued: if (read == PoolKey) pool != 0 else true },
    keepPq, keepSig, falconAvailable' = falconAvailable,
  }

  // ---------------------------------------------------------------- init / step
  action initState(network: int, firstId: int, family: OptFamily, deployable: bool, falcon: bool): bool = all {
    scan' = { key: NoKey, candidates: List(), nextIndex: 0, batch: NoBatch, nextId: 1 },
    scanGhost' = {
      refusedSubmit: false, advisoryIssued: false,
      abandoned: false, reset: false, pausedMismatch: false,
      committedUnmatched: false, manualMovedCursor: false, pausedAdvisoryOnly: false,
      manualChecked: Set(), lastConfig: CONFIG_A
    },
    pqRead' = pqStartingAt(network, 1, Set(PQ_CLASS), firstId),
    pqGhost' = { firstId: firstId, pins: 0, chainProved: false, classBody: NoClassSeen, failureSeen: false, idsExhausted: false },
    sig' = sigNew(family, deployable),
    sigGhost' = { failedRead: false },
    falconAvailable' = falcon,
  }

  action init = {
    nondet network = Set(1, 2).oneOf()
    nondet firstId = Set(1, 100, U64_MAX - 3).oneOf()
    nondet family = Set(NoFamily, SomeFamily(Argent), SomeFamily(Braavos)).oneOf()
    nondet deployable = Set(true, false).oneOf()
    nondet falcon = Set(true, false).oneOf()
    initState(network, firstId, family, deployable, falcon)
  }

  pure def reverseList(l: List[int]): List[int] =
    range(0, l.length()).foldl(List(), (acc, k) => acc.append(l.nth(l.length() - 1 - k)))
  pure def sortedIds(ids: Set[int], hi: int): List[int] = {
    val lo = ids.fold(hi, (m, i) => imin(m, i))
    range(lo, hi).select(i => ids.contains(i))
  }
  /// The host's response round: the outstanding ids in order, reordered, one missing, one
  /// duplicated, one foreign or one stale, with bodies drawn per position.
  pure def buildResponses(s: ScanState, mode: RespMode, bodies: List[Body]): List[Resp] = {
    val ids = sortedIds(outstandingIds(batchOrEmpty(s.batch)), s.nextId)
    val n = ids.length()
    val chosen = match mode {
      | Exact => ids
      | Reordered => reverseList(ids)
      | Missing => if (n > 0) ids.slice(1, n) else ids
      | Duplicate => if (n > 1) ids.replaceAt(n - 1, ids.nth(0)) else ids.concat(ids)
      | Foreign => if (n > 0) ids.replaceAt(0, s.nextId + 1000) else List(s.nextId + 1000)
      | Stale => if (n > 0) ids.replaceAt(0, ids.nth(0) - 1) else List(s.nextId - 1)
    }
    range(0, chosen.length()).foldl(List(), (acc, k) =>
      acc.append({ id: chosen.nth(k), body: bodies.nth(k % bodies.length()) }))
  }

  // Reply domains per request kind. Each keeps one representative of every class of reply the
  // judging code tells apart for that request (bodies it judges identically are merged), so the
  // failure kinds stay in every domain.
  pure val CLASS_BODIES: Set[Body] = Set(BFelt(0), BFelt(1), BFelt(2), BFelt(3), BNotFound, BError)
  pure val CALL_BODIES: Set[Body] = Set(BFelt(0), BFelt(1), BFelt(2), BKey({ declared: 2, len: 2 }), BError, BBlockNotFound)
  pure val BLOCK_BODIES: Set[Body] = Set(BFelt(1), BFelt(3), BError)
  pure def scanBodiesFor(r: Round): Set[Body] = match r {
    | ClassHashes(_) => CLASS_BODIES
    | Details(_) => CALL_BODIES
    | BlockTimestamp(_) => BLOCK_BODIES
    | PqRound(_) => BODIES
  }
  pure def pqBodiesFor(ph: PqPhase): Set[Body] = match ph {
    | PChainId => Set(BFelt(1), BFelt(2), BError)
    | PBlock(_) => Set(BFelt(0), BFelt(2), BError)
    | PClass(_) => Set(BFelt(0), BFelt(1), BFelt(3), BNotFound, BBlockNotFound, BError)
    | PScheme(_) => Set(BFelt(0), BFelt(1), BFelt(2), BFelt(3), BBlockNotFound, BError)
    | PMode(_) => Set(BFelt(0), BFelt(1), BFelt(2), BFelt(3), BBlockNotFound, BError)
    | PKey(_) => Set(BKey({ declared: 2, len: 2 }), BKey({ declared: 3, len: 2 }), BFelt(0), BFelt(1), BBlockNotFound, BError)
    | PDone => BODIES
  }
  pure def sigBodiesFor(ph: SigPhase): Set[Body] = match ph {
    | SgClass => CLASS_BODIES
    | SgCall(r) => if (isRecoveryRead(r)) Set(BFelt(0), BFelt(1), BError, BBlockNotFound) else CALL_BODIES
    | SgBlock => BLOCK_BODIES
    | SgDone => BODIES
  }

  action step = any {
    nondet secret = SECRETS.oneOf()
    nondet config = CONFIGS.oneOf()
    all {
      validLimits(config),
      nondet manual = MANUALS.oneOf()
      Scan_next(secret, config, manual),
    },
    // Exercise ordinary index-zero discovery alongside manual and malformed requests.
    Scan_next({ phrase: 0, passphrase: false }, CONFIG_A, NoInt),
    all {
      hasBatch(scan.batch),
      val b = batchOrEmpty(scan.batch)
      any {
        // Empty chain, or a deployed Argent account whose owner differs.
        all {
          b.startConfig == CONFIG_A,
          nondet deployed = Bool.oneOf()
          val replies = match b.round {
            | ClassHashes(_) => if (deployed) [BFelt(1), BNotFound] else [BNotFound, BNotFound]
            | _ => if (deployed) [BFelt(2), BFelt(0), BFelt(0), BFelt(0)] else [BFelt(0)]
          }
          Scan_submit(b.startSecret, b.startConfig, buildResponses(scan, Exact, replies)),
        },
        all {
          nondet mode = MODES.oneOf()
          nondet b0 = scanBodiesFor(b.round).oneOf()
          nondet b1 = scanBodiesFor(b.round).oneOf()
          nondet b2 = scanBodiesFor(b.round).oneOf()
          nondet b3 = scanBodiesFor(b.round).oneOf()
          val responses = buildResponses(scan, mode, [b0, b1, b2, b3])
          any {
            Scan_submit(b.startSecret, b.startConfig, responses),
            nondet secret = SECRETS.oneOf()
            nondet config = CONFIGS.oneOf()
            Scan_submit(secret, config, responses),
          },
        },
      },
    },
    any {
      PqObservationRead_next_request,
      all {
        pqRead.pending != NoInt,
        nondet id = (pqRead.nextId - 2).to(pqRead.nextId).oneOf()
        nondet body = pqBodiesFor(pqRead.phase).oneOf()
        PqObservationRead_accept_response(id, body),
      },
      all {
        pqRead.pending != NoInt,
        nondet id = (pqRead.nextId - 2).to(pqRead.nextId).oneOf()
        PqObservationRead_transport_failed(id),
      },
    },
    any {
      SignabilityRead_next_request,
      all {
        sig.pending != NoInt,
        nondet id = (sig.nextId - 2).to(sig.nextId).oneOf()
        nondet body = sigBodiesFor(sig.phase).oneOf()
        SignabilityRead_accept_response(id, body),
      },
      all {
        sig.pending != NoInt,
        nondet id = (sig.nextId - 2).to(sig.nextId).oneOf()
        SignabilityRead_transport_failed(id),
      },
    },
    any {
      nondet family = FAMILIES.oneOf()
      nondet classHash = CLASS_HASHES.oneOf()
      nondet shape = ARGENT_SHAPES.oneOf()
      nondet publicKey = Set(0, OWN_KEY).oneOf()
      any {
        family_address(family, classHash, shape, publicKey),
        constructor_calldata(family, classHash, shape, publicKey),
      },
      nondet read = READS.oneOf()
      nondet pool = Set(0, 9).oneOf()
      advisory_request(read, pool),
    },
  }

  // ---------------------------------------------------------------- invariants
  def batchProbesOk(f: Batch => bool): bool = match scan.batch { | NoBatch => true | InFlight(b) => f(b) }

  /// A late reply could merge two accounts into one row if finish appended an address it
  /// already lists, so the user would see one account twice.
  invariant candidates_unique_by_address: bool =
    scan.candidates.indices().forall(i => scan.candidates.indices().forall(j =>
      i == j or scan.candidates.nth(i).address != scan.candidates.nth(j).address))

  /// Without a reset on a new phrase or network, the user would be shown another wallet's accounts.
  invariant candidates_belong_to_scan_key: bool = match scan.key {
    | NoKey => scan.candidates.length() == 0
    | Key(k) => scan.candidates.foldl(true, (ok, c) => ok and addressOwner(c.address) == k.fingerprint * 10 + k.network)
  }

  /// A batch judged under another phrase or network would list accounts the wallet cannot sign for.
  invariant batch_belongs_to_scan_key: bool =
    batchProbesOk(b => scan.key == keyOf(b.startSecret, b.startConfig))

  /// Listing an account with no on-chain evidence that is neither the default index 0 nor a
  /// manually checked creatable index would show the user phantom accounts.
  invariant candidates_have_evidence: bool =
    scan.candidates.foldl(true, (ok, c) => ok and (
      c.deployed or c.funded or c.pq != NoPick
        or (c.family == Argent and (c.index == 0 or scanGhost.manualChecked.contains(c.index)))))

  /// A post-quantum row the wallet cannot sign for (another class, an unprotected account, an
  /// unfunded undeployed address) would be offered to the user as usable.
  invariant pq_candidates_signable: bool =
    scan.candidates.foldl(true, (ok, c) => ok and (c.family != OpenZeppelin or match c.pq {
      | NoPick => false
      | Pick(p) =>
          (c.funded and not(c.deployed) and p.scheme == p.addressScheme and p.mode == 1)
            or (c.deployed and knownScheme(p.scheme) and knownMode(p.mode)
                and match c.liveClass { | SomeInt(cl) => scanGhost.lastConfig.pqClasses.contains(cl) or cl == PQ_CLASS | NoInt => false })
    }))

  /// If the walk ran past max_scanned_indexes, an endpoint reporting every probe deployed could
  /// keep the user's wallet scanning forever.
  invariant walk_within_ceiling: bool = scan.nextIndex <= SCAN_CEILING

  /// A target that ignored evidence (or counted creatable defaults) would stop the walk before
  /// the user's funded accounts or extend it without bound.
  invariant scan_target_tracks_evidence: bool = {
    val c = scanGhost.lastConfig
    val t = scanTarget(scan.candidates, c)
    val ev = scan.candidates.select(f => f.deployed or f.funded)
    val floor = imin(c.defaultCount, c.maxScanned)
    t <= c.maxScanned and t >= floor
      and ev.foldl(true, (ok, f) => ok and t >= imin(f.index + 1 + c.defaultCount, c.maxScanned))
      and (t == floor or ev.foldl(false, (ok, f) => ok or t == imin(f.index + 1 + c.defaultCount, c.maxScanned)))
  }

  /// A reserved or out-of-range index in a batch would derive keys the wallet promised never to touch.
  invariant batch_indices_usable: bool =
    batchProbesOk(b => b.probes.foldl(true, (ok, p) => ok and usable(b.startConfig, p.found.index))
      and match b.round {
        | PqRound(st) => st.probes.foldl(true, (ok, p) => ok and usable(b.startConfig, p.found.index))
        | _ => true
      })

  /// A Ready shape under a BIP-39 passphrase must fail closed, or the user sees addresses for a
  /// key the wallet cannot reproduce.
  invariant ready_passphrase_fails_closed: bool =
    batchProbesOk(b => not(b.startSecret.passphrase and b.startConfig.shapes.foldl(false, (a, sh) => a or sh.ready)))

  /// A batch started from a shape whose Argent layout disagrees with Krusty's list (or vouches
  /// Unlisted for a listed class, or names a non-deployment Braavos class) would derive
  /// addresses the user's accounts never had.
  invariant batch_shapes_follow_class_list: bool =
    batchProbesOk(b => b.startConfig.shapes.foldl(true, (ok, sh) => ok and sh.classHash != 0 and (
      if (sh.family == Argent) match sh.argentShape {
        | Listed(l) => LISTED_ARGENT.keys().contains(sh.classHash) and LISTED_ARGENT.get(sh.classHash) == l
        | Unlisted(_) => not(LISTED_ARGENT.keys().contains(sh.classHash))
        | NoShape => false
      }
      else if (sh.family == Braavos) sh.argentShape == NoShape and BRAAVOS_DEPLOYMENT_CLASSES.contains(sh.classHash)
      else sh.argentShape == NoShape)))

  /// Committing a round with missing, duplicate or foreign responses would list accounts from
  /// replies the user's node never gave for them.
  invariant responses_matched_before_commit: bool = not(scanGhost.committedUnmatched)

  /// Outstanding ids not yet allocated could collide with a later request, mixing two accounts' replies.
  invariant outstanding_ids_allocated: bool =
    batchProbesOk(b => outstandingIds(b).forall(i => i >= 1 and i < scan.nextId)
      and match b.round {
        | PqRound(st) => st.probes.foldl(true, (ok, p) => ok and match p.read {
            | NoRead => true
            | HasRead(rd) => rd.idsEnd <= scan.nextId
          })
        | _ => true
      })

  /// A manual check that moved the cursor would skip indices of the user's automatic walk.
  invariant manual_batch_preserves_cursor: bool = not(scanGhost.manualMovedCursor)

  /// A failed advisory read must not pause the scan; otherwise a flaky signer view blocks the
  /// user's whole discovery.
  invariant advisory_failure_does_not_pause: bool = not(scanGhost.pausedAdvisoryOnly)

  /// Signer views requested for a class the wallet does not sign for (or missing for one it
  /// does) would label the user's account wrongly.
  invariant detail_reads_follow_signing: bool =
    batchProbesOk(b => match b.round {
      | Details(out) => b.probes.indices().forall(p => {
          val reads = out.keys().fold(Set(), (acc, i) => match out.get(i) {
            | DAdvisory(d) => if (d.pos == p) acc.union(Set(d.read)) else acc
            | DBalance(_) => acc
          })
          val balances = out.keys().filter(i => out.get(i) == DBalance(p)).size()
          val f = b.probes.nth(p).found.family
          val poolReads: Set[Read] = if (b.startConfig.pool) Set(PoolKey) else Set()
          match b.probes.nth(p).found.liveClass {
            | SomeInt(cl) => balances == 0 and reads == poolReads.union(
                if (f == Argent and ARGENT_SIGNING_CLASSES.contains(cl)) Set(Owner, OwnerType, Guardian)
                else if (f == Braavos and BRAAVOS_SIGNING_CLASSES.contains(cl)) Set(Signers, Deferred)
                else Set())
            | NoInt => reads.size() == 0 and balances == b.startConfig.tokens
          }
        })
      | _ => true
    })

  /// A block round with no Braavos removal to time would cost the user a wasted round trip.
  invariant block_round_needs_braavos_verdict: bool =
    batchProbesOk(b => match b.round {
      | BlockTimestamp(_) => b.probes.foldl(false, (acc, p) => acc or (
          p.found.family == Braavos
            and match p.found.liveClass { | SomeInt(c) => BRAAVOS_SIGNING_CLASSES.contains(c) | NoInt => false }
            and getRead(p.reads, Signers) == Felts({ first: 2, single: true })
            and match getRead(p.reads, Deferred) { | Felts(d) => d.first != 0 | Unanswered => false }))
      | _ => true
    })

  /// A post-quantum stage carrying a failed read, or started without the keys it needs, would
  /// list protected accounts from incomplete evidence.
  invariant pq_failure_pauses_scan: bool =
    batchProbesOk(b => match b.round {
      | PqRound(st) => falconAvailable and st.probes.foldl(true, (ok, p) => ok and match p.read {
          | NoRead => true
          | HasRead(rd) => rd.outcome != PErr
        })
      | _ => true
    })

  /// More than three pins would let a lagging node keep the read spinning.
  invariant pq_pins_bounded: bool = pqGhost.pins <= PINNED_READ_ATTEMPTS

  /// A read past its id range would take ids another concurrent read owns.
  invariant pq_requests_bounded: bool =
    pqRead.nextId - pqGhost.firstId <= MAX_REQUESTS and pqRead.nextId <= pqRead.idsEnd

  /// A pending id outside the read's range would accept a reply meant for another request.
  invariant pq_pending_within_range: bool = match pqRead.pending {
    | NoInt => true
    | SomeInt(p) => p >= pqGhost.firstId and p < pqRead.nextId
  }

  /// A status reported before the endpoint proved its chain id would trust another network.
  invariant pq_status_needs_chain_proof: bool =
    (pqRead.outcome == PNoOutcome or pqRead.outcome == PErr) or pqGhost.chainProved

  /// Reporting protected for a foreign class or unknown scheme/mode would let the user sign with
  /// a key the account does not check.
  invariant pq_protected_only_known: bool = match pqRead.outcome {
    | PProtected(p) => knownScheme(p.scheme) and knownMode(p.mode)
        and match pqGhost.classBody { | ClassSeen(b) => match b { | BFelt(c) => pqRead.classes.contains(c) | _ => false } | NoClassSeen => false }
    | _ => true
  }

  /// Reporting undeployed on anything but a positive absence would tell the user a live account
  /// is free to deploy.
  invariant pq_undeployed_only_on_absence: bool =
    pqRead.outcome != PUndeployed or pqGhost.classBody == ClassSeen(BNotFound) or pqGhost.classBody == ClassSeen(BFelt(0))

  /// A node error, unreadable reply, wrong chain or failed transport turned into a status would
  /// mislabel the user's account.
  invariant pq_failure_ends_in_error: bool = not(pqGhost.failureSeen) or pqRead.outcome == PErr

  /// A protected key of the wrong length for its scheme would be accepted as the account's signer.
  invariant pq_protected_key_matches_scheme: bool = match pqRead.outcome {
    | PProtected(p) => p.keyLen == schemeKeyFelts(p.scheme)
    | _ => true
  }

  /// A signability pending id the read never allocated would accept a stray reply.
  invariant sig_pending_allocated: bool = match sig.pending {
    | NoInt => true
    | SomeInt(p) => p >= 1 and p < sig.nextId
  }

  /// A failed deployment or restriction read must answer "signs", or a flaky node blocks the user.
  invariant sig_failed_read_signs: bool = not(sigGhost.failedRead) or sig.verdict == HasVerdict(Signs)

  /// Undeployed vs Braavos must follow deployability, or the user is told to deploy an account
  /// the wallet cannot deploy.
  invariant sig_undeployed_reason_matches: bool = match sig.verdict {
    | HasVerdict(v) => match v {
        | ReadOnly(r) =>
            (r.reason != ReasonUndeployed or (sig.family == SomeFamily(Braavos) and sig.deployable and sig.liveClass == NoInt))
              and (r.reason != ReasonBraavos or (sig.family == SomeFamily(Braavos) and not(sig.deployable) and sig.liveClass == NoInt))
        | Signs => true
      }
    | NoVerdict => true
  }

  /// A read-only reason that disagrees with the gathered signer views would block the user for
  /// the wrong cause, or not at all.
  invariant sig_verdict_matches_restriction: bool = match sig.verdict {
    | HasVerdict(v) => match v {
        | ReadOnly(r) => match sig.family {
            | SomeFamily(f) => {
                val rs = restriction(f, sig.liveClass, sig.reads, sig.blockTime)
                (r.reason != ReasonOwnerChanged or rs == ROwnerChanged)
                  and (r.reason != ReasonOwnerType or rs == ROwnerType)
                  and (r.reason != ReasonGuardian or rs == RGuardian)
                  and (r.reason != ReasonStrongSigner or rs == RStrongSigner)
                  and (r.reason != ReasonRelease or match sig.liveClass { | SomeInt(c) => not(signsFor(f, c)) | NoInt => false })
                  and (not(r.recovery) or r.reason == ReasonGuardian or r.reason == ReasonStrongSigner)
              }
            | NoFamily => false
          }
        | Signs => true
      }
    | NoVerdict => true
  }

  // ---------------------------------------------------------------- observations
  /// A deployed plain account was listed.
  observation deployed_candidate_listed: bool =
    scan.candidates.foldl(false, (a, c) => a or (c.deployed and c.family != OpenZeppelin))
  /// A funded undeployed plain account was listed.
  observation funded_candidate_listed: bool =
    scan.candidates.foldl(false, (a, c) => a or (c.funded and not(c.deployed) and c.family != OpenZeppelin))
  /// A creatable default at index 0 was listed without evidence.
  observation creatable_default_listed: bool =
    scan.candidates.foldl(false, (a, c) => a or (not(c.deployed) and not(c.funded) and c.index == 0))
  /// A creatable account at a manually checked nonzero index was listed without evidence.
  observation manual_creatable_listed: bool =
    scan.candidates.foldl(false, (a, c) => a or (not(c.deployed) and not(c.funded) and c.index != 0 and c.family != OpenZeppelin))
  /// A batch waits on second-round detail replies.
  observation details_round_pending: bool =
    batchProbesOk(b => match b.round { | Details(_) => true | _ => false }) and hasBatch(scan.batch)
  /// A batch waits on post-quantum replies.
  observation pq_round_pending: bool =
    batchProbesOk(b => match b.round { | PqRound(_) => true | _ => false }) and hasBatch(scan.batch)
  /// A listed account carries an owner-changed restriction.
  observation candidate_owner_changed: bool =
    scan.candidates.foldl(false, (a, c) => a or c.restriction == ROwnerChanged)
  /// A listed account is released (class the wallet does not sign for).
  observation candidate_released: bool =
    scan.candidates.foldl(false, (a, c) => a or c.restriction == RRelease)
  /// A listed account is registered with the pool under a foreign key.
  observation candidate_registered_elsewhere: bool =
    scan.candidates.foldl(false, (a, c) => a or c.privacyElsewhere)
  /// A failed next dropped an in-flight batch.
  observation batch_abandoned_by_failed_next: bool = scanGhost.abandoned
  /// A different phrase or network reset a scan that had candidates.
  observation scan_reset_for_new_key: bool = scanGhost.reset
  /// A round was paused on missing, duplicate, foreign or stale responses.
  observation batch_paused_on_unmatched_responses: bool = scanGhost.pausedMismatch

  /// A PQ observation settled as unprotected.
  observation pq_read_unprotected: bool = pqRead.outcome == PUnprotected
  /// A PQ observation settled as undeployed.
  observation pq_read_undeployed: bool = pqRead.outcome == PUndeployed
  /// A PQ observation failed.
  observation pq_read_failed: bool = pqRead.outcome == PErr
  /// A PQ observation repinned after a missing block.
  observation pq_read_repinned: bool = pqGhost.pins >= 2
  /// A PQ observation ran out of its id range.
  observation pq_read_ids_exhausted: bool = pqGhost.idsExhausted

  /// Signability answered "signs" for an Argent or Braavos account.
  observation sig_signs: bool = sig.family != NoFamily and sig.verdict == HasVerdict(Signs)
  /// Signability released an account on an unsupported class.
  observation sig_released: bool = sig.verdict == HasVerdict(ReadOnly({ reason: ReasonRelease, recovery: false }))
  /// Signability reported an undeployed deployable Braavos account.
  observation sig_undeployed: bool = sig.verdict == HasVerdict(ReadOnly({ reason: ReasonUndeployed, recovery: false }))
  /// Signability reported an undeployed Braavos account on an older class.
  observation sig_braavos_old_class: bool = sig.verdict == HasVerdict(ReadOnly({ reason: ReasonBraavos, recovery: false }))
  /// Signability reported an owner change.
  observation sig_owner_changed: bool = sig.verdict == HasVerdict(ReadOnly({ reason: ReasonOwnerChanged, recovery: false }))
}
