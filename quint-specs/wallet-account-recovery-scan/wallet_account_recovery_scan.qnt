module wallet_account_recovery_scan {
  // Network, phrase, classes and addresses are opaque identities; there is one serialized session.
  // Class ids in catalog order: Braavos modern(1)/base(2)/current impl(3)/legacy impl(4),
  // Argent 0.3.1(5)/0.3.0(6)/default 0.4.0(7)/Xverse(8); PQ classes 11, 12; OZ 0.
  type Family = Oz | Argent | Braavos
  type Path = Account | Ready | Address
  type Maybe[a] = No | Yes(a)
  type Coord = { family: Family, path: Path, index: int, cls: int }
  type Proof = { net: int, addr: int, coord: Coord, boot: int, ms: int }
  type Found = { addr: int, coord: Coord, pq: bool, live: int, deployed: bool, funded: bool, privacy: bool }
  type Row = { found: Found, held: bool, selectable: bool, auto: bool, note: bool }

  // Catalog constants (generated/accounts.json, recovery_scan.rs:196-201, address_import.rs:25).
  pure val RESERVED: int = 1095192148
  pure val MAX_SCANNED: int = 200
  pure val BATCH: int = 4
  pure val MAX_SELECTIONS: int = 40
  pure val PROOF_FRESH_MS: int = 60000
  pure val BRAAVOS_BASE: int = 2
  pure val ARGENT_DEFAULT: int = 7

  pure def lmap(l: List[a], f: a => b): List[b] = l.foldl(List(), (acc, x) => acc.append(f(x)))
  pure def usable(i: int): bool = i >= 0 and i <= 2147483647 and i != RESERVED
  pure def deployment(f: Family, c: int): bool =
    (f == Braavos and Set(1, 2).contains(c)) or (f == Argent and 5.to(8).contains(c))
  /// address_import.rs:161-178: same-family deployment class stands, else the Braavos base class.
  pure def record_class_hash(f: Family, c: int): int = if (deployment(f, c)) c else BRAAVOS_BASE
  /// recovery.rs:54-59
  pure def is_quantum_protected(f: Found): bool = f.pq or Set(11, 12).contains(f.live)
  /// recovery.rs:307-337
  pure def candidate(f: Found, h: bool): Row = {
    found: f,
    held: h,
    selectable: not(h or is_quantum_protected(f)) and (f.coord.family == Oz or f.deployed or f.funded),
    auto: not(h or is_quantum_protected(f)) and (f.deployed or f.funded),
    note: f.privacy and not(h),
  }
  /// recovery.rs:187-195
  pure def is_creatable(f: Family, p: Path, c: int): bool =
    (f == Oz and p == Account) or (f == Argent and p == Account and c == ARGENT_DEFAULT) or (f == Braavos and p == Address and c == 1)
  /// recovery.rs:120-168 (shape order; OZ class resolved per network; creatable rule per shape).
  pure def scan_shapes(with_ready: bool, network: int): List[(Family, Path, int, bool)] = {
    val coordinates = [(Oz, Account, 20 + network)]
      .concat(lmap([5, 6, 7, 8], c => (Argent, Account, c)))
      .concat(if (with_ready) lmap([5, 6, 7], c => (Argent, Ready, c)) else List())
      .concat(lmap([1, 2], c => (Braavos, Address, c)))
    lmap(coordinates, x => (x._1, x._2, x._3, is_creatable(x._1, x._2, x._3)))
  }
  type Config = { network: int, shapes: List[(Family, Path, int, bool)], batch: int, maxScan: int, reserved: int }
  pure def config(network: int): Config =
    { network: network, shapes: scan_shapes(true, network), batch: BATCH, maxScan: MAX_SCANNED, reserved: RESERVED }
  type OwnerClass = { cls: int, family: Family, array: bool }
  pure val owner_classes: List[OwnerClass] =
    lmap([1, 2, 3, 4, 5, 6, 7, 8], c => { cls: c, family: if (c < 5) Braavos else Argent, array: c >= 7 })

  type Payload = { phrase: int, mnemonic: bool, readable: bool, held: Set[int] }
  // Owner((family, live class, owner key)); a symbolic public key is (phrase, ladder, index).
  type Reading = Unreadable | Undeployed | Own | Unsupported | NonStark | Owner((Family, int, (int, Path, int)))
  type Verdict = Unavailable | Disagree | Agreed(Reading)
  /// address_import.rs:130-154
  pure def verdict(primary: Reading, witness: Reading): Verdict =
    if (primary == Unreadable or witness == Unreadable) Unavailable
    else if (primary != witness) Disagree
    else Agreed(primary)
  pure def ladderOf(family: Family, p: Path): bool =
    (family == Argent and Set(Account, Ready).contains(p)) or (family == Braavos and p == Address)
  /// address_import.rs:194-210; inverting the symbolic key is tuple projection.
  pure def find_owner_key(payload: Payload, family: Family, owner: (int, Path, int)): Maybe[(Path, int)] =
    if (payload.readable and owner._1 == payload.phrase and usable(owner._3) and owner._3 < MAX_SCANNED
        and ladderOf(family, owner._2))
      Yes((owner._2, owner._3))
    else No

  type Batch = { manual: Maybe[int], indices: Set[int], id: int, round: int }
  type Scan = { key: Maybe[(int, int)], checked: int, batch: Maybe[Batch], serial: int, rows: List[Row] }
  type Session = { scan: Scan, network: int, log: List[Proof] }
  pure val emptyScan: Scan = { key: No, checked: 0, batch: No, serial: 0, rows: List() }
  pure def start(n: int): Session = { scan: emptyScan, network: n, log: List() }
  pure def present(x: Maybe[Session], n: int): Session = match x { No => start(n) | Yes(s) => s }
  /// recovery_scan.rs:45-47
  pure def proofs(x: Maybe[Session]): List[Proof] = match x { No => List() | Yes(s) => s.log }
  /// recovery_scan.rs:51-62
  pure def protected(x: Maybe[Session], network: int): Set[int] = match x {
    No => Set()
    | Yes(s) =>
      if (s.network == network)
        s.scan.rows.select(r => is_quantum_protected(r.found)).foldl(Set(), (a, r) => a.union(Set(r.found.addr)))
      else Set()
  }
  pure def fresh(p: Proof, now: (int, int), n: int, a: int): bool =
    p.net == n and p.addr == a and p.boot == now._1 and p.ms <= now._2 and now._2 - p.ms <= PROOF_FRESH_MS
  type Answer = Changed | NoControl | Controls
  /// address_import.rs:45-78: the last fresh matching proof decides.
  pure def proved(ps: List[Proof], now: (int, int), network: int, address: int, pick: Coord): Answer =
    ps.foldl(Changed, (r, p) =>
      if (not(fresh(p, now, network, address))) r
      else if (p.coord.family != pick.family) NoControl
      else if (p.coord.cls != pick.cls) Changed
      else if (p.coord.path != pick.path or p.coord.index != pick.index) NoControl
      else Controls)
  type Text = { value: int, canonical: bool }
  /// address_import.rs:82-86
  pure def pick_address(family: Family, text: Text): bool = family != Oz and text.canonical and text.value != 0
  type Pick = { family: Family, ladder: Maybe[Path], index: int, cls: Maybe[int], address: Maybe[Text] }
  pure def vendor(f: Family): Path = if (f == Oz) Account else if (f == Argent) Ready else Address
  pure def coordinate(p: Pick): Coord = {
    family: p.family,
    path: match p.ladder { No => vendor(p.family) | Yes(k) => k },
    index: p.index,
    cls: match p.cls { No => if (p.family == Oz) 0 else ARGENT_DEFAULT | Yes(c) => c },
  }
  /// recovery.rs:358-374
  pure def classOk(p: Pick): bool = match p.cls { No => p.family != Braavos | Yes(c) => deployment(p.family, c) }
  /// recovery.rs:291-304
  pure def pathOk(p: Pick): bool = coordinate(p).path == vendor(p.family) or (p.family == Argent and coordinate(p).path == Account)
  type Addr = Derived((int, int, Coord)) | Pasted(int)
  // A derived OZ(0) address is a distinguished plain address, so pasted/derived/scan addresses can coincide.
  pure def finalAddr(payload: Payload, n: int, p: Pick): Addr = match p.address {
    Yes(t) => Pasted(t.value)
    | No => if (p.family == Oz and p.index == 0) Pasted(100 + n + payload.phrase * 2) else Derived((payload.phrase, n, coordinate(p)))
  }
  pure def distinct(xs: List[a]): bool =
    xs.indices().forall(i => xs.indices().forall(j => i == j or xs.nth(i) != xs.nth(j)))
  // proved receives the pick's optional class: an absent class never equals the proof's (STALE).
  pure def inputProof(ps: List[Proof], now: (int, int), n: int, p: Pick): bool = match p.address {
    No => true
    | Yes(t) => pick_address(p.family, t) and p.cls != No and proved(ps, now, n, t.value, coordinate(p)) == Controls
  }
  pure def selectionKey(p: Pick): (Coord, Maybe[Text]) = (coordinate(p), p.address)
  /// recovery.rs:380-462
  pure def derive_selections(payload: Payload, network: int, selections: List[Pick], scan: Maybe[Session], now: (int, int)): Maybe[List[Addr]] = {
    val ids = lmap(selections, p => finalAddr(payload, network, p))
    val blocked = protected(scan, network)
    val ps = proofs(scan)
    if (selections.length() > 0 and selections.length() <= MAX_SELECTIONS and payload.readable
        and selections.indices().forall(i => {
          val p = selections.nth(i)
          usable(p.index) and classOk(p) and pathOk(p) and inputProof(ps, now, network, p)
            and (match ids.nth(i) { Derived(_) => true | Pasted(a) => not(blocked.contains(a)) })
        })
        and distinct(lmap(selections, p => selectionKey(p))) and distinct(ids))
      Yes(ids)
    else No
  }

  var session: Maybe[Session]
  // Last completed calls, retained only for current-state assertions about actual inputs/outputs.
  type Restore = { picks: List[Pick], ids: List[Addr], ps: List[Proof], now: (int, int), net: int, blocked: Set[int] }
  var restored: Maybe[Restore]
  type Check = { ps: List[Proof], now: (int, int), net: int, addr: int, pick: Coord, answer: Answer }
  var check: Maybe[Check]
  type Lookup = { primary: Reading, witness: Reading, payload: Payload, proof: Proof }
  var lookup: Maybe[Lookup]
  type Last = Idle | Kept(Proof) | Started((int, int, Maybe[int])) | Judged((int, int)) | Partial(int) | Locked
  var event: Last

  /// recovery_scan.rs:65-75: create state on the proof's network if absent; append unchecked.
  pure def applyKeep(x: Maybe[Session], p: Proof): Session = {
    val s = present(x, p.net)
    { ...s, log: s.log.append(p) }
  }
  action recovery_scan_keep_proof(proof: Proof): bool = all {
    session' = Yes(applyKeep(session, proof)),
    event' = Kept(proof),
    check' = check,
    restored' = restored,
    lookup' = lookup,
  }

  /// The wallet's address lookup: verdict, find_owner_key and record_class_hash, then keep_proof.
  pure def ownerProof(primary: Reading, witness: Reading, payload: Payload, network: int, address: int, now: (int, int)): Maybe[Proof] =
    match verdict(primary, witness) {
      Agreed(r) => match r {
        Owner(o) => match find_owner_key(payload, o._1, o._3) {
          Yes(k) => Yes({ net: network, addr: address, boot: now._1, ms: now._2,
                          coord: { family: o._1, path: k._1, index: k._2, cls: record_class_hash(o._1, o._2) } })
          | No => No
        }
        | _ => No
      }
      | _ => No
    }
  pure val noProof: Proof = { net: -1, addr: 0, boot: 0, ms: 0, coord: { family: Oz, path: Account, index: 0, cls: 0 } }
  pure def proofOf(m: Maybe[Proof]): Proof = match m { Yes(p) => p | No => noProof }
  action address_lookup(primary: Reading, witness: Reading, payload: Payload, network: int, address: int, now: (int, int)): bool = {
    val r = ownerProof(primary, witness, payload, network, address, now)
    all {
      r != No,
      session' = Yes(applyKeep(session, proofOf(r))),
      lookup' = Yes({ primary: primary, witness: witness, payload: payload, proof: proofOf(r) }),
      event' = Kept(proofOf(r)),
      check' = check,
      restored' = restored,
    }
  }

  pure def validManual(m: Maybe[int]): bool = match m { No => true | Yes(i) => usable(i) }
  /// recovery_scan.rs:149-171: network assigned before the phrase read and the delegated scan.
  pure def applyNext(s: Session, p: Payload, n: int, m: Maybe[int]): Session = {
    val old = s.scan
    val base = if (old.key == Yes((p.phrase, n))) old else emptyScan
    val idx = match m { Yes(i) => Set(i) | No => base.checked.to(base.checked + config(n).batch - 1) }
    val batch = { manual: m, indices: idx, id: old.serial + 1, round: 1 }
    {
      ...s,
      network: n,
      scan: if (not(p.readable and validManual(m))) old
            else { ...base, key: Yes((p.phrase, n)), serial: batch.id, batch: Yes(batch) },
    }
  }
  // `entering`: the host is entering the post-onboarding find-accounts screen and must have reset.
  action recovery_scan_next(payload: Payload, network: int, manual_index: Maybe[int], entering: bool): bool = all {
    payload.mnemonic,
    not(entering) or session == No,
    session' = Yes(applyNext(present(session, network), payload, network, manual_index)),
    event' = if (payload.readable and validManual(manual_index)) Started((network, payload.phrase, manual_index)) else Partial(network),
    check' = check,
    restored' = restored,
    lookup' = lookup,
  }

  // A response batch: exact = response IDs match the outstanding ones, ok = well-formed bodies,
  // verified = POSTed through the host's chain-verified client.
  type Reply = { id: int, exact: bool, verified: bool, ok: bool, more: bool, found: Found }
  pure def busy(s: Scan): Batch = match s.batch { Yes(b) => b | No => { manual: No, indices: Set(), id: 0, round: 0 } }
  pure def applySubmit(s: Session, p: Payload, r: Reply): Session = {
    val x = s.scan
    val b = busy(x)
    val further = b.round == 1 or (b.round == 2 and r.more)
    {
      ...s,
      scan: if (further) { ...x, serial: x.serial + 1, batch: Yes({ ...b, round: b.round + 1, id: x.serial + 1 }) }
            else { ...x, batch: No,
                   checked: if (b.manual == No) x.checked + b.indices.size() else x.checked,
                   rows: x.rows.append(candidate(r.found, p.held.contains(r.found.addr))) },
    }
  }
  /// recovery_scan.rs:175-188
  action recovery_scan_submit(payload: Payload, responses: Reply): bool = {
    val s = present(session, 0)
    all {
      session != No,
      s.scan.batch != No,
      payload.readable,
      s.scan.key == Yes((payload.phrase, s.network)),
      responses.verified,
      responses.exact,
      responses.ok,
      responses.id == busy(s.scan).id,
      session' = Yes(applySubmit(s, payload, responses)),
      event' = Judged((s.network, responses.id)),
      check' = check,
      restored' = restored,
      lookup' = lookup,
    }
  }

  // proved receives a parsed felt. Text validation belongs to pick_address in inputProof.
  action checkProof(ps: List[Proof], now: (int, int), network: int, address: int, pick: Coord): bool = all {
    check' = Yes({ ps: ps, now: now, net: network, addr: address, pick: pick, answer: proved(ps, now, network, address, pick) }),
    session' = session,
    event' = event,
    restored' = restored,
    lookup' = lookup,
  }

  type Host = { coordinatesOnly: bool, reran: bool, oneWrite: bool, sameLadder: bool }
  action restore(payload: Payload, network: int, selections: List[Pick], scan: Maybe[Session], now: (int, int), host: Host): bool = {
    val result = derive_selections(payload, network, selections, scan, now)
    all {
      host.coordinatesOnly,
      host.oneWrite,
      host.sameLadder,
      host.reran or selections.indices().forall(i => selections.nth(i).address == No),
      selections.indices().forall(i => classOk(selections.nth(i))),
      result != No,
      restored' = Yes({ picks: selections, ids: match result { No => List() | Yes(ids) => ids },
                        ps: proofs(scan), blocked: protected(scan, network), now: now, net: network }),
      session' = session,
      event' = event,
      check' = check,
      lookup' = lookup,
    }
  }

  action lock: bool = all {
    session' = No,
    event' = Locked,
    check' = check,
    restored' = restored,
    lookup' = lookup,
  }

  pure val ac: Coord = { family: Argent, path: Ready, index: 3, cls: 7 }
  pure val bc: Coord = { family: Braavos, path: Address, index: 1, cls: 2 }
  pure val oz: Coord = { family: Oz, path: Account, index: 0, cls: 0 }
  pure val coords: Set[Coord] = Set(ac, bc, oz, { ...ac, cls: 5 }, { ...ac, path: Account })
  pure val t: Text = { value: 99, canonical: true }
  pure val ap: Pick = { family: Argent, ladder: No, index: 3, cls: Yes(7), address: Yes(t) }
  pure val op: Pick = { family: Oz, ladder: No, index: 0, cls: No, address: No }
  pure val selectionsDomain: Set[List[Pick]] = Set(
    List(), [ap], [op], [op, op], [op, ap],
    [{ ...ap, cls: No, address: No }],
    [{ ...ap, family: Braavos, cls: No }],
    [{ ...op, cls: Yes(7) }],
    [{ ...ap, address: Yes({ ...t, canonical: false }) }],
    [{ ...ap, address: Yes({ ...t, value: 0 }) }],
    [{ ...op, address: Yes(t) }],
    [{ ...op, ladder: Yes(Ready) }],
    [{ ...op, index: RESERVED }],
    [{ ...op, index: 2147483648 }],
    [ap, { ...ap, address: Yes({ ...t, value: 100 }) }],
    lmap(range(0, 40), i => { ...op, index: i }),
    lmap(range(0, 41), i => { ...op, index: i })
  )
  pure val good: Payload = { phrase: 0, mnemonic: true, readable: true, held: Set() }
  pure val payloads: Set[Payload] = Set(good, { ...good, phrase: 1 }, { ...good, held: Set(99, 100) },
    { ...good, mnemonic: false, readable: false }, { ...good, readable: false })
  pure val hostOk: Host = { coordinatesOnly: true, reran: true, oneWrite: true, sameLadder: true }
  pure val hosts: Set[Host] = Set(hostOk, { ...hostOk, coordinatesOnly: false }, { ...hostOk, reran: false },
    { ...hostOk, oneWrite: false }, { ...hostOk, sameLadder: false })
  pure val f0: Found = { addr: 99, coord: ac, pq: false, live: 7, deployed: true, funded: false, privacy: false }
  pure val findings: Set[Found] = Set(f0, { ...f0, pq: true }, { ...f0, addr: 100, live: 11 }, { ...f0, live: 12 },
    { ...f0, privacy: true }, { ...f0, coord: bc, deployed: false }, { ...f0, coord: oz, deployed: false },
    { ...f0, coord: bc, deployed: false, funded: true })
  pure val times: Set[(int, int)] = Set((0, 0), (0, 1), (0, 60000), (0, 60001), (1, 0))
  // read_for chooses the owner reader from the live class's catalog entry.
  // Vary key provenance independently, including keys on an unusable ladder.
  pure val readings: Set[Reading] = owner_classes.foldl(
    Set(Unreadable, Undeployed, Own, Unsupported, NonStark),
    (acc, oc) => {
      val standard = if (oc.family == Argent) (0, Ready, 3) else (0, Address, 1)
      val samples = if (oc.cls == 7) Set(standard, (0, Account, 1), (1, Ready, 3), (0, Ready, RESERVED))
                 else if (oc.cls == 1) Set(standard, (0, Ready, 1))
                 else Set(standard)
      acc.union(samples.map(k => Owner((oc.family, oc.cls, k))))
    })

  action init: bool = all {
    session' = No,
    event' = Idle,
    restored' = No,
    check' = No,
    lookup' = No,
  }

  action step: bool = any {
    nondet c = coords.oneOf()
    nondet n = 0.to(1).oneOf()
    nondet clock = times.oneOf()
    nondet a = Set(99, 100).oneOf()
    recovery_scan_keep_proof({ coord: c, net: n, addr: a, boot: clock._1, ms: clock._2 }),
    nondet pr = readings.oneOf()
    nondet w = readings.oneOf()
    all {
      verdict(pr, w) != Unavailable,
      verdict(pr, w) != Disagree,
      nondet p = payloads.oneOf()
      nondet n = 0.to(1).oneOf()
      nondet a = Set(99, 100).oneOf()
      nondet now = times.oneOf()
      address_lookup(pr, w, p, n, a, now),
    },
    nondet p = payloads.oneOf()
    all {
      p.mnemonic,
      nondet entering = Set(true, false).oneOf()
      all {
        not(entering) or session == No,
        nondet n = 0.to(1).oneOf()
        nondet m = Set(No, Yes(57), Yes(2147483648), Yes(RESERVED)).oneOf()
        recovery_scan_next(p, n, m, entering),
      },
    },
    all {
      session != No,
      val s = present(session, 0)
      all {
        s.scan.batch != No,
        nondet p = payloads.oneOf()
        all {
          p.readable,
          s.scan.key == Yes((p.phrase, s.network)),
          nondet id = Set(s.scan.serial, s.scan.serial - 1, 999999).oneOf()
          all {
            id == busy(s.scan).id,
            nondet flags = Set((true, true, true), (false, true, true), (true, false, true), (true, true, false)).oneOf()
            all {
              flags == (true, true, true),
              nondet f = findings.oneOf()
              nondet more = Set(true, false).oneOf()
              recovery_scan_submit(p, { id: id, verified: flags._1, exact: flags._2, ok: flags._3, more: more, found: f }),
            },
          },
        },
      },
    },
    nondet a = Set(99, 100).oneOf()
    all {
      nondet n = 0.to(1).oneOf()
      nondet c = coords.oneOf()
      nondet now = times.oneOf()
      checkProof(proofs(session), now, n, a, c),
    },
    nondet h = hosts.oneOf()
    all {
      h.oneWrite,
      h.sameLadder,
      h.coordinatesOnly,
      nondet picks = selectionsDomain.oneOf()
      all {
        picks.length() > 0,
        picks.length() <= MAX_SELECTIONS,
        h.reran or picks.indices().forall(i => picks.nth(i).address == No),
        nondet p = payloads.oneOf()
        all {
          p.readable,
          nondet n = 0.to(1).oneOf()
          nondet now = times.oneOf()
          restore(p, n, picks, session, now, h),
        },
      },
    },
    lock,
  }

  // Independent reference: select the eligible entry with no later eligible index.
  pure def eligible(c: Check, p: Proof): bool =
    p.net == c.net and p.addr == c.addr and p.boot == c.now._1 and c.now._2 >= p.ms and c.now._2 <= p.ms + PROOF_FRESH_MS
  pure def latest(c: Check, i: int): bool =
    eligible(c, c.ps.nth(i)) and c.ps.indices().forall(j => j <= i or not(eligible(c, c.ps.nth(j))))

  /// A mismatching newer proof must not allow import using a superseded owner.
  invariant latest_proof_decides: bool = match check {
    No => true
    | Yes(c) =>
      if (not(c.ps.indices().exists(i => eligible(c, c.ps.nth(i))))) c.answer == Changed
      else c.ps.indices().forall(i => not(latest(c, i)) or {
        val k = c.ps.nth(i).coord
        c.answer == (if (k.family != c.pick.family) NoControl else if (k.cls != c.pick.cls) Changed else if (k == c.pick) Controls else NoControl)
      })
  }

  /// Every returned address record needs session evidence at the instant of derivation, or a user imports an account the phrase may not control.
  invariant imports_have_evidence: bool = match restored {
    No => true
    | Yes(r) => r.picks.indices().forall(i => {
      val p = r.picks.nth(i)
      match p.address {
        No => true
        | Yes(a) => a.canonical and a.value != 0 and p.family != Oz and r.ids.nth(i) == Pasted(a.value)
          and r.ps.indices().exists(j => {
            val k = r.ps.nth(j)
            k.coord == coordinate(p) and latest({ ps: r.ps, now: r.now, net: r.net, addr: a.value, pick: k.coord, answer: Controls }, j)
          })
      }
    })
  }

  /// Duplicate selections or addresses, blocked addresses or oversized batches must not reach the vault writer, or the user gets duplicate or unusable accounts.
  invariant all_or_nothing: bool = match restored {
    No => true
    | Yes(r) => r.ids.length() == r.picks.length() and r.ids.length() > 0 and r.ids.length() <= MAX_SELECTIONS
      and distinct(r.ids) and distinct(lmap(r.picks, p => (coordinate(p), p.address)))
      and r.ids.indices().forall(i => match r.ids.nth(i) { Derived(_) => true | Pasted(a) => not(r.blocked.contains(a)) })
  }

  val current: Session = present(session, 0)

  /// A returned pick with no ladder must restore on its family's vendor ladder, or the user's account is re-derived on the wrong key tree.
  invariant restored_ladder_defaults: bool = match restored {
    No => true
    | Yes(r) => r.picks.indices().forall(i => {
      val p = r.picks.nth(i)
      p.ladder == No implies (
        (p.family == Oz and coordinate(p).path == Account)
        or (p.family == Argent and coordinate(p).path == Ready)
        or (p.family == Braavos and coordinate(p).path == Address))
    })
  }

  /// Held or protected rows must not invite a second or unsupported import, or the user restores an account this device cannot sign for.
  invariant safe_rows: bool = current.scan.rows.indices().forall(i => {
    val row = current.scan.rows.nth(i)
    ((row.held or row.found.pq or row.found.live == 11 or row.found.live == 12) implies (not(row.auto) and not(row.selectable)))
      and ((row.found.coord.family == Braavos and not(row.found.deployed or row.found.funded)) implies not(row.selectable))
  })

  /// Starting a batch must preserve its requested scope and identity, or results are judged for the wrong phrase or network.
  invariant batch_identity: bool = match event {
    Started(e) => current.network == e._1 and current.scan.key == Yes((e._2, e._1))
      and (match e._3 {
        No => busy(current.scan).indices == current.scan.checked.to(current.scan.checked + 3)
        | Yes(i) => busy(current.scan).indices == Set(i)
      })
    | _ => true
  }

  /// A relock must discard discovery evidence and an append must retain the actual proof, or a stale proof authorises a later write.
  invariant session_lifetime: bool = match event {
    Locked => session == No
    | Kept(p) => session != No and current.log.length() > 0 and current.log.nth(current.log.length() - 1) == p
    | Partial(n) => current.network == n
    | Judged(e) => current.network == e._1
    | _ => true
  }

  /// A proof kept from a lookup must rest on two agreeing readings and a phrase-derived owner key in the scan bound, or the user imports an account they do not control.
  invariant owner_proof_agrees: bool = match lookup {
    No => true
    | Yes(l) => l.primary == l.witness and l.payload.readable and (match l.primary {
      Owner(o) => o._1 == l.proof.coord.family and o._3._1 == l.payload.phrase
        and o._3._2 == l.proof.coord.path and o._3._3 == l.proof.coord.index
        and l.proof.coord.index < MAX_SCANNED and l.proof.coord.index != RESERVED
        and ladderOf(o._1, o._3._2)
      | _ => false
    })
  }

  /// A same-family deployment class must be recorded as it is, or a later write by address is refused as changed.
  invariant record_class_keeps_deployment: bool = match lookup {
    No => true
    | Yes(l) => match l.primary {
      Owner(o) => deployment(o._1, o._2) implies l.proof.coord.cls == o._2
      | _ => true
    }
  }

  /// A Braavos account on a non-deployment implementation must record the Braavos base class, or its record cannot be matched later.
  invariant braavos_base_fallback: bool = match lookup {
    No => true
    | Yes(l) => match l.primary {
      Owner(o) => (o._1 == Braavos and not(deployment(Braavos, o._2))) implies l.proof.coord.cls == BRAAVOS_BASE
      | _ => true
    }
  }

  /// The recorded class must be a deployment class of the proof's family, or an Argent record ends up keeping a Braavos class.
  invariant recorded_class_matches_family: bool = match lookup {
    No => true
    | Yes(l) => deployment(l.proof.coord.family, l.proof.coord.cls)
  }

  /// The proof cache can be created before any scan.
  observation proof_only: bool = current.log.length() > 0 and current.scan.key == No
  /// A session can carry evidence for a different network.
  observation mixed_network_cache: bool = current.log.indices().exists(i => current.log.nth(i).net != current.network)
  /// A failure after configuration can leave session state allocated.
  observation partial_start: bool = match event { Partial(_) => session != No | _ => false }
  /// A manual scan requests one index.
  observation manual_batch: bool = busy(current.scan).indices.size() == 1
  /// A batch is waiting for its second RPC round.
  observation advisory_round: bool = busy(current.scan).round == 2
  /// The optional final round is pending.
  observation final_round: bool = busy(current.scan).round == 3
  /// A judged automatic batch advanced the cursor.
  observation batch_judged: bool = current.scan.checked > 0 and current.scan.batch == No
  /// The scan has encountered a protected row.
  observation protected_row: bool = protected(session, current.network).size() > 0
  /// A restore returned more than one distinct record.
  observation bulk_restore: bool = match restored { No => false | Yes(r) => r.ids.length() > 1 }
  /// A lookup proof authorizes its matching coordinate.
  observation matching_proof: bool = match check { No => false | Yes(c) => c.answer == Controls }
  /// A lookup proof recorded the Braavos base class in place of the live implementation.
  observation braavos_fallback_recorded: bool = match lookup {
    No => false
    | Yes(l) => l.proof.coord.family == Braavos and l.proof.coord.cls == BRAAVOS_BASE
  }
  /// A held row is listed as already added.
  observation held_row_listed: bool = current.scan.rows.indices().exists(i => current.scan.rows.nth(i).held)
}
