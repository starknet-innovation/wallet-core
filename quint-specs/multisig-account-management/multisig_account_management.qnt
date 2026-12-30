module multisig_account_management {
  // Multisig account management, over one data directory (`multisigs.json`, the contact
  // store, the intents of each account and the unlocked wallet session).
  // A signer key is represented by its canonical GUID: the key-to-GUID hash is the identity here.

  // ---------------------------------------------------------------------------------------
  // Constants (generated/multisig.json, catalogs/multisig.rs)
  // ---------------------------------------------------------------------------------------

  pure val limits = { multisigs: 20, nameLength: 48, signers: 32, summary: 120 }

  // ---------------------------------------------------------------------------------------
  // Registry types (multisig_store.rs:22-34)
  // ---------------------------------------------------------------------------------------

  /// Signer GUIDs (ascending) and threshold.
  type Config = { keys: List[int], t: int }
  /// An optional configuration (`Option<PublicConfig>` / `Option<Deployment>` / authority).
  type Opt = No | Keys(Config)
  /// A multisig name: absent, or text described by its UTF-16 length and whether it is trimmed.
  type Name = Clear | Text({ units: int, trimmed: bool, tag: int })
  /// Record id: (network, address).
  type Id = (int, int)
  type R = { id: Id, name: Name, current: Opt, deploy: Opt }
  /// Mobile-only observed authority.
  type O = { id: Id, c: Config }
  type ObsOpt = NoObs | Obs(O)
  type F = { version: int, rs: List[R], os: List[O] }

  pure val empty: F = { version: 1, rs: [], os: [] }
  pure val a: Config = { keys: [1, 2], t: 2 }
  pure val b: Config = { keys: [1, 2], t: 1 }
  pure val c: Config = { keys: [2], t: 1 }
  pure val bad: Config = { keys: [1, 1], t: 3 }
  pure val i: Id = (1, 291)
  pure val j: Id = (2, 292)
  pure val named: Name = Text({ units: 48, trimmed: true, tag: 1 })

  pure def base(id: Id): R = { id: id, name: Clear, current: No, deploy: No }
  pure def has(l: List[int], v: int): bool = l.indices().exists(k => l.nth(k) == v)

  /// `is_name`: nonempty, trimmed, at most nameLength UTF-16 units (absent is allowed).
  pure def isName(n: Name): bool = match n {
    | Clear => true
    | Text(v) => v.trimmed and v.units > 0 and v.units <= limits.nameLength
  }

  /// `is_authority`: ascending unique nonzero GUIDs, threshold in 1..=n, at most `signers` keys.
  pure def isAuthority(x: Config): bool = and {
    x.t > 0,
    x.t <= x.keys.length(),
    x.keys.length() <= limits.signers,
    x.keys.indices().forall(k => x.keys.nth(k) > 0 and (k == 0 or x.keys.nth(k - 1) < x.keys.nth(k))),
  }

  pure def validOpt(o: Opt): bool = match o { | No => true | Keys(v) => isAuthority(v) }

  /// `is_record`.
  pure def isRecord(r: R): bool = r.id._2 > 0 and isName(r.name) and validOpt(r.current) and validOpt(r.deploy)

  pure def recordsOK(f: F): bool = f.rs.indices().forall(k => isRecord(f.rs.nth(k)))
  pure def pos(f: F, id: Id): Set[int] = f.rs.indices().filter(k => f.rs.nth(k).id == id)
  pure def containsId(f: F, id: Id): bool = pos(f, id) != Set()
  /// First record with the id (`find`), or the bare base record when absent.
  pure def atId(f: F, id: Id): R = f.rs.foldr(base(id), (r, v) => if (r.id == id) r else v)

  /// The observed half of the load check (multisig_store.rs:80-89).
  pure def obsOK(f: F): bool = f.os.indices().forall(k => {
    val o = f.os.nth(k)
    and {
      pos(f, o.id).exists(p => f.rs.nth(p).current == No),
      isAuthority(o.c),
      f.os.indices().forall(h => h >= k or f.os.nth(h).id != o.id),
    }
  })

  /// The full load check (multisig_store.rs:73-94).
  pure def readable(f: F): bool = and {
    f.version == 1,
    f.rs.length() <= limits.multisigs,
    f.rs.indices().forall(k => pos(f, f.rs.nth(k).id).size() == 1),
    recordsOK(f),
    obsOK(f),
  }

  type Loaded = Unreadable | Registry(F)
  /// `load`: a missing file is `empty` (the init state), an invalid one fails closed.
  pure def load(f: F): Loaded = if (readable(f)) Registry(f) else Unreadable

  /// `stored_config`: current configuration, else deployment.
  pure def stored(r: R): Opt = if (r.current != No) r.current else r.deploy

  /// `authority` (multisig_store.rs:109-121).
  pure def authority(f: F, r: R): Opt =
    if (r.current != No or r.deploy != No) {
      if (validOpt(stored(r))) stored(r) else No
    } else {
      f.os.foldr(No, (o, v) => if (o.id == r.id) Keys(o.c) else v)
    }

  /// `normalize`: delegated; a config that is not an authority fails (sorting is not modeled).
  type Normalized = NotNormal | Normal(Config)
  pure def normalize(x: Config): Normalized = if (isAuthority(x)) Normal(x) else NotNormal

  pure def putRecord(f: F, r: R): F =
    f.with("rs", if (containsId(f, r.id)) f.rs.foldl([], (acc, x) => acc.append(if (x.id == r.id) r else x)) else f.rs.append(r))
  pure def clearObs(f: F, id: Id): F = f.with("os", f.os.select(o => o.id != id))
  pure def room(f: F, id: Id): bool = containsId(f, id) or f.rs.length() < limits.multisigs

  /// `upsert_joined` body (multisig_store.rs:136-170).
  pure def joinFile(f: F, r: R, observed: ObsOpt): F = {
    val prior = atId(f, r.id)
    val merged = if (containsId(f, r.id)) prior.with("current", if (r.current != No) r.current else prior.current) else r
    val g = clearObs(putRecord(f, merged), r.id)
    match observed {
      | NoObs => g
      | Obs(o) => if (merged.current == No) g.with("os", g.os.append(o)) else g
    }
  }

  /// `upsert_setup` body (multisig_store.rs:174-197).
  pure def setupFile(f: F, r: R): F = {
    val old = atId(f, r.id)
    putRecord(f, if (containsId(f, r.id)) old.with("deploy", r.deploy).with("name", if (r.name == Clear) old.name else r.name) else r)
  }

  /// `advance_config` body after the compare succeeded.
  pure def advance(f: F, id: Id, nxt: Opt): F = clearObs(putRecord(f, atId(f, id).with("current", nxt)), id)
  pure def renameFile(f: F, id: Id, n: Name): F = putRecord(f, atId(f, id).with("name", n))
  pure def removeFile(f: F, id: Id): F = clearObs(f.with("rs", f.rs.select(r => r.id != id)), id)

  // ---------------------------------------------------------------------------------------
  // Authority reads and signer discovery (multisig_signer_read.rs)
  // ---------------------------------------------------------------------------------------

  /// `Running` is an unfinished read (status None).
  type Status = Running | Available | Undeployed | Unavailable
  type Read = { id: Id, status: Status, auth: Opt }
  /// A finished discovery: GUIDs linked to a recovered Stark key, and unsupported GUIDs.
  type Finding = { linked: Set[int], unsupported: Set[int] }
  pure val nothingFound: Finding = { linked: Set(), unsupported: Set() }
  type Rpc = Absent | Pending(Read) | Done((Read, Finding))

  /// `discovery_for`: the finished discovery of the same account and ordered GUIDs.
  pure def discovery_for(rpc: Rpc, r: Read): bool = match rpc {
    | Done(d) => r.auth != No and d._1.id == r.id and d._1.auth == r.auth
    | _ => false
  }
  pure def findingOf(rpc: Rpc): Finding = match rpc { | Done(d) => d._2 | _ => nothingFound }
  /// `next_request`: a request is outstanding while the read is pending.
  pure def nextRequest(rpc: Rpc): bool = match rpc { | Pending(_) => true | _ => false }
  /// `unsupported_signers`: None while running, the unsupported GUIDs once finished.
  type Unsup = NotFinished | Reported(Set[int])
  pure def unsupportedSigners(rpc: Rpc): Unsup = match rpc { | Done(d) => Reported(d._2.unsupported) | _ => NotFinished }
  pure def finish(rpc: Rpc, fd: Finding): Rpc = match rpc { | Pending(r) => Done((r, fd)) | _ => rpc }

  // ---------------------------------------------------------------------------------------
  // Wallet: local accounts, contacts, intents
  // ---------------------------------------------------------------------------------------

  /// Local accounts of the unlocked wallet: account id, network, and its key's GUID.
  pure val localAccounts = Set({ acc: 1, network: 1, key: 1 }, { acc: 2, network: 2, key: 2 })
  type PubKey = NoKey | Key(int)
  type Contact = { network: int, address: int, label: Name, key: PubKey, nostr: int }

  type Phase = Quiet | Collecting | Ready | Submitted | Terminal
  /// Intents of one account (by id), their most advanced phase, a submission claim held elsewhere,
  /// and live relay work.
  type Work = { ids: Set[int], phase: Phase, submit: bool, relay: bool }
  pure val quiet: Work = { ids: Set(), phase: Quiet, submit: false, relay: false }

  /// The session and intent writer lock span IntentsGone and GrantsGone.
  /// Completion or an error releases them before coordination cleanup.
  type Removal = Idle | Judged((Id, Set[int])) | IntentsGone(Id) | GrantsGone(Id) | AccountGone(Id)

  /// Ghost: the last registry write and the registry it started from.
  type Audit = Other
    | Joined((F, R))
    | Setup((F, R))
    | Renamed((F, Id, Name))
    | Advanced((F, Id, Config, Config))
    | Added((F, Read, bool))
    | Refreshed((F, Read, bool))

  /// Ghost: the result of the last list query.
  type View = NoView | Accounts(List[R]) | ContactList(Set[Contact])

  type S = {
    f: F,
    loadResult: Loaded,
    expectedLoad: Loaded,
    unlocked: bool,
    rpc: Rpc,
    contacts: Set[Contact],
    audit: Audit,
    work: Id -> Work,
    rem: Removal,
    grants: Set[Id],
    coord: Set[Id],
    lockAfter: bool,
    view: View,
  }

  var s: S

  pure val ids = Set(i, j)
  pure val initial: S = {
    f: empty, loadResult: Unreadable, expectedLoad: Unreadable, unlocked: false, rpc: Absent, contacts: Set(), audit: Other,
    work: ids.mapBy(_ => quiet), rem: Idle, grants: Set(), coord: Set(), lockAfter: false, view: NoView,
  }

  action init = s' = initial

  pure def commit(st: S, f: F, g: Audit): S = st.with("f", f).with("audit", g)

  // ---------------------------------------------------------------------------------------
  // Direct store entry points (multisig_store.rs)
  // ---------------------------------------------------------------------------------------

  /// Only the module's validated writers call store. Probe external files through
  /// load, keeping both the returned value and the independently expected result.
  action multisig_store_load(file: F, expected: Loaded): bool =
    s' = s.with("loadResult", load(file)).with("expectedLoad", expected)

  action multisig_store_upsert_setup(record: R): bool = all {
    readable(s.f),
    room(s.f, record.id),
    recordsOK(setupFile(s.f, record)),
    s' = commit(s, setupFile(s.f, record), Setup((s.f, record))),
  }

  action multisig_store_advance_config(id: Id, expected: Config, nxt: Config): bool = all {
    readable(s.f),
    containsId(s.f, id),
    stored(atId(s.f, id)) == Keys(expected),
    recordsOK(advance(s.f, id, Keys(nxt))),
    s' = commit(s, advance(s.f, id, Keys(nxt)), Advanced((s.f, id, expected, nxt))),
  }

  action multisig_store_rename(id: Id, name: Name): bool = all {
    readable(s.f),
    containsId(s.f, id),
    recordsOK(renameFile(s.f, id, name)),
    s' = commit(s, renameFile(s.f, id, name), Renamed((s.f, id, name))),
  }

  /// The only caller is remove_multisig_and_keys, after intent and site cleanup.
  action multisig_store_remove(id: Id): bool = all {
    s.rem == GrantsGone(id),
    readable(s.f),
    s' = commit(s, removeFile(s.f, id), Other).with("rem", AccountGone(id)),
  }

  // ---------------------------------------------------------------------------------------
  // WalletCore FFI (ffi_nostr_multisig.rs, ffi_multisig_rename.rs, ffi_multisig_refresh.rs)
  // ---------------------------------------------------------------------------------------

  action WalletCore_rename_multisig(multisig_id: Id, name: Name): bool = all {
    isName(name),
    s.unlocked,
    multisig_store_rename(multisig_id, name),
  }

  /// `resolve_joined`: every GUID, unless unsupported, resolves to a linked key, a local key on
  /// the network, or a same-network contact's key.
  pure def resolved(st: S, r: Read, signers: bool): bool = match r.auth {
    | No => false
    | Keys(cfg) => {
      val fd = if (signers) findingOf(st.rpc) else nothingFound
      cfg.keys.indices().forall(k => {
        val g = cfg.keys.nth(k)
        and {
          not(fd.unsupported.contains(g)),
          or {
            fd.linked.contains(g),
            localAccounts.exists(x => x.network == r.id._1 and x.key == g),
            st.contacts.exists(ct => ct.network == r.id._1 and ct.key == Key(g)),
          },
        }
      })
    }
  }

  /// The observation `resolve_joined` returns when not every GUID resolved.
  pure def observedOf(r: Read): ObsOpt = match r.auth { | No => NoObs | Keys(cfg) => Obs({ id: r.id, c: cfg }) }

  /// The record and observation add_multisig / refresh hand to `upsert_joined`.
  pure def joinedRead(st: S, r: Read, signers: bool): F = {
    val full = r.status == Available and resolved(st, r, signers)
    joinFile(
      st.f,
      base(r.id).with("current", if (full) r.auth else No),
      if (r.status == Available and not(full)) observedOf(r) else NoObs
    )
  }

  /// Exercise the store merge with the same record and observation pair as the caller.
  action multisig_store_upsert_joined(read: Read, signers: bool): bool = all {
    s.unlocked,
    readable(s.f),
    room(s.f, read.id),
    read.status == Available or read.status == Undeployed,
    not(signers) or discovery_for(s.rpc, read),
    {
      val full = read.status == Available and resolved(s, read, signers)
      val record = base(read.id).with("current", if (full) read.auth else No)
      val nextFile = joinedRead(s, read, signers)
      all {
        recordsOK(nextFile),
        s' = commit(s, nextFile, Joined((s.f, record))),
      }
    },
  }

  action WalletCore_add_multisig(read: Read, signers: bool): bool = all {
    s.unlocked,
    read.status != Running,
    read.status == Available or read.status == Undeployed,
    read.status != Available or read.auth != No,
    not(signers) or discovery_for(s.rpc, read),
    readable(s.f),
    room(s.f, read.id),
    s' = commit(s, joinedRead(s, read, signers), Added((s.f, read, resolved(s, read, signers)))),
  }

  /// `predict`: the predicted address is a structural token of (network, config, salt); a
  /// malformed salt or a config that does not normalize fails.
  type Prediction = NoPrediction | Predicted(Id)
  pure def predict(network: int, config: Config, salt: int): Prediction =
    if (salt < 0 or normalize(config) == NotNormal) NoPrediction
    else Predicted((network,
      if (config == a and salt == 0) 291
      else if (config == b and salt == 0) 292
      else if (config == c and salt == 0) 293
      else if (config == a) 294
      else if (config == b) 295
      else 296))
  pure def predictedId(p: Prediction): Id = match p { | NoPrediction => (0, 0) | Predicted(x) => x }
  pure def setupRecord(network: int, name: Name, config: Config, salt: int): R =
    base(predictedId(predict(network, config, salt))).with("name", name).with("deploy", Keys(config))
  pure def deployerOK(network: int, config: Config, deployer: int): bool =
    localAccounts.exists(x => x.acc == deployer and x.network == network and has(config.keys, x.key))

  action WalletCore_save_multisig_setup(network: int, name: Name, config: Config, salt: int, deployer_account_id: int): bool = all {
    isName(name),
    s.unlocked,
    predict(network, config, salt) != NoPrediction,
    deployerOK(network, config, deployer_account_id),
    readable(s.f),
    room(s.f, predictedId(predict(network, config, salt))),
    s' = commit(s, setupFile(s.f, setupRecord(network, name, config, salt)), Setup((s.f, setupRecord(network, name, config, salt)))),
  }

  /// The optional stale-intent read handed to refresh.
  type Stale = Omitted | Ticket((Id, bool))
  pure def sameTicket(t: Stale, id: Id): bool = match t { | Omitted => true | Ticket(v) => v._1 == id and v._2 }

  /// `refresh_multisig` writes (reconcile, intent recovery, settle and staleness are delegated).
  pure def refreshFile(st: S, r: Read, signers: bool): F = {
    val old = atId(st.f, r.id)
    if (r.status != Available or r.auth == No) st.f
    else if (stored(old) == No) joinedRead(st, r, signers)
    else if (old.current == No and old.deploy == r.auth) advance(st.f, r.id, old.deploy)
    else st.f
  }

  action WalletCore_refresh_multisig(read: Read, signers: bool, stale: Stale): bool = all {
    s.unlocked,
    readable(s.f),
    read.status != Running,
    not(signers) or discovery_for(s.rpc, read),
    sameTicket(stale, read.id),
    // The registry lookup returns not_found before any write for a missing account.
    s' = if (containsId(s.f, read.id))
      commit(s, refreshFile(s, read, signers), Refreshed((s.f, read, signers)))
    else s.with("audit", Other),
  }

  action MultisigSignerRead_new(authority: Read): bool = all {
    authority.status == Available,
    authority.auth != No,
    s' = s.with("rpc", Pending(authority)).with("audit", Other),
  }

  /// The request id outstanding (the inner read numbers its single request 1).
  pure def pendingIds(rpc: Rpc): Set[int] = if (nextRequest(rpc)) Set(1) else Set()

  action MultisigSignerRead_accept_response(id: int, body: Finding): bool = all {
    pendingIds(s.rpc).contains(id),
    s' = s.with("rpc", finish(s.rpc, body)),
  }

  action MultisigSignerRead_transport_failed(id: int): bool = all {
    pendingIds(s.rpc).contains(id),
    s' = s.with("rpc", finish(s.rpc, nothingFound)),
  }

  pure def contactsFor(st: S, network: int): Set[Contact] = st.contacts.filter(x => x.network == network)

  action WalletCore_save_contact(network: int, label: Name, address: int, public_key_x: PubKey, nostr_public_key: int): bool = all {
    s.unlocked,
    s' = s.with("contacts",
      s.contacts.filter(x => x.network != network or x.address != address)
        .union(Set({ network: network, label: label, address: address, key: public_key_x, nostr: nostr_public_key }))),
  }

  action WalletCore_remove_contact(id: Id): bool = all {
    s.unlocked,
    s' = s.with("contacts", s.contacts.filter(x => (x.network, x.address) != id)),
  }

  /// `multisigs(network)`: saved order, filtered by network.
  pure def multisigs(f: F, network: int): List[R] = f.rs.select(r => r.id._1 == network)

  action WalletCore_multisigs(network: int): bool = all {
    s.unlocked,
    readable(s.f),
    s' = s.with("view", Accounts(multisigs(s.f, network))),
  }

  action WalletCore_contacts(network: int): bool = all {
    s.unlocked,
    s' = s.with("view", ContactList(contactsFor(s, network))),
  }

  action WalletCore_nostr_public_key = all {
    s.unlocked,
    s' = s,
  }

  action WalletCore_view_by_id(id: Id): bool = all {
    s.unlocked,
    readable(s.f),
    containsId(s.f, id),
    s' = s,
  }

  // ---------------------------------------------------------------------------------------
  // Removal (ffi_multisig_remove.rs)
  // ---------------------------------------------------------------------------------------

  pure def undeployed(r: R): bool = r.deploy != No and r.current == No
  pure def busy(w: Work): bool = w.submit or w.relay or Set(Collecting, Ready, Submitted).contains(w.phase)
  type Verdict = Blocked | DeploymentUnconfirmed | HistoryUnconfirmed | Allowed
  /// The ordered refusal reasons (ffi_multisig_remove.rs:65-74).
  pure def removalVerdict(r: R, w: Work, confirm: bool): Verdict =
    if (busy(w)) Blocked
    else if (not(confirm) and undeployed(r)) DeploymentUnconfirmed
    else if (not(confirm) and w.ids != Set()) HistoryUnconfirmed
    else Allowed

  pure def judgedFor(rem: Removal, id: Id): bool = match rem { | Judged(z) => z._1 == id | _ => false }
  pure def judgedSet(rem: Removal): Set[int] = match rem { | Judged(z) => z._2 | _ => Set() }

  action WalletCore_remove_multisig(id: Id, confirm_history_removal: bool): bool = all {
    s.unlocked,
    s.rem == Idle,
    readable(s.f),
    containsId(s.f, id),
    removalVerdict(atId(s.f, id), s.work.get(id), confirm_history_removal) == Allowed,
    s' = s.with("rem", Judged((id, s.work.get(id).ids))),
  }

  /// `remove_account_if_unchanged`: refused when an intent was stored since the judgement.
  action deleteChecked(id: Id): bool = all {
    s.unlocked,
    judgedFor(s.rem, id),
    s.work.get(id).ids.subseteq(judgedSet(s.rem)),
    s' = s.with("work", s.work.set(id, s.work.get(id).with("ids", Set()).with("phase", Quiet))).with("rem", IntentsGone(id)),
  }

  action forgetSites(id: Id): bool = all {
    s.rem == IntentsGone(id),
    s.unlocked,
    s' = s.with("grants", s.grants.exclude(Set(id))).with("rem", GrantsGone(id)),
  }

  action deleteAccount(id: Id): bool = multisig_store_remove(id)

  action cleanCoord(id: Id): bool = all {
    s.rem == AccountGone(id),
    s' = s.with("coord", s.coord.exclude(Set(id))).with("rem", Idle),
  }

  /// A refusal or storage failure partway through removal ends the call where it stands.
  action cleanupError = all {
    s.rem != Idle,
    s' = s.with("rem", Idle),
  }

  // ---------------------------------------------------------------------------------------
  // Environment
  // ---------------------------------------------------------------------------------------

  pure def writerHeld(rem: Removal): bool = match rem {
    | IntentsGone(_) => true
    | GrantsGone(_) => true
    | _ => false
  }

  /// A pending proposal, import or sync can finish after the account disappears.
  /// Writers wait for the process-wide mutex, then read the registry at write time.
  action writeIntents(id: Id, w: Work): bool = all {
    not(writerHeld(s.rem)),
    s' = if (readable(s.f) and containsId(s.f, id))
           s.with("work", s.work.set(id, w))
         else s,
  }

  /// Other components can still deliver work between judgement and cleanup.
  /// During cleanup only non-intent changes can pass the writer lock.
  action environment(id: Id, w: Work): bool = all {
    containsId(s.f, id),
    not(writerHeld(s.rem)) or (w.ids == s.work.get(id).ids and w.phase == s.work.get(id).phase),
    s' = s.with("work", s.work.set(id, w)).with("grants", s.grants.union(Set(id))).with("coord", s.coord.union(Set(id))),
  }

  /// The session unlocks or locks between calls (including between a write and its readback).
  action session(unlocked: bool): bool = all {
    not(writerHeld(s.rem)),
    s' = s.with("unlocked", unlocked).with("lockAfter", s.lockAfter or (not(unlocked) and s.unlocked and s.audit != Other)),
  }

  // ---------------------------------------------------------------------------------------
  // Domains and step
  // ---------------------------------------------------------------------------------------

  pure val configs = Set(a, b, c, bad)
  pure val names = Set(Clear, named, Text({ units: 49, trimmed: true, tag: 2 }), Text({ units: 1, trimmed: false, tag: 3 }), Text({ units: 0, trimmed: true, tag: 4 }))
  pure val records = ids.map(id => base(id))
    .union(ids.map(id => base(id).with("current", Keys(a))))
    .union(ids.map(id => base(id).with("deploy", Keys(b)).with("name", named)))
    .union(Set(base(i).with("current", Keys(bad))))
  pure val reads = ids.map(id =>
      Set(a, b, c).map(cfg => { id: id, status: Available, auth: Keys(cfg) })
        .union(Set(Unavailable, Undeployed, Running).map(st => { id: id, status: st, auth: No })))
    .flatten()
  pure val bodies = Set(nothingFound, { linked: Set(2), unsupported: Set() }, { linked: Set(1, 2), unsupported: Set() }, { linked: Set(), unsupported: Set(2) })
  pure val crowded = range(0, 21).foldl([], (rs, k) => rs.append(base((1, k + 1))))
  // Expected outcomes are fixtures, independent of readable and load.
  pure val acceptedFiles = Set(
    empty,
    empty.with("rs", crowded.slice(0, 20)),
    empty.with("rs", [base(i).with("deploy", Keys(a)), base(j)]),
    { version: 1, rs: [base(i)], os: [{ id: i, c: a }] }
  )
  pure val rejectedFiles = Set(
    empty.with("version", 2),
    empty.with("rs", [base(i), base(i)]),
    empty.with("rs", [base(i).with("current", Keys(bad))]),
    empty.with("rs", crowded),
    empty.with("os", [{ id: i, c: a }]),
    { version: 1, rs: [base(i)], os: [{ id: i, c: bad }] },
    { version: 1, rs: [base(i)], os: [{ id: i, c: a }, { id: i, c: b }] },
    { version: 1, rs: [base(i).with("current", Keys(a))], os: [{ id: i, c: a }] }
  )
  pure val works = Set(quiet, quiet.with("relay", true))
    .union(Set(Collecting, Ready, Submitted, Terminal).map(p => quiet.with("ids", Set(1)).with("phase", p)))
    .union(Set(quiet.with("ids", Set(1)).with("phase", Terminal).with("submit", true), quiet.with("ids", Set(1, 2)).with("phase", Terminal)))

  action step = any {
    nondet u = Set(true, false).oneOf()
    session(u),
    nondet good = acceptedFiles.oneOf()
    multisig_store_load(good, Registry(good)),
    nondet invalid = rejectedFiles.oneOf()
    multisig_store_load(invalid, Unreadable),
    multisig_store_load(s.f, Registry(s.f)),
    nondet joinRead = reads.oneOf()
    nondet linked = Set(true, false).oneOf()
    multisig_store_upsert_joined(joinRead, linked),
    nondet r = records.oneOf()
    multisig_store_upsert_setup(r),
    nondet id = ids.oneOf()
    nondet e = configs.oneOf()
    nondet n = configs.oneOf()
    multisig_store_advance_config(id, e, n),
    nondet id = ids.oneOf()
    nondet n = names.oneOf()
    WalletCore_rename_multisig(id, n),
    nondet id = ids.oneOf()
    multisig_store_remove(id),
    nondet r = reads.oneOf()
    MultisigSignerRead_new(r),
    nondet id = Set(1, 2).oneOf()
    nondet body = bodies.oneOf()
    any { MultisigSignerRead_accept_response(id, body), MultisigSignerRead_transport_failed(id) },
    all {
      s.unlocked,
      nondet r = reads.oneOf()
      nondet sig = Set(true, false).oneOf()
      nondet t = Set(Omitted, Ticket((i, true)), Ticket((j, false))).oneOf()
      any { WalletCore_add_multisig(r, sig), WalletCore_refresh_multisig(r, sig, t) },
    },
    all {
      s.unlocked,
      nondet net = Set(1, 2).oneOf()
      nondet cfg = configs.oneOf()
      nondet n = names.oneOf()
      nondet salt = Set(-1, 0, 1).oneOf()
      nondet d = 0.to(2).oneOf()
      WalletCore_save_multisig_setup(net, n, cfg, salt, d),
    },
    all {
      s.unlocked,
      nondet id = ids.oneOf()
      nondet n = names.oneOf()
      nondet key = Set(NoKey, Key(2)).oneOf()
      nondet nk = Set(0, 1).oneOf()
      any { WalletCore_remove_contact(id), WalletCore_save_contact(id._1, n, id._2, key, nk) },
    },
    nondet id = ids.oneOf()
    nondet w = works.oneOf()
    any { environment(id, w), writeIntents(id, w) },
    nondet id = ids.oneOf()
    nondet ok = Set(true, false).oneOf()
    WalletCore_remove_multisig(id, ok),
    nondet id = ids.oneOf()
    any { deleteChecked(id), forgetSites(id), deleteAccount(id), cleanCoord(id) },
    cleanupError,
    nondet id = ids.oneOf()
    any { WalletCore_view_by_id(id), WalletCore_contacts(id._1), WalletCore_multisigs(id._1), WalletCore_nostr_public_key },
  }

  // ---------------------------------------------------------------------------------------
  // Invariants
  // ---------------------------------------------------------------------------------------

  /// If a write leaves the registry unloadable, the user loses access to every saved multisig.
  invariant registry_stays_loadable: bool = readable(s.f)

  /// If load accepted a bad file, views would show duplicate accounts or dangling authority.
  invariant loaded_registry_sound: bool = s.loadResult == s.expectedLoad and (match s.loadResult {
    | Unreadable => true
    | Registry(f) => and {
      f.version == 1,
      f.rs.length() <= limits.multisigs,
      f.rs.indices().map(k => f.rs.nth(k).id).size() == f.rs.length(),
      f.os.indices().map(k => f.os.nth(k).id).size() == f.os.length(),
      f.os.indices().forall(k => atId(f, f.os.nth(k).id).current == No and containsId(f, f.os.nth(k).id)),
    }
  })

  /// An observation for a configured or missing account would be a second, unsupported authority.
  invariant observations_have_owner: bool = obsOK(s.f)

  /// A rejoin must not silently replace the deployment commitment or user label.
  invariant joined_preserves_metadata: bool = match s.audit {
    | Joined(z) => {
      val id = z._2.id
      not(containsId(z._1, id)) or (atId(s.f, id).name == atId(z._1, id).name and atId(s.f, id).deploy == atId(z._1, id).deploy)
    }
    | _ => true
  }

  /// The trust judge must see the newly resolved configuration after a join.
  invariant joined_updates_keys: bool = match s.audit {
    | Joined(z) => z._2.current == No or atId(s.f, z._2.id).current == z._2.current
    | _ => true
  }

  /// A deployment update must not discard current keys or clear an unsupplied label.
  invariant setup_keeps_current: bool = match s.audit {
    | Setup(z) => {
      val id = z._2.id
      val old = atId(z._1, id)
      val r = atId(s.f, id)
      not(containsId(z._1, id)) or (old.current == r.current and (z._2.name != Clear or old.name == r.name))
    }
    | _ => true
  }

  /// A label edit must not change any other saved field or another account.
  invariant rename_isolated: bool = match s.audit {
    | Renamed(z) => and {
      s.f.os == z._1.os,
      s.f.rs.length() == z._1.rs.length(),
      s.f.rs.indices().forall(k => {
        val old = z._1.rs.nth(k)
        val r = s.f.rs.nth(k)
        if (old.id == z._2) r.name == z._3 and r.with("name", old.name) == old else r == old
      }),
    }
    | _ => true
  }

  /// An outdated compare-and-set must not overwrite newer signer keys, nor leave observed data.
  invariant compare_and_set: bool = match s.audit {
    | Advanced(z) => and {
      stored(atId(z._1, z._2)) == Keys(z._3),
      atId(s.f, z._2).current == Keys(z._4),
      s.f.os.indices().forall(k => s.f.os.nth(k).id != z._2),
    }
    | _ => true
  }

  /// Re-adding must not substitute for approving signer changes on refresh.
  invariant add_keeps_saved_keys: bool = match s.audit {
    | Added(z) => {
      val old = atId(z._1, z._2.id)
      old.current == No or atId(s.f, z._2.id).current == old.current
    }
    | _ => true
  }

  /// Adding an undeployed account must not invent keys or keep stale observed signers.
  invariant undeployed_add_stores_address_only: bool = match s.audit {
    | Added(z) => z._2.status != Undeployed or and {
      atId(s.f, z._2.id).current == atId(z._1, z._2.id).current,
      s.f.os.indices().forall(k => s.f.os.nth(k).id != z._2.id),
    }
    | _ => true
  }

  /// Partly resolved signer sets must not become new current keys.
  invariant no_partial_resolution: bool = match s.audit {
    | Added(z) => z._2.status != Available or z._3 or atId(s.f, z._2.id).current == atId(z._1, z._2.id).current
    | _ => true
  }

  /// An unavailable refresh must not erase a previously known authority.
  invariant unavailable_refresh_preserves_file: bool = match s.audit {
    | Refreshed(z) => z._2.status == Available or s.f == z._1
    | _ => true
  }

  /// Discovery alone must not replace a configuration already held locally.
  invariant discovery_only_enriches_keyless: bool = match s.audit {
    | Refreshed(z) => {
      val old = stored(atId(z._1, z._2.id))
      not(z._3) or old == No or stored(atId(s.f, z._2.id)) == old or atId(z._1, z._2.id).deploy == old
    }
    | _ => true
  }

  /// Findings of another account or signer set must never decide whose keys a refresh stores.
  invariant used_discovery_matches_read: bool = match s.audit {
    | Refreshed(z) => not(z._3) or match s.rpc {
      | Done(d) => d._1.id == z._2.id and d._1.auth == z._2.auth and z._2.auth != No
      | _ => false
    }
    | _ => true
  }

  /// Observed signers must never supersede a stored deployment or current configuration.
  invariant stored_keys_take_precedence: bool = s.f.rs.indices().forall(k => {
    val r = s.f.rs.nth(k)
    val got = authority(s.f, r)
    if (r.current != No) got == r.current or not(validOpt(r.current))
    else if (r.deploy != No) got == r.deploy or not(validOpt(r.deploy))
    else s.f.os.indices().forall(h => s.f.os.nth(h).id != r.id or got == Keys(s.f.os.nth(h).c))
  })

  /// No intent may outlive its account, even after coordination cleanup.
  /// A new registration of the same ID can have its own intents.
  invariant removal_leaves_no_intents: bool = all {
    ids.forall(id => containsId(s.f, id) or s.work.get(id).ids == Set()),
    match s.rem {
      | IntentsGone(id) => s.work.get(id).ids == Set()
      | GrantsGone(id) => s.work.get(id).ids == Set()
      | _ => true
    },
  }

  // ---------------------------------------------------------------------------------------
  // Observations
  // ---------------------------------------------------------------------------------------

  /// A chain authority remains watch-only.
  observation watch_only: bool =
    s.f.os.indices().exists(k => containsId(s.f, s.f.os.nth(k).id) and stored(atId(s.f, s.f.os.nth(k).id)) == No)

  /// A deployment is saved before the chain confirms it.
  observation awaiting_deployment: bool = s.f.rs.indices().exists(k => undeployed(s.f.rs.nth(k)))

  /// A saved deployment has acquired current keys.
  observation deployment_with_current: bool =
    s.f.rs.indices().exists(k => s.f.rs.nth(k).current != No and s.f.rs.nth(k).deploy != No)

  /// Duplicate IDs reach persistent storage through direct writes.
  observation duplicate_rows: bool = s.f.rs.indices().exists(k => pos(s.f, s.f.rs.nth(k).id).size() > 1)

  /// The saved list reaches its account limit.
  observation registry_full: bool = s.f.rs.length() == limits.multisigs

  /// A signer read ends without findings.
  observation discovery_empty: bool = match s.rpc { | Done(d) => d._2 == nothingFound | _ => false }

  /// A finished discovery identifies an unsupported scheme.
  observation discovery_unsupported: bool = unsupportedSigners(s.rpc) != NotFinished and unsupportedSigners(s.rpc) != Reported(Set())

  /// A finished discovery links Stark keys.
  observation discovery_linked: bool = match s.rpc { | Done(d) => d._2.linked != Set() | _ => false }

  /// A lock separates a successful write from its readback.
  observation locked_after_write: bool = s.lockAfter

  /// An intent stored after the removal check no longer matches the judged IDs.
  observation removal_snapshot_stale: bool = match s.rem {
    | Judged(z) => not(s.work.get(z._1).ids.subseteq(z._2))
    | _ => false
  }

  /// Intent deletion has preceded deletion of the account itself.
  observation cleanup_in_progress: bool = match s.rem { | IntentsGone(id) => containsId(s.f, id) | _ => false }

  /// A removal deleted the account; coordination cleanup is still pending.
  observation account_removed: bool = match s.rem { | AccountGone(id) => not(containsId(s.f, id)) | _ => false }
}
