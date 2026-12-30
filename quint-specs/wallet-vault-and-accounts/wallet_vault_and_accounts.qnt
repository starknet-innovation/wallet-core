module wallet_vault_and_accounts {
  // One wallet directory driven through one WalletCore (re-created by `WalletCore_new`).
  // Account ids are (network, slot): slot 0..8 is a phrase (OpenZeppelin, Account ladder) index,
  // 10+k is an imported private key k, 20+i is a Ledger account at index i, and 99 is an id no
  // wallet ever holds. Cryptography, the RPC wire format and kept (unusable) records are opaque.

  // ---------------- Types ----------------
  type Id = (int, int)
  type Active = Unselected | Selected(Id)
  type Payload = { rows: List[Id], active: Active, phrase: bool }
  type Override = NoOverride | Endpoint(int)
  type Group = { name: int, members: Set[Id] }
  type Pref = {
    hidden: Set[Id],
    labels: Set[Id],
    groups: int -> Group,
    backup: bool,
    rpc: int -> Override,
    fallbackOff: Set[int],
  }
  type DiskPrefs = NoPrefs | Saved(Pref)
  type Scan = NoScan | Scanning({ net: int, found: Set[int] })
  type SessionRec = { data: Payload, prefs: Pref, at: int, boot: int, scan: Scan }
  type Session = Locked | Open(SessionRec)
  type Bio = NoSlot | Slot({ id: int, secret: int, domain: int })
  type Vault = NoVault | Sealed({ data: Payload, rev: int, bio: Bio })
  type Stamp = { failed: int, boot: int, ms: int }
  type Sec = SecMissing | SecMalformed | SecValid(Stamp)
  type Ticket = { epoch: int, rev: int, data: Payload }
  // A write fault: which file write fails, and whether it fails after the rename replaced the file.
  type Fault = NoFault | PrefFault(bool) | VaultFault(bool)
  type DeleteFault = DeleteOk | MetadataFails | VaultRemovalFails | PrefsRemovalFails
  type LedgerCheck = LedgerOk | IndexOutOfRange | InvalidKey | BraavosUnused
  type KeyIn = KeyValid(int) | KeyInvalid
  type LabelIn = LabelClear | LabelValid | LabelInvalid
  type RpcIn = RpcClear | RpcUrl(int) | RpcInvalid
  type GroupTarget = Ungrouped | InGroup(int)
  type DomainReport = Unavailable | NotEnrolled | DomainState(int)
  type Verdict = Verified | Mismatch | Undeployed
  type CvPhase = CvReady | CvAwaiting(int) | CvTransport(bool) | CvDone(Verdict) | CvRefused
  type ClassCheck = NoCheck | Check({ phase: CvPhase, nextId: int, firstId: int })
  type Reply = RTransport(bool) | RSemanticNotFound | RSemantic | RResultZero | RResultMatch
             | RResultMismatch | RResultGarbage
  type Finish = FinVerified | FinMismatch | FinUndeployed | FinUnreachable | FinRpc
  type SigVerdict = NoVerdict | Signs | ReadOnly
  type SigPending = NoPending | Pending(int)
  type SigRead = NoRead | Reading({ pending: SigPending, nextId: int, verdict: SigVerdict })
  type Advance = StillReading | FinishSigns | FinishReadOnly
  type WalletStatus = NoWallet | LockedWallet | Unlocked
  type Remaining = NoTimer | RemainingMs(int)
  type Event =
    | EvNone
    | EvLock
    | EvPassive(Session)
    | EvRenewing({ ok: bool })
    | EvStaleInstall
    | EvVaultChanged
    | EvRestamped
    | EvBioInvalidated
    | EvBioStale(int)
    | EvDomainChanged
    | EvRpcSet({ net: int, value: Override })
    | EvRpcRefused(Session)
    | EvRpcUnsynced({ before: SessionRec, net: int, value: Override })
    | EvBackupUnsynced
    | EvVisibility({ id: Id, hide: bool, wasHidden: bool, wasKnown: bool,
                     successorCommitted: bool, ok: bool, before: Session })
    | EvGroupDeleted(Set[Id])
    | EvScanReset
    | EvCvNext({ before: CvPhase, sent: bool })
    | EvCvRestart
    | EvCvAccepted(Reply)
    | EvDelete(DeleteFault)
    | EvRestored
  type Model = {
    vault: Vault,
    prefs: DiskPrefs,
    sec: Sec,
    session: Session,
    epoch: int,
    now: int,
    boot: int,
    tickets: Set[Ticket],
    revSeq: int,
    slotSeq: int,
    cv: ClassCheck,
    sig: SigRead,
    // ghosts
    wrongStreak: int,
    backupOwed: bool, // set on generation only, cleared by a landed acknowledgement
    last: Event,
  }

  var w: Model

  // ---------------- Constants ----------------
  pure val NETS: Set[int] = Set(0, 1) // 0 Mainnet, 1 Sepolia
  pure val IDLE_LOCK_MS: int = 1800000
  pure val MAX_ACCOUNT_RECORDS: int = 128
  pure val MAX_GROUPS: int = 128
  pure val MAX_SELECTIONS: int = 40
  pure val FREE_ATTEMPTS: int = 4
  pure val BASE_DELAY_MS: int = 30000
  pure val MAX_DELAY_MS: int = 3600000
  pure val WORD_COUNTS: Set[int] = Set(12, 15, 18, 21, 24)
  pure val PHRASE_SLOTS: Set[int] = 0.to(8)
  pure val IMPORTED_BASE: int = 10
  pure val LEDGER_BASE: int = 20
  pure val REFUSED_URL: int = 9
  pure val EMPTY_DOMAIN: int = 0
  pure def refusedUrl(u: int): bool = u >= REFUSED_URL
  pure val emptyData: Payload = { rows: List(), active: Unselected, phrase: false }
  pure val defaultPrefs: Pref = {
    hidden: Set(), labels: Set(), groups: Map(), backup: false,
    rpc: NETS.mapBy(n => NoOverride), fallbackOff: Set(),
  }
  pure val noSession: SessionRec = { data: emptyData, prefs: defaultPrefs, at: 0, boot: 0, scan: NoScan }

  // ---------------- Payload helpers ----------------
  pure def held(d: Payload): Set[Id] = d.rows.foldl(Set(), (acc, i) => acc.union(Set(i)))
  pure def holds(d: Payload, id: Id): bool = held(d).contains(id)
  pure def onNetwork(d: Payload, net: int): List[Id] = d.rows.select(i => i._1 == net)
  pure def recoveryPendingOf(d: Payload): bool = d.rows.length() == 0 and d.phrase
  pure def pushActive(d: Payload, id: Id): Payload = { ...d, rows: d.rows.append(id), active: Selected(id) }
  pure def selectData(d: Payload, id: Id): Payload = { ...d, active: Selected(id) }
  pure def asList(S: Set[int]): List[int] = S.fold(List(), (acc, x) => acc.append(x))
  pure def lowest(S: Set[int]): int = S.fold(1000, (a, x) => if (x < a) x else a)
  pure def idsOn(net: int, sel: Set[int]): List[Id] = asList(sel).foldl(List(), (acc, i) => acc.append((net, i)))

  // ---------------- Session helpers ----------------
  pure def usable(s: Model): bool = match s.session {
    | Locked => false
    | Open(v) => v.boot == s.boot and s.now >= v.at and s.now - v.at < IDLE_LOCK_MS
  }
  pure def expire(s: Model): Model = if (usable(s)) s else s.with("session", Locked)
  pure def sess(s: Model): SessionRec = match s.session { | Locked => noSession | Open(v) => v }
  pure def local(s: Model): Payload = sess(s).data
  pure def memPrefs(s: Model): Pref = sess(s).prefs
  pure def renewed(s: Model): Model = match s.session {
    | Locked => s
    | Open(v) => s.with("session", Open({ ...v, at: s.now }))
  }

  // ---------------- Disk helpers ----------------
  pure def present(s: Model): bool = s.vault != NoVault
  pure def diskData(s: Model): Payload = match s.vault { | NoVault => emptyData | Sealed(x) => x.data }
  pure def diskRev(s: Model): int = match s.vault { | NoVault => 0 | Sealed(x) => x.rev }
  pure def diskBio(s: Model): Bio = match s.vault { | NoVault => NoSlot | Sealed(x) => x.bio }
  pure def storedPrefs(s: Model): Pref = match s.prefs { | NoPrefs => defaultPrefs | Saved(p) => p }
  pure def withBio(s: Model, b: Bio): Model = match s.vault {
    | NoVault => s
    | Sealed(x) => { ...s, revSeq: s.revSeq + 1, vault: Sealed({ ...x, bio: b, rev: s.revSeq + 1 }) }
  }

  /// load_preferences: unknown ids are dropped, refused endpoints removed and their network pinned.
  pure def loadPrefs(p: Pref, d: Payload): Pref = {
    val h = held(d)
    val refusedNets = NETS.filter(n => match p.rpc.get(n) {
      | NoOverride => false
      | Endpoint(u) => refusedUrl(u)
    })
    { ...p,
      hidden: p.hidden.intersect(h),
      labels: p.labels.intersect(h),
      groups: p.groups.keys().mapBy(g => { ...p.groups.get(g), members: p.groups.get(g).members.intersect(h) }),
      rpc: NETS.mapBy(n => if (refusedNets.contains(n)) NoOverride else p.rpc.get(n)),
      fallbackOff: p.fallbackOff.union(refusedNets),
    }
  }

  // ---------------- Security (backoff) ----------------
  pure def delayMs(failed: int): int =
    if (failed <= FREE_ATTEMPTS) 0
    else {
      val d = failed - FREE_ATTEMPTS - 1
      if (d >= 16) MAX_DELAY_MS
      else { val x = BASE_DELAY_MS * 2^d
        if (x > MAX_DELAY_MS) MAX_DELAY_MS else x }
    }
  pure def stamped(failed: int, s: Model): Stamp = { failed: failed, boot: s.boot, ms: s.now }
  pure def loadedStamp(s: Model): Stamp = match s.sec {
    | SecMissing => stamped(0, s)
    | SecMalformed => stamped(FREE_ATTEMPTS + 1, s)
    | SecValid(t) => t
  }
  pure def repairedSec(s: Model): Sec = match s.sec {
    | SecMalformed => SecValid(stamped(FREE_ATTEMPTS + 1, s))
    | _ => s.sec
  }
  pure def failedOf(sec: Sec): int = match sec {
    | SecMissing => 0
    | SecMalformed => FREE_ATTEMPTS + 1
    | SecValid(t) => t.failed
  }
  type CheckOut = { admit: bool, sec: Sec, restamped: bool }
  /// security::check: admit, throttle, or restamp after a clock discontinuity.
  pure def securityCheck(s: Model): CheckOut = {
    val t = loadedStamp(s)
    val d = delayMs(t.failed)
    if (d == 0) { admit: true, sec: repairedSec(s), restamped: false }
    else if (t.boot == s.boot and s.now >= t.ms)
      { admit: d - (s.now - t.ms) <= 0, sec: repairedSec(s), restamped: false }
    else { admit: false, sec: SecValid({ ...t, boot: s.boot, ms: s.now }), restamped: true }
  }
  type Attempt = { sec: Sec, opened: bool, wrong: bool, restamped: bool }
  /// WalletCore::attempt: check, read vault, count the guess, open, reset unless wrong.
  pure def attempt(s: Model, correct: bool, resetFails: bool): Attempt = {
    val c = securityCheck(s)
    if (not(c.admit) or not(present(s))) { sec: c.sec, opened: false, wrong: false, restamped: c.restamped }
    else {
      val begun = SecValid(stamped(loadedStamp(s).failed + 1, s))
      if (not(correct)) { sec: begun, opened: false, wrong: true, restamped: false }
      else { sec: if (resetFails) begun else SecValid(stamped(0, s)), opened: true, wrong: false, restamped: false }
    }
  }
  pure def attemptMoves(s: Model, a: Attempt): bool = a.opened or a.sec != s.sec
  pure def afterAttempt(s: Model, a: Attempt): Model = {
    ...s,
    sec: a.sec,
    wrongStreak: if (a.wrong) s.wrongStreak + 1 else if (a.opened) 0 else s.wrongStreak,
    last: if (a.restamped) EvRestamped else EvNone,
  }
  pure def withTicket(s: Model, epoch: int): Model =
    s.with("tickets", s.tickets.union(Set({ epoch: epoch, rev: diskRev(s), data: diskData(s) })))

  // ---------------- Vault creation and install ----------------
  /// create_vault after its checks: clean up, save preferences, write vault, drop security state.
  pure def createVault(s: Model, d: Payload, p: Pref): Model = {
    val r = s.revSeq + 1
    val n = { ...s, vault: Sealed({ data: d, rev: r, bio: NoSlot }), revSeq: r, prefs: Saved(p),
              sec: SecMissing, wrongStreak: 0, backupOwed: false, last: EvNone }
    n.with("tickets", n.tickets.union(Set({ epoch: s.epoch, rev: r, data: d })))
  }
  /// WalletCore::install(epoch, opened).
  pure def install(s: Model, t: Ticket): Model = {
    val n = s.with("tickets", s.tickets.exclude(Set(t)))
    if (t.epoch != s.epoch) n.with("last", EvStaleInstall)
    else if (usable(n)) n.with("last", EvNone)
    else {
      val e = expire(n)
      if (not(present(e)) or diskRev(e) != t.rev) e.with("last", EvVaultChanged)
      else { ...e,
        epoch: e.epoch + 1,
        session: Open({ data: t.data, prefs: loadPrefs(storedPrefs(e), t.data), at: e.now, boot: e.boot, scan: NoScan }),
        last: EvNone }
    }
  }

  // ---------------- Commit (snapshot, persist, roll back) ----------------
  type Commit = { m: Model, ok: bool }
  /// WalletCore::commit (#413). A post-rename fault models successful readback of
  /// the replacement. Keep the payload but return the error without renewing the
  /// session. This says nothing about crash durability after a failed sync.
  pure def commit(s: Model, d: Payload, p: Pref, fault: Fault, renew: bool): Commit = {
    val v = sess(s)
    val prefsChanged = p != v.prefs
    val vaultChanged = d.rows != v.data.rows or d.active != v.data.active
    if (prefsChanged and fault == PrefFault(false)) { m: s, ok: false }
    else {
      val s1 = if (prefsChanged) s.with("prefs", Saved(p)) else s
      if (vaultChanged and fault == VaultFault(false)) { m: s1, ok: false }
      else {
        val r = s.revSeq + 1
        val s2 = if (not(vaultChanged)) s1 else match s1.vault {
          | NoVault => s1
          | Sealed(x) => { ...s1, revSeq: r, vault: Sealed({ ...x, data: d, rev: r }) }
        }
        val unsynced = (prefsChanged and fault == PrefFault(true)) or (vaultChanged and fault == VaultFault(true))
        val at = if (renew and not(unsynced)) s.now else v.at
        { m: s2.with("session", Open({ ...v, data: d, prefs: p, at: at })), ok: not(unsynced) }
      }
    }
  }
  pure def passive(s: Model, c: Commit): Model = c.m.with("last", EvPassive(s.session))
  pure def renewing(c: Commit): Model = c.m.with("last", EvRenewing({ ok: c.ok }))

  // ---------------- Queries ----------------
  pure def walletStatus(s: Model): WalletStatus =
    if (usable(s)) Unlocked else if (present(s)) LockedWallet else NoWallet
  pure def sessionRemainingMs(s: Model): Remaining =
    if (usable(s)) RemainingMs(IDLE_LOCK_MS - (s.now - sess(s).at)) else NoTimer
  pure def retryAfterMs(s: Model): int = match s.sec {
    | SecMissing => 0
    | SecMalformed => BASE_DELAY_MS
    | SecValid(t) => {
        val d = delayMs(t.failed)
        if (d == 0) 0
        else if (t.boot == s.boot and s.now >= t.ms) { val r = d - (s.now - t.ms)
          if (r > 0) r else 0 }
        else d
      }
  }
  pure def securityStatus(s: Model): { biometricEnabled: bool, failed: int, retryAfterMs: int, remaining: Remaining } =
    { biometricEnabled: diskBio(s) != NoSlot, failed: failedOf(s.sec), retryAfterMs: retryAfterMs(s),
      remaining: sessionRemainingMs(s) }
  /// accounts(network): phrase-path OpenZeppelin accounts on the network.
  pure def accountsOn(s: Model, net: int): List[Id] =
    if (usable(s)) local(s).rows.select(i => i._1 == net and PHRASE_SLOTS.contains(i._2)) else List()
  pure def accountRecords(s: Model, net: int): List[Id] = if (usable(s)) onNetwork(local(s), net) else List()
  pure def allAccountRecords(s: Model): List[Id] = if (usable(s)) local(s).rows else List()
  pure def activeAccount(s: Model): Active =
    if (not(usable(s))) Unselected
    else match local(s).active {
      | Unselected => Unselected
      | Selected(a) => if (holds(local(s), a)) Selected(a) else Unselected
    }
  pure def recoveryPending(s: Model): bool = usable(s) and recoveryPendingOf(local(s))
  pure def backupPending(s: Model): bool = usable(s) and memPrefs(s).backup
  pure def hasRecoveryPhrase(s: Model): bool = usable(s) and local(s).phrase
  pure def accountGroups(s: Model): int -> Group = if (usable(s)) memPrefs(s).groups else Map()
  pure def networksView(s: Model): int -> Override = if (usable(s)) memPrefs(s).rpc else Map()
  pure def rpcOverride(s: Model, net: int): Override = if (usable(s)) memPrefs(s).rpc.get(net) else NoOverride
  pure def fallbackPinned(s: Model, net: int): bool =
    memPrefs(s).rpc.get(net) != NoOverride or memPrefs(s).fallbackOff.contains(net)
  /// explorer_fallback_allowed: `allowUnpinned`/`allowPinned` are TokenPreferences' answers for each pin state.
  pure def explorerFallbackAllowed(s: Model, net: int, allowUnpinned: bool, allowPinned: bool): bool =
    usable(s) and (if (fallbackPinned(s, net)) allowPinned else allowUnpinned)
  pure def cvFinish(c: ClassCheck): Finish = match c {
    | NoCheck => FinUnreachable
    | Check(x) => match x.phase {
        | CvDone(v) => match v { | Verified => FinVerified | Mismatch => FinMismatch | Undeployed => FinUndeployed }
        | CvRefused => FinRpc
        | CvTransport(nf) => if (nf) FinUndeployed else FinUnreachable
        | _ => FinUnreachable
      }
  }
  pure def sigVerdict(r: SigRead): SigVerdict = match r { | NoRead => NoVerdict | Reading(x) => x.verdict }

  // ---------------- Lifecycle actions ----------------
  action WalletCore_new = w' = { ...w, session: Locked, epoch: 0, tickets: Set(), last: EvNone }

  /// Every passive access: status, security_status, session_remaining_ms and the passive getters.
  action WalletCore_status = w' = { ...expire(w), last: EvPassive(w.session) }

  action WalletCore_create_wallet_on_network(password: bool, word_count: int, network: int): bool = all {
    password,
    WORD_COUNTS.contains(word_count),
    not(present(w)),
    w' = createVault(w, { rows: [(network, 0)], active: Selected((network, 0)), phrase: true },
                     { ...defaultPrefs, backup: true }).with("backupOwed", true),
  }

  action WalletCore_import_wallet(password: bool, phrase_valid: bool): bool = all {
    password,
    phrase_valid,
    not(present(w)),
    w' = createVault(w, { ...emptyData, phrase: true }, defaultPrefs),
  }

  action WalletCore_create_ledger_wallet(password: bool, network: int, account_index: int, check: LedgerCheck): bool = all {
    password,
    check == LedgerOk,
    not(present(w)),
    w' = createVault(w, { rows: [(network, LEDGER_BASE + account_index)],
                          active: Selected((network, LEDGER_BASE + account_index)), phrase: false },
                     defaultPrefs),
  }

  action WalletCore_unlock(password: bool, reset_fails: bool): bool = {
    val a = attempt(w, password, reset_fails)
    all {
      attemptMoves(w, a),
      w' = if (a.opened) withTicket(afterAttempt(w, a), w.epoch) else afterAttempt(w, a),
    }
  }

  /// The install half of unlock / create / biometric unlock, run after the lock-free gap.
  action WalletCore_install(t: Ticket): bool = all {
    w.tickets.contains(t),
    w' = install(w, t),
  }

  action WalletCore_lock = w' = { ...w, epoch: w.epoch + 1, session: Locked, last: EvLock }

  action WalletCore_reveal_recovery_phrase(password: bool, reset_fails: bool): bool = {
    val a = attempt(w, password, reset_fails)
    val m = afterAttempt(w, a)
    all {
      attemptMoves(w, a),
      w' = if (a.opened and diskData(w).phrase) renewed(expire(m)) else m,
    }
  }

  pure def deleteAfterProof(m: Model, fault: DeleteFault): Model = {
    val cleared = { ...m, epoch: m.epoch + 1, session: Locked, last: EvDelete(fault) }
    match fault {
      | MetadataFails => cleared
      | VaultRemovalFails => cleared
      | PrefsRemovalFails => { ...cleared, vault: NoVault, sec: SecMissing, wrongStreak: 0, backupOwed: false }
      | DeleteOk => { ...cleared, vault: NoVault, prefs: NoPrefs, sec: SecMissing, wrongStreak: 0, backupOwed: false }
    }
  }
  action WalletCore_delete_wallet(password: bool, reset_fails: bool, fault: DeleteFault): bool = {
    val a = attempt(w, password, reset_fails)
    val m = afterAttempt(w, a)
    all {
      attemptMoves(w, a),
      w' = if (a.opened) deleteAfterProof(m, fault) else m,
    }
  }

  action clockSample(ms: int, boot: int): bool = all {
    ms >= 0,
    w' = { ...w, now: ms, boot: boot, last: EvNone },
  }

  /// Environment: preferences.json edited between runs (stale ids, a refused endpoint).
  action tamperPreferences(stale: Id, url: int): bool = all {
    w.session == Locked,
    w.prefs != NoPrefs,
    w' = { ...w, prefs: Saved({ ...storedPrefs(w),
                   hidden: storedPrefs(w).hidden.union(Set(stale)),
                   labels: storedPrefs(w).labels.union(Set(stale)),
                   rpc: storedPrefs(w).rpc.set(stale._1, Endpoint(url)) }),
           last: EvNone },
  }

  /// Environment: security.json becomes unreadable.
  action corruptSecurity = w' = { ...w, sec: SecMalformed, last: EvNone }

  // ---------------- Account actions ----------------
  action WalletCore_add_regular_account(network: int, fault: Fault): bool = {
    val d = local(w)
    val free = PHRASE_SLOTS.filter(i => not(holds(d, (network, i))))
    all {
      usable(w),
      not(recoveryPendingOf(d)),
      d.phrase,
      free.size() > 0,
      d.rows.length() < MAX_ACCOUNT_RECORDS,
      w' = renewing(commit(w, pushActive(d, (network, lowest(free))), memPrefs(w), fault, true)),
    }
  }

  action WalletCore_select_account(account_id: Id, fault: Fault): bool = all {
    usable(w),
    holds(local(w), account_id),
    w' = passive(w, commit(w, selectData(local(w), account_id), memPrefs(w), fault, false)),
  }

  pure def resolvedSource(d: Payload): Active = match d.active {
    | Selected(a) => if (holds(d, a)) Selected(a) else if (d.rows.length() == 0) Unselected else Selected(d.rows.head())
    | Unselected => if (d.rows.length() == 0) Unselected else Selected(d.rows.head())
  }
  pure def ensureTarget(s: Model, net: int): Active = {
    val d = local(s)
    match resolvedSource(d) {
      | Unselected => Unselected
      | Selected(src) =>
          if (d.active == Selected(src) and src._1 == net) Unselected
          else {
            val visible = onNetwork(d, net).select(i => not(memPrefs(s).hidden.contains(i)))
            if (visible.length() > 0) Selected(visible.head())
            else if (onNetwork(d, net).length() > 0) Selected(onNetwork(d, net).head())
            else Selected((net, src._2))
          }
    }
  }
  action WalletCore_ensure_network_account(network: int, fault: Fault): bool = {
    val d = local(w)
    val target = ensureTarget(w, network)
    all {
      usable(w),
      match target {
        | Unselected => true
        | Selected(t) => holds(d, t) or d.rows.length() < MAX_ACCOUNT_RECORDS
      },
      w' = renewing(commit(w,
             match target {
               | Unselected => d
               | Selected(t) => if (holds(d, t)) selectData(d, t) else pushActive(d, t)
             }, memPrefs(w), fault, true)),
    }
  }

  action WalletCore_set_account_label(account_id: Id, label: LabelIn, fault: Fault): bool = all {
    label != LabelInvalid,
    usable(w),
    holds(local(w), account_id),
    w' = passive(w, commit(w, local(w),
           { ...memPrefs(w), labels: if (label == LabelValid) memPrefs(w).labels.union(Set(account_id))
                                     else memPrefs(w).labels.exclude(Set(account_id)) },
           fault, false)),
  }

  action WalletCore_create_account_group(name_valid: bool, icon_valid: bool, name: int, fault: Fault): bool = {
    val gs = memPrefs(w).groups
    val gid = lowest(0.to(gs.keys().size()).filter(g => not(gs.keys().contains(g))))
    all {
      name_valid,
      icon_valid,
      usable(w),
      gs.keys().size() < MAX_GROUPS,
      w' = passive(w, commit(w, local(w), { ...memPrefs(w), groups: gs.put(gid, { name: name, members: Set() }) }, fault, false)),
    }
  }

  action WalletCore_update_account_group(group_id: int, name_valid: bool, icon_valid: bool, name: int, fault: Fault): bool = {
    val gs = memPrefs(w).groups
    all {
      usable(w),
      name_valid,
      icon_valid,
      gs.keys().contains(group_id),
      w' = passive(w, commit(w, local(w), { ...memPrefs(w), groups: gs.set(group_id, { ...gs.get(group_id), name: name }) }, fault, false)),
    }
  }

  action WalletCore_delete_account_group(group_id: int, fault: Fault): bool = {
    val gs = memPrefs(w).groups
    all {
      usable(w),
      gs.keys().contains(group_id),
      {
        val c = commit(w, local(w), { ...memPrefs(w), groups: gs.keys().exclude(Set(group_id)).mapBy(g => gs.get(g)) }, fault, false)
        w' = if (c.ok) c.m.with("last", EvGroupDeleted(gs.get(group_id).members)) else passive(w, c)
      },
    }
  }

  action WalletCore_set_account_group(account_id: Id, group: GroupTarget, fault: Fault): bool = {
    val gs = memPrefs(w).groups
    all {
      usable(w),
      holds(local(w), account_id),
      match group { | Ungrouped => true | InGroup(g) => gs.keys().contains(g) },
      w' = passive(w, commit(w, local(w), { ...memPrefs(w), groups: gs.keys().mapBy(g => {
             val gr = gs.get(g)
             if (group == InGroup(g)) { ...gr, members: gr.members.union(Set(account_id)) }
             else { ...gr, members: gr.members.exclude(Set(account_id)) } }) }, fault, false)),
    }
  }

  pure def peers(s: Model, id: Id): List[Id] =
    onNetwork(local(s), id._1).select(i => i != id and not(memPrefs(s).hidden.contains(i)))
  /// set_account_hidden: reveal is one commit; hiding the active account commits the successor
  /// first, then the hide.
  pure def visibility(s: Model, id: Id, hide: bool, fault: Fault): Model = {
    val p = memPrefs(s)
    val moving = hide and local(s).active == Selected(id)
    val first = if (moving) commit(s, selectData(local(s), peers(s, id).head()), p, fault, false) else { m: s, ok: true }
    val nextHidden = if (hide) p.hidden.union(Set(id)) else p.hidden.exclude(Set(id))
    val second = if (first.ok) commit(first.m, local(first.m), { ...memPrefs(first.m), hidden: nextHidden }, fault, false)
                 else first
    second.m.with("last", EvVisibility({ id: id, hide: hide, wasHidden: p.hidden.contains(id),
      wasKnown: holds(local(s), id), successorCommitted: moving and first.ok, ok: second.ok, before: s.session }))
  }
  action WalletCore_set_account_hidden(account_id: Id, hidden: bool, fault: Fault): bool = all {
    usable(w),
    not(hidden) or holds(local(w), account_id),
    not(hidden) or peers(w, account_id).length() > 0,
    w' = visibility(w, account_id, hidden, fault),
  }

  action WalletCore_confirm_backup(fault: Fault): bool = all {
    usable(w),
    {
      val c = commit(w, local(w), { ...memPrefs(w), backup: false }, fault, true)
      // Compute the obligation from the requested write and fault, independent of commit.
      val owed = w.backupOwed and fault == PrefFault(false)
      val outcome = if (w.backupOwed and fault == PrefFault(true) and not(c.ok))
                      c.m.with("last", EvBackupUnsynced)
                    else renewing(c)
      w' = outcome.with("backupOwed", owed)
    },
  }

  action WalletCore_recovery_scan_next(network: int): bool = all {
    usable(w),
    {
      val v = sess(w)
      val found = match v.scan { | NoScan => Set() | Scanning(x) => if (x.net == network) x.found else Set() }
      w' = { ...w, session: Open({ ...v, scan: Scanning({ net: network, found: found }), at: w.now }),
             last: EvRenewing({ ok: true }) }
    },
  }

  action WalletCore_recovery_scan_submit(account_index: int, in_use: bool): bool = {
    val v = sess(w)
    all {
      usable(w),
      v.scan != NoScan,
      w' = { ...w, session: Open({ ...v, at: w.now, scan: match v.scan {
               | NoScan => NoScan
               | Scanning(x) => Scanning({ ...x, found: if (in_use) x.found.union(Set(account_index)) else x.found }) } }),
             last: EvRenewing({ ok: true }) },
    }
  }

  action WalletCore_recovery_scan_reset = {
    val e = expire(w)
    w' = if (usable(w)) { ...e, session: Open({ ...sess(w), scan: NoScan }), last: EvScanReset }
         else e.with("last", EvScanReset)
  }

  pure def clearScan(c: Commit): Commit =
    if (c.ok) { ...c, m: c.m.with("session", Open({ ...sess(c.m), scan: NoScan })) } else c

  action WalletCore_restore_recovered_accounts(network: int, selections: Set[int], fault: Fault): bool = {
    val d = local(w)
    val ids = idsOn(network, selections)
    all {
      usable(w),
      recoveryPendingOf(d),
      selections.size() >= 1,
      selections.size() <= MAX_SELECTIONS,
      selections.forall(i => not(holds(d, (network, i)))),
      {
        val c = clearScan(commit(w, { ...d, rows: ids, active: Selected(ids.head()) }, memPrefs(w), fault, true))
        w' = if (c.ok) c.m.with("last", EvRestored) else renewing(c)
      },
    }
  }

  action WalletCore_import_own_accounts(network: int, selections: Set[int], fault: Fault): bool = {
    val d = local(w)
    val ids = idsOn(network, selections)
    all {
      usable(w),
      d.phrase,
      not(recoveryPendingOf(d)),
      selections.size() >= 1,
      selections.size() <= MAX_SELECTIONS,
      selections.forall(i => not(holds(d, (network, i)))),
      d.rows.length() + selections.size() <= MAX_ACCOUNT_RECORDS,
      w' = renewing(clearScan(commit(w, { ...d, rows: d.rows.concat(ids), active: Selected(ids.head()) },
                                     memPrefs(w), fault, true))),
    }
  }

  pure def keyOf(k: KeyIn): int = match k { | KeyValid(x) => x | KeyInvalid => 0 }
  action WalletCore_import_private_key(network: int, private_key: KeyIn, fault: Fault): bool = all {
    private_key != KeyInvalid,
    usable(w),
    not(recoveryPendingOf(local(w))),
    not(holds(local(w), (network, IMPORTED_BASE + keyOf(private_key)))),
    local(w).rows.length() < MAX_ACCOUNT_RECORDS,
    w' = renewing(commit(w, pushActive(local(w), (network, IMPORTED_BASE + keyOf(private_key))), memPrefs(w), fault, true)),
  }

  action WalletCore_add_ledger_account(network: int, account_index: int, check: LedgerCheck, fault: Fault): bool = all {
    check == LedgerOk,
    usable(w),
    not(recoveryPendingOf(local(w))),
    not(holds(local(w), (network, LEDGER_BASE + account_index))),
    local(w).rows.length() < MAX_ACCOUNT_RECORDS,
    w' = renewing(commit(w, pushActive(local(w), (network, LEDGER_BASE + account_index)), memPrefs(w), fault, true)),
  }

  /// Testing-feature signing: renewing access to a known, non-pending record.
  action WalletCore_sign_hash_for_account(account_id: Id): bool = all {
    usable(w),
    holds(local(w), account_id),
    w' = { ...renewed(w), last: EvRenewing({ ok: true }) },
  }

  // ---------------- Biometric actions ----------------
  action WalletCore_enable_biometric_unlock(password: bool, reset_fails: bool, wrap_valid: bool, secret: int, domain: int): bool = {
    val a = attempt(w, password, reset_fails)
    val m = afterAttempt(w, a)
    all {
      wrap_valid,
      attemptMoves(w, a),
      w' = if (not(a.opened)) m
           else {
             val e = expire(m)
             val b = withBio(e, Slot({ id: m.slotSeq + 1, secret: secret, domain: domain }))
             { ...(if (usable(m)) renewed(b) else b), slotSeq: m.slotSeq + 1 }
           },
    }
  }

  action WalletCore_disable_biometric_unlock: bool = all {
    diskBio(w) != NoSlot,
    w' = { ...withBio(w, NoSlot), last: EvNone },
  }

  action WalletCore_unlock_with_biometric(wrap_valid: bool, secret: int): bool = all {
    wrap_valid,
    present(w),
    diskBio(w) != NoSlot,
    w' = if (secret != slotOf(diskBio(w)).secret) { ...withBio(w, NoSlot), last: EvBioStale(slotOf(diskBio(w)).id) }
         else { ...withTicket(w, w.epoch), last: EvNone },
  }

  pure def slotOf(b: Bio): { id: int, secret: int, domain: int } = match b { | NoSlot => { id: 0, secret: 0, domain: 0 } | Slot(x) => x }
  pure def domainChanged(b: Bio, report: DomainReport): bool = match b {
    | NoSlot => false
    | Slot(x) => match report {
        | Unavailable => false
        | NotEnrolled => true
        | DomainState(d) => x.domain != EMPTY_DOMAIN and d != x.domain
      }
  }
  action WalletCore_reconcile_biometric_domain(report: DomainReport): bool = all {
    domainChanged(diskBio(w), report),
    w' = { ...withBio(w, NoSlot), epoch: w.epoch + 1, session: Locked, last: EvDomainChanged },
  }

  action WalletCore_biometric_invalidated =
    w' = { ...withBio(w, NoSlot), epoch: w.epoch + 1, session: Locked, last: EvBioInvalidated }

  // ---------------- Account class verification handle ----------------
  action WalletCore_verify_account_class(account_id: Id): bool = all {
    usable(w),
    holds(local(w), account_id),
    w' = { ...w, cv: Check({ phase: CvReady, nextId: 1, firstId: 1 }), last: EvPassive(w.session) },
  }

  pure val noCheck: { phase: CvPhase, nextId: int, firstId: int } = { phase: CvReady, nextId: 1, firstId: 1 }
  pure def cvRec(c: ClassCheck): { phase: CvPhase, nextId: int, firstId: int } = match c { | NoCheck => noCheck | Check(x) => x }
  pure def awaiting(p: CvPhase): bool = match p { | CvAwaiting(_) => true | _ => false }

  action AccountClassVerify_next_calls: bool = {
    val x = cvRec(w.cv)
    all {
      w.cv != NoCheck,
      w' = { ...w,
        cv: if (x.phase == CvReady) Check({ ...x, phase: CvAwaiting(x.nextId), nextId: x.nextId + 1 }) else w.cv,
        last: EvCvNext({ before: x.phase, sent: x.phase == CvReady }) },
    }
  }

  pure def classify(reply: Reply): CvPhase = match reply {
    | RTransport(nf) => CvTransport(nf)
    | RSemanticNotFound => CvDone(Undeployed)
    | RSemantic => CvRefused
    | RResultZero => CvDone(Undeployed)
    | RResultMatch => CvDone(Verified)
    | RResultMismatch => CvDone(Mismatch)
    | RResultGarbage => CvTransport(false)
  }
  action AccountClassVerify_accept(reply_id: int, reply: Reply): bool = {
    val x = cvRec(w.cv)
    all {
      w.cv != NoCheck,
      awaiting(x.phase),
      not(reply_id >= 1 and reply_id < x.firstId),
      w' = { ...w, cv: Check({ ...x, phase: classify(reply) }), last: EvCvAccepted(reply) },
    }
  }

  action AccountClassVerify_restart: bool = {
    val x = cvRec(w.cv)
    all {
      w.cv != NoCheck,
      w' = { ...w, cv: Check({ ...x, phase: CvReady, firstId: x.nextId }), last: EvCvRestart },
    }
  }

  // ---------------- Account signability handle ----------------
  action WalletCore_account_signability(account_id: Id, reads: bool): bool = all {
    usable(w),
    holds(local(w), account_id),
    not(recoveryPendingOf(local(w))),
    w' = { ...w, sig: Reading({ pending: NoPending, nextId: 1, verdict: if (reads) NoVerdict else Signs }),
           last: EvPassive(w.session) },
  }

  type SigRec = { pending: SigPending, nextId: int, verdict: SigVerdict }
  pure def sigRec(r: SigRead): SigRec = match r { | NoRead => { pending: NoPending, nextId: 1, verdict: NoVerdict } | Reading(x) => x }

  action AccountSignabilityRead_next_request: bool = {
    val x = sigRec(w.sig)
    val id = match x.pending { | NoPending => x.nextId | Pending(p) => p }
    val nextId = if (x.pending == NoPending) x.nextId + 1 else x.nextId
    all {
      w.sig != NoRead,
      w' = { ...w, sig: Reading({ ...x, nextId: nextId,
                                  pending: if (x.verdict == NoVerdict) Pending(id) else x.pending }),
             last: EvNone },
    }
  }

  pure def advance(x: SigRec, step: Advance): SigRead =
    Reading({ ...x, pending: NoPending, verdict: match step {
      | StillReading => x.verdict
      | FinishSigns => Signs
      | FinishReadOnly => ReadOnly } })

  action AccountSignabilityRead_accept_response(id: int, outcome: Advance): bool = all {
    w.sig != NoRead,
    sigRec(w.sig).pending == Pending(id),
    w' = { ...w, sig: advance(sigRec(w.sig), outcome), last: EvNone },
  }

  action AccountSignabilityRead_transport_failed(id: int, outcome: Advance): bool = all {
    w.sig != NoRead,
    sigRec(w.sig).pending == Pending(id),
    w' = { ...w, sig: advance(sigRec(w.sig), outcome), last: EvNone },
  }

  // ---------------- RPC override ----------------
  action WalletCore_set_rpc_override(network: int, rpc_url: RpcIn, fault: Fault): bool = all {
    usable(w),
    {
      val value = match rpc_url { | RpcUrl(u) => Endpoint(u) | _ => NoOverride }
      val c = commit(w, local(w), { ...memPrefs(w), rpc: memPrefs(w).rpc.set(network, value) }, fault, false)
      w' = if (rpc_url == RpcInvalid) w.with("last", EvRpcRefused(w.session))
           else if (c.ok) c.m.with("last", EvRpcSet({ net: network, value: value }))
           else if (fault == PrefFault(true))
             c.m.with("last", EvRpcUnsynced({ before: sess(w), net: network, value: value }))
           else c.m.with("last", EvRpcRefused(w.session))
    },
  }

  // ---------------- init / step ----------------
  action init = w' = {
    vault: NoVault, prefs: NoPrefs, sec: SecMissing, session: Locked, epoch: 0,
    now: 1000000, boot: 1, tickets: Set(), revSeq: 0, slotSeq: 0, cv: NoCheck, sig: NoRead,
    wrongStreak: 0, backupOwed: false, last: EvNone,
  }

  pure val FAULTS: Set[Fault] = Set(NoFault, PrefFault(false), PrefFault(true), VaultFault(false), VaultFault(true))
  pure val IDS: Set[Id] = tuples(NETS, Set(0, 1, 2, 10, 20, 99))

  action step = any {
    // Sample the rare post-rename case directly as well as through FAULTS.
    all { backupPending(w), WalletCore_confirm_backup(PrefFault(true)) },
    any {
      nondet pw = Bool.oneOf()
      nondet wc = Set(12, 13, 24).oneOf()
      nondet net = NETS.oneOf()
      WalletCore_create_wallet_on_network(pw, wc, net),
      nondet pw = Bool.oneOf()
      nondet ph = Bool.oneOf()
      WalletCore_import_wallet(pw, ph),
      nondet pw = Bool.oneOf()
      nondet net = NETS.oneOf()
      nondet i = 0.to(1).oneOf()
      nondet ck = Set(LedgerOk, IndexOutOfRange, InvalidKey, BraavosUnused).oneOf()
      WalletCore_create_ledger_wallet(pw, net, i, ck),
    },
    any {
      nondet pw = Bool.oneOf()
      nondet rf = Bool.oneOf()
      WalletCore_unlock(pw, rf),
      nondet pw = Bool.oneOf()
      nondet rf = Bool.oneOf()
      WalletCore_reveal_recovery_phrase(pw, rf),
      nondet pw = Bool.oneOf()
      nondet rf = Bool.oneOf()
      nondet df = Set(DeleteOk, MetadataFails, VaultRemovalFails, PrefsRemovalFails).oneOf()
      WalletCore_delete_wallet(pw, rf, df),
    },
    all { w.tickets.size() > 0, nondet t = w.tickets.oneOf() WalletCore_install(t) },
    any {
      WalletCore_lock,
      WalletCore_new,
      WalletCore_biometric_invalidated,
      nondet r = Set(Unavailable, NotEnrolled, DomainState(1), DomainState(2)).oneOf()
      WalletCore_reconcile_biometric_domain(r),
    },
    WalletCore_status,
    WalletCore_recovery_scan_reset,
    any {
      nondet ms = Set(0, w.now - 1, w.now + 1, w.now + 30000, w.now + IDLE_LOCK_MS - 1, w.now + IDLE_LOCK_MS).oneOf()
      nondet b = Set(1, 2).oneOf()
      clockSample(ms, b),
      nondet stale = tuples(NETS, Set(99)).oneOf()
      nondet url = Set(1, REFUSED_URL).oneOf()
      tamperPreferences(stale, url),
      corruptSecurity,
    },
    any {
      nondet pw = Bool.oneOf()
      nondet rf = Bool.oneOf()
      nondet wv = Bool.oneOf()
      nondet sec = 1.to(2).oneOf()
      nondet dom = 0.to(1).oneOf()
      WalletCore_enable_biometric_unlock(pw, rf, wv, sec, dom),
      WalletCore_disable_biometric_unlock,
      nondet wv = Bool.oneOf()
      nondet sec = 1.to(2).oneOf()
      WalletCore_unlock_with_biometric(wv, sec),
    },
    any {
      AccountClassVerify_next_calls,
      nondet rid = 1.to(3).oneOf()
      nondet reply = Set(RTransport(false), RTransport(true), RSemanticNotFound, RSemantic, RResultZero,
                         RResultMatch, RResultMismatch, RResultGarbage).oneOf()
      AccountClassVerify_accept(rid, reply),
      AccountClassVerify_restart,
    },
    any {
      AccountSignabilityRead_next_request,
      nondet id = 0.to(3).oneOf()
      nondet adv = Set(StillReading, FinishSigns, FinishReadOnly).oneOf()
      AccountSignabilityRead_accept_response(id, adv),
      nondet id = 0.to(3).oneOf()
      nondet adv = Set(StillReading, FinishSigns, FinishReadOnly).oneOf()
      AccountSignabilityRead_transport_failed(id, adv),
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_add_regular_account(net, NoFault), WalletCore_add_regular_account(net, f) },
    },
    all {
      usable(w),
      nondet id = IDS.oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_select_account(id, NoFault), WalletCore_select_account(id, f) },
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_ensure_network_account(net, NoFault), WalletCore_ensure_network_account(net, f) },
    },
    all {
      usable(w),
      nondet id = IDS.oneOf()
      nondet l = Set(LabelClear, LabelValid, LabelInvalid).oneOf()
      nondet f = FAULTS.oneOf()
      WalletCore_set_account_label(id, l, f),
    },
    all {
      usable(w),
      nondet nv = Bool.oneOf()
      nondet iv = Bool.oneOf()
      nondet name = 1.to(2).oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_create_account_group(nv, iv, name, NoFault), WalletCore_create_account_group(nv, iv, name, f) },
    },
    all {
      usable(w),
      nondet g = 0.to(2).oneOf()
      nondet nv = Bool.oneOf()
      nondet name = 1.to(2).oneOf()
      nondet f = FAULTS.oneOf()
      WalletCore_update_account_group(g, nv, true, name, f),
    },
    all {
      usable(w),
      nondet g = 0.to(2).oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_delete_account_group(g, NoFault), WalletCore_delete_account_group(g, f) },
    },
    all {
      usable(w),
      nondet id = IDS.oneOf()
      nondet t = Set(Ungrouped, InGroup(0), InGroup(1), InGroup(2)).oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_set_account_group(id, t, NoFault), WalletCore_set_account_group(id, t, f) },
    },
    all {
      usable(w),
      nondet id = IDS.oneOf()
      nondet h = Bool.oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_set_account_hidden(id, h, NoFault), WalletCore_set_account_hidden(id, h, f) },
    },
    all {
      usable(w),
      nondet f = FAULTS.oneOf()
      any { WalletCore_confirm_backup(NoFault), WalletCore_confirm_backup(f) },
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      WalletCore_recovery_scan_next(net),
    },
    all {
      usable(w),
      nondet i = 0.to(2).oneOf()
      nondet used = Bool.oneOf()
      WalletCore_recovery_scan_submit(i, used),
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      nondet sel = Set(0, 1, 2).powerset().oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_restore_recovered_accounts(net, sel, NoFault), WalletCore_restore_recovered_accounts(net, sel, f) },
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      nondet sel = Set(1, 2, 3).powerset().oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_import_own_accounts(net, sel, NoFault), WalletCore_import_own_accounts(net, sel, f) },
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      nondet k = Set(KeyValid(0), KeyValid(1), KeyInvalid).oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_import_private_key(net, k, NoFault), WalletCore_import_private_key(net, k, f) },
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      nondet i = 0.to(1).oneOf()
      nondet ck = Set(LedgerOk, IndexOutOfRange, InvalidKey, BraavosUnused).oneOf()
      nondet f = FAULTS.oneOf()
      WalletCore_add_ledger_account(net, i, ck, f),
    },
    all {
      usable(w),
      nondet id = IDS.oneOf()
      WalletCore_sign_hash_for_account(id),
    },
    all {
      usable(w),
      nondet id = IDS.oneOf()
      WalletCore_verify_account_class(id),
    },
    all {
      usable(w),
      nondet id = IDS.oneOf()
      nondet r = Bool.oneOf()
      WalletCore_account_signability(id, r),
    },
    all {
      usable(w),
      nondet net = NETS.oneOf()
      nondet u = Set(RpcClear, RpcUrl(1), RpcUrl(2), RpcInvalid).oneOf()
      nondet f = FAULTS.oneOf()
      any { WalletCore_set_rpc_override(net, u, NoFault), WalletCore_set_rpc_override(net, u, f) },
    },
  }

  // ---------------- Invariants ----------------
  /// A network with accounts on disk keeps one the user can see; otherwise the account picker is empty.
  invariant visible_on_each_network: bool = {
    val d = diskData(w)
    val p = storedPrefs(w)
    d.rows.foldl(true, (ok, r) => ok and onNetwork(d, r._1).foldl(false, (seen, i) => seen or not(p.hidden.contains(i))))
  }

  /// Generation creates a reminder until acknowledgement lands. Check both
  /// copies against the history even when an error was returned or the UI locked.
  invariant backup_reminder_durable: bool = all {
    present(w) implies storedPrefs(w).backup == w.backupOwed,
    backupPending(w) == (walletStatus(w) == Unlocked and w.backupOwed),
    match w.session {
      | Locked => true
      | Open(v) => v.prefs.backup == storedPrefs(w).backup and v.prefs.backup == w.backupOwed
    },
    w.last == EvBackupUnsynced implies not(w.backupOwed),
  }

  /// The live session shows what is durable; otherwise a restart silently changes the user's
  /// accounts, selection or settings.
  invariant session_matches_disk: bool = match w.session {
    | Locked => true
    | Open(v) => all {
        diskData(w).rows == v.data.rows,
        diskData(w).active == v.data.active,
        loadPrefs(storedPrefs(w), v.data) == v.prefs,
      }
  }

  /// Loaded preferences only name held accounts and never carry a refused endpoint.
  invariant loaded_preferences_reference_held_accounts: bool = match w.session {
    | Locked => true
    | Open(v) => all {
        v.prefs.hidden.subseteq(held(v.data)),
        v.prefs.labels.subseteq(held(v.data)),
        v.prefs.groups.keys().forall(g => v.prefs.groups.get(g).members.subseteq(held(v.data))),
        NETS.forall(n => match v.prefs.rpc.get(n) { | NoOverride => true | Endpoint(u) => not(refusedUrl(u)) }),
      }
  }

  /// An account sits in at most one group; otherwise the vault fails validation on the next load.
  invariant groups_are_exclusive: bool = {
    val gs = memPrefs(w).groups
    gs.keys().forall(a => gs.keys().forall(b => a == b or gs.get(a).members.intersect(gs.get(b).members) == Set()))
  }

  /// Beyond the free attempts, wrong guesses in a row are throttled; otherwise passwords can be brute-forced.
  invariant throttle_holds_after_repeated_wrong_guesses: bool =
    w.wrongStreak > FREE_ATTEMPTS implies delayMs(failedOf(w.sec)) > 0

  /// Without a vault on disk there is no session; otherwise a deleted wallet could still sign.
  invariant absent_wallet_has_no_session: bool = not(present(w)) implies w.session == Locked

  /// lock leaves no session behind.
  invariant lock_wipes_session: bool = w.last == EvLock implies w.session == Locked

  /// Platform invalidation leaves the wallet locked with no biometric slot.
  invariant biometric_invalidation_locks_and_drops_slot: bool =
    w.last == EvBioInvalidated implies (w.session == Locked and diskBio(w) == NoSlot)

  /// A slot the wrap secret could not open is gone after biometric unlock.
  invariant stale_biometric_slot_dropped: bool = match w.last {
    | EvBioStale(id) => match diskBio(w) { | NoSlot => true | Slot(b) => b.id != id }
    | _ => true
  }

  pure def atKept(before: Session, after: Session): bool = match before {
    | Locked => true
    | Open(b) => match after { | Locked => true | Open(a) => a.at == b.at }
  }
  /// Passive calls never extend the idle window; otherwise a background poll keeps the wallet unlocked.
  invariant passive_calls_keep_idle_window: bool = match w.last {
    | EvPassive(before) => atKept(before, w.session)
    | EvRpcRefused(before) => atKept(before, w.session)
    | EvVisibility(r) => atKept(r.before, w.session)
    | _ => true
  }

  /// A successful renewing call restarts the idle window.
  invariant successful_renewing_calls_renew: bool = match w.last {
    | EvRenewing(r) => r.ok implies match w.session { | Locked => true | Open(v) => v.at == w.now }
    | _ => true
  }

  /// set_rpc_override's returned value is the stored override.
  invariant rpc_override_returns_stored_value: bool = match w.last {
    | EvRpcSet(r) => rpcOverride(w, r.net) == r.value
    | _ => true
  }

  /// Invalid input and pre-rename errors preserve the session. A confirmed
  /// replacement changes only the requested override, even on a sync error.
  invariant rpc_override_refusal_changes_nothing: bool = all {
    match w.last {
      | EvRpcRefused(before) => w.session == before
      | EvRpcUnsynced(r) => {
          val newRpc = r.before.prefs.rpc.set(r.net, r.value)
          w.session == Open({ ...r.before, prefs: { ...r.before.prefs, rpc: newRpc } })
            and storedPrefs(w).rpc == newRpc
        }
      | _ => true
    },
    // Reopening must reproduce every endpoint, including an override cleared to the default.
    usable(w) implies networksView(w) == loadPrefs(storedPrefs(w), diskData(w)).rpc,
  }

  /// Revealing an id that was not hidden changes no preference.
  invariant reveal_of_visible_id_is_noop: bool = match w.last {
    | EvVisibility(r) => (not(r.hide) and not(r.wasHidden)) implies (match r.before {
        | Locked => true
        | Open(b) => memPrefs(w) == b.prefs })
    | _ => true
  }

  /// If the hide fails after the successor was committed, a visible account other than the target is active.
  invariant failed_hide_leaves_visible_active: bool = match w.last {
    | EvVisibility(r) => (r.successorCommitted and not(r.ok)) implies (match diskData(w).active {
        | Unselected => false
        | Selected(x) => x != r.id and not(storedPrefs(w).hidden.contains(x)) })
    | _ => true
  }

  /// Accounts of a deleted group belong to no group afterwards.
  invariant deleted_group_members_ungrouped: bool = match w.last {
    | EvGroupDeleted(ms) => memPrefs(w).groups.keys().forall(g => memPrefs(w).groups.get(g).members.intersect(ms) == Set())
    | _ => true
  }

  /// recovery_scan_reset leaves no discovery scan.
  invariant scan_reset_forgets_scan: bool =
    w.last == EvScanReset implies (match w.session { | Locked => true | Open(v) => v.scan == NoScan })

  /// next_calls sends exactly when the read is ready, then awaits; otherwise it leaves the read alone.
  invariant class_check_sends_only_when_ready: bool = match w.last {
    | EvCvNext(r) => all {
        r.sent == (r.before == CvReady),
        match w.cv {
          | NoCheck => false
          | Check(x) => if (r.sent) (match x.phase { | CvAwaiting(_) => true | _ => false }) else x.phase == r.before
        },
      }
    | _ => true
  }

  /// restart discards the read so the next call replays it.
  invariant class_check_restart_replays: bool =
    w.last == EvCvRestart implies (match w.cv { | NoCheck => false | Check(x) => x.phase == CvReady })

  /// Only a judged matching class is Verified; an unfinished or failed-over read is Unreachable.
  invariant class_check_never_verified_unfinished: bool = match w.cv {
    | NoCheck => true
    | Check(x) => all {
        cvFinish(w.cv) == FinVerified implies x.phase == CvDone(Verified),
        (x.phase == CvReady or x.phase == CvTransport(false) or (match x.phase { | CvAwaiting(_) => true | _ => false }))
          implies cvFinish(w.cv) == FinUnreachable,
        match w.last {
          | EvCvAccepted(r) => all {
              r != RResultMatch implies cvFinish(w.cv) != FinVerified,
              (r == RTransport(false) or r == RResultGarbage) implies cvFinish(w.cv) == FinUnreachable,
            }
          | _ => true
        },
      }
  }

  /// A node's refusal surfaces as an Rpc error, never a benign verdict.
  invariant class_check_refusal_is_error: bool = match w.cv {
    | NoCheck => true
    | Check(x) => all {
        x.phase == CvRefused implies cvFinish(w.cv) == FinRpc,
        w.last == EvCvAccepted(RSemantic) implies cvFinish(w.cv) == FinRpc,
      }
  }

  /// Cross-check the recovery UI against the sealed wallet, including the
  /// transition out of recovery when the first account write lands.
  invariant pending_recovery_lists_no_accounts: bool = {
    val saved = diskData(w)
    val pending = walletStatus(w) == Unlocked and saved.phrase and saved.rows == List()
    all {
      recoveryPending(w) == pending,
      pending implies all {
        activeAccount(w) == Unselected,
        allAccountRecords(w) == List(),
        NETS.forall(n => accountsOn(w, n) == List() and accountRecords(w, n) == List()),
      },
      w.last == EvRestored implies (not(recoveryPending(w)) and activeAccount(w) != Unselected),
    }
  }

  /// explorer_fallback_allowed is false when locked or walletless.
  /// While unlocked, the pin it answers by is the one the preferences file on disk loads to.
  invariant fallback_refused_without_session: bool = all {
    not(usable(w)) implies NETS.forall(n => not(explorerFallbackAllowed(w, n, true, true))),
    {
      val p = loadPrefs(storedPrefs(w), diskData(w))
      NETS.forall(n => explorerFallbackAllowed(w, n, false, true)
        == (walletStatus(w) == Unlocked and (p.rpc.get(n) != NoOverride or p.fallbackOff.contains(n))))
    },
  }

  /// The UI's lock and backoff report is coherent: a timer only while unlocked, a retry delay
  /// never beyond the cap; otherwise the user is told to wait longer than the policy allows.
  invariant security_status_coherent: bool = {
    val st = securityStatus(w)
    val timer = match w.session {
      | Locked => NoTimer
      | Open(v) => {
          val deadline = v.at + IDLE_LOCK_MS
          if (v.boot != w.boot or w.now < v.at or w.now >= deadline) NoTimer
          else RemainingMs(deadline - w.now)
        }
    }
    val stamp = loadedStamp(w)
    val elapsed = if (stamp.boot == w.boot and stamp.ms <= w.now) w.now - stamp.ms else 0
    // Seven doublings take the 30-second delay above the one-hour cap.
    val wait = if (stamp.failed <= FREE_ATTEMPTS) 0
               else if (stamp.failed >= FREE_ATTEMPTS + 8) MAX_DELAY_MS
               else BASE_DELAY_MS * 2^(stamp.failed - FREE_ATTEMPTS - 1)
    all {
      st.failed == stamp.failed,
      st.retryAfterMs == (if (elapsed < wait) wait - elapsed else 0),
      st.retryAfterMs <= MAX_DELAY_MS,
      st.remaining == timer,
      (timer == NoTimer) == (walletStatus(w) != Unlocked),
      (st.retryAfterMs == 0) == securityCheck(w).admit,
      // A reported live session must have been installed for this wallet.
      // Compare with the file independently of the session's cached state.
      match w.vault {
        | NoVault => walletStatus(w) == NoWallet and not(st.biometricEnabled) and st.remaining == NoTimer
        | Sealed(file) => all {
            st.biometricEnabled == (file.bio != NoSlot),
            st.remaining != NoTimer implies all {
              w.epoch > 0,
              local(w) == file.data,
              memPrefs(w) == loadPrefs(storedPrefs(w), file.data),
            },
          }
      },
      (w.last == EvLock or w.last == EvDomainChanged or w.last == EvBioInvalidated)
        implies st.remaining == NoTimer,
    }
  }

  /// The active account reported to the UI is one of the listed records of its network, and the
  /// one the vault on disk selects.
  invariant active_account_is_listed: bool = match activeAccount(w) {
    | Unselected => true
    | Selected(a) => all {
        allAccountRecords(w).foldl(false, (f, i) => f or i == a),
        accountRecords(w, a._1).foldl(false, (f, i) => f or i == a),
        // the vault on disk selects and holds it too, so a restart shows the same account
        holds(diskData(w), a),
        diskData(w).active == Selected(a),
      }
  }

  // ---------------- Observations ----------------
  /// A created wallet awaits backup confirmation.
  observation awaiting_backup: bool = backupPending(w)
  /// An imported phrase awaits account discovery.
  observation awaiting_discovery: bool = recoveryPending(w)
  /// A Ledger-only wallet (no phrase) is unlocked.
  observation ledger_wallet_unlocked: bool = usable(w) and not(hasRecoveryPhrase(w)) and local(w).rows.length() > 0
  /// A private key was imported into the live wallet.
  observation imported_key_held: bool = usable(w) and local(w).rows.select(i => i._2 >= IMPORTED_BASE and i._2 < LEDGER_BASE).length() > 0
  /// Accounts were restored from a recovery scan.
  observation recovered_accounts_restored: bool = w.last == EvRestored
  /// An explicit lock voided an in-flight install.
  observation stale_install_refused: bool = w.last == EvStaleInstall
  /// An install found the vault changed on disk.
  observation vault_changed_install_refused: bool = w.last == EvVaultChanged
  /// The session in memory is past its idle window (the next access clears it).
  observation session_idle_expired: bool = w.session != Locked and not(usable(w))
  /// The backoff throttles further guesses.
  observation throttled: bool = retryAfterMs(w) > 0
  /// A clock discontinuity restarted the backoff countdown.
  observation backoff_restamped: bool = w.last == EvRestamped
  /// Revealing an id the wallet does not hold was accepted.
  observation unknown_reveal_accepted: bool = match w.last { | EvVisibility(r) => not(r.hide) and not(r.wasKnown) | _ => false }
  /// An account is hidden on disk.
  observation account_hidden: bool = storedPrefs(w).hidden.size() > 0
  /// A backup acknowledgement landed despite the sync error and survives reopening.
  observation backup_copies_reconciled: bool =
    w.last == EvBackupUnsynced and usable(w) and not(memPrefs(w).backup) and not(storedPrefs(w).backup)
  /// A created wallet has cleared its backup reminder.
  observation backup_acknowledged: bool = match w.last {
    | EvRenewing(r) => r.ok and usable(w) and local(w).phrase and local(w).rows.length() > 0 and not(memPrefs(w).backup) and not(storedPrefs(w).backup)
    | _ => false
  }
  /// A group exists.
  observation group_created: bool = accountGroups(w).keys().size() > 0
  /// A biometric slot is enrolled.
  observation biometric_enrolled: bool = diskBio(w) != NoSlot
  /// A stale biometric slot was dropped.
  observation stale_slot_dropped: bool = match w.last { | EvBioStale(_) => true | _ => false }
  /// A changed biometric domain locked the wallet and dropped the slot.
  observation domain_change_locked: bool = w.last == EvDomainChanged
  /// A deletion left orphan preferences behind.
  observation orphan_preferences_after_delete: bool = not(present(w)) and w.prefs != NoPrefs and (match w.last { | EvDelete(_) => true | _ => false })
  /// A deletion stopped with the vault still on disk.
  observation delete_stopped_vault_kept: bool = present(w) and (w.last == EvDelete(MetadataFails) or w.last == EvDelete(VaultRemovalFails))
  /// A class check sent its call and awaits the reply.
  observation class_check_awaiting_reply: bool = awaiting(cvRec(w.cv).phase)
  /// A signability read has a verdict.
  observation signability_verdict_reached: bool = sigVerdict(w.sig) != NoVerdict
  /// A refused stored endpoint was dropped and its network pinned.
  observation refused_endpoint_pinned: bool = usable(w) and memPrefs(w).fallbackOff.size() > 0
  /// An RPC override is live.
  observation rpc_override_live: bool = usable(w) and NETS.exists(n => networksView(w).get(n) != NoOverride)
}
