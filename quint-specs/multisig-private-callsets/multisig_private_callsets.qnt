module multisig_private_callsets {
  // One device, one multisig account (ACCOUNT = 1) with one call-set row, one maturity
  // scope, and a relay-invitation store holding rows of this account and of another (2).
  // A handle owns its proof and fee snapshot even if the on-disk row disappears.
  pure val BASE = 1099511627776
  pure val BLOCK = 7000
  pure val READ_TIMEOUT = 20000
  pure val SIGNED_FEE = 42
  pure val T = 2
  pure val MEMBERS = Set(1, 2)
  pure val LOCAL_ACCOUNTS = Set(1, 3)
  pure val OWN = 1
  pure val CO = 2
  pure val ACCOUNT = 1
  pure val MAX_INVITES = 8
  pure val HANDLES = Set(1, 2)

  type Kind = Register | Deposit | Transfer | Withdraw
  // config: signer-set/threshold snapshot; body: the remaining committed fields; ok: intrinsic soundness
  type Auth = { kind: Kind, config: int, fee: int, body: int, ok: bool, sigs: Set[int] }
  type Hold = NoHold | Holding(int) | Proved(int) | Submitted(int)
  type RowData = { auth: Auth, hold: Hold, link: int }
  type Row = Absent | Present(RowData)
  type Journal = Empty | Submitting(int) | Accepted(int) | Mature(int)
  type Request = { id: int, deadline: int }
  type Window = Start | Tip(Request) | Validity((Request, int))
  type Ready = { window: Window, fee: int, signedFee: int, generation: int, ids: int }
  type Stage = Closed | Checking(Ready) | Execute(int)
  type Reply = Begin | Rpc((int, int)) | Http((int, bool)) | Lost
  type Result = NoResult | Expired | Unknown | Sent | Failed
  type PrepPhase = PStart | PRegistration | PNonce | PPreparing | PRecovered
  type PrepRun = { generation: int, resume: bool, signers: Set[int], phase: PrepPhase, fee: int, kind: Kind }
  type Prep = PrepClosed | PrepRunning(PrepRun)
  // chain and registration reads are folded into one gate step (PRegistration)
  type PrepReply = PBegin | PChainWrong | PRegOk | PRegBad | PNonceSame | PNonceDiff | PHeld | PProved | PFail
  type IntentState = NoIntent | Collecting | IReady | ISubmitted | Stale
  type Prop = PropClosed | PropStart(int) | PropFee(int) | PropPlan(int)
  type PropReply = PRStart | PRFee(bool) | PRProposed | PRBad
  type RefRun = { generation: int, phase: int }
  type Ref = RefClosed | RefOpen(RefRun)
  type RefReply = RStart | RTip | RFresh | RExpired | RLate
  type PrivRun = { previous: Journal, ready: bool }
  type Priv = PrivClosed | PrivOpen(PrivRun)
  type Invite = { acct: int, hash: int, text: int, config: int, sigs: Set[int], before: int, valid: bool }
  type Ghost = { wroteWithoutHold: bool, rolledBack: bool, discardedLive: bool, forgotLiveIntent: bool, otherInvitesDropped: bool,
    evictedLive: bool, holdDropped: bool, conflictIgnored: bool, inviteEvicted: bool, unlockedLive: bool,
    orphan: bool, journaledUnchecked: bool, clobberedPending: bool }
  type Device = { row: Row, file: bool, stage: Stage, journal: Journal, generation: int,
    timestamp: int, result: Result, dispatched: List[(int, int)], authority: int, shared: Set[int],
    prep: Prep, priv: Priv, refresh: Ref, intents: int -> IntentState, props: int -> Prop,
    invites: List[Invite], invitesReadable: bool, g: Ghost }
  var device: Device

  pure val NO_GHOST: Ghost = { wroteWithoutHold: false, rolledBack: false, discardedLive: false, forgotLiveIntent: false,
    otherInvitesDropped: false, evictedLive: false, holdDropped: false, conflictIgnored: false,
    inviteEvicted: false, unlockedLive: false, orphan: false, journaledUnchecked: false, clobberedPending: false }
  pure val NO_AUTH: Auth = { kind: Register, config: -1, fee: 0, body: 0, ok: false, sigs: Set() }

  // ---------------- row helpers ----------------
  pure def holdOf(s: Device): Hold = match s.row { Present(r) => r.hold | Absent => NoHold }
  pure def authOf(s: Device): Auth = match s.row { Present(r) => r.auth | Absent => NO_AUTH }
  pure def linkOf(s: Device): int = match s.row { Present(r) => r.link | Absent => 0 }
  pure def hasHold(h: Hold): bool = h != NoHold
  pure def isProved(h: Hold): bool = match h { Proved(_) => true | _ => false }
  pure def isSubmittedHold(h: Hold): bool = match h { Submitted(_) => true | _ => false }
  pure def provedFlag(h: Hold): bool = isProved(h) or isSubmittedHold(h)
  pure def holdFee(h: Hold): int = match h { Holding(f) => f | Proved(f) => f | Submitted(f) => f | NoHold => -1 }
  pure def liveIntent(st: IntentState): bool = st == Collecting or st == IReady or st == ISubmitted
  pure def refreshable(st: IntentState): bool = st == NoIntent or st == Collecting or st == IReady or st == Stale
  pure def linkedState(s: Device): IntentState = if (linkOf(s) == 0) NoIntent else s.intents.get(linkOf(s))
  pure def isRelayed(k: Kind): bool = k == Transfer or k == Withdraw
  pure def isAccountAction(k: Kind): bool = k == Register or k == Deposit
  pure def claimCount(s: Device): int =
    (if (s.stage != Closed) 1 else 0) + (if (s.prep != PrepClosed) 1 else 0) + (if (s.priv != PrivClosed) 1 else 0)
  pure def live(s: Device): bool = claimCount(s) > 0
  /// prior_in_flight: a live claim on the scope refuses a new write with Strk20PriorWriteInFlight.
  pure def prior_in_flight(s: Device): bool = live(s)
  pure def reviewOk(a: Auth, authority: int): bool =
    a.ok and a.config == authority and a.sigs.subseteq(MEMBERS) and a.sigs.size() <= T
  pure def cardOk(s: Device, a: Auth): bool = reviewOk(a, s.authority)
  pure def setHold(s: Device, h: Hold): Device = match s.row {
    Present(r) => { ...s, row: Present({ ...r, hold: h, link: if (h == NoHold) 0 else r.link }) } | Absent => s }
  pure def sigsOf(r: Row): Set[int] = match r { Present(d) => d.auth.sigs | Absent => Set() }
  pure def soundRow(r: Row): bool = match r { Present(d) => d.auth.ok | Absent => false }

  // ---------------- queries ----------------
  /// multisig_strk20_callsets: rows that review against the live authority; others are silently hidden.
  pure def callset_cards(s: Device): List[Auth] = match s.row {
    Present(r) => if (cardOk(s, r.auth)) List(r.auth) else List() | Absent => List() }
  /// multisig_strk20_relay_invites: valid invites of this account bound to the live authority, open at now.
  pure def relay_invite_cards(s: Device, now: int): List[Invite] =
    s.invites.select(i => i.valid and i.acct == ACCOUNT and i.config == s.authority and now < i.before)
  pure def has_live_relay(s: Device, id: int): bool = id == ACCOUNT and (match s.row {
    Present(r) => isRelayed(r.auth.kind) and isProved(r.hold) | Absent => false })
  pure def check_prior(j: Journal, block: int): bool = match j {
    Empty => true | Mature(b) => b < block | _ => false }
  pure def is_key_shared(s: Device, id: int): bool = s.shared.contains(id)

  // ---------------- call-set store upsert ----------------
  pure def compatible(a: Auth, b: Auth): bool =
    a.kind == b.kind and a.config == b.config and a.fee == b.fee and a.body == b.body and a.ok == b.ok
  pure def mergeSigs(old: Set[int], incoming: Set[int]): Set[int] = if (old.size() >= T) old else old.union(incoming)
  pure def upsertRow(r: Row, a: Auth, held: Hold): (Row, bool) = match r {
    | Absent => (Present({ auth: a, hold: held, link: 0 }), true)
    | Present(old) =>
      if (not(old.auth.ok))
        (Present({ auth: a, hold: if (held != NoHold) held else old.hold, link: if (held != NoHold) 0 else old.link }), true)
      else if (compatible(old.auth, a) and (held == NoHold or old.hold == NoHold or held == old.hold))
        (Present({ auth: { ...old.auth, sigs: mergeSigs(old.auth.sigs, a.sigs) },
          hold: if (held != NoHold) held else old.hold, link: old.link }), true)
      else (r, false)
  }
  pure def applyUpsert(s: Device, a: Auth, held: Hold): Device = {
    val res = upsertRow(s.row, a, held)
    if (res._2) { ...s, row: res._1, g: { ...s.g,
      rolledBack: s.g.rolledBack or (soundRow(s.row) and not(sigsOf(s.row).subseteq(sigsOf(res._1)))) } }
    else { ...s, g: { ...s.g, conflictIgnored: true } }
  }

  /// The wallet acquires the maturity lock internally for this atomic operation.
  action WalletCore_import_strk20_callset(generation: int, sender: bool, authority: int, authorization: Auth): bool = all {
    sender, generation == device.generation, reviewOk(authorization, authority),
    device' = applyUpsert(device, authorization, NoHold) }

  pure def canSign(s: Device, id: int, signer: int, ledger: bool): bool = match s.row {
    | Present(r) => all { id == 1, cardOk(s, r.auth), LOCAL_ACCOUNTS.contains(signer), MEMBERS.contains(signer),
        not(ledger), r.auth.sigs.size() < T, not(r.auth.sigs.contains(signer)) }
    | Absent => false }
  pure def signed(s: Device, signer: int): Auth = { ...authOf(s), sigs: authOf(s).sigs.union(Set(signer)) }
  /// The wallet acquires the maturity lock internally for this atomic operation.
  action WalletCore_sign_multisig_strk20_callset(id: int, signer_account_id: int, ledger: bool): bool = all {
    canSign(device, id, signer_account_id, ledger),
    device' = applyUpsert(device, signed(device, signer_account_id), NoHold) }

  action WalletCore_share_multisig_strk20_callset(id: int, read: bool): bool = all {
    id == 1, read, callset_cards(device).length() > 0, device' = device }

  pure def canDiscard(s: Device, multisig_id: int, callset_id: int): bool = all {
    multisig_id == ACCOUNT, callset_id == 1, s.row != Absent,
    not(isSubmittedHold(holdOf(s))), not(liveIntent(linkedState(s))) }
  pure def applyDiscard(s: Device, removed: bool): Device = {
    val h = holdOf(s)
    { ...s, row: Absent, file: if (hasHold(h)) s.file and not(removed) else s.file,
      g: { ...s.g, orphan: s.g.orphan or (hasHold(h) and s.file and not(removed)),
        discardedLive: s.g.discardedLive or isSubmittedHold(h) or liveIntent(linkedState(s)) } }
  }
  action WalletCore_discard_multisig_strk20_callset(multisig_id: int, callset_id: int, removed: bool): bool = all {
    canDiscard(device, multisig_id, callset_id), device' = applyDiscard(device, removed) }

  // ---------------- preparation (fresh and resumed) ----------------
  action WalletCore_open_multisig_callset(kind: Kind, fee: int): bool = all {
    isRelayed(kind) == (fee != 0),
    not(isAccountAction(kind)) or is_key_shared(device, ACCOUNT),
    not(live(device)),
    device' = { ...device, prep: PrepRunning({ generation: device.generation, resume: false, signers: Set(), phase: PStart, fee: fee, kind: kind }) } }

  pure def canResumeDrop(s: Device, id: int): bool = match s.row {
    | Present(r) => all { id == 1, r.auth.sigs.size() == T, r.auth.config != s.authority, not(s.file),
        match r.hold { Holding(_) => true | _ => false } }
    | Absent => false }
  pure def canResumeOpen(s: Device, id: int): bool = match s.row {
    | Present(r) => all { id == 1, hasHold(r.hold), r.auth.sigs.size() == T, cardOk(s, r.auth),
        holdFee(r.hold) == r.auth.fee, not(provedFlag(r.hold) and not(s.file)), not(live(s)) }
    | Absent => false }
  pure def resumed(s: Device): Device = {
    val h = holdOf(s)
    val opened = { ...s, prep: PrepRunning({ generation: s.generation, resume: true, signers: sigsOf(s.row),
      phase: if (s.file) PRecovered else PStart, fee: holdFee(h), kind: authOf(s).kind }) }
    match h { Holding(f) => if (s.file) setHold(opened, Proved(f)) else opened | _ => opened }
  }
  pure def dropStale(s: Device): Device = match holdOf(s) {
    Holding(_) => { ...setHold(s, NoHold), g: { ...s.g, holdDropped: true } } | _ => s }
  action WalletCore_resume_multisig_strk20_callset(id: int): bool = all {
    canResumeDrop(device, id) or canResumeOpen(device, id),
    device' = if (canResumeDrop(device, id)) dropStale(device) else resumed(device) }

  pure def withPhase(s: Device, p: PrepRun, ph: PrepPhase): Device = { ...s, prep: PrepRunning({ ...p, phase: ph }) }
  pure def persistHeld(s: Device, p: PrepRun): Device = {
    val auth = { kind: p.kind, config: s.authority, fee: p.fee, body: 0, ok: true, sigs: Set() }
    val res = upsertRow(s.row, auth, Holding(p.fee))
    if (res._2) { ...s, row: res._1 } else s
  }
  // A reimport can restore even a fully signed authorization without its local hold.
  // The model has a single proving block and nonce per digest.
  pure def persistProved(s: Device, p: PrepRun, io: bool): Device =
    if (not(hasHold(holdOf(s))) or sigsOf(s.row).size() != T or
        holdFee(holdOf(s)) != p.fee or authOf(s).kind != p.kind) s
    else match s.row {
    | Present(r) => (match r.hold {
        | Holding(f) => { ...s, file: true, row: if (io) Present({ ...r, hold: Proved(f) }) else s.row }
        | Proved(_) => { ...s, file: true }
        | _ => s })
    | Absent => s }
  pure def prepStep(s: Device, p: PrepRun, reply: PrepReply, io: bool): Device = {
    val closed = { ...s, prep: PrepClosed }
    if (p.generation != s.generation) closed else match p.phase {
      | PStart => if (reply == PBegin) withPhase(s, p, PRegistration) else closed
      | PRecovered => closed
      | PRegistration => if (reply == PRegOk) withPhase(s, p, if (p.resume) PNonce else PPreparing) else closed
      | PNonce => if (reply == PNonceSame) withPhase(s, p, PPreparing)
          else if (reply == PNonceDiff) dropStale(closed) else closed
      | PPreparing => if (reply == PHeld and not(p.resume)) persistHeld(closed, p)
          else if (reply == PProved and p.resume) persistProved(closed, p, io) else closed
    }
  }
  action Strk20CallSetPreparation_advance(reply: PrepReply, io: bool): bool = all {
    device.prep != PrepClosed,
    val afterStep = match device.prep { PrepRunning(p) => prepStep(device, p, reply, io) | PrepClosed => device }
    device' = { ...afterStep, g: { ...afterStep.g, wroteWithoutHold: afterStep.g.wroteWithoutHold or
      (not(device.file) and afterStep.file and not(hasHold(holdOf(device)))) } } }
  action Strk20CallSetPreparation_cancel: bool = all { device.prep != PrepClosed, device' = { ...device, prep: PrepClosed } }

  // ---------------- account-action proposal ----------------
  pure def refuseRepeat(s: Device, own: int): bool =
    linkOf(s) != 0 and linkOf(s) != own and liveIntent(s.intents.get(linkOf(s)))
  pure def propGen(p: Prop): int = match p { PropStart(g) => g | PropFee(g) => g | PropPlan(g) => g | PropClosed => -1 }
  pure def canPropose(s: Device, handle: int): bool = match s.row {
    | Present(r) => all { s.props.get(handle) == PropClosed, isAccountAction(r.auth.kind), provedFlag(r.hold),
        s.file, cardOk(s, r.auth), not(refuseRepeat(s, 0)) }
    | Absent => false }
  action WalletCore_propose_multisig_strk20_account(handle: int): bool = all {
    canPropose(device, handle), device' = { ...device, props: device.props.set(handle, PropStart(device.generation)) } }
  pure def linkIntent(s: Device, h: int, io: bool): Device =
    if (io and not(refuseRepeat(s, h)) and provedFlag(holdOf(s))) (match s.row {
      Present(r) => { ...s, intents: s.intents.set(h, Collecting), row: Present({ ...r, link: h }) } | Absent => s })
    else { ...s, intents: s.intents.set(h, NoIntent) }
  pure def propStep(s: Device, h: int, reply: PropReply, io: bool): Device = {
    val closed = { ...s, props: s.props.set(h, PropClosed) }
    match s.props.get(h) {
      | PropStart(gn) => if (reply == PRStart) { ...s, props: s.props.set(h, PropFee(gn)) } else closed
      | PropFee(gn) => (match reply {
          | PRFee(ok) => if (ok and not(refuseRepeat(s, 0))) { ...s, props: s.props.set(h, PropPlan(gn)) } else closed
          | _ => closed })
      | PropPlan(_) => if (reply == PRProposed) linkIntent(closed, h, io) else closed
      | PropClosed => s
    }
  }
  action Strk20AccountProposal_advance(handle: int, reply: PropReply, io: bool): bool = all {
    device.props.get(handle) != PropClosed, propGen(device.props.get(handle)) == device.generation,
    device' = propStep(device, handle, reply, io) }
  action Strk20AccountProposal_cancel(handle: int): bool = all {
    device.props.get(handle) != PropClosed, device' = { ...device, props: device.props.set(handle, PropClosed) } }

  // ---------------- proof refresh ----------------
  pure def canRefresh(s: Device, id: int): bool = match s.row {
    | Present(r) => all { id == 1, s.refresh == RefClosed, isProved(r.hold), cardOk(s, r.auth), refreshable(linkedState(s)) }
    | Absent => false }
  action WalletCore_refresh_multisig_strk20(id: int): bool = all {
    canRefresh(device, id), device' = { ...device, refresh: RefOpen({ generation: device.generation, phase: 0 }) } }
  pure def refreshSequenced(s: Device, reply: RefReply): bool = match s.refresh {
    | RefOpen(f) => (f.phase == 0 and reply == RStart) or (f.phase == 1 and (reply == RTip or reply == RLate))
        or (f.phase == 2 and (reply == RFresh or reply == RExpired or reply == RLate))
    | RefClosed => false }
  pure def markStale(s: Device): Device =
    if (linkOf(s) != 0 and s.intents.get(linkOf(s)) != NoIntent) { ...s, intents: s.intents.set(linkOf(s), Stale) } else s
  pure def forget(s: Device, removed: bool): Device = if (isProved(holdOf(s)))
    { ...setHold(s, NoHold), file: s.file and not(removed),
      g: { ...s.g, forgotLiveIntent: s.g.forgotLiveIntent or liveIntent(linkedState(s)) } }
    else s
  pure def refreshStep(s: Device, f: RefRun, reply: RefReply, removed: bool): Device = {
    val closed = { ...s, refresh: RefClosed }
    if (f.generation != s.generation) closed
    else if (reply == RStart) { ...s, refresh: RefOpen({ ...f, phase: 1 }) }
    else if (reply == RTip) { ...s, refresh: RefOpen({ ...f, phase: 2 }) }
    else if (reply == RExpired)
      (if (live(s) or not(refreshable(linkedState(s)))) closed else forget(markStale(closed), removed))
    else closed
  }
  /// advance takes the pending window before validating the reply. A mismatch closes it.
  action Strk20ProofRefresh_advance(reply: RefReply, removed: bool): bool =
    device' = match device.refresh {
      RefOpen(f) => if (refreshSequenced(device, reply)) refreshStep(device, f, reply, removed)
                    else { ...device, refresh: RefClosed }
      | RefClosed => device }

  // ---------------- private submission of an account action ----------------
  pure def canPlan(s: Device, read: bool): bool = match s.row {
    | Present(r) => all { read, isAccountAction(r.auth.kind), provedFlag(r.hold), s.file, not(live(s)), check_prior(s.journal, BLOCK) }
    | Absent => false }
  action PrivateSubmission_plans(read: bool): bool = all {
    canPlan(device, read), device' = { ...device, priv: PrivOpen({ previous: device.journal, ready: false }) } }
  action PrivateSubmission_preflight(fresh: bool): bool = all {
    match device.priv { PrivOpen(p) => not(p.ready) | PrivClosed => false },
    fresh,
    device' = match device.priv { PrivOpen(p) => { ...device, priv: PrivOpen({ ...p, ready: true }) } | PrivClosed => device } }
  pure def canJournal(s: Device): bool = match s.priv { PrivOpen(p) => p.ready and s.journal == p.previous | PrivClosed => false }
  action PrivateSubmission_journal: bool = all {
    canJournal(device),
    device' = match device.priv {
      | PrivOpen(p) => { ...device, journal: Submitting(OWN), g: { ...device.g, journaledUnchecked: device.g.journaledUnchecked or not(p.ready) } }
      | PrivClosed => device } }
  action PrivateSubmission_settle(accepted: bool): bool = all {
    device.priv != PrivClosed,
    device' = match device.priv {
      | PrivOpen(p) => { ...device, priv: PrivClosed,
          journal: if (device.journal == Submitting(OWN)) (if (accepted) Accepted(OWN) else p.previous) else device.journal }
      | PrivClosed => device } }

  pure def canObserve(s: Device, hash: int): bool = not(live(s)) and (match s.journal {
    Empty => true | Submitting(h) => h == hash | Mature(b) => b < BLOCK | Accepted(_) => false })
  /// Both callers hold the maturity lock across this atomic observation.
  action submit_observe_held(hash: int): bool = all {
    canObserve(device, hash),
    device' = { ...device, journal: Accepted(hash), g: { ...device.g,
      clobberedPending: device.g.clobberedPending or (match device.journal { Submitting(h) => h != hash | _ => false }) } } }

  // ---------------- relay submission ----------------
  pure def canOpen(s: Device, id: int, read: bool): bool = match s.row {
    | Present(r) => all { has_live_relay(s, id), cardOk(s, r.auth), holdFee(r.hold) == r.auth.fee,
        s.file, read, not(prior_in_flight(s)), check_prior(s.journal, BLOCK) }
    | Absent => false }
  pure def opened(s: Device): Device = match s.row {
    | Present(r) => (match r.hold {
        | Proved(f) => { ...s, result: NoResult, stage: Checking({ window: Start, fee: f, signedFee: r.auth.fee, generation: s.generation, ids: BASE }) }
        | _ => s })
    | Absent => s }
  action WalletCore_submit_multisig_strk20_relay(id: int, read: bool, unix_ms: int): bool = all {
    canOpen(device, id, read), device' = { ...opened(device), timestamp: unix_ms } }
  pure def nextRequest(ids: int, now: int, timeout: int): Request = { id: ids + 1, deadline: now + timeout }
  pure def replyFor(w: Window, reply: Reply): bool = match w {
    Start => reply == Begin | Tip(q) => (match reply { Rpc(x) => x._1 == q.id | Lost => true | _ => false })
    | Validity(v) => (match reply { Rpc(x) => x._1 == v._1.id | Lost => true | _ => false }) }
  pure def inWindow(block: int, current: int, validity: int): bool = block < current and current - block <= validity
  pure def windowStep(s: Device, r: Ready, reply: Reply, now: int, io: bool): Device = {
    val closed = { ...s, stage: Closed, result: Failed }
    val q = nextRequest(r.ids, now, READ_TIMEOUT)
    if (s.generation != r.generation) closed else match r.window {
      Start => { ...s, stage: Checking({ ...r, window: Tip(q), ids: q.id }) }
      | Tip(t) => (match reply { Rpc(x) => if (now < t.deadline and x._2 >= 0)
        { ...s, stage: Checking({ ...r, window: Validity((q, x._2 + 1)), ids: q.id }) } else closed | _ => closed })
      | Validity(v) => (match reply { Rpc(x) => if (now >= v._1.deadline or x._2 < 0) closed
        else if (not(inWindow(BLOCK, v._2, x._2))) { ...forget(closed, io), result: Expired }
        else if (io) { ...s, stage: Execute(q.id), journal: Submitting(OWN), dispatched: s.dispatched.append((r.fee, r.signedFee)) }
        else closed | _ => closed }) }
  }
  pure def matchesSuccess(reply: Reply, id: int): bool = match reply { Http(x) => x._1 == id and x._2 | _ => false }
  pure def markSubmitted(s: Device, io: bool): Device =
    if (io) (match holdOf(s) { Proved(f) => setHold(s, Submitted(f)) | _ => s }) else s
  pure def settle(s: Device, id: int, reply: Reply, io: bool): Device = if (matchesSuccess(reply, id))
    markSubmitted({ ...s, stage: Closed, journal: Accepted(OWN), result: Sent }, io)
    else { ...s, stage: Closed, result: Unknown }
  /// Invalid window replies close the submission. Execute settles every reply.
  action Strk20RelaySubmission_advance(reply: Reply, now: int, io: bool): bool =
    device' = match device.stage {
      Checking(r) => if (replyFor(r.window, reply)) windowStep(device, r, reply, now, io)
                     else { ...device, stage: Closed, result: Failed }
      | Execute(id) => settle(device, id, reply, io)
      | Closed => device }
  pure def isSubmittingJ(j: Journal): bool = match j { Submitting(_) => true | _ => false }
  action WalletCore_unlock_multisig_strk20_pending_write(multisig_id: int, confirmed: bool): bool = all {
    confirmed, multisig_id == ACCOUNT, not(live(device)), device' = { ...device,
      g: { ...device.g, unlockedLive: device.g.unlockedLive or (live(device) and isSubmittingJ(device.journal)) },
      journal: if (isSubmittingJ(device.journal)) Empty else device.journal } }
  action check_live(locked: bool): bool = all { locked, device' = device }

  // ---------------- relay invitations ----------------
  pure def sameId(a: Invite, b: Invite): bool = a.acct == b.acct and a.hash == b.hash
  pure def removeAt(l: List[Invite], k: int): List[Invite] =
    range(0, l.length()).select(j => j != k).foldl(List(), (acc, j) => acc.append(l.nth(j)))
  pure def eligible(i: Invite, now: int): bool = not(i.valid) or i.sigs.size() >= T or i.before <= now
  pure def inviteReadOk(i: Invite): bool = i.valid and i.sigs.subseteq(MEMBERS) and i.sigs.size() <= T
  // (invites, code, evicted, evictedLive): code 0 stored, 1 conflict, 2 full
  pure def upsertInvite(l: List[Invite], inv: Invite, now: int): (List[Invite], int, bool, bool) = {
    val hits = range(0, l.length()).select(k => sameId(l.nth(k), inv))
    if (hits.length() > 0) {
      val k = hits.head()
      val cur = l.nth(k)
      if (not(cur.valid)) (l.replaceAt(k, inv), 0, false, false)
      else if (cur.text == inv.text and cur.config == inv.config)
        (l.replaceAt(k, { ...cur, sigs: mergeSigs(cur.sigs, inv.sigs) }), 0, false, false)
      else (l, 1, false, false)
    } else {
      val own = range(0, l.length()).select(k => l.nth(k).acct == inv.acct)
      if (own.length() >= MAX_INVITES) {
        val victims = own.select(k => eligible(l.nth(k), now))
        if (victims.length() == 0) (l, 2, false, false)
        else (removeAt(l, victims.head()).append(inv), 0, true, not(eligible(l.nth(victims.head()), now)))
      } else (l.append(inv), 0, false, false)
    }
  }
  pure def applyInvite(s: Device, inv: Invite, now: int): Device = {
    val res = upsertInvite(s.invites, inv, now)
    if (res._2 == 0) { ...s, invites: res._1, g: { ...s.g, inviteEvicted: s.g.inviteEvicted or res._3, evictedLive: s.g.evictedLive or res._4 } }
    else { ...s, g: { ...s.g, conflictIgnored: true } }
  }
  pure def inviteFull(s: Device, inv: Invite, now: int): bool = upsertInvite(s.invites, inv, now)._2 == 2
  /// The wallet acquires the maturity lock internally for this atomic operation.
  action WalletCore_import_strk20_relay_invite(sender: bool, authority: int, invite: Invite, now: int): bool = all {
    sender, inviteReadOk(invite), invite.acct == ACCOUNT, invite.config == authority, now < invite.before,
    not(inviteFull(device, invite, now)),
    device' = applyInvite(device, invite, now) }
  pure def storedInvite(s: Device, hash: int): List[Invite] =
    s.invites.select(i => i.acct == ACCOUNT and i.hash == hash and i.valid)
  pure def canSignInvite(s: Device, hash: int, signer: int, now: int): bool = {
    val hits = relay_invite_cards(s, now).select(i => i.hash == hash)
    hits.length() > 0 and (val inv = hits.head() all {
      LOCAL_ACCOUNTS.contains(signer), MEMBERS.contains(signer),
      inv.sigs.size() < T, not(inv.sigs.contains(signer)) })
  }
  /// The wallet acquires the maturity lock internally for this atomic operation.
  action WalletCore_sign_multisig_strk20_relay(hash: int, signer: int, now: int): bool = all {
    canSignInvite(device, hash, signer, now),
    val inv = storedInvite(device, hash).head()
    val res = upsertInvite(device.invites, { ...inv, sigs: inv.sigs.union(Set(signer)) }, now)
    all { res._2 == 0, device' = applyInvite(device, { ...inv, sigs: inv.sigs.union(Set(signer)) }, now) } }
  action WalletCore_share_multisig_strk20_relay(hash: int): bool = all {
    storedInvite(device, hash).length() > 0, storedInvite(device, hash).head().config == device.authority, device' = device }

  // ---------------- account removal and key sharing ----------------
  pure def removeAccount(s: Device, id: int, deleted: bool, written: bool): Device = {
    // An unreadable invite file is deliberately discarded as a whole.
    val kept = if (s.invitesReadable) s.invites.select(i => i.acct != id) else List()
    val lost = s.invitesReadable and s.invites.indices().exists(k => {
      val old = s.invites.nth(k)
      old.acct != id and not(kept.indices().exists(j => kept.nth(j) == old))
    })
    val inv = { ...s, invites: kept, invitesReadable: true,
      g: { ...s.g, otherInvitesDropped: s.g.otherInvitesDropped or lost } }
    // A failed index write preserves all referenced proofs. Only a committed
    // removal can proceed to file cleanup, which can fail independently.
    if (not(written)) inv
    else if (id != ACCOUNT) { ...inv, shared: inv.shared.exclude(Set(id)) }
    else { ...inv, row: Absent, shared: inv.shared.exclude(Set(id)),
      file: inv.file and not(hasHold(holdOf(inv)) and deleted) }
  }
  action remove_account(id: int, locked: bool, unlocked_session: bool, deleted: bool, written: bool): bool = all {
    locked, unlocked_session, device' = removeAccount(device, id, deleted, written) }
  action Store_mark_key_shared(id: int, shared: bool, locked: bool): bool = all {
    locked, is_key_shared(device, id) != shared,
    device' = { ...device, shared: if (shared) device.shared.union(Set(id)) else device.shared.exclude(Set(id)) } }

  // ---------------- environment ----------------
  action rotateAuthority: bool = all { device' = { ...device, authority: 1 - device.authority } }
  action intentAdvance(id: int, st: IntentState): bool = all {
    val cur = device.intents.get(id)
    (cur == Collecting and (st == IReady or st == Stale)) or (cur == IReady and (st == ISubmitted or st == Stale)),
    device' = { ...device, intents: device.intents.set(id, st) } }
  action chainConfirms(b: int): bool = all {
    match device.journal { Accepted(_) => true | _ => false }, device' = { ...device, journal: Mature(b) } }
  action corruptInviteStore: bool = all { device.invitesReadable, device' = { ...device, invitesReadable: false } }
  action restart = all { device' = { ...device, generation: device.generation + 1, stage: Closed, prep: PrepClosed,
    priv: PrivClosed, refresh: RefClosed, props: HANDLES.mapBy(h => PropClosed) } }
  action changeSession = all { device' = { ...device, generation: device.generation + 1 } }

  pure def auth(kind: Kind, fee: int, sigs: Set[int], ok: bool): Auth = { kind: kind, config: 0, fee: fee, body: 0, ok: ok, sigs: sigs }
  pure val READY_REGISTRATION = Present({ auth: auth(Register, 0, Set(1, 2), true), hold: Holding(0), link: 0 })
  pure val INIT_ROWS: Set[Row] = Set(READY_REGISTRATION,
    Absent,
    Present({ auth: auth(Transfer, SIGNED_FEE, Set(1, 2), true), hold: Proved(SIGNED_FEE), link: 0 }),
    Present({ auth: auth(Withdraw, SIGNED_FEE, Set(1, 2), true), hold: Proved(41), link: 0 }),
    Present({ auth: auth(Withdraw, SIGNED_FEE, Set(1, 2), true), hold: Proved(SIGNED_FEE), link: 0 }),
    Present({ auth: auth(Register, 0, Set(1, 2), true), hold: Proved(0), link: 0 }),
    Present({ auth: auth(Deposit, 0, Set(1), true), hold: Holding(0), link: 0 }),
    Present({ auth: auth(Transfer, SIGNED_FEE, Set(3), false), hold: NoHold, link: 0 }))
  pure val EIGHT: List[Invite] = range(1, 9).foldl(List(), (acc, h) =>
    acc.append({ acct: ACCOUNT, hash: h, text: 0, config: 0, sigs: Set(1), before: 599 + h, valid: true }))
  pure val OTHER: Invite = { acct: 2, hash: 1, text: 0, config: 0, sigs: Set(), before: 600, valid: true }
  action restore(row: Row, journal: Journal, invites: List[Invite], shared: bool): bool = all { device' = {
    timestamp: 0, row: row, file: (match row { Present(r) => provedFlag(r.hold) | Absent => false }),
    journal: journal, stage: Closed, generation: 0, result: NoResult, dispatched: List(), authority: 0,
    shared: if (shared) Set(ACCOUNT) else Set(), prep: PrepClosed, priv: PrivClosed, refresh: RefClosed,
    intents: HANDLES.mapBy(h => NoIntent), props: HANDLES.mapBy(h => PropClosed),
    invites: invites, invitesReadable: true, g: NO_GHOST } }
  action init = {
    nondet row = INIT_ROWS.oneOf()
    nondet j = Set(Empty, Mature(6999), Mature(7000)).oneOf()
    nondet invites = Set(List(OTHER), EIGHT.append(OTHER)).oneOf()
    nondet shared = Bool.oneOf()
    restore(row, j, invites, shared) }

  pure val KINDS = Set(Register, Deposit, Transfer, Withdraw)
  action step = any {
    // relay submission
    { nondet id = 1.to(2).oneOf() nondet read = Bool.oneOf() nondet unix_ms = Set(0, 1800000000000).oneOf()
      WalletCore_submit_multisig_strk20_relay(id, read, unix_ms) },
    all { live(device), nondet reply = (match device.stage {
      Closed => Set(Lost) | Execute(i) => Set(Lost, Begin, Http((i, true)), Http((i, false)), Http((i - 1, true)))
      | Checking(r) => (match r.window { Start => Set(Begin, Lost) | Tip(q) => Set(Rpc((q.id, 7001)), Rpc((q.id, 7040)), Rpc((q.id - 1, 7040)), Lost)
        | Validity(v) => Set(Rpc((v._1.id, 256)), Rpc((v._1.id, 10)), Rpc((v._1.id, 1)), Rpc((v._1.id, -1)), Lost) }) }).oneOf()
      { nondet now = Set(0, 20000, 40000).oneOf() nondet io = Bool.oneOf() Strk20RelaySubmission_advance(reply, now, io) } },
    // preparation
    any {
      all { not(live(device)), nondet kind = KINDS.oneOf() nondet fee = Set(0, 41, 42).oneOf() WalletCore_open_multisig_callset(kind, fee) },
      { nondet id = 1.to(2).oneOf() WalletCore_resume_multisig_strk20_callset(id) },
      Strk20CallSetPreparation_cancel,
    },
    all { device.prep != PrepClosed,
      nondet reply = (match device.prep {
        | PrepRunning(p) => (match p.phase {
            | PStart => Set(PBegin, PFail) | PRecovered => Set(PBegin, PFail)
            | PRegistration => Set(PRegOk, PRegBad, PChainWrong, PFail)
            | PNonce => Set(PNonceSame, PNonceDiff, PFail) | PPreparing => Set(PHeld, PProved, PFail) })
        | PrepClosed => Set(PFail) }).oneOf()
      nondet io = Bool.oneOf() Strk20CallSetPreparation_advance(reply, io) },
    // proposal
    any {
      { nondet h = HANDLES.oneOf() WalletCore_propose_multisig_strk20_account(h) },
      { nondet h = HANDLES.oneOf()
        all { device.props.get(h) != PropClosed,
          nondet reply = (match device.props.get(h) {
            | PropStart(_) => Set(PRStart, PRBad) | PropFee(_) => Set(PRFee(true), PRFee(false), PRBad)
            | PropPlan(_) => Set(PRProposed, PRBad) | PropClosed => Set(PRBad) }).oneOf()
          nondet io = Bool.oneOf() Strk20AccountProposal_advance(h, reply, io) } },
      { nondet h = HANDLES.oneOf() Strk20AccountProposal_cancel(h) },
    },
    // refresh
    any {
      { nondet id = 1.to(2).oneOf() WalletCore_refresh_multisig_strk20(id) },
      all { device.refresh != RefClosed, nondet reply = Set(RStart, RTip, RFresh, RExpired, RLate).oneOf()
        nondet removed = Bool.oneOf() Strk20ProofRefresh_advance(reply, removed) },
    },
    // private submission and chain observation
    any {
      { nondet read = Bool.oneOf() PrivateSubmission_plans(read) },
      { nondet fresh = Bool.oneOf() PrivateSubmission_preflight(fresh) },
      PrivateSubmission_journal,
      { nondet accepted = Bool.oneOf() PrivateSubmission_settle(accepted) },
      { nondet hash = Set(OWN, CO).oneOf() submit_observe_held(hash) },
    },
    // background: call-set rows, relay invitations, store maintenance and environment
    any {
      { nondet sender = Bool.oneOf()
        all { sender,
          nondet gen = Set(device.generation, device.generation - 1).oneOf()
          nondet authority = Set(0, 1).oneOf()
          nondet config = Set(0, 1).oneOf()
          nondet fee = Set(authOf(device).fee, 41).oneOf()
          nondet body = Set(0, 1).oneOf()
          nondet ok = Bool.oneOf()
          nondet sigs = Set(Set(), Set(1), Set(2), Set(1, 2), Set(3)).oneOf()
          val kind = if (device.row == Absent) Transfer else authOf(device).kind
          WalletCore_import_strk20_callset(gen, sender, authority,
            { kind: kind, config: config, fee: fee, body: body, ok: ok, sigs: sigs }) } },
      all { device.row != Absent, nondet id = 1.to(2).oneOf() nondet signer = Set(1, 2, 3).oneOf() nondet ledger = Bool.oneOf()
        WalletCore_sign_multisig_strk20_callset(id, signer, ledger) },
      { nondet id = 1.to(2).oneOf() nondet read = Bool.oneOf() WalletCore_share_multisig_strk20_callset(id, read) },
      all { device.row != Absent, nondet m = 1.to(2).oneOf() nondet id = 1.to(2).oneOf() nondet io = Bool.oneOf()
        WalletCore_discard_multisig_strk20_callset(m, id, io) },
      { nondet id = 1.to(2).oneOf() nondet yes = Bool.oneOf() WalletCore_unlock_multisig_strk20_pending_write(id, yes) },
      { nondet sender = Bool.oneOf()
        all { sender,
          nondet authority = Set(0, 1).oneOf()
          nondet acct = Set(1, 2).oneOf()
          nondet hash = 1.to(10).oneOf()
          nondet text = Set(0, 1).oneOf()
          nondet sigs = Set(Set(), Set(1), Set(2), Set(1, 2), Set(3)).oneOf()
          nondet before = Set(600, 2000).oneOf()
          nondet valid = Bool.oneOf()
          nondet now = Set(0, 1000).oneOf()
          WalletCore_import_strk20_relay_invite(sender, authority,
            { acct: acct, hash: hash, text: text, config: authority, sigs: sigs, before: before, valid: valid }, now) } },
      { nondet hash = 1.to(10).oneOf() nondet signer = Set(1, 2, 3).oneOf() nondet now = Set(0, 1000).oneOf()
        WalletCore_sign_multisig_strk20_relay(hash, signer, now) },
      { nondet hash = 1.to(10).oneOf() WalletCore_share_multisig_strk20_relay(hash) },
      { nondet lock = Bool.oneOf() check_live(lock) },
      { nondet id = 1.to(2).oneOf() nondet locked = Bool.oneOf() nondet session = Bool.oneOf()
        nondet deleted = Bool.oneOf() nondet written = Bool.oneOf() remove_account(id, locked, session, deleted, written) },
      { nondet id = 1.to(2).oneOf() nondet shared = Bool.oneOf() nondet locked = Bool.oneOf() Store_mark_key_shared(id, shared, locked) },
      rotateAuthority,
      { nondet id = HANDLES.oneOf() nondet st = Set(IReady, ISubmitted, Stale).oneOf() intentAdvance(id, st) },
      { nondet b = Set(6999, 7000).oneOf() chainConfirms(b) },
      corruptInviteStore,
      restart,
      changeSession,
    },
  }

  // ---------------- invariants ----------------
  /// A handoff without a pending journal permits a second payment after restart.
  invariant dispatch_is_journaled: bool = match device.stage { Execute(_) => device.journal == Submitting(OWN) | _ => true }
  /// Charging a fee other than the one every co-signer signed would spend funds beyond the reviewed terms.
  invariant dispatch_uses_signed_fee: bool = device.dispatched.indices().forall(i => device.dispatched.nth(i)._1 == device.dispatched.nth(i)._2)
  /// A card showing acceptance with no journaled write lets a second write of the same funds start.
  invariant submitted_is_journaled: bool = isSubmittedHold(holdOf(device)) implies
    (device.journal != Empty and not(isSubmittingJ(device.journal)))
  /// Clearing a live claim's marker can authorize a duplicate payment.
  invariant unlock_preserves_live_journal: bool = not(device.g.unlockedLive)
  /// Two handles holding one maturity scope can both spend the same notes.
  invariant one_claim_per_scope: bool = claimCount(device) <= 1
  /// Resuming a round below its threshold would prove a request co-owners never approved.
  invariant resumed_round_reached_threshold: bool = match device.prep {
    PrepRunning(p) => p.resume implies p.signers.size() == T | PrepClosed => true }
  /// A late reply cannot create a proof file for a discarded or imported-only round.
  invariant proof_write_requires_local_hold: bool = not(device.g.wroteWithoutHold)
  /// A proved card whose proof file is gone offers a Send or proposal that can never be completed.
  invariant proved_hold_has_proof: bool = provedFlag(holdOf(device)) implies device.file
  /// A later copy of a sound round must never drop signatures already stored.
  invariant signatures_never_roll_back: bool = not(device.g.rolledBack)
  /// A sound stored round only carries member signatures, at most the threshold.
  invariant callset_signatures_valid: bool = match device.row {
    Present(r) => r.auth.ok implies (r.auth.sigs.subseteq(MEMBERS) and r.auth.sigs.size() <= T) | Absent => true }
  /// Discarding a round whose intent is live or whose proof the relay accepted loses track of an in-flight spend.
  invariant discard_spares_live_rounds: bool = not(device.g.discardedLive)
  /// Dropping a proof while its intent is still collecting lets co-signers sign an intent that can never land.
  invariant stale_before_forget: bool = not(device.g.forgotLiveIntent)
  /// At most one proposed intent over a proof is live, so co-owners cannot be asked to sign two spends of it.
  invariant at_most_one_live_intent: bool = HANDLES.filter(h => liveIntent(device.intents.get(h))).size() <= 1
  /// The invitation store never holds more than eight invites of one multisig.
  invariant invite_capacity: bool = Set(1, 2).forall(a => device.invites.select(i => i.acct == a).length() <= MAX_INVITES)
  /// Two stored copies of one relay round would split its signatures between rows.
  invariant invite_ids_unique: bool = device.invites.indices().forall(i => device.invites.indices().forall(k =>
    i == k or not(sameId(device.invites.nth(i), device.invites.nth(k)))))
  /// A valid stored invitation carries only member signatures, at most the threshold.
  invariant invite_signatures_bounded: bool = device.invites.indices().forall(i => {
    val inv = device.invites.nth(i)
    inv.valid implies (inv.sigs.subseteq(MEMBERS) and inv.sigs.size() <= T) })
  /// Evicting a still-collecting open invite loses a co-owner's signing request.
  invariant eviction_only_spent_invites: bool = not(device.g.evictedLive)
  /// Removal preserves other accounts' invitations in a readable store.
  invariant other_accounts_invites_survive: bool = not(device.g.otherInvitesDropped)
  /// A private write journaled before its authority, nonce, fee and window checks can broadcast an unchecked transaction.
  invariant private_write_prechecked: bool = not(device.g.journaledUnchecked)
  /// Recording a co-owner's write over another unresolved write loses the maturity protection of the latter.
  invariant observation_preserves_pending: bool = not(device.g.clobberedPending)

  // ---------------- observations ----------------
  /// The claim is held before the first block-number read.
  observation claim_open: bool = match device.stage { Checking(r) => r.window == Start | _ => false }
  /// The paymaster has a journaled request awaiting an answer.
  observation handed_off: bool = match device.stage { Execute(_) => true | _ => false }
  /// A stale proof was forgotten without removing the authorization.
  observation expired_proof: bool = device.result == Expired and device.row != Absent and holdOf(device) == NoHold
  /// A missing or mismatched answer leaves manual resolution necessary.
  observation uncertain_payment: bool = device.result == Unknown and device.journal == Submitting(OWN)
  /// Acceptance is known even though the card write failed.
  observation pending_card_after_acceptance: bool = device.journal == Accepted(OWN) and isProved(holdOf(device))
  /// The proof file survived the durable discard of its index entry.
  observation orphan_after_discard: bool = device.g.orphan
  /// A fresh preparation persisted its held request with no signatures yet.
  observation fresh_hold_persisted: bool = match device.row {
    Present(r) => (match r.hold { Holding(_) => r.auth.sigs.size() == 0 | _ => false }) | Absent => false }
  /// A held request collected its threshold of signatures and can be resumed.
  observation held_round_ready: bool = match device.row {
    Present(r) => (match r.hold { Holding(_) => r.auth.sigs.size() == T | _ => false }) | Absent => false }
  /// A resumed preparation found its proof already on disk.
  observation proof_recovered: bool = match device.prep { PrepRunning(p) => p.phase == PRecovered | PrepClosed => false }
  /// A proposed intent was linked to the proved call set.
  observation intent_linked: bool = linkOf(device) != 0 and linkedState(device) == Collecting
  /// A private account-action write is journaled while its submission is open.
  observation private_write_journaled: bool = device.priv != PrivClosed and device.journal == Submitting(OWN)
  /// A co-owner's write was recorded from chain evidence.
  observation coowner_write_observed: bool = device.journal == Accepted(CO)
  /// A conflicting copy of a round was consumed without being stored.
  observation round_conflict_ignored: bool = device.g.conflictIgnored
  /// A full invitation store made room by evicting an own invite.
  observation invite_evicted: bool = device.g.inviteEvicted
  /// A relay invitation reached its signing threshold.
  observation invite_fully_signed: bool = device.invites.select(i => i.acct == ACCOUNT and i.sigs.size() == T).length() > 0

  run lateProofAfterReimportTest = restore(READY_REGISTRATION, Empty, List(OTHER), true)
    .then(WalletCore_resume_multisig_strk20_callset(1))
    .then(Strk20CallSetPreparation_advance(PBegin, true))
    .then(Strk20CallSetPreparation_advance(PRegOk, true))
    .then(Strk20CallSetPreparation_advance(PNonceSame, true))
    .then(WalletCore_discard_multisig_strk20_callset(ACCOUNT, 1, true))
    .then(WalletCore_import_strk20_callset(0, true, 0, auth(Register, 0, Set(2), true)))
    .expect(resumed_round_reached_threshold and holdOf(device) == NoHold)
    .then(Strk20CallSetPreparation_advance(PProved, true))
    .expect(proof_write_requires_local_hold and not(device.file) and device.prep == PrepClosed)
}
