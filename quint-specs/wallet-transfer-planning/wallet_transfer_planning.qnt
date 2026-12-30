module wallet_transfer_planning {
  // Wallet transfer planning and execution (bramble-core send/*, gasless*).
  //
  // State, as the scan found it: TransferPlan's plan, gasless_run and grant_lost
  // (send/plan.rs:75-89), GaslessFee's stage and journaled hash (send/gasless.rs:148-155),
  // AllowanceRevoke's confirmation read (send/revoke.rs:102-109), and the records on disk the
  // component writes: the activity log, the relay-signature log and the allowance log.
  // The wallet's session (lock_epoch, unlocked, the dapp grant), the WalletCore instance the
  // plans hold a Weak to, and the host clock are the environment.
  //
  // Each prepare returns a fresh TransferPlan object and each gasless_offers a fresh GaslessFee:
  // they are keyed by allocation order. The wallet_core Plan state machine is modeled at the
  // level of its stages (`PStage`); its gasless SubmitRound/OfferRound by the outcomes the host
  // feeds them.

  // ---------------------------------------------------------------- types

  type Network = Mainnet | Sepolia
  type Kind = KTransfer | KInvoke | KDeployment | KRefresh
  type Run = Idle | Running | Submitted(int) | Ended
  type PStage =
    | PStart
    | PEstimate
    | PReviewed
    | PDevice(bool)        // a device signature in progress; true after DeviceRetry
    | PSubmit
    | PDone
    | PRelay               // taken for gasless by a device plan, relay signature not started
    | PRelayDevice(bool)   // relay signature waiting on the device; true after DeviceRetry
    | PClosed
  type Grant = NoGrant | Names(int)
  type ReplyKind =
    | RStart | RRpcOk | RRpcRefused | RTransport | RConfirm | RRetryEstimate
    | RDevice | RDeviceFailure | RRetryDevice
  type DevAnswer = DevSigned | DevRetry | DevUnverified
  type Reply = { kind: ReplyKind, id: int, answer: DevAnswer, storageOk: bool }
  type InterruptedFailure = IFNone | IFSubmissionIndeterminate(int) | IFDeploymentUnconfirmed(int)
  type RowStatus = RowPending | RowAccepted
  type Notice = NoticeNone | NoticeDue | NoticeDelivered
  type Src = FromPlan(int) | FromFee(int)
  type Row = {
    src: Src,
    account: int,
    hash: int,
    relay: bool,
    submittedAt: int,
    deadline: int,
    status: RowStatus,
    notice: Notice,
  }
  type Sub = SBuild | SDevice | SExecute
  type FStage =
    | FOffering
    | FOffered(Set[int])
    | FSubmitting({ sub: Sub, chosen: int })
    | FPaused(int)
    | FSpent
  type Journal = NotJournaled | Journaled(int)
  type Fee = { stage: FStage, plan: int, basisRev: int, origin: bool, journaled: Journal }
  type Wallet = { core: int, unlocked: bool, epoch: int, grant: Grant, clock: int }
  type Plan = {
    stage: PStage,
    core: int,
    kind: Kind,
    account: int,
    signer: int,
    origin: bool,
    generation: int,
    device: bool,
    network: Network,
    proof: bool,
    recovery: bool,
    pool: bool,
    allowances: bool,
    strkShort: bool,
    deployed: bool,
    outstanding: int,
    reviewRev: int,
    deployHanded: bool,
    invokeHanded: bool,
    accepted: bool,
    signatures: int,
    gasRun: Run,
    grantLost: bool,
    priced: bool,
  }
  type Read = ReadIdle | ReadAwaiting | ReadFailed | ReadDone | ReadConsumed
  type RevokeState = { core: int, account: int, generation: int, trusted: bool, read: Read }
  type Revoke = RvNone | RvBuilt(RevokeState)
  type Store = { act: Set[Row], relayLog: Set[int], allowanceLog: Set[int] }
  type SignEvent = { plan: int, core: int, grant: Grant, epoch: int, unlocked: bool, generation: int, grantOk: bool }
  type Ghost = {
    signEvents: Set[SignEvent],
    chooseEvents: Set[SignEvent],
    outOfOrder: Set[int],
    cleaned: Set[int],
    cancelled: Set[int],
    signedFees: Set[int],
    submittedFees: Set[int],
    // A set alone hides a second success on the same fee handle.
    submissionCount: int,
    noticeHandouts: Set[(Src, int)],
    noticeRepeated: bool,
    runFinal: Set[int],
    revokePlanned: bool,
    choiceSpentAfterTake: bool,
    notFoundChanged: bool,
    invalidChoiceTaken: bool,
    ordinaryWrites: Set[int],
    failedDrops: Set[(int, int)],
  }

  // Inputs
  type Chain = { strkShort: bool, deployed: bool }
  type TransferRequest = {
    account: int,
    network: Network,
    tokenBundled: bool,
    recipientOk: bool,
    amountOk: bool,
  }
  type SiteRequest = { member: int, multisigScoped: bool, proof: bool, pool: bool, allowances: bool }
  type OffersInput = {
    nowMs: int,
    pricesFresh: bool,
    balancesFromHost: bool,
    roundDone: bool,
    offerCount: int,
  }
  type OfferOutcome = OfferMore | OfferDone(int)
  type ChooseInput = { pricesPresent: bool, tokenMatches: bool, ceilingOk: bool }
  type SubmitOutcome = OBuildChecked | OSubmitted | ORetry | OReject
  type JournalInput = { relayLogOk: bool, nonceOk: bool, rowOk: bool }
  type RevokeTarget = { resolves: bool, trusted: bool, logReadable: bool }
  type ScanReply = ScanReading | ScanTransport | ScanIncomplete
  type AccountInfo = { vault: bool, device: bool, v2: bool, gateOk: bool, network: Network }

  // ---------------------------------------------------------------- constants

  /// 0 is an unknown account; 1 software Mainnet v2; 2 Ledger Mainnet v2; 3 a multisig;
  /// 4 quantum-protected (signing gate refuses); 5 software Sepolia; 6 Braavos (not SNIP-9 v2).
  pure val ACCOUNTS: Set[int] = 0.to(6)
  /// Bound on the open plans the host holds at once, to keep the search affordable; two are
  /// enough for two plans of one account to race each other's journal.
  pure val MAX_LIVE_PLANS: int = 2
  /// How many of the latest plan and fee objects the host still holds handles to.
  pure val HELD_HANDLES: int = 3
  pure val MULTISIG: int = 3
  /// GASLESS_POLICY.max_offers (gasless.rs:42-54).
  pure val MAX_OFFERS: int = 3
  pure val OFFER_IDS: Set[int] = 1.to(MAX_OFFERS)
  /// Ticks a relay execution stays runnable after it is journaled (its execute_before).
  pure val RELAY_WINDOW: int = 1
  /// Ticks after which an unresolved activity row is retired with a failure notice.
  pure val EXPIRY: int = 1

  pure def accountInfo(a: int): AccountInfo =
    if (a == 1) { vault: true, device: false, v2: true, gateOk: true, network: Mainnet }
    else if (a == 2) { vault: true, device: true, v2: true, gateOk: true, network: Mainnet }
    else if (a == 3) { vault: false, device: false, v2: false, gateOk: false, network: Mainnet }
    else if (a == 4) { vault: true, device: false, v2: true, gateOk: false, network: Mainnet }
    else if (a == 5) { vault: true, device: false, v2: true, gateOk: true, network: Sepolia }
    else if (a == 6) { vault: true, device: false, v2: false, gateOk: true, network: Mainnet }
    else { vault: false, device: false, v2: false, gateOk: false, network: Mainnet }

  // ---------------------------------------------------------------- gasless.rs config

  /// `route_forwarder(network)`: the pinned forwarder, ignoring `enabled` (gasless.rs:59-68).
  pure def routeForwarder(n: Network): bool = n == Mainnet
  /// `ROUTES[..].enabled`: Mainnet enabled, Sepolia disabled (gasless.rs:19-34).
  pure def routeEnabled(n: Network): bool = n == Mainnet
  /// `GASLESS_POLICY.ready_route`: enabled and with a forwarder.
  pure def routeReady(n: Network): bool = routeEnabled(n) and routeForwarder(n)
  /// `gasless_v2_classes()`: an account signs SNIP-9 v2 when its class is one of the three.
  pure def gaslessV2(a: int): bool = accountInfo(a).v2

  // ---------------------------------------------------------------- hashes

  // Each written hash lives in its own range, so an invoke, a deployment, a signed relay message
  // and a relay transaction never share a hash in the activity log (rows are keyed by hash).
  /// The invoke transaction hash plan `p` hands out (`work.invoke_hash`).
  pure def invokeHash(p: int): int = 4000 + p
  pure def deployHash(p: int): int = 1000 + p
  pure def msgHash(f: int): int = 2000 + f
  pure def txHash(f: int): int = 3000 + f

  // ---------------------------------------------------------------- session (wallet_ext.rs, plan_host.rs)

  pure def grantNames(g: Grant, a: int): bool =
    match g {
      | NoGrant => false
      | Names(x) => x == a
    }

  /// `WalletCore::session_generation()`: the lock epoch while a session is open.
  pure def sessionGeneration(w: Wallet): int = if (w.unlocked) w.epoch else -1

  /// `WalletCore::plan_account_for(account_id, Use::Sign)`: unlocked, a vault record the
  /// signing gate accepts (wallet_ext.rs:190-213).
  pure def planAccountFor(w: Wallet, a: int): bool =
    w.unlocked and accountInfo(a).vault and accountInfo(a).gateOk

  /// `WalletCore::activity_account_for(account_id)`: a vault record, else a multisig.
  pure def activityAccountFor(w: Wallet, a: int): bool =
    w.unlocked and (accountInfo(a).vault or a == MULTISIG)

  /// `WalletCore::trusted_recipients(network)`: needs the session (contacts are readable).
  pure def trustedRecipients(w: Wallet): bool = w.unlocked

  /// The plan's `core.upgrade()` succeeds: the WalletCore it was prepared on still lives.
  pure def coreAlive(w: Wallet, pl: Plan): bool = pl.core == w.core

  /// `PlanHost::session_current` (plan_host.rs:44-68).
  pure def sessionCurrent(w: Wallet, pl: Plan): bool =
    coreAlive(w, pl) and w.unlocked and w.epoch == pl.generation
      and (not(pl.origin) or grantNames(w.grant, pl.account))

  /// The grant_lost latch after a session check: set when the session is current but the
  /// site's grant no longer names the plan account (plan_host.rs:55-65).
  pure def grantLostAfterCheck(w: Wallet, pl: Plan): bool =
    pl.grantLost or (coreAlive(w, pl) and pl.origin and w.unlocked and w.epoch == pl.generation
      and not(grantNames(w.grant, pl.account)))

  /// `WalletCore::plan_sign_scoped` / `plan_sign_bound`: lock_epoch == generation, the grant
  /// still names the scope, and the signer passes the signing gate (wallet_ext.rs:283-289).
  pure def canSignScoped(w: Wallet, pl: Plan): bool =
    sessionCurrent(w, pl) and accountInfo(pl.signer).gateOk

  pure def signEvent(p: int, w: Wallet, pl: Plan): SignEvent =
    { plan: p, core: w.core, grant: w.grant, epoch: w.epoch, unlocked: w.unlocked, generation: pl.generation,
      grantOk: not(pl.origin) or grantNames(w.grant, pl.account) }

  // ---------------------------------------------------------------- plan construction

  /// `TransferPlan::build` (via new / with_plan / for_site / for_multisig, plan.rs:118-150).
  pure def buildPlan(
    core: int, account: int, signer: int, origin: bool, generation: int, kind: Kind,
    proof: bool, recovery: bool, pool: bool, allowances: bool, chain: Chain
  ): Plan = {
    stage: PStart,
    core: core,
    kind: kind,
    account: account,
    signer: signer,
    origin: origin,
    generation: generation,
    device: accountInfo(signer).device,
    network: accountInfo(signer).network,
    proof: proof,
    recovery: recovery,
    pool: pool,
    allowances: allowances,
    strkShort: chain.strkShort,
    deployed: chain.deployed,
    outstanding: 0,
    reviewRev: 0,
    deployHanded: false,
    invokeHanded: false,
    accepted: false,
    signatures: 0,
    gasRun: Idle,
    grantLost: false,
    priced: false,
  }

  // ---------------------------------------------------------------- plan queries

  pure def closed(pl: Plan): Plan = { ...pl, stage: PClosed }

  pure def isFinalRun(r: Run): bool =
    match r {
      | Submitted(_) => true
      | Ended => true
      | _ => false
    }

  /// `TransferPlan::set_gasless_run` (gasless_sign.rs:86-100): only Idle->Running and
  /// Running->Submitted|Ended take effect; anything else is dropped silently.
  pure def setRun(cur: Run, target: Run): Run =
    if ((cur == Idle and target == Running) or (cur == Running and isFinalRun(target))) target else cur

  /// `Plan::relaying`.
  pure def relaying(pl: Plan): bool =
    match pl.stage {
      | PRelay => true
      | PRelayDevice(_) => true
      | _ => false
    }

  /// `Plan::relay_device_pending` / `TransferPlan::relay_device_pending`.
  pure def relayDevicePending(pl: Plan): bool =
    match pl.stage {
      | PRelayDevice(_) => true
      | _ => false
    }

  pure def deviceRetryPending(st: PStage): bool =
    match st {
      | PDevice(r) => r
      | PRelayDevice(r) => r
      | _ => false
    }

  /// `TransferPlan::current_review` / `recovery_review`: a review exists after the first one.
  pure def currentReview(pl: Plan): bool = pl.reviewRev > 0
  pure def recoveryReview(pl: Plan): bool = pl.recovery and pl.reviewRev > 0

  /// `TransferPlan::gasless_basis` (wallet-core plan_gasless.rs:61-109): reviewed, short of
  /// STRK for its FRI fee; a batch only when a site asked, with no proof, no recovery, deployed.
  pure def gaslessBasis(pl: Plan): bool =
    pl.stage == PReviewed and currentReview(pl) and pl.strkShort
      and (pl.kind == KTransfer
        or (pl.kind == KInvoke and pl.deployed and pl.origin and not(pl.proof) and not(pl.recovery)))

  /// `TransferPlan::signs_on_device`.
  pure def signsOnDevice(pl: Plan): bool = pl.device

  /// `TransferPlan::accepted_invoke`.
  pure def acceptedInvoke(p: int, pl: Plan): int = if (pl.accepted and pl.invokeHanded) invokeHash(p) else -1

  /// `TransferPlan::signatures_made`.
  pure def signaturesMade(pl: Plan): int = pl.signatures

  /// `TransferPlan::interrupted_failure` (wallet-core plan.rs:221-236).
  pure def interruptedFailure(p: int, pl: Plan): InterruptedFailure =
    if (pl.invokeHanded) IFSubmissionIndeterminate(invokeHash(p))
    else if (pl.deployHanded and (pl.kind == KTransfer or pl.kind == KInvoke))
      IFDeploymentUnconfirmed(deployHash(p))
    else if (pl.deployHanded) IFSubmissionIndeterminate(deployHash(p))
    else IFNone

  /// `TransferPlan::end_state` (gasless_sign.rs:65-75): the run with the plan's end.
  pure def endState(pl: Plan): { gasRun: Run, closed: bool, signatures: int } =
    { gasRun: pl.gasRun, closed: pl.stage == PClosed, signatures: pl.signatures }

  // ---------------------------------------------------------------- plan advance

  pure def isRpcReply(k: ReplyKind): bool = k == RRpcOk or k == RRpcRefused or k == RTransport

  pure def deviceReplyFits(retry: bool, k: ReplyKind): bool =
    if (retry) k == RRetryDevice else (k == RDevice or k == RDeviceFailure)

  /// Whether the reply has the outstanding id and a kind the current step expects.
  pure def acceptsReply(pl: Plan, r: Reply): bool =
    match pl.stage {
      | PStart => r.kind == RStart
      | PEstimate => isRpcReply(r.kind) and r.id == pl.outstanding
      | PReviewed => r.kind == RConfirm or r.kind == RRetryEstimate
      | PDevice(retry) => deviceReplyFits(retry, r.kind)
      | PSubmit => isRpcReply(r.kind) and r.id == pl.outstanding
      | _ => false
    }

  pure def needsDeploy(pl: Plan): bool =
    pl.kind == KDeployment or (pl.kind != KRefresh and not(pl.deployed) and not(pl.deployHanded))

  /// A signed write handed out: its hash recorded (`work.invoke_hash` / `deploy_hash`).
  pure def handOut(pl: Plan): Plan =
    if (needsDeploy(pl))
      { ...pl, stage: PSubmit, outstanding: pl.outstanding + 1, signatures: pl.signatures + 1,
        deployHanded: true }
    else
      { ...pl, stage: PSubmit, outstanding: pl.outstanding + 1, signatures: pl.signatures + 1,
        invokeHanded: true }

  /// A signing point: the key path through `PlanHost::sign`, the device path through
  /// `HashSigning::start` with its session check (wallet-core plan_device.rs:96-115).
  pure def signPoint(pl: Plan, keyOk: bool, devOk: bool): Plan =
    if (pl.device) { if (devOk) { ...pl, stage: PDevice(false) } else closed(pl) }
    else { if (keyOk) handOut(pl) else closed(pl) }

  pure def autoDeployInFlight(pl: Plan): bool =
    pl.kind != KDeployment and pl.deployHanded and not(pl.invokeHanded)

  pure def currentWriteHash(p: int, pl: Plan): int =
    if (pl.invokeHanded) invokeHash(p) else deployHash(p)

  pure def clearCurrentWrite(pl: Plan): Plan =
    if (pl.invokeHanded) { ...pl, invokeHanded: false } else { ...pl, deployHanded: false }

  pure def deviceProgress(pl: Plan, r: Reply, devOk: bool): Plan =
    if (r.kind == RDevice) {
      if (not(devOk)) closed(pl)
      else if (r.answer == DevSigned) handOut(pl)
      else if (r.answer == DevRetry) { ...pl, stage: PDevice(true) }
      else closed(pl)
    } else if (r.kind == RDeviceFailure) closed(pl)
    else { if (devOk) { ...pl, stage: PDevice(false) } else closed(pl) }

  /// `Plan::advance` for an in-order reply.
  pure def progress(pl: Plan, r: Reply, keyOk: bool, devOk: bool): Plan =
    match pl.stage {
      | PStart => { ...pl, stage: if (pl.kind == KRefresh) PSubmit else PEstimate,
                    outstanding: pl.outstanding + 1 }
      | PEstimate =>
          if (r.kind == RRpcOk) { ...pl, stage: PReviewed, reviewRev: pl.reviewRev + 1 }
          else if (r.kind == RTransport) { ...pl, outstanding: pl.outstanding + 1 }
          else closed(pl)
      | PReviewed =>
          if (r.kind == RConfirm) signPoint(pl, keyOk, devOk)
          else { ...pl, stage: PEstimate, outstanding: pl.outstanding + 1 }
      | PDevice(_) => deviceProgress(pl, r, devOk)
      | PSubmit =>
          if (r.kind == RRpcOk) {
            if (autoDeployInFlight(pl)) signPoint(pl, keyOk, devOk)
            else { ...pl, stage: PDone, accepted: pl.kind != KRefresh }
          }
          else if (r.kind == RRpcRefused) closed(clearCurrentWrite(pl))
          else closed(pl)
      | _ => pl
    }

  type AdvanceOutcome = AdvPlanClosed | AdvLocked | AdvOutOfOrder | AdvProgress

  /// `TransferPlan::advance` (plan.rs:265-277): core dropped, a proof's session, then the plan.
  pure def advanceOutcome(w: Wallet, pl: Plan, r: Reply): AdvanceOutcome =
    if (not(coreAlive(w, pl))) AdvPlanClosed
    else if (pl.proof and not(sessionCurrent(w, pl))) AdvLocked
    else if (not(acceptsReply(pl, r))) AdvOutOfOrder
    else AdvProgress

  pure def planAfterAdvance(w: Wallet, pl: Plan, r: Reply): Plan =
    val o = advanceOutcome(w, pl, r)
    val gl = grantLostAfterCheck(w, pl)
    if (o == AdvPlanClosed) closed(pl)
    else if (o == AdvLocked) { ...closed(pl), grantLost: gl }
    else if (o == AdvOutOfOrder) closed(pl)
    else { ...progress(pl, r, canSignScoped(w, pl), sessionCurrent(w, pl)), grantLost: gl }

  pure def newRow(src: Src, account: int, hash: int, relay: bool, at: int, deadline: int): Row =
    { src: src, account: account, hash: hash, relay: relay, submittedAt: at,
      deadline: deadline, status: RowPending, notice: NoticeNone }

  /// The PlanHost writes one advance makes: record_pending, observe, drop_pending,
  /// record_allowances; each best effort (plan_host.rs:95-162).
  pure def storeAfterAdvance(st: Store, p: int, pl: Plan, pl2: Plan, r: Reply, w: Wallet): Store =
    val progressed = advanceOutcome(w, pl, r) == AdvProgress
    val newInvoke = pl2.invokeHanded and not(pl.invokeHanded)
    val newDeploy = pl2.deployHanded and not(pl.deployHanded)
    val newHash = if (newInvoke) invokeHash(p) else deployHash(p)
    val h = currentWriteHash(p, pl)
    val inSubmit = progressed and pl.stage == PSubmit and pl.kind != KRefresh
    val acceptedNow = inSubmit and r.kind == RRpcOk
    val refusedNow = inSubmit and r.kind == RRpcRefused
    val observed =
      if (acceptedNow and r.storageOk)
        st.act.map(row => if (row.account == pl.account and row.hash == h and not(row.relay))
                            { ...row, status: RowAccepted } else row)
      else if (refusedNow and r.storageOk)
        st.act.filter(row => not(row.account == pl.account and row.hash == h))
      else st.act
    val recorded =
      if (progressed and (newInvoke or newDeploy) and r.storageOk)
        observed.union(Set(newRow(FromPlan(p), pl.account, newHash, false, w.clock, w.clock)))
      else observed
    val allowances =
      if (acceptedNow and pl.invokeHanded and pl.allowances and r.storageOk)
        st.allowanceLog.union(Set(invokeHash(p)))
      else st.allowanceLog
    { ...st, act: recorded, allowanceLog: allowances }

  // ---------------------------------------------------------------- gasless helpers

  /// `GaslessFee::core()` (gasless.rs:226-262): the run not Ended, the core alive, the
  /// session the plan's, and a site's grant still naming the account.
  pure def feeCoreOk(w: Wallet, pl: Plan, fe: Fee): bool =
    pl.gasRun != Ended and coreAlive(w, pl) and sessionGeneration(w) == pl.generation
      and (not(fe.origin) or grantNames(w.grant, pl.account))

  /// `pool_shaped` (gasless_offers.rs:123-128).
  pure def poolShaped(pl: Plan): bool = pl.pool

  /// `ActivityLog::relay_pending(account, now)`: a journal row whose execution can still run.
  pure def relayPending(rows: Set[Row], a: int, now: int): bool =
    rows.exists(r => r.account == a and r.relay and now < r.deadline)

  pure def isSubmitting(s: FStage): bool =
    match s {
      | FSubmitting(_) => true
      | _ => false
    }

  pure def subOf(s: FStage): Sub =
    match s {
      | FSubmitting(x) => x.sub
      | _ => SBuild
    }

  pure def chosenOf(s: FStage): int =
    match s {
      | FSubmitting(x) => x.chosen
      | FPaused(c) => c
      | _ => 0
    }

  pure def offersOf(s: FStage): Set[int] =
    match s {
      | FOffered(o) => o
      | _ => Set()
    }

  pure def isOffered(s: FStage): bool =
    match s {
      | FOffered(_) => true
      | _ => false
    }

  pure def isPaused(s: FStage): bool =
    match s {
      | FPaused(_) => true
      | _ => false
    }

  pure def journalOk(j: JournalInput): bool = j.relayLogOk and j.nonceOk and j.rowOk

  /// `GaslessFee::journal` (gasless_sign.rs:136-185): relay log first, then the activity row
  /// under the message hash; no rollback of the first when the second fails.
  pure def storeAfterJournal(st: Store, f: int, account: int, j: JournalInput, now: int): Store =
    val relayLog = if (j.relayLogOk) st.relayLog.union(Set(f)) else st.relayLog
    val act =
      if (journalOk(j))
        st.act.union(Set(newRow(FromFee(f), account, msgHash(f), true, now, now + RELAY_WINDOW)))
      else st.act
    { ...st, relayLog: relayLog, act: act }

  /// `GaslessFee::settle` (gasless_sign.rs:213-228): allowances filed against the transaction,
  /// then the journaled row renamed to it (`settle_relay`).
  pure def storeAfterSettle(st: Store, f: int, account: int, fe: Fee, pl: Plan): Store =
    val allowances = if (pl.allowances) st.allowanceLog.union(Set(txHash(f))) else st.allowanceLog
    val act =
      match fe.journaled {
        | NotJournaled => st.act
        | Journaled(h) =>
            st.act.map(r => if (r.account == account and r.relay and r.hash == h)
                              { ...r, hash: txHash(f), relay: false } else r)
      }
    { ...st, allowanceLog: allowances, act: act }

  pure def finalRuns(ps: int -> Plan): Set[int] = ps.keys().filter(p => isFinalRun(ps.get(p).gasRun))

  // ---------------------------------------------------------------- state

  var wallet: Wallet
  var plans: int -> Plan
  var fees: int -> Fee
  var store: Store
  var revoke: Revoke
  var ghost: Ghost

  // ---------------------------------------------------------------- queries over state

  /// `WalletCore::activity(account_id)`.
  def activity(a: int): Set[Row] = store.act.filter(r => r.account == a)

  /// `WalletCore::activity_fee_backfill`: the account's accepted rows whose fee may be read.
  def activityFeeBackfill(a: int): Set[Row] =
    store.act.filter(r => r.account == a and r.status == RowAccepted)

  /// `TransferPlan::grant_lost()`.
  def grantLost(p: int): bool = plans.get(p).grantLost

  /// `TransferPlan::gasless_run()`.
  def gaslessRun(p: int): Run = plans.get(p).gasRun

  val nextPlanId: int = plans.keys().size() + 1
  val nextFeeId: int = fees.keys().size() + 1

  // ---------------------------------------------------------------- environment

  action unchangedButWallet = all {
    plans' = plans, fees' = fees, store' = store, revoke' = revoke, ghost' = ghost,
  }

  /// The wallet locks: the session closes and the lock epoch moves on.
  action envLock = all {
    wallet.unlocked,
    wallet' = { ...wallet, unlocked: false, epoch: wallet.epoch + 1 },
    unchangedButWallet,
  }

  /// The wallet unlocks again, in the new epoch.
  action envUnlock = all {
    not(wallet.unlocked),
    wallet' = { ...wallet, unlocked: true },
    unchangedButWallet,
  }

  /// The WalletCore is dropped and a new one built, locked: every Weak to the old one fails.
  action envDropCore = all {
    wallet' = { ...wallet, core: wallet.core + 1, unlocked: false, epoch: wallet.epoch + 1 },
    unchangedButWallet,
  }

  /// The site's grant changes: revoked, or moved to another account.
  action envSetGrant(g: Grant): bool = all {
    g != wallet.grant,
    wallet' = { ...wallet, grant: g },
    unchangedButWallet,
  }

  /// The host wall clock advances.
  action envTick = all {
    wallet' = { ...wallet, clock: wallet.clock + 1 },
    unchangedButWallet,
  }

  /// A panic while the plan mutex is held: the next lock_plan of any accessor closes the plan
  /// (plan.rs:186-193) without touching the gasless run.
  action envPlanPanics(p: int): bool = {
    val pl = plans.get(p)
    all {
      plans.keys().contains(p),
      pl.stage != PClosed,
      plans' = plans.put(p, closed(pl)),
      wallet' = wallet, fees' = fees, store' = store, revoke' = revoke, ghost' = ghost,
    }
  }

  // ---------------------------------------------------------------- preparation (wallet_ext.rs)

  action installPlan(pl: Plan): bool = all {
    plans' = plans.put(nextPlanId, pl),
    wallet' = wallet, fees' = fees, store' = store,
  }

  /// `WalletCore::prepare_transfer(request)` (wallet_ext.rs:306-347).
  action WalletCore_prepare_transfer(request: TransferRequest, chain: Chain): bool = all {
    request.tokenBundled,
    planAccountFor(wallet, request.account),
    accountInfo(request.account).network == request.network,
    trustedRecipients(wallet),
    request.recipientOk,
    request.amountOk,
    installPlan(buildPlan(wallet.core, request.account, request.account, false, wallet.epoch,
      KTransfer, false, false, false, false, chain)),
    revoke' = revoke, ghost' = ghost,
  }

  /// `WalletCore::prepare_deployment(account_id)` (wallet_ext.rs:353-357).
  action WalletCore_prepare_deployment(account: int, chain: Chain): bool = all {
    planAccountFor(wallet, account),
    accountInfo(account).gateOk,
    installPlan(buildPlan(wallet.core, account, account, false, wallet.epoch, KDeployment,
      false, false, false, false, chain)),
    revoke' = revoke, ghost' = ghost,
  }

  /// `WalletCore::prepare_recovery(account_id, step)` (recovery.rs:84-98).
  action WalletCore_prepare_recovery(account: int, stepFitsFamily: bool, chain: Chain): bool = all {
    wallet.unlocked,
    planAccountFor(wallet, account),
    stepFitsFamily,
    installPlan(buildPlan(wallet.core, account, account, false, wallet.epoch, KInvoke,
      false, true, false, false, chain)),
    revoke' = revoke, ghost' = ghost,
  }

  /// `WalletCore::refresh_activity(account_id, hash)` (wallet_ext.rs:417-428).
  action WalletCore_refresh_activity(account: int, hash: int): bool = all {
    activityAccountFor(wallet, account),
    hash != 0,
    store.act.exists(r => r.account == account and r.hash == hash),
    installPlan(buildPlan(wallet.core, account, account, false, wallet.epoch, KRefresh,
      false, false, false, false, { strkShort: false, deployed: true })),
    revoke' = revoke, ghost' = ghost,
  }

  /// `TransferPlan::for_site` / `for_multisig`: a site's batch, signed by `member`, scoped to
  /// the member or to the multisig it presents (plan.rs:153-184).
  action TransferPlan_for_site(request: SiteRequest, chain: Chain): bool = all {
    installPlan(buildPlan(wallet.core, if (request.multisigScoped) MULTISIG else request.member,
      request.member, true, wallet.epoch, KInvoke,
      request.proof, false, request.pool, request.allowances, chain)),
    revoke' = revoke, ghost' = ghost,
  }

  // ---------------------------------------------------------------- plan operations

  /// `TransferPlan::advance(reply)` (plan.rs:265-277), with the PlanHost callbacks it drives
  /// (sign, session_current, record_pending, drop_pending, observe, record_allowances).
  action TransferPlan_advance(p: int, reply: Reply): bool = {
    val pl = plans.get(p)
    val pl2 = planAfterAdvance(wallet, pl, reply)
    val outcome = advanceOutcome(wallet, pl, reply)
    // on_refused_write clears the handed-out hash even if the host cannot
    // remove its row. Only a matched pre-forward refusal proves it unsent.
    val failedDrop = outcome == AdvProgress and pl.stage == PSubmit and pl.kind != KRefresh
      and reply.kind == RRpcRefused and not(reply.storageOk)
    all {
      plans.keys().contains(p),
      pl.stage != PClosed,
      plans' = plans.put(p, pl2),
      store' = storeAfterAdvance(store, p, pl, pl2, reply, wallet),
      ghost' = { ...ghost,
        // A refusal can clear the current hash. It cannot undo a handout.
        ordinaryWrites: if (pl2.invokeHanded or pl2.deployHanded)
          ghost.ordinaryWrites.union(Set(p)) else ghost.ordinaryWrites,
        failedDrops: if (failedDrop) ghost.failedDrops.union(Set((p, currentWriteHash(p, pl))))
                     else ghost.failedDrops,
        outOfOrder: if (outcome == AdvOutOfOrder) ghost.outOfOrder.union(Set(p)) else ghost.outOfOrder,
        signEvents: if (pl2.signatures > pl.signatures)
                      ghost.signEvents.union(Set(signEvent(p, wallet, pl))) else ghost.signEvents,
      },
      wallet' = wallet, fees' = fees, revoke' = revoke,
    }
  }

  /// `TransferPlan::cancel()`: stops the plan, reporting any write handed out.
  action TransferPlan_cancel(p: int): bool = {
    val pl = plans.get(p)
    all {
      plans.keys().contains(p),
      pl.stage != PClosed,
      plans' = plans.put(p, closed(pl)),
      wallet' = wallet, fees' = fees, store' = store, revoke' = revoke, ghost' = ghost,
    }
  }

  /// `TransferPlan::close()`: internal cleanup, ending a gasless send still running.
  action TransferPlan_close(p: int): bool = {
    val pl = plans.get(p)
    val pl2 = { ...closed(pl), gasRun: setRun(pl.gasRun, Ended) }
    all {
      plans.keys().contains(p),
      plans' = plans.put(p, pl2),
      ghost' = { ...ghost, cleaned: ghost.cleaned.union(Set(p)),
                 runFinal: ghost.runFinal.union(finalRuns(plans.put(p, pl2))) },
      wallet' = wallet, fees' = fees, store' = store, revoke' = revoke,
    }
  }

  /// `TransferPlan::price_with(prices, currency)`.
  action TransferPlan_price_with(p: int): bool = {
    val pl = plans.get(p)
    all {
      plans.keys().contains(p),
      plans' = plans.put(p, { ...pl, priced: true }),
      wallet' = wallet, fees' = fees, store' = store, revoke' = revoke, ghost' = ghost,
    }
  }

  // ---------------------------------------------------------------- gasless (gasless_offers.rs)

  /// `TransferPlan::gasless_offers(prices, balances, now_ms)` (gasless_offers.rs:38-110): a
  /// fresh GaslessFee for the plan's reviewed basis.
  action TransferPlan_gasless_offers(p: int, input: OffersInput): bool = {
    val pl = plans.get(p)
    all {
      plans.keys().contains(p),
      input.nowMs == wallet.clock,
      input.pricesFresh,
      input.balancesFromHost,
      coreAlive(wallet, pl),
      gaslessBasis(pl),
      not(poolShaped(pl)),
      not(relayPending(store.act, pl.account, input.nowMs)),
      planAccountFor(wallet, pl.account),
      gaslessV2(pl.signer),
      pl.deployed,
      routeReady(pl.network),
      fees' = fees.put(nextFeeId, {
        stage: if (input.roundDone) FOffered(OFFER_IDS.filter(o => o <= input.offerCount)) else FOffering,
        plan: p,
        basisRev: pl.reviewRev,
        origin: pl.origin,
        journaled: NotJournaled,
      }),
      wallet' = wallet, plans' = plans, store' = store, revoke' = revoke, ghost' = ghost,
    }
  }

  // ---------------------------------------------------------------- gasless (gasless.rs)

  /// `GaslessFee::accept_offer_reply(outcome)` (gasless.rs:268-281): no session check.
  action GaslessFee_accept_offer_reply(f: int, outcome: OfferOutcome): bool = {
    val fe = fees.get(f)
    all {
      fees.keys().contains(f),
      fe.stage == FOffering,
      fees' = fees.put(f, { ...fe, stage: match outcome {
        | OfferMore => FOffering
        | OfferDone(n) => FOffered(OFFER_IDS.filter(o => o <= n))
      } }),
      wallet' = wallet, plans' = plans, store' = store, revoke' = revoke, ghost' = ghost,
    }
  }

  /// GaslessFee::choose compares the caller's entire offer with a held offer.
  /// Its token came from felt::canonical in PendingOffer::judge, so parsing
  /// the matched token cannot independently fail after take_for_gasless.
  action GaslessFee_choose(f: int, offer: int, input: ChooseInput): bool = {
    val fe = fees.get(f)
    val pl = plans.get(fe.plan)
    val found = offersOf(fe.stage).contains(offer) and input.tokenMatches
      and gaslessBasis(pl) and pl.reviewRev == fe.basisRev
    // A competing plan may have journaled since these offers were made.
    val take = found and not(relayPending(store.act, pl.account, wallet.clock))
    // Check eligibility against the pre-choice snapshot independently of
    // "found". A bad lookup can incorrectly classify a stale offer as valid.
    val eligible = match fe.stage {
      | FOffered(ids) => ids.contains(offer) and input.tokenMatches
          and pl.stage == PReviewed and pl.reviewRev == fe.basisRev and gaslessBasis(pl)
      | _ => false
    }
    val started = input.pricesPresent and input.ceilingOk
    val taken = { ...pl, stage: if (signsOnDevice(pl)) PRelay else PClosed,
                  gasRun: setRun(pl.gasRun, Running) }
    val pl2 = if (not(take)) pl else if (started) taken else { ...taken, gasRun: setRun(taken.gasRun, Ended) }
    val fe2 = if (not(take)) fe else { ...fe, stage: if (started) FSubmitting({ sub: SBuild, chosen: offer }) else FSpent }
    val nextPlans = plans.put(fe.plan, pl2)
    val nextFees = fees.put(f, fe2)
    val checked = { ...ghost,
      invalidChoiceTaken: ghost.invalidChoiceTaken or (take and not(eligible)),
      notFoundChanged: ghost.notFoundChanged or
        ((not(found) or not(eligible)) and (nextPlans != plans or nextFees != fees)),
    }
    all {
      fees.keys().contains(f),
      feeCoreOk(wallet, pl, fe),
      plans' = nextPlans,
      fees' = nextFees,
      ghost' = if (not(take)) checked else { ...checked,
        chooseEvents: ghost.chooseEvents.union(Set(signEvent(fe.plan, wallet, pl))),
        choiceSpentAfterTake: ghost.choiceSpentAfterTake or not(started),
        runFinal: ghost.runFinal.union(finalRuns(plans.put(fe.plan, pl2))),
      },
      wallet' = wallet, store' = store, revoke' = revoke,
    }
  }

  /// `GaslessFee::resume()` (gasless.rs:367-385): Spent before core(), so a lock during the
  /// pause ends the submission.
  action GaslessFee_resume(f: int): bool = {
    val fe = fees.get(f)
    val pl = plans.get(fe.plan)
    val ok = feeCoreOk(wallet, pl, fe)
    val pl2 = if (ok) pl else { ...pl, gasRun: setRun(pl.gasRun, Ended) }
    all {
      fees.keys().contains(f),
      isPaused(fe.stage),
      fees' = fees.put(f, { ...fe, stage: if (ok) FSubmitting({ sub: SExecute, chosen: chosenOf(fe.stage) }) else FSpent }),
      plans' = plans.put(fe.plan, pl2),
      ghost' = { ...ghost, runFinal: ghost.runFinal.union(finalRuns(plans.put(fe.plan, pl2))) },
      wallet' = wallet, store' = store, revoke' = revoke,
    }
  }

  /// `GaslessFee::accept_submit_reply(outcome, now_ms)` with `submit_step`, `sign`,
  /// `after_signed`, `journal` and `settle` (gasless.rs:387-500, gasless_sign.rs:104-228).
  action GaslessFee_accept_submit_reply(f: int, outcome: SubmitOutcome, journal: JournalInput, nowMs: int): bool = {
    val fe = fees.get(f)
    val p = fe.plan
    val pl = plans.get(p)
    val sub = subOf(fe.stage)
    val chosen = chosenOf(fe.stage)
    val coreOk = feeCoreOk(wallet, pl, fe)
    // round.accept errors on an outcome its step does not expect, or on a refusal
    val matched = (sub == SBuild and outcome == OBuildChecked)
      or (sub == SExecute and (outcome == OSubmitted or outcome == ORetry))
    // failure: Spent, plan.close() (TransferPlan::close, run Ended)
    val failedPlan = { ...closed(pl), gasRun: setRun(pl.gasRun, Ended) }
    // device path: site check, sign_relay (Relay stage), session check at the device start
    // Two builds can already be in flight. Model the account check and
    // journal insertion as one transition, using the host wall clock.
    val available = not(relayPending(store.act, pl.account, nowMs))
    val deviceStarts = available and (not(fe.origin) or coreOk) and pl.stage == PRelay and sessionCurrent(wallet, pl)
    // key path: core() then plan_sign_scoped, then after_signed's journal
    val keySigns = available and coreOk and canSignScoped(wallet, pl)
    val keyPosts = keySigns and journalOk(journal)
    val onDevice = signsOnDevice(pl)
    val settles = matched and outcome == OSubmitted and coreAlive(wallet, pl)
    val nextPlan =
      if (not(matched)) failedPlan
      else if (outcome == OBuildChecked and onDevice)
        (if (deviceStarts) { ...pl, stage: PRelayDevice(false) }
         else { ...failedPlan, grantLost: grantLostAfterCheck(wallet, pl) })
      else if (outcome == OBuildChecked) (if (keyPosts) pl else failedPlan)
      else if (outcome == OSubmitted) { ...pl, gasRun: setRun(pl.gasRun, Submitted(txHash(f))) }
      else (if (coreOk) pl else failedPlan)
    val nextStage =
      if (not(matched)) FSpent
      else if (outcome == OBuildChecked and onDevice)
        (if (deviceStarts) FSubmitting({ sub: SDevice, chosen: chosen }) else FSpent)
      else if (outcome == OBuildChecked) (if (keyPosts) FSubmitting({ sub: SExecute, chosen: chosen }) else FSpent)
      else if (outcome == OSubmitted) FSpent
      else (if (coreOk) FPaused(chosen) else FSpent)
    val keyPath = matched and outcome == OBuildChecked and not(onDevice)
    val nextStore =
      if (keyPath and keySigns) storeAfterJournal(store, f, pl.account, journal, nowMs)
      else if (settles) storeAfterSettle(store, f, pl.account, fe, pl)
      else store
    val nextJournaled =
      if (keyPath and keyPosts) Journaled(msgHash(f))
      else if (settles) NotJournaled
      else fe.journaled
    all {
      fees.keys().contains(f),
      isSubmitting(fe.stage),
      nowMs == wallet.clock,
      plans' = plans.put(p, nextPlan),
      fees' = fees.put(f, { ...fe, stage: nextStage, journaled: nextJournaled }),
      store' = nextStore,
      ghost' = { ...ghost,
        signEvents: if (keyPath and keySigns) ghost.signEvents.union(Set(signEvent(p, wallet, pl))) else ghost.signEvents,
        signedFees: if (keyPath and keyPosts) ghost.signedFees.union(Set(f)) else ghost.signedFees,
        submissionCount: ghost.submissionCount + (if (matched and outcome == OSubmitted) 1 else 0),
        submittedFees: if (matched and outcome == OSubmitted) ghost.submittedFees.union(Set(f)) else ghost.submittedFees,
        runFinal: ghost.runFinal.union(finalRuns(plans.put(p, nextPlan))),
      },
      wallet' = wallet, revoke' = revoke,
    }
  }

  // ---------------------------------------------------------------- gasless (gasless_sign.rs)

  /// `GaslessFee::cancel()` (gasless_sign.rs:269-283): only while the plan is still relaying.
  action GaslessFee_cancel(f: int): bool = {
    val fe = fees.get(f)
    val pl = plans.get(fe.plan)
    val pl2 = { ...closed(pl), gasRun: setRun(pl.gasRun, Ended) }
    all {
      fees.keys().contains(f),
      isSubmitting(fe.stage),
      relaying(pl),
      fees' = fees.put(f, { ...fe, stage: FSpent }),
      plans' = plans.put(fe.plan, pl2),
      ghost' = { ...ghost, cancelled: ghost.cancelled.union(Set(f)),
                 runFinal: ghost.runFinal.union(finalRuns(plans.put(fe.plan, pl2))) },
      wallet' = wallet, store' = store, revoke' = revoke,
    }
  }

  /// `GaslessFee::advance_device(reply, now_ms)` (gasless_sign.rs:290-335), with
  /// `TransferPlan::advance_relay` and `after_signed`.
  action GaslessFee_advance_device(f: int, reply: Reply, nowMs: int, journal: JournalInput): bool = {
    val fe = fees.get(f)
    val p = fe.plan
    val pl = plans.get(p)
    val sc = sessionCurrent(wallet, pl)
    val signed = reply.kind == RDevice and sc and reply.answer == DevSigned
    val retried = reply.kind == RDevice and sc and reply.answer == DevRetry
    val restarted = reply.kind == RRetryDevice and sc
    // relay_step: a Signed relay leaves the plan Closed; a Failed one closes it too
    val signedPlan = { ...pl, stage: PClosed, signatures: pl.signatures + 1 }
    // A device exchange can span other plans' journal writes.
    val journals = signed and feeCoreOk(wallet, signedPlan, fe)
      and not(relayPending(store.act, pl.account, wallet.clock))
    val posts = journals and journalOk(journal)
    val endedRun = setRun(pl.gasRun, Ended)
    val nextPlan =
      if (retried) { ...pl, stage: PRelayDevice(true) }
      else if (restarted) { ...pl, stage: PRelayDevice(false) }
      else if (posts) signedPlan
      else if (signed) { ...signedPlan, gasRun: endedRun }
      else { ...closed(pl), gasRun: endedRun, grantLost: grantLostAfterCheck(wallet, pl) }
    val nextStage =
      if (retried or restarted) fe.stage
      else if (posts) FSubmitting({ sub: SExecute, chosen: chosenOf(fe.stage) })
      else FSpent
    all {
      fees.keys().contains(f),
      isSubmitting(fe.stage),
      relayDevicePending(pl),
      deviceReplyFits(deviceRetryPending(pl.stage), reply.kind),
      nowMs == wallet.clock,
      plans' = plans.put(p, nextPlan),
      fees' = fees.put(f, { ...fe, stage: nextStage,
                            journaled: if (posts) Journaled(msgHash(f)) else fe.journaled }),
      store' = if (journals) storeAfterJournal(store, f, pl.account, journal, nowMs) else store,
      ghost' = { ...ghost,
        signEvents: if (signed) ghost.signEvents.union(Set(signEvent(p, wallet, pl))) else ghost.signEvents,
        signedFees: if (posts) ghost.signedFees.union(Set(f)) else ghost.signedFees,
        runFinal: ghost.runFinal.union(finalRuns(plans.put(p, nextPlan))),
      },
      wallet' = wallet, revoke' = revoke,
    }
  }

  // ---------------------------------------------------------------- activity (wallet_ext.rs)

  // A deployment and an invoke can share a plan. Relay settlement changes
  // the displayed hash, but the original execution still owns the notice.
  pure def noticeKey(r: Row): (Src, int) =
    (r.src, match r.src { | FromPlan(_) => r.hash | FromFee(f) => msgHash(f) })

  /// `WalletCore::take_activity_notices(account_id, now_ms)` (wallet_ext.rs:375-392):
  /// retire_expired, then take_failure_notices marks them delivered as it returns them.
  action WalletCore_take_activity_notices(account: int, nowMs: int): bool = {
    val retired = store.act.map(r =>
      if (r.account == account and r.status == RowPending and r.notice == NoticeNone
          and nowMs - r.submittedAt >= EXPIRY) { ...r, notice: NoticeDue } else r)
    val taken = retired.filter(r => r.account == account and r.notice == NoticeDue).map(r => noticeKey(r))
    val delivered = retired.map(r =>
      if (r.account == account and r.notice == NoticeDue) { ...r, notice: NoticeDelivered } else r)
    all {
      activityAccountFor(wallet, account),
      store' = { ...store, act: delivered },
      ghost' = { ...ghost,
        noticeHandouts: ghost.noticeHandouts.union(taken),
        noticeRepeated: ghost.noticeRepeated or taken.exists(s => ghost.noticeHandouts.contains(s)),
      },
      wallet' = wallet, plans' = plans, fees' = fees, revoke' = revoke,
    }
  }

  // ---------------------------------------------------------------- revocation (revoke.rs)

  /// `WalletCore::prepare_revoke(account_id, allowance_id, tokens)` (revoke.rs:185-209).
  action WalletCore_prepare_revoke(account: int, target: RevokeTarget): bool = all {
    wallet.unlocked,
    planAccountFor(wallet, account),
    target.logReadable,
    target.resolves,
    revoke' = RvBuilt({ core: wallet.core, account: account, generation: wallet.epoch,
                        trusted: target.trusted, read: ReadIdle }),
    wallet' = wallet, plans' = plans, fees' = fees, store' = store, ghost' = ghost,
  }

  pure def revokeState(r: Revoke): RevokeState =
    match r {
      | RvNone => { core: -1, account: 0, generation: -1, trusted: false, read: ReadConsumed }
      | RvBuilt(x) => x
    }

  pure def withRead(r: Revoke, read: Read): Revoke =
    match r {
      | RvNone => RvNone
      | RvBuilt(x) => RvBuilt({ ...x, read: read })
    }

  /// `AllowanceRevoke::next_calls()`: the confirmation read's call, once, for an untrusted token.
  action AllowanceRevoke_next_calls: bool = all {
    revoke != RvNone,
    not(revokeState(revoke).trusted),
    revokeState(revoke).read == ReadIdle,
    revoke' = withRead(revoke, ReadAwaiting),
    wallet' = wallet, plans' = plans, fees' = fees, store' = store, ghost' = ghost,
  }

  /// `AllowanceRevoke::accept(reply)`.
  action AllowanceRevoke_accept(reply: ScanReply): bool = all {
    revoke != RvNone,
    revokeState(revoke).read == ReadAwaiting,
    revoke' = withRead(revoke, match reply {
      | ScanReading => ReadDone
      | ScanTransport => ReadFailed
      | ScanIncomplete => ReadIdle
    }),
    wallet' = wallet, plans' = plans, fees' = fees, store' = store, ghost' = ghost,
  }

  /// `AllowanceRevoke::restart()`: after a transport failure, the read starts over.
  action AllowanceRevoke_restart: bool = all {
    revoke != RvNone,
    revokeState(revoke).read == ReadFailed or revokeState(revoke).read == ReadAwaiting,
    revoke' = withRead(revoke, ReadIdle),
    wallet' = wallet, plans' = plans, fees' = fees, store' = store, ghost' = ghost,
  }

  /// `AllowanceRevoke::plan(fee_balance)` (revoke.rs:139-170): the read is finished (an
  /// unfinished one as no readings) before the lock and the token checks; the plan carries the
  /// generation captured at prepare, and the core is only upgraded, not checked for a lock.
  action AllowanceRevoke_plan(chain: Chain): bool = {
    val rv = revokeState(revoke)
    val confirmed = rv.trusted or rv.read == ReadDone
    val builds = confirmed and trustedRecipients(wallet)
    all {
      revoke != RvNone,
      rv.core == wallet.core,
      revoke' = RvBuilt({ ...rv, read: ReadConsumed }),
      plans' = if (builds)
                 plans.put(nextPlanId, buildPlan(rv.core, rv.account, rv.account, false, rv.generation,
                   KInvoke, false, false, false, true, chain))
               else plans,
      ghost' = { ...ghost, revokePlanned: ghost.revokePlanned or builds },
      wallet' = wallet, fees' = fees, store' = store,
    }
  }

  // ---------------------------------------------------------------- init / step

  action init = all {
    wallet' = { core: 0, unlocked: true, epoch: 0, grant: Names(1), clock: 0 },
    plans' = Map(),
    fees' = Map(),
    store' = { act: Set(), relayLog: Set(), allowanceLog: Set() },
    revoke' = RvNone,
    ghost' = {
      signEvents: Set(),
      chooseEvents: Set(),
      outOfOrder: Set(),
      cleaned: Set(),
      cancelled: Set(),
      signedFees: Set(),
      submittedFees: Set(),
      submissionCount: 0,
      noticeHandouts: Set(),
      noticeRepeated: false,
      runFinal: Set(),
      revokePlanned: false,
      choiceSpentAfterTake: false,
      notFoundChanged: false,
      invalidChoiceTaken: false,
      ordinaryWrites: Set(),
      failedDrops: Set(),
    },
  }

  pure val BOOLS: Set[bool] = Set(true, false)
  pure val REPLY_KINDS: Set[ReplyKind] = Set(RStart, RRpcOk, RRpcRefused, RTransport, RConfirm,
    RRetryEstimate, RDevice, RDeviceFailure, RRetryDevice)
  pure val DEV_ANSWERS: Set[DevAnswer] = Set(DevSigned, DevRetry, DevUnverified)
  pure val GRANTS: Set[Grant] = Set(NoGrant, Names(1), Names(2), Names(MULTISIG))
  pure val CHAINS: Set[Chain] = tuples(BOOLS, BOOLS).map(t => { strkShort: t._1, deployed: t._2 })
  pure val JOURNALS: Set[JournalInput] =
    tuples(BOOLS, BOOLS, BOOLS).map(t => { relayLogOk: t._1, nonceOk: t._2, rowOk: t._3 })

  pure val JOURNAL_OK: JournalInput = { relayLogOk: true, nonceOk: true, rowOk: true }
  pure val CHOOSE_OK: ChooseInput = { pricesPresent: true, tokenMatches: true, ceilingOk: true }
  pure val CHOOSE_INPUTS: Set[ChooseInput] =
    tuples(BOOLS, BOOLS, BOOLS).map(t => { pricesPresent: t._1, tokenMatches: t._2, ceilingOk: t._3 })
  pure val SUBMIT_OUTCOMES: Set[SubmitOutcome] = Set(OBuildChecked, OSubmitted, ORetry, OReject)

  /// The relay outcomes the submission's current step expects.
  pure def expectedOutcomes(s: Sub): Set[SubmitOutcome] =
    match s {
      | SBuild => Set(OBuildChecked)
      | SExecute => Set(OSubmitted, ORetry)
      | SDevice => SUBMIT_OUTCOMES
    }

  /// Every reply kind the plan's current step accepts.
  pure def stepKinds(st: PStage): Set[ReplyKind] =
    match st {
      | PStart => Set(RStart)
      | PEstimate => Set(RRpcOk, RRpcRefused, RTransport)
      | PReviewed => Set(RConfirm, RRetryEstimate)
      | PDevice(r) => if (r) Set(RRetryDevice) else Set(RDevice, RDeviceFailure)
      | PSubmit => Set(RRpcOk, RRpcRefused, RTransport)
      | _ => REPLY_KINDS
    }

  /// The reply that moves the plan's current step forward (the happy path).
  pure def expectedKinds(st: PStage): Set[ReplyKind] =
    match st {
      | PStart => Set(RStart)
      | PEstimate => Set(RRpcOk)
      | PReviewed => Set(RConfirm)
      | PDevice(r) => if (r) Set(RRetryDevice) else Set(RDevice)
      | PSubmit => Set(RRpcOk)
      | _ => REPLY_KINDS
    }


  val livePlansExist: bool = plans.keys().exists(p => plans.get(p).stage != PClosed)
  val livePlanCount: int = plans.keys().filter(p => plans.get(p).stage != PClosed).size()
  /// The handles the host still holds: the latest plan and fee objects, open or not.
  // Handles are allocated consecutively from one and never removed. Bound the
  // draw directly instead of scanning the full history for every gasless step.
  pure def recentHandles(nextId: int): Set[int] =
    (if (nextId > HELD_HANDLES) nextId - HELD_HANDLES else 1).to(nextId - 1)
  val recentPlans: Set[int] = recentHandles(nextPlanId)
  val recentFees: Set[int] = recentHandles(nextFeeId)

  // The unrestricted host often switches plans before a gasless round finishes.
  // Give the first transfer extra chances to advance one real API call at a time.
  // These are draws from the same input domains, with no writes to model state here.
  action followGasless = all {
    plans.keys() == Set(1),
    plans.get(1).kind == KTransfer,
    if (fees.keys() == Set()) {
      val pl = plans.get(1)
      if (pl.stage == PStart or pl.stage == PEstimate)
        TransferPlan_advance(1, { kind: if (pl.stage == PStart) RStart else RRpcOk,
          id: pl.outstanding, answer: DevSigned, storageOk: true })
      else {
        nondet count = 0.to(MAX_OFFERS).oneOf()
        TransferPlan_gasless_offers(1, { nowMs: wallet.clock, pricesFresh: true,
          balancesFromHost: true, roundDone: true, offerCount: count })
      }
    } else all {
      fees.keys() == Set(1),
      val st = fees.get(1).stage
      if (isOffered(st)) all {
        offersOf(st).contains(1),
        nondet price = 0.to(3).oneOf()
        GaslessFee_choose(1, 1, { ...CHOOSE_OK, pricesPresent: price > 0 }),
      } else all {
        isSubmitting(st),
        match subOf(st) {
          | SBuild => {
              nondet save = BOOLS.oneOf()
              GaslessFee_accept_submit_reply(1, OBuildChecked, { ...JOURNAL_OK, rowOk: save }, wallet.clock)
            }
          | SDevice => GaslessFee_cancel(1)
          | SExecute => {
              nondet answer = expectedOutcomes(SExecute).oneOf()
              GaslessFee_accept_submit_reply(1, answer, JOURNAL_OK, wallet.clock)
            }
        },
      },
    },
  }

  action generalStep = any {
    // environment, host housekeeping, revocation and activity notices
    any {
      // the session, the clock and the site's grant
      all {
        nondet which = 0.to(4).oneOf()
        nondet g = GRANTS.oneOf()
        if (which == 0) envLock
        else if (which == 1) envUnlock
        else if (which == 2) envDropCore
        else if (which == 3) envTick
        else envSetGrant(g),
      },
      // the host's housekeeping on a plan it holds
      all {
        livePlansExist,
        nondet p = recentPlans.oneOf()
        nondet which = 0.to(3).oneOf()
        if (which == 0) envPlanPanics(p)
        else if (which == 1) TransferPlan_cancel(p)
        else if (which == 2) TransferPlan_close(p)
        else TransferPlan_price_with(p),
      },
      // revocation and activity notices
      all {
        nondet which = 0.to(5).oneOf()
        nondet account = ACCOUNTS.oneOf()
        nondet resolves = BOOLS.oneOf()
        nondet trusted = BOOLS.oneOf()
        nondet readable = BOOLS.oneOf()
        nondet reply = Set(ScanReading, ScanTransport, ScanIncomplete).oneOf()
        nondet chain = CHAINS.oneOf()
        nondet nowMs = Set(wallet.clock - 1, wallet.clock, wallet.clock + 1).oneOf()
        if (which == 0) WalletCore_prepare_revoke(account, { resolves: resolves, trusted: trusted, logReadable: readable })
        else if (which == 1) AllowanceRevoke_next_calls
        else if (which == 2) AllowanceRevoke_accept(reply)
        else if (which == 3) AllowanceRevoke_restart
        else if (which == 4) all { livePlanCount < MAX_LIVE_PLANS, AllowanceRevoke_plan(chain) }
        else WalletCore_take_activity_notices(account, nowMs),
      },
    },

    // preparation, while the host holds fewer than MAX_LIVE_PLANS open plans
    all {
    livePlanCount < MAX_LIVE_PLANS,
    any {
      // a well-formed request from a Mainnet vault account, on a chain where STRK is short,
      // seven times in eight; any request and chain otherwise
      nondet draw = 0.to(7).oneOf()
      nondet account = (if (draw > 0) Set(1, 2) else ACCOUNTS).oneOf()
      nondet network = (if (draw > 0) Set(accountInfo(account).network) else Set(Mainnet, Sepolia)).oneOf()
      nondet tokenBundled = (if (draw > 0) Set(true) else BOOLS).oneOf()
      nondet recipientOk = (if (draw > 0) Set(true) else BOOLS).oneOf()
      nondet amountOk = (if (draw > 0) Set(true) else BOOLS).oneOf()
      nondet chain = (if (draw > 0) Set({ strkShort: true, deployed: true }) else CHAINS).oneOf()
      WalletCore_prepare_transfer({ account: account, network: network, tokenBundled: tokenBundled,
        recipientOk: recipientOk, amountOk: amountOk }, chain),
      any {
      nondet account = ACCOUNTS.oneOf()
      nondet chain = CHAINS.oneOf()
      WalletCore_prepare_deployment(account, chain),
      nondet account = ACCOUNTS.oneOf()
      nondet fits = BOOLS.oneOf()
      nondet chain = CHAINS.oneOf()
      WalletCore_prepare_recovery(account, fits, chain),
      nondet account = ACCOUNTS.oneOf()
      nondet hash = store.act.map(r => r.hash).union(Set(0, 9999)).oneOf()
      WalletCore_refresh_activity(account, hash),
      nondet member = ACCOUNTS.oneOf()
      nondet scoped = BOOLS.oneOf()
      nondet proof = BOOLS.oneOf()
      nondet pool = BOOLS.oneOf()
      nondet allowances = BOOLS.oneOf()
      nondet chain = CHAINS.oneOf()
      TransferPlan_for_site({ member: member, multisigScoped: scoped, proof: proof, pool: pool,
        allowances: allowances }, chain),
      },
    },
    },

    // plan: a host reply of any kind and id, drawn seven times in eight from the reply that
    // moves the step forward (its kind, the outstanding id)
    all {
      livePlansExist,
      nondet p = recentPlans.oneOf()
      nondet hostDraw = 0.to(7).oneOf()
      val wellBehaved = hostDraw > 0
      nondet kind = (if (hostDraw > 1) expectedKinds(plans.get(p).stage)
                     else if (hostDraw == 1) stepKinds(plans.get(p).stage)
                     else REPLY_KINDS).oneOf()
      nondet id = (if (wellBehaved) Set(plans.get(p).outstanding)
                   else Set(plans.get(p).outstanding - 1, plans.get(p).outstanding, plans.get(p).outstanding + 1)).oneOf()
      nondet answer = DEV_ANSWERS.oneOf()
      nondet storageOk = BOOLS.oneOf()
      TransferPlan_advance(p, { kind: kind, id: id, answer: answer, storageOk: storageOk }),
    },

    // gasless: an offer round for a reviewed plan, or the host driving a fee object
    any {
    all {
      recentPlans.exists(p => gaslessBasis(plans.get(p))),
      nondet p = recentPlans.oneOf()
      nondet draw = 0.to(7).oneOf()
      nondet nowMs = (if (draw > 0) Set(wallet.clock) else Set(wallet.clock - 1, wallet.clock, wallet.clock + 1)).oneOf()
      nondet pricesFresh = (if (draw > 0) Set(true) else BOOLS).oneOf()
      nondet balances = (if (draw > 0) Set(true) else BOOLS).oneOf()
      nondet roundDone = (if (draw > 0) Set(true) else BOOLS).oneOf()
      nondet count = (if (draw > 0) Set(MAX_OFFERS) else 0.to(MAX_OFFERS)).oneOf()
      TransferPlan_gasless_offers(p, { nowMs: nowMs, pricesFresh: pricesFresh,
        balancesFromHost: balances, roundDone: roundDone, offerCount: count }),
    },
    all {
      fees.keys().exists(f => fees.get(f).stage != FSpent),
      nondet f = recentFees.oneOf()
      any {
        all {
          fees.get(f).stage == FOffering,
          nondet draw = 0.to(7).oneOf()
          nondet more = (if (draw > 0) Set(false) else BOOLS).oneOf()
          nondet n = 0.to(MAX_OFFERS).oneOf()
          GaslessFee_accept_offer_reply(f, if (more) OfferMore else OfferDone(n)),
        },
        all {
          isOffered(fees.get(f).stage),
          nondet draw = 0.to(7).oneOf()
          // an offer the round made seven times in eight; any offer id otherwise
          nondet offer = (if (draw > 0 and offersOf(fees.get(f).stage) != Set()) offersOf(fees.get(f).stage)
                          else 0.to(MAX_OFFERS + 1)).oneOf()
          nondet input = (if (draw > 0) Set(CHOOSE_OK) else CHOOSE_INPUTS).oneOf()
          GaslessFee_choose(f, offer, input),
        },
        GaslessFee_resume(f),
        all {
          isSubmitting(fees.get(f).stage),
          nondet draw = 0.to(7).oneOf()
          nondet outcome = (if (draw > 0) expectedOutcomes(subOf(fees.get(f).stage)) else SUBMIT_OUTCOMES).oneOf()
          // the journal writes succeed three times in four; any outcome otherwise
          nondet journalDraw = 0.to(3).oneOf()
          nondet journal = (if (journalDraw > 0) Set(JOURNAL_OK) else JOURNALS).oneOf()
          // As at offer and device time, the host supplies its current wall clock.
          GaslessFee_accept_submit_reply(f, outcome, journal, wallet.clock),
        },
        GaslessFee_cancel(f),
        all {
          isSubmitting(fees.get(f).stage),
          relayDevicePending(plans.get(fees.get(f).plan)),
          nondet kind = Set(RDevice, RDeviceFailure, RRetryDevice, RConfirm).oneOf()
          nondet answer = DEV_ANSWERS.oneOf()
          nondet nowMs = Set(wallet.clock - 1, wallet.clock, wallet.clock + 1).oneOf()
          nondet draw = 0.to(7).oneOf()
          nondet journal = (if (draw > 1) Set(JOURNAL_OK) else JOURNALS).oneOf()
          GaslessFee_advance_device(f, { kind: kind, id: 0, answer: answer, storageOk: true }, nowMs, journal),
        },
      },
    },
    },
  }

  // Bias the initial draw toward an eligible account, then stay with that
  // review three draws in four when enabled. The full host remains available
  // at every step, including interleavings, bad replies and storage failures.
  action step = any {
    all {
      plans.keys() == Set(),
      nondet account = Set(1, 2).oneOf()
      WalletCore_prepare_transfer({ account: account, network: Mainnet, tokenBundled: true,
        recipientOk: true, amountOk: true }, { strkShort: true, deployed: true }),
    },
    any { followGasless, any { followGasless, generalStep } },
  }

  // ---------------------------------------------------------------- invariants

  /// A signature made outside the plan's session, or for a site whose grant is gone, lets a
  /// locked or disconnected wallet move funds.
  invariant signatures_only_in_current_session: bool =
    ghost.signEvents.forall(e => {
      // Check the signing-time snapshot against the original plan. A later
      // lock or grant change must not invalidate an earlier signature.
      val pl = plans.get(e.plan)
      e.unlocked and e.epoch == e.generation and e.grantOk
        and e.core == pl.core and e.epoch == pl.generation
        and (not(pl.origin) or e.grant == Names(pl.account))
    }) and plans.keys().forall(p => signaturesMade(plans.get(p)) > 0 implies
      ghost.signEvents.exists(e => e.plan == p))

  /// A gasless choice made in a stale session lets a lock since prepare_transfer still spend.
  invariant gasless_choice_only_in_current_session: bool =
    ghost.chooseEvents.forall(e => e.unlocked and e.epoch == e.generation and e.grantOk)

  /// An execute handed out without its relay and activity rows leaves a paid execution the
  /// wallet cannot reconcile and does not guard against a second signature.
  invariant executable_gasless_is_journaled: bool =
    fees.keys().forall(f => {
      val s = fees.get(f).stage
      val executes = isPaused(s) or (isSubmitting(s) and subOf(s) == SExecute)
      (executes or ghost.submittedFees.contains(f)) implies
        (store.relayLog.contains(f) and ghost.signedFees.contains(f))
    })

  /// A plan taken for gasless that also hands out its STRK write pays for the transfer twice.
  invariant gasless_and_strk_paths_exclusive: bool =
    plans.keys().forall(p => {
      val pl = plans.get(p)
      // A choice permanently consumes the STRK review, even if the build
      // later fails or the fee object is spent.
      val chosen = ghost.chooseEvents.exists(e => e.plan == p)
      (chosen == (pl.gasRun != Idle)) and
        (chosen implies (not(pl.deployHanded or pl.invokeHanded or ghost.ordinaryWrites.contains(p))
          and (pl.stage == PClosed or relaying(pl))))
    }) and fees.keys().forall(f => {
      val fe = fees.get(f)
      (isSubmitting(fe.stage) or isPaused(fe.stage) or ghost.signedFees.contains(f))
        implies plans.get(fe.plan).gasRun != Idle
    })

  /// Two relay submissions from one reviewed plan send the transfer twice.
  invariant one_gasless_submission_per_plan: bool =
    ghost.submissionCount == ghost.submittedFees.size() and
      plans.keys().forall(p => fees.keys().filter(f => {
        val fe = fees.get(f)
        // Count a live build or paused retry too, before a second relay can succeed.
        fe.plan == p and (isSubmitting(fe.stage) or isPaused(fe.stage)
          or ghost.signedFees.contains(f) or ghost.submittedFees.contains(f))
      }).size() <= 1)

  /// A relay the wallet accepted but whose plan still reads Ended tells the site the send
  /// failed when it was paid and broadcast.
  invariant submitted_relay_reflected_in_run: bool =
    ghost.submittedFees.forall(f => plans.get(fees.get(f).plan).gasRun == Submitted(txHash(f)))

  /// Two activity rows for one gasless execution show the user a duplicate send.
  invariant one_row_per_gasless_execution: bool =
    fees.keys().forall(f => {
      val fe = fees.get(f)
      val rows = store.act.filter(r => r.src == FromFee(f))
      // Partial journal writes have no row. A successful journal must keep
      // exactly one row on the original account across settlement.
      rows.size() == (if (ghost.signedFees.contains(f)) 1 else 0) and
        rows.forall(r => r.account == plans.get(fe.plan).account and
          (if (r.relay) r.hash == msgHash(f) and fe.journaled == Journaled(r.hash)
           else r.hash == txHash(f) and fe.journaled == NotJournaled and ghost.submittedFees.contains(f)))
    })

  /// Two live relay executions for one account let a second gasless signature spend while the
  /// first may still run.
  invariant at_most_one_live_relay_per_account: bool =
    ACCOUNTS.forall(a =>
      activity(a).filter(r => r.relay and wallet.clock < r.deadline).size() <= 1) and
    // An early expiry or a missing relay marker must not hide a live execution.
    fees.keys().forall(f => {
      val fe = fees.get(f)
      fe.journaled != NotJournaled implies
        activity(plans.get(fe.plan).account).exists(r => r.src == FromFee(f) and r.relay
          and r.deadline == r.submittedAt + RELAY_WINDOW and r.submittedAt <= wallet.clock)
    })

  /// Gasless offered to an ineligible plan (proof, pool lane, multisig, gated or undeployed
  /// account, disabled route) signs something the relay must not carry.
  invariant gasless_offers_only_for_eligible_plans: bool =
    fees.keys().forall(f => {
      val pl = plans.get(fees.get(f).plan)
      and {
        pl.strkShort,
        pl.deployed,
        not(pl.proof),
        not(pl.pool),
        not(pl.recovery),
        routeReady(pl.network),
        accountInfo(pl.account).vault,
        accountInfo(pl.account).gateOk,
        gaslessV2(pl.signer),
        pl.kind == KTransfer or (pl.kind == KInvoke and pl.origin),
      }
    })

  /// A pending write needs an interruption report unless that exact write
  /// was definitively refused and best-effort removal failed (PlanHost::drop_pending).
  invariant pending_row_implies_interrupted_report: bool =
    store.act.forall(r => match r.src {
      | FromFee(_) => true
      | FromPlan(p) => {
          val pl = plans.get(p)
          val report = interruptedFailure(p, pl)
          // After an automatic deployment the invoke takes precedence, even
          // when recording the accepted deployment failed and its row is stale.
          val invoke = r.hash == invokeHash(p)
          val expected =
            if (invoke or pl.invokeHanded) IFSubmissionIndeterminate(invokeHash(p))
            else if (pl.kind == KDeployment) IFSubmissionIndeterminate(deployHash(p))
            else IFDeploymentUnconfirmed(deployHash(p))
          (pl.stage == PClosed and r.status == RowPending) implies
            (r.account == pl.account and (invoke or r.hash == deployHash(p)) and
              (if (ghost.failedDrops.contains((p, r.hash)))
                 report != IFSubmissionIndeterminate(r.hash) and report != IFDeploymentUnconfirmed(r.hash)
               else report == expected))
        }
    })

  /// An out-of-order reply that leaves the plan open lets a stale or duplicated host reply
  /// drive a signing step.
  invariant out_of_order_closes_plan: bool =
    ghost.outOfOrder.forall(p => plans.get(p).stage == PClosed)

  /// NotFound must preserve both the reviewed plan and its fee handle.
  invariant not_found_choice_changes_nothing: bool =
    not(ghost.notFoundChanged or ghost.invalidChoiceTaken)

  /// A failure notice handed out twice alarms the user twice for one send.
  invariant notices_delivered_at_most_once: bool =
    not(ghost.noticeRepeated) and store.act.forall(r =>
      (r.notice == NoticeDelivered) == ghost.noticeHandouts.contains(noticeKey(r)))

  /// A gasless run that leaves Submitted or Ended reports a send's fate twice, or falls back
  /// to STRK after a refusal.
  invariant gasless_run_final_is_absorbing: bool =
    ghost.runFinal.forall(p => isFinalRun(plans.get(p).gasRun))

  /// A cleanup that leaves a gasless run Running keeps signing for a site whose page is gone.
  invariant cleanup_ends_running_send: bool =
    ghost.cleaned.forall(p => plans.get(p).gasRun != Running)

  /// A cancelled Ledger submission that still submits spends after the user cancelled.
  invariant cancelled_gasless_never_submits: bool =
    ghost.cancelled.forall(f => {
      val fe = fees.get(f)
      val pl = plans.get(fe.plan)
      fe.stage == FSpent and not(ghost.submittedFees.contains(f))
        and pl.stage == PClosed and pl.gasRun == Ended and fe.journaled == NotJournaled
        and not(store.act.exists(r => r.src == FromFee(f)))
    })

  /// Cancelling after the signature was accepted would drop a relay answer the wallet must settle.
  invariant accepted_signature_not_cancelled: bool =
    ghost.cancelled.forall(f => {
      val pl = plans.get(fees.get(f).plan)
      pl.device and signaturesMade(pl) == 0 and not(store.relayLog.contains(f))
        and not(ghost.signedFees.contains(f))
    }) and ghost.signedFees.forall(f =>
      // Check that cancellation is disabled immediately after acceptance,
      // even in a trace where the host never asks to cancel.
      not(relaying(plans.get(fees.get(f).plan))))

  // ---------------------------------------------------------------- observations

  /// The relay accepted a gasless execution.
  observation gasless_relay_submitted: bool =
    plans.keys().exists(p => match gaslessRun(p) { | Submitted(_) => true | _ => false })

  /// A gasless run ended without the relay's hash, its plan closed.
  observation gasless_run_ended: bool =
    plans.keys().exists(p => endState(plans.get(p)).gasRun == Ended and endState(plans.get(p)).closed)

  /// An execute repeat is held until its pause is over.
  observation gasless_paused: bool = fees.keys().exists(f => isPaused(fees.get(f).stage))

  /// A Ledger relay signature waits on the device.
  observation ledger_relay_awaiting_device: bool = plans.keys().exists(p => relayDevicePending(plans.get(p)))

  /// The relay log holds a signed message with no activity row beside it.
  observation journal_left_partial: bool =
    fees.keys().exists(f => store.relayLog.contains(f) and not(store.act.exists(r => r.src == FromFee(f))))

  /// A choice took the plan and then failed its token or start checks.
  observation choice_consumed_plan: bool = ghost.choiceSpentAfterTake

  /// An out-of-order reply closed a plan.
  observation plan_closed_out_of_order: bool = ghost.outOfOrder.size() > 0

  /// A plan stopped after its invoke may have left.
  observation invoke_outcome_indeterminate: bool =
    plans.keys().exists(p => plans.get(p).stage == PClosed and plans.get(p).invokeHanded)

  /// A plan stopped after its automatic deployment may have left.
  observation deployment_unconfirmed: bool =
    plans.keys().exists(p => match interruptedFailure(p, plans.get(p)) {
      | IFDeploymentUnconfirmed(_) => plans.get(p).stage == PClosed
      | _ => false
    })

  /// A gateway refusal proved a signed write unsent.
  observation write_refused_not_sent: bool =
    plans.keys().exists(p => plans.get(p).stage == PClosed and signaturesMade(plans.get(p)) > 0
      and interruptedFailure(p, plans.get(p)) == IFNone)

  /// The node accepted a plan's invoke.
  observation invoke_accepted: bool = plans.keys().exists(p => acceptedInvoke(p, plans.get(p)) >= 0)

  /// An accepted row waits for its fee to be read.
  observation accepted_row_awaiting_fee: bool = ACCOUNTS.exists(a => activityFeeBackfill(a).size() > 0)


  /// A recovery plan reached its review.
  observation recovery_reviewed: bool = plans.keys().exists(p => recoveryReview(plans.get(p)))

  /// A failure notice was handed to the host.
  observation failure_notice_delivered: bool = store.act.exists(r => r.notice == NoticeDelivered)

  /// A session check found the site's grant gone.
  observation site_grant_lost: bool = plans.keys().exists(p => grantLost(p))

  /// A revocation produced its plan.
  observation revoke_planned: bool = ghost.revokePlanned

  /// A Ledger gasless submission was cancelled before its signature.
  observation ledger_gasless_cancelled: bool = ghost.cancelled.size() > 0

  /// An offer round finished with no offer.
  observation offer_round_empty: bool =
    fees.keys().exists(f => fees.get(f).stage == FOffered(Set()))

  /// A journaled relay row took its transaction hash.
  observation relay_row_settled: bool =
    store.act.exists(r => match r.src { | FromFee(_) => not(r.relay) | _ => false })

  // Exercise the interleaving that short random traces can miss. Both
  // offers and both builds exist before the first execute is journaled.
  run overlappingBuildsTest = init
    .then(TransferPlan_for_site({ member: 1, multisigScoped: false, proof: false, pool: false, allowances: false },
      { strkShort: true, deployed: true }))
    .then(TransferPlan_advance(1, { kind: RStart, id: 0, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_advance(1, { kind: RRpcOk, id: 1, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_gasless_offers(1, { nowMs: 0, pricesFresh: true, balancesFromHost: true, roundDone: true, offerCount: 1 }))
    .then(GaslessFee_choose(1, 1, CHOOSE_OK))
    .then(TransferPlan_for_site({ member: 1, multisigScoped: false, proof: false, pool: false, allowances: false },
      { strkShort: true, deployed: true }))
    .then(TransferPlan_advance(2, { kind: RStart, id: 0, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_advance(2, { kind: RRpcOk, id: 1, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_gasless_offers(2, { nowMs: 0, pricesFresh: true, balancesFromHost: true, roundDone: true, offerCount: 1 }))
    .then(GaslessFee_choose(2, 1, CHOOSE_OK))
    .then(GaslessFee_accept_submit_reply(1, OBuildChecked, JOURNAL_OK, 0))
    .then(GaslessFee_accept_submit_reply(2, OBuildChecked, JOURNAL_OK, 0))
    .expect(at_most_one_live_relay_per_account and relayPending(store.act, 1, wallet.clock)
      and isSubmitting(fees.get(1).stage) and fees.get(2).stage == FSpent)

  run heldOffer = init
    .then(TransferPlan_for_site({ member: 1, multisigScoped: false, proof: false, pool: false, allowances: false },
      { strkShort: true, deployed: true }))
    .then(TransferPlan_advance(1, { kind: RStart, id: 0, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_advance(1, { kind: RRpcOk, id: 1, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_gasless_offers(1, { nowMs: 0, pricesFresh: true, balancesFromHost: true, roundDone: true, offerCount: 1 }))

  run mismatchedOfferTest = heldOffer
    .then(GaslessFee_choose(1, 1, { ...CHOOSE_OK, tokenMatches: false }))
    .expect(not_found_choice_changes_nothing and gaslessBasis(plans.get(1)) and fees.get(1).stage == FOffered(Set(1)))
    .then(GaslessFee_choose(1, 1, CHOOSE_OK))
    .expect(isSubmitting(fees.get(1).stage))

  run dispatchedWrite = heldOffer
    .then(TransferPlan_advance(1, { kind: RConfirm, id: 1, answer: DevSigned, storageOk: true }))

  run refusedCleanupTest = dispatchedWrite
    .then(TransferPlan_advance(1, { kind: RRpcRefused, id: 2, answer: DevSigned, storageOk: false }))
    .expect(pending_row_implies_interrupted_report and interruptedFailure(1, plans.get(1)) == IFNone
      and store.act.exists(r => r.src == FromPlan(1) and r.status == RowPending))

  run ambiguousWriteTest = dispatchedWrite
    .then(TransferPlan_advance(1, { kind: RTransport, id: 2, answer: DevSigned, storageOk: false }))
    .expect(pending_row_implies_interrupted_report and ghost.failedDrops == Set()
      and interruptedFailure(1, plans.get(1)) == IFSubmissionIndeterminate(invokeHash(1)))

  run consumedChoiceTest = heldOffer
    .then(GaslessFee_choose(1, 1, { ...CHOOSE_OK, pricesPresent: false }))
    .expect(choice_consumed_plan and fees.get(1).stage == FSpent)

  run chosenOffer = heldOffer.then(GaslessFee_choose(1, 1, CHOOSE_OK))

  run submittedRelayTest = chosenOffer
    .then(GaslessFee_accept_submit_reply(1, OBuildChecked, JOURNAL_OK, 0))
    .then(GaslessFee_accept_submit_reply(1, OSubmitted, JOURNAL_OK, 0))
    .expect(gasless_relay_submitted and relay_row_settled)

  run partialJournalTest = chosenOffer
    .then(GaslessFee_accept_submit_reply(1, OBuildChecked, { ...JOURNAL_OK, rowOk: false }, 0))
    .expect(journal_left_partial and fees.get(1).stage == FSpent)

  run deviceReview = init
    .then(WalletCore_prepare_transfer({ account: 2, network: Mainnet, tokenBundled: true,
      recipientOk: true, amountOk: true }, { strkShort: true, deployed: true }))
    .then(TransferPlan_advance(1, { kind: RStart, id: 0, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_advance(1, { kind: RRpcOk, id: 1, answer: DevSigned, storageOk: true }))

  run emptyOfferRoundTest = deviceReview
    .then(TransferPlan_gasless_offers(1, { nowMs: 0, pricesFresh: true, balancesFromHost: true, roundDone: true, offerCount: 0 }))
    .expect(offer_round_empty and gaslessBasis(plans.get(1)))

  run cancelDeviceRelayTest = deviceReview
    .then(TransferPlan_gasless_offers(1, { nowMs: 0, pricesFresh: true, balancesFromHost: true, roundDone: true, offerCount: 1 }))
    .then(GaslessFee_choose(1, 1, CHOOSE_OK))
    .then(GaslessFee_accept_submit_reply(1, OBuildChecked, JOURNAL_OK, 0))
    .expect(ledger_relay_awaiting_device)
    .then(GaslessFee_cancel(1))
    .expect(ledger_gasless_cancelled and cancelled_gasless_never_submits and accepted_signature_not_cancelled)

  run liveRelay = chosenOffer.then(GaslessFee_accept_submit_reply(1, OBuildChecked, JOURNAL_OK, 0))

  run retrySettlesOnceTest = liveRelay
    .expect(signatures_only_in_current_session and at_most_one_live_relay_per_account)
    .then(GaslessFee_accept_submit_reply(1, ORetry, JOURNAL_OK, 0))
    .then(GaslessFee_resume(1))
    .then(GaslessFee_accept_submit_reply(1, OSubmitted, JOURNAL_OK, 0))
    .expect(ghost.submissionCount == 1 and one_gasless_submission_per_plan
      and relay_row_settled and one_row_per_gasless_execution)

  run repeatNoticeTest = dispatchedWrite.then(envTick)
    .then(WalletCore_take_activity_notices(1, 1))
    .then(WalletCore_take_activity_notices(1, 1))
    .expect(failure_notice_delivered and notices_delivered_at_most_once)

  run deviceAcceptedTest = deviceReview
    .then(TransferPlan_gasless_offers(1, { nowMs: 0, pricesFresh: true, balancesFromHost: true, roundDone: true, offerCount: 1 }))
    .then(GaslessFee_choose(1, 1, CHOOSE_OK))
    .then(GaslessFee_accept_submit_reply(1, OBuildChecked, JOURNAL_OK, 0))
    .then(GaslessFee_advance_device(1, { kind: RDevice, id: 0, answer: DevSigned, storageOk: true }, 0, JOURNAL_OK))
    .expect(ghost.signedFees.contains(1) and accepted_signature_not_cancelled)

  run unknownOfferTest = heldOffer
    .then(GaslessFee_choose(1, 0, CHOOSE_OK))
    .expect(not_found_choice_changes_nothing and gaslessBasis(plans.get(1)))
    .then(GaslessFee_choose(1, 1, CHOOSE_OK))
    .expect(isSubmitting(fees.get(1).stage) and gasless_and_strk_paths_exclusive)

  run replacedReviewTest = heldOffer
    .then(TransferPlan_advance(1, { kind: RRetryEstimate, id: 1, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_advance(1, { kind: RRpcOk, id: 2, answer: DevSigned, storageOk: true }))
    .then(GaslessFee_choose(1, 1, CHOOSE_OK))
    .expect(not_found_choice_changes_nothing and plans.get(1).gasRun == Idle
      and gaslessBasis(plans.get(1)) and fees.get(1).stage == FOffered(Set(1)))

  run failedChoiceCannotConfirmTest = heldOffer
    .then(GaslessFee_choose(1, 1, { ...CHOOSE_OK, ceilingOk: false }))
    .expect(gasless_and_strk_paths_exclusive and plans.get(1).stage == PClosed
      and plans.get(1).gasRun == Ended)

  run deployingTransfer = init
    .then(WalletCore_prepare_transfer({ account: 1, network: Mainnet, tokenBundled: true,
      recipientOk: true, amountOk: true }, { strkShort: false, deployed: false }))
    .then(TransferPlan_advance(1, { kind: RStart, id: 0, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_advance(1, { kind: RRpcOk, id: 1, answer: DevSigned, storageOk: true }))
    .then(TransferPlan_advance(1, { kind: RConfirm, id: 1, answer: DevSigned, storageOk: true }))

  run interruptedDeploymentTest = deployingTransfer.then(TransferPlan_cancel(1))
    .expect(pending_row_implies_interrupted_report
      and interruptedFailure(1, plans.get(1)) == IFDeploymentUnconfirmed(deployHash(1)))

  run staleDeploymentRowTest = deployingTransfer
    .then(TransferPlan_advance(1, { kind: RRpcOk, id: 2, answer: DevSigned, storageOk: false }))
    .then(TransferPlan_cancel(1))
    .expect(pending_row_implies_interrupted_report
      and interruptedFailure(1, plans.get(1)) == IFSubmissionIndeterminate(invokeHash(1)))
}
