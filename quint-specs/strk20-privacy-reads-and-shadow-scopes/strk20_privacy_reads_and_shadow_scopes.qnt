module strk20_privacy_reads_and_shadow_scopes {
  // Model of bramble-core privacy reads and STRK20 shadow scopes:
  //   * routing (config.rs): the bundled catalog, parsed once, and the debug-only discovery
  //     override table OVERRIDES (config.rs:160);
  //   * the FFI PrivacyReadPlan wrapper (plan.rs) around an abstract wallet_core read plan whose
  //     stages (chain id, pool key, preflight, discovery, pool fee) follow the plan's contract;
  //   * the core-wide pool key cache (plan.rs:86);
  //   * the vault's shadow_account_scopes list and upsert_scope (shadow.rs:321);
  //   * the shadow balance read machine (shadow_balances.rs) behind Strk20ShadowBalanceRead;
  //   * the shadow commitment read (shadow_commitment.rs).
  // Assumptions: one wallet core, one live plan, one live shadow read and one live commitment
  // read at a time (a new prepare replaces the caller's handle). Time is the host monotonic clock.

  // ===================================================================== constants
  pure val U64_MAX: int = 18446744073709551615
  /// shadow_balances.rs:50
  pure val SCAN_NONCES: int = 16
  /// shadow_balances.rs:52
  pure val BALANCE_READ_CONCURRENCY: int = 4
  /// shadow_balances.rs:54
  pure val SHADOW_MAX_ATTEMPTS: int = 3
  /// shadow_balances.rs:56
  pure val WINDOW_ID: int = 1
  /// bundled routing limits maxServiceAttempts = 3
  pure val MAX_SERVICE_ATTEMPTS: int = 3
  /// proof_host.rs:23
  pure val RPC_TIMEOUT_MS: int = 30000
  /// bundled routing limits discoveryMs = 60000
  pure val DISCOVERY_BUDGET_MS: int = 60000
  /// vault_rules.rs:37 sets 128; scaled down so simulation reaches the limit.
  pure val MAX_SHADOW_SCOPES: int = 3
  /// vault_rules.rs:38 sets 64; scaled down so simulation reaches the limit.
  pure val MAX_SHADOW_NONCES: int = 4
  pure val MAINNET_ANONYMIZER: int = 10
  pure val OLD_ANONYMIZER: int = 11
  pure val MAIN_POOL: int = 403
  pure val ALT_POOL: int = 5
  pure val OWN_POOL_KEY: int = 999
  pure val OTHER_POOL_KEY: int = 777
  /// Bound on the environment's lock/unlock cycles, to keep traces finite.
  pure val MAX_EPOCH: int = 4

  // ===================================================================== types
  type Network = Mainnet | Sepolia
  type BuildMode = DebugBuild | ReleaseBuild
  type Url = UrlBundled | UrlExample | UrlExampleRoot | UrlPlainHttp | UrlCredentials | UrlQuery | UrlTrailingSlash
  type UrlArg = ClearOverride | SetUrl(Url)
  type OverrideEntry = NoOverride | Override(Url)
  type RouteEntry = { network: Network, ohttp: bool, url: Url, pool: int }
  type Route = { discovery: Url, pool: int }
  type RouteView = NoRoute | Routed(Route)
  type PoolView = NoPool | SomePool(int)
  type Routing = { build: BuildMode, catalog: List[RouteEntry], overrides: Network -> OverrideEntry }

  type AccountInfo = { network: Network, ledger: bool }
  type Grant = OwnSweep | SiteGrant(str)
  type Session = { alive: bool, unlocked: bool, epoch: int, grants: Set[(str, str)], multisigKeyOk: bool, clock: int }

  type Token = { id: str, address: int }

  // The wallet_core plan's preflight check is folded into the pool key stage's verdict.
  type Stage = SChain | SPoolKey | SDiscovery | SFee
  type Pending = { stage: Stage, id: int, attempt: int }
  type Asleep = { stage: Stage, attempt: int }
  type Cursor = Unstarted | Awaiting(Pending) | Sleeping(Asleep) | Closed
  type Failure = FWrongChain | FOtherWallet | FRegistrationUnchecked | FRateLimited | FServiceUnavailable | FPoolReadFailed | FLocked
  type PrivacyStateRec = { accountId: str, network: Network, registered: bool, balances: List[str] }
  type PlanResult = NoResult | StepRequest(Pending) | StepWait | StepFinished(PrivacyStateRec) | StepFailed(Failure) | ErrOutOfOrder | ErrPlanClosed | ErrLocked
  type PlanAccount = SoftwareAcct(str) | MultisigAcct(str)
  type PlanMode = ReadMode | DisclosureMode | BareMode
  type Plan = {
    account: PlanAccount,
    accountId: str,
    network: Network,
    generation: int,
    mode: PlanMode,
    curated: Set[str],
    discovery: Url,
    cursor: Cursor,
    nextId: int,
    registered: bool,
    held: List[str],
    visited: List[Stage],
    result: PlanResult,
    canceled: bool,
  }
  type PlanSlot = NoPlan | APlan(Plan)
  type ReplyKind = RStart | RRpc | RHttp | RTransport | RWaitElapsed
  type Outcome = OGood | OAlt | OBad | OThrottled
  /// slept: the host slept before WaitElapsed; compliantPost: the host honored the Post contract.
  type Reply = { kind: ReplyKind, id: int, outcome: Outcome, slept: bool, compliantPost: bool }
  type PlanAdvance = { plan: Plan, tracked: Set[str] }

  type PoolSpelling = { value: int, padded: bool }
  type PoolKeyId = { chain: Network, pool: int, address: str }

  type OptNonce = NoNonce | SomeNonce(int)
  type Scope = { account: str, chain: Network, pool: int, anonymizer: int, origin: str, label: str, nonces: List[int] }
  type UpsertResult = UpsertOk(List[Scope]) | UpsertFull
  type Acting = { accountId: str, generation: int, network: Network }
  type NoticeKind = NoNotice | NoticeNoAnonymizer | NoticeRecordLimit
  type ScopeListing = { scope: Scope, current: bool }

  type AnonOpt = NoAnonymizer | SomeAnonymizer(int)
  type SweepNonces = ScanDefault | Sweep(Set[int])
  type Target = { wanted: Set[int], recorded: Set[int], unlisted: Set[int] }
  type TargetResult = TargetOk(Target) | AnonymizerChanged | ScopeNotRecorded
  type Window = { lo: int, hi: int }
  type Info = { nonce: int, deployed: bool }
  type Balance = { tokenId: str, balance: int }
  type Entry = { nonce: int, deployed: bool, recorded: bool, balances: List[Balance] }
  type SPhase = SWindows({ win: int, attempt: int }) | SBalances({ info: int, fromIdx: int }) | SOver
  type ShadowRefusal = RUnavailable | RShape | RNonceOutOfRange
  type SError = EBalancesUnavailable | EInvalidBalance | EUnlisted(ShadowRefusal)
  type OptError = NoErr | SomeErr(SError)
  type SStep = SNoStep | SReadStep({ ids: List[int], delay: int }) | SDone({ accounts: List[Entry], unlisted: Set[int] }) | SFailed(SError)
  type SRead = {
    accountId: str,
    generation: int,
    anonymizer: int,
    sourceNonces: Set[int],
    windows: List[Window],
    tokens: List[Token],
    target: Target,
    infos: List[Info],
    read: List[int],
    accounts: List[Entry],
    phase: SPhase,
    lastStep: SStep,
    tokenReadFailed: bool,
    // ghost: the lock epoch under which start or answer last ran.
    lastStepEpoch: int,
  }
  type SReadSlot = NoShadowRead | AShadowRead(SRead)
  type Offset = { offset: int, deployed: bool }
  type Body = EmptyBody | BalBody(int) | BadUintBody | NodeErrorBody | ThrottleBody | AccountsBody(List[Offset]) | ShapeBody
  type Response = { id: int, body: Body }
  type HostConduct = { waited: bool, toAccountRpc: bool }
  type JudgeResult = JudgedOk(List[Info]) | JudgedRefused(ShadowRefusal)
  type BalanceJudge = BalOk(int) | BalErr(SError)

  type CPhase = CStart | CChain | CRegistration | CIncoming(int) | CDone
  type COutcome = CNotYet | CRequested | CShared | CEnded
  type CRead = {
    accountId: str,
    generation: int,
    network: Network,
    origin: str,
    label: str,
    nonce: OptNonce,
    pool: int,
    phase: CPhase,
    id: int,
    deadline: int,
    outcome: COutcome,
    chainChecked: bool,
    registrationChecked: bool,
    walkComplete: bool,
  }
  type CReadSlot = NoCommitment | ACommitment(CRead)
  type CReply = { kind: ReplyKind, id: int, result: Outcome }
  type CAdvanced = { read: CRead, scopes: List[Scope] }

  type RecordedOpt = NothingRecorded | Recorded({ scope: Scope, nonce: OptNonce })
  type Ghosts = {
    overrideRestored: bool,
    poolKeyReplaced: bool,
    poolKeyWriteDropped: bool,
    resumedAfterClose: bool,
    lastRecorded: RecordedOpt,
  }

  // ===================================================================== domains
  pure val NETWORKS: Set[Network] = Set(Mainnet, Sepolia)
  pure val BOOLS: Set[bool] = Set(true, false)
  pure val URL_ARGS: Set[UrlArg] = Set(ClearOverride, SetUrl(UrlExample), SetUrl(UrlExampleRoot), SetUrl(UrlPlainHttp), SetUrl(UrlCredentials), SetUrl(UrlQuery), SetUrl(UrlTrailingSlash))
  pure val CAT_MAIN: List[RouteEntry] = List({ network: Mainnet, ohttp: false, url: UrlBundled, pool: MAIN_POOL })
  pure val CAT_OHTTP: List[RouteEntry] = List(
    { network: Sepolia, ohttp: true, url: UrlBundled, pool: ALT_POOL },
    { network: Sepolia, ohttp: false, url: UrlPlainHttp, pool: ALT_POOL },
    { network: Mainnet, ohttp: false, url: UrlBundled, pool: MAIN_POOL })
  pure val CAT_BOTH: List[RouteEntry] = List(
    { network: Mainnet, ohttp: false, url: UrlBundled, pool: 0 },
    { network: Mainnet, ohttp: false, url: UrlBundled, pool: MAIN_POOL },
    { network: Sepolia, ohttp: false, url: UrlBundled, pool: ALT_POOL })
  pure val CATALOGS: Set[List[RouteEntry]] = Set(CAT_MAIN, CAT_OHTTP, CAT_BOTH)

  pure val ACCOUNTS: str -> AccountInfo = Map(
    "A" -> { network: Mainnet, ledger: false },
    "L" -> { network: Mainnet, ledger: true },
    "S" -> { network: Sepolia, ledger: false })
  pure val ACCOUNT_PICKS: Set[str] = Set("A", "L", "S", "X")
  pure val ORIGIN_A: str = "https://example.com"
  pure val ORIGIN_B: str = "https://other.org"
  pure val ORIGINS: Set[str] = Set(ORIGIN_A, ORIGIN_B, "bad-origin")
  pure val LABELS: Set[str] = Set("Market", "Other", "")
  pure val NONCE_PICKS: Set[int] = Set(1, 3, 16, 40, U64_MAX - 1, U64_MAX)
  pure val OPT_NONCES: Set[OptNonce] = NONCE_PICKS.map(n => SomeNonce(n)).union(Set(NoNonce))
  pure val GRANT_PICKS: Set[Grant] = Set(OwnSweep, SiteGrant(ORIGIN_A), SiteGrant(ORIGIN_B))
  pure val SWEEP_PICKS: Set[SweepNonces] = Set(ScanDefault, Sweep(Set(1)), Sweep(Set(3)), Sweep(Set(16)), Sweep(Set(U64_MAX)))
  pure val POOL_PICKS: Set[int] = Set(MAIN_POOL, ALT_POOL)
  pure val POOL_SPELLINGS: Set[PoolSpelling] = Set({ value: 5, padded: false }, { value: 5, padded: true }, { value: 6, padded: false })
  pure val PLAN_MODES: Set[PlanMode] = Set(ReadMode, DisclosureMode, BareMode)
  pure val REPLY_KINDS: Set[ReplyKind] = Set(RStart, RRpc, RHttp, RTransport, RWaitElapsed)
  pure val OUTCOMES: Set[Outcome] = Set(OGood, OAlt, OBad, OThrottled)
  pure val CLOCK_STEPS: Set[int] = Set(10000, 40000, 70000)

  /// Tracked tokens in stored order; STRK_ALIAS shares STRK's address.
  pure val TOKEN_ORDER: List[Token] = List(
    { id: "STRK", address: 1 }, { id: "STRK_ALIAS", address: 1 }, { id: "ETH", address: 2 },
    { id: "USDC", address: 3 }, { id: "DAI", address: 4 })
  pure val CURATED: Set[str] = Set("ETH", "USDC")
  pure val TRACKED_INITS: Set[Set[str]] = Set(Set("STRK", "STRK_ALIAS", "ETH", "USDC", "DAI"), Set("STRK", "STRK_ALIAS", "USDC", "DAI"), Set("STRK"), Set())
  /// Discovered balances (token ids) the read reports for a full and a partial discovery.
  pure val HELD_FULL: List[str] = List("STRK", "ETH", "DAI")
  pure val HELD_SMALL: List[str] = List("STRK")

  pure val SCOPE_OLD: Scope = { account: "A", chain: Mainnet, pool: MAIN_POOL, anonymizer: OLD_ANONYMIZER, origin: ORIGIN_A, label: "Market", nonces: List(1) }
  pure val SCOPE_CURRENT: Scope = { account: "A", chain: Mainnet, pool: MAIN_POOL, anonymizer: MAINNET_ANONYMIZER, origin: ORIGIN_A, label: "Market", nonces: List(1, U64_MAX) }
  pure val INIT_VAULTS: Set[List[Scope]] = Set(List(), List(SCOPE_OLD), List(SCOPE_CURRENT))

  pure val ALL_BODIES: Set[Body] = Set(EmptyBody, BalBody(0), BalBody(5), BadUintBody, NodeErrorBody, ThrottleBody,
    AccountsBody(List({ offset: 1, deployed: false })),
    AccountsBody(List({ offset: 0, deployed: true }, { offset: 2, deployed: false })),
    AccountsBody(List({ offset: 1000, deployed: false })),
    ShapeBody)
  pure val BALANCE_BODIES: Set[Body] = Set(EmptyBody, BalBody(0), BalBody(5), BadUintBody, NodeErrorBody)
  pure val WINDOW_REPLIES: Set[Body] = Set(ThrottleBody, AccountsBody(List()),
    AccountsBody(List({ offset: 0, deployed: false })),
    AccountsBody(List({ offset: 1, deployed: false })),
    AccountsBody(List({ offset: 0, deployed: true }, { offset: 2, deployed: false })))
  pure val GOOD_BALANCES: Set[Body] = Set(BalBody(0), BalBody(5), BalBody(7))

  // ===================================================================== generic helpers
  pure def minInt(a: int, b: int): int = if (a < b) a else b
  pure def maxInt(a: int, b: int): int = if (a > b) a else b
  pure def listToSet(l: List[int]): Set[int] = l.foldl(Set(), (s, x) => s.union(Set(x)))
  pure def strListToSet(l: List[str]): Set[str] = l.foldl(Set(), (s, x) => s.union(Set(x)))
  pure def sortSet(s: Set[int]): List[int] =
    range(0, s.size()).foldl(List(), (acc, i) =>
      acc.append(s.filter(x => s.filter(y => y < x).size() == i).fold(0, (a, x) => x)))
  pure def insertAt(l: List[int], pos: int, x: int): List[int] =
    l.slice(0, pos).append(x).concat(l.slice(pos, l.length()))

  // ===================================================================== routing (config.rs)
  /// is_service_url: https, no credentials, no query, no trailing slash.
  pure def isServiceUrl(u: Url): bool = u == UrlBundled or u == UrlExample or u == UrlExampleRoot
  /// config::route (config.rs:85-101): drops OHTTP networks, bad URLs and zero pools.
  pure def entryRoutes(e: RouteEntry): bool = not(e.ohttp) and isServiceUrl(e.url) and e.pool != 0
  /// routing().routes looked up by network (bundled, no override).
  pure def bundledRoute(cat: List[RouteEntry], n: Network): RouteView = {
    val rs = cat.select(e => e.network == n and entryRoutes(e))
    if (rs.length() == 0) NoRoute else Routed({ discovery: rs.nth(0).url, pool: rs.nth(0).pool })
  }
  /// config::route_for (config.rs:213): bundled route with the override's discovery URL.
  pure def routeFor(r: Routing, n: Network): RouteView =
    match bundledRoute(r.catalog, n) {
      | NoRoute => NoRoute
      | Routed(rt) =>
        match r.overrides.get(n) {
          | NoOverride => Routed(rt)
          | Override(u) => Routed({ ...rt, discovery: u })
        }
    }
  pure def routeOf(v: RouteView): Route =
    match v { | NoRoute => { discovery: UrlBundled, pool: 0 } | Routed(rt) => rt }
  /// config::configured_pool (config.rs:151): first entry for the network, ohttp ignored.
  pure def configuredPool(cat: List[RouteEntry], n: Network): PoolView = {
    val es = cat.select(e => e.network == n)
    if (es.length() == 0) NoPool else if (es.nth(0).pool == 0) NoPool else SomePool(es.nth(0).pool)
  }
  /// config::check_override (config.rs:184-187).
  pure def checkOverride(cat: List[RouteEntry], n: Network, u: Url): bool =
    bundledRoute(cat, n) != NoRoute and isServiceUrl(u)
  pure def overrideAccepted(cat: List[RouteEntry], n: Network, url: UrlArg): bool =
    match url { | ClearOverride => true | SetUrl(u) => checkOverride(cat, n, u) }
  pure def applySetOverride(ov: Network -> OverrideEntry, n: Network, url: UrlArg): Network -> OverrideEntry =
    ov.put(n, match url { | ClearOverride => NoOverride | SetUrl(u) => Override(u) })
  /// Independent recount: some catalog entry gives the network a plain (non-OHTTP) route.
  pure def catalogHasPlainRoute(cat: List[RouteEntry], n: Network): bool =
    cat.foldl(false, (found, e) => found or (e.network == n and not(e.ohttp) and e.pool != 0 and isServiceUrl(e.url)))

  // ===================================================================== wallet session
  pure def known(a: str): bool = ACCOUNTS.keys().contains(a)
  pure def networkOf(a: str): Network = if (known(a)) ACCOUNTS.get(a).network else Mainnet
  pure def isLedger(a: str): bool = known(a) and ACCOUNTS.get(a).ledger
  pure def grantHolds(grants: Set[(str, str)], a: str, g: Grant): bool =
    match g { | OwnSweep => true | SiteGrant(o) => grants.contains((a, o)) }
  /// plan_viewing_key_bound (wallet_ext.rs:38-60).
  pure def viewingKeyBound(s: Session, gen: int, a: str, g: Grant): bool =
    s.alive and s.unlocked and s.epoch == gen and grantHolds(s.grants, a, g) and known(a)
  /// multisig_viewing_key(generation, binding).
  pure def multisigKeyHeld(s: Session, gen: int): bool =
    s.alive and s.unlocked and s.epoch == gen and s.multisigKeyOk
  pure def isWalletOrigin(o: str): bool = o == ORIGIN_A or o == ORIGIN_B
  pure def isShadowDappName(l: str): bool = l == "Market" or l == "Other"
  pure def validDappName(o: str, l: str): bool = isWalletOrigin(o) and isShadowDappName(l)
  pure def activeAnonymizer(n: Network): AnonOpt = if (n == Mainnet) SomeAnonymizer(MAINNET_ANONYMIZER) else NoAnonymizer

  // ===================================================================== read plan (plan.rs, wallet_ext.rs)
  pure def hasUpkeep(m: PlanMode): bool = m == ReadMode
  pure def isMultisig(a: PlanAccount): bool = match a { | MultisigAcct(_) => true | SoftwareAcct(_) => false }
  pure def planRoute(r: Routing, n: Network, mode: PlanMode): RouteView =
    if (mode == DisclosureMode) bundledRoute(r.catalog, n) else routeFor(r, n)
  pure def newPlan(acct: PlanAccount, accountId: str, n: Network, gen: int, mode: PlanMode, rt: Route, curated: Set[str]): Plan =
    { account: acct, accountId: accountId, network: n, generation: gen, mode: mode, curated: curated,
      discovery: rt.discovery, cursor: Unstarted, nextId: 1, registered: false, held: List(),
      visited: List(), result: NoResult, canceled: false }
  pure def closeWith(p: Plan, r: PlanResult): Plan = { ...p, cursor: Closed, result: r }
  pure def goTo(p: Plan, st: Stage): Plan = {
    val pend = { stage: st, id: p.nextId, attempt: 1 }
    { ...p, cursor: Awaiting(pend), nextId: p.nextId + 1, visited: p.visited.append(st), result: StepRequest(pend) }
  }
  pure def isExpected(st: Stage, k: ReplyKind): bool =
    if (st == SDiscovery) (k == RHttp or k == RTransport) else k == RRpc
  /// The wallet_core plan's verdict on a reply that matches the outstanding request.
  pure def stageOutcome(p: Plan, a: Pending, r: Reply, viewKeyOk: bool): Plan =
    if (r.kind == RTransport) closeWith(p, StepFailed(FServiceUnavailable))
    else if (r.outcome == OThrottled) {
      if (a.attempt < MAX_SERVICE_ATTEMPTS)
        { ...p, cursor: Sleeping({ stage: a.stage, attempt: a.attempt + 1 }), result: StepWait }
      else closeWith(p, StepFailed(if (a.stage == SPoolKey) FRegistrationUnchecked else FRateLimited))
    }
    else if ((a.stage == SPoolKey or a.stage == SDiscovery) and not(viewKeyOk)) closeWith(p, StepFailed(FLocked))
    else if (a.stage == SChain) {
      if (r.outcome == OGood) goTo(p, SPoolKey) else closeWith(p, StepFailed(FWrongChain))
    }
    else if (a.stage == SPoolKey) {
      if (r.outcome == OGood) goTo({ ...p, registered: true }, SDiscovery)
      else if (r.outcome == OAlt) goTo({ ...p, registered: false }, SFee)
      else closeWith(p, StepFailed(FOtherWallet))
    }
    else if (a.stage == SDiscovery) {
      if (r.outcome == OGood) goTo({ ...p, held: HELD_FULL }, SFee)
      else if (r.outcome == OAlt) goTo({ ...p, held: HELD_SMALL }, SFee)
      else closeWith(p, StepFailed(FServiceUnavailable))
    }
    else {
      if (r.outcome == OBad) closeWith(p, StepFailed(FPoolReadFailed))
      else closeWith(p, StepFinished({ accountId: p.accountId, network: p.network, registered: p.registered,
                                       balances: if (p.registered) p.held else List() }))
    }
  /// wallet_core Plan::advance: id and kind matching (OutOfOrder closes), then the stage verdict.
  pure def innerAdvance(p: Plan, r: Reply, viewKeyOk: bool): Plan =
    match p.cursor {
      | Closed => { ...p, result: ErrPlanClosed }
      | Unstarted => if (r.kind == RStart) goTo(p, SChain) else closeWith(p, ErrOutOfOrder)
      | Sleeping(w) =>
        if (r.kind == RWaitElapsed) {
          val pend = { stage: w.stage, id: p.nextId, attempt: w.attempt }
          { ...p, cursor: Awaiting(pend), nextId: p.nextId + 1, result: StepRequest(pend) }
        } else closeWith(p, ErrOutOfOrder)
      | Awaiting(a) =>
        if (not(isExpected(a.stage, r.kind)) or r.id != a.id) closeWith(p, ErrOutOfOrder)
        else stageOutcome(p, a, r, viewKeyOk)
    }
  /// TokenUpkeep::finish (plan.rs:71-79).
  pure def finishUpkeep(st: PrivacyStateRec, curated: Set[str], tracked: Set[str]): { state: PrivacyStateRec, tracked: Set[str] } = {
    val discovered = strListToSet(st.balances)
    val nt = tracked.union(curated.intersect(discovered))
    { state: { ...st, balances: st.balances.select(t => nt.contains(t)) }, tracked: nt }
  }
  /// PrivacyReadPlan::advance_core (plan.rs:153-186).
  pure def advancePlan(p: Plan, r: Reply, alive: bool, msHeld: bool, viewKeyOk: bool, tracked: Set[str]): PlanAdvance =
    if (not(alive)) { plan: closeWith(p, ErrPlanClosed), tracked: tracked }
    else if (isMultisig(p.account) and not(msHeld)) { plan: closeWith(p, ErrLocked), tracked: tracked }
    else {
      val q = innerAdvance(p, r, viewKeyOk)
      match q.result {
        | StepFinished(st) =>
          if (hasUpkeep(q.mode)) {
            val f = finishUpkeep(st, q.curated, tracked)
            { plan: { ...q, result: StepFinished(f.state) }, tracked: f.tracked }
          } else { plan: q, tracked: tracked }
        | _ => { plan: q, tracked: tracked }
      }
    }
  /// The reply kind an honest host gives to the plan's current step.
  pure def honestPlanReplyKind(c: Cursor): ReplyKind =
    match c {
      | Unstarted => RStart
      | Sleeping(_) => RWaitElapsed
      | Awaiting(a) => if (a.stage == SDiscovery) RHttp else RRpc
      | Closed => RRpc
    }
  pure def outstandingId(c: Cursor): int = match c { | Awaiting(a) => a.id | _ => 0 }
  pure def isProgress(r: PlanResult): bool =
    match r {
      | StepRequest(_) => true | StepWait => true | StepFinished(_) => true | StepFailed(_) => true
      | _ => false
    }
  /// PrivacyHost::viewing_key for the plan's account.
  pure def planViewKey(p: Plan, s: Session): bool =
    match p.account {
      | SoftwareAcct(a) => viewingKeyBound(s, p.generation, a, OwnSweep)
      | MultisigAcct(_) => multisigKeyHeld(s, p.generation)
    }
  pure def planOf(slot: PlanSlot): Plan =
    match slot {
      | NoPlan => newPlan(SoftwareAcct(""), "", Mainnet, 0, BareMode, { discovery: UrlBundled, pool: 0 }, Set())
      | APlan(p) => p
    }
  pure def hasPlan(slot: PlanSlot): bool = slot != NoPlan
  /// Must-enforce (types.rs:78-80): for a Post step the host replies Http with the same id,
  /// honoring the POST contract, or TransportFailure.
  pure def postReplyHonored(slot: PlanSlot, r: Reply): bool =
    match planOf(slot).cursor {
      | Awaiting(a) =>
        if (a.stage == SDiscovery) (r.kind == RTransport or (r.kind == RHttp and r.id == a.id and r.compliantPost))
        else true
      | _ => true
    }

  // ===================================================================== pool keys (plan.rs:86-111)
  pure def poolKeyId(chain: Network, pool: PoolSpelling, address: str): PoolKeyId =
    { chain: chain, pool: pool.value, address: address }
  pure def rememberPoolKey(cache: PoolKeyId -> int, alive: bool, chain: Network, pool: PoolSpelling, address: str, key: int): PoolKeyId -> int =
    if (alive) cache.put(poolKeyId(chain, pool, address), key) else cache
  /// remembered_pool_key query.
  pure def rememberedPoolKey(cache: PoolKeyId -> int, alive: bool, chain: Network, pool: PoolSpelling, address: str): int = {
    val id = poolKeyId(chain, pool, address)
    if (alive and cache.keys().contains(id)) cache.get(id) else 0
  }

  // ===================================================================== shadow scopes (shadow.rs)
  pure def sameScope(a: Scope, b: Scope): bool =
    a.account == b.account and a.chain == b.chain and a.pool == b.pool and a.anonymizer == b.anonymizer
    and a.origin == b.origin and a.label == b.label
  /// scope_for (shadow.rs:276): the anonymizer is always the mainnet one.
  pure def scopeFor(a: str, n: Network, pool: int, origin: str, label: str, nonce: OptNonce): Scope =
    { account: a, chain: n, pool: pool, anonymizer: MAINNET_ANONYMIZER, origin: origin, label: label,
      nonces: match nonce { | NoNonce => List() | SomeNonce(x) => List(x) } }
  /// upsert_scope (shadow.rs:321-353).
  pure def upsertScope(records: List[Scope], ns: Scope, nonce: OptNonce): UpsertResult = {
    val idxs = records.indices().filter(i => sameScope(records.nth(i), ns))
    if (idxs.size() == 0) {
      if (records.length() == MAX_SHADOW_SCOPES) UpsertFull else UpsertOk(records.append(ns))
    } else {
      val i = idxs.fold(records.length(), (m, j) => minInt(m, j))
      val scope = records.nth(i)
      match nonce {
        | NoNonce => UpsertOk(records)
        | SomeNonce(n) => {
          val pos = scope.nonces.select(v => v < n).length()
          if (pos < scope.nonces.length() and scope.nonces.nth(pos) == n) UpsertOk(records)
          else if (scope.nonces.length() == MAX_SHADOW_NONCES) UpsertFull
          else UpsertOk(records.replaceAt(i, { ...scope, nonces: insertAt(scope.nonces, pos, n) }))
        }
      }
    }
  }
  pure def isUpsertOk(u: UpsertResult): bool = u != UpsertFull
  pure def upserted(u: UpsertResult, records: List[Scope]): List[Scope] =
    match u { | UpsertOk(rs) => rs | UpsertFull => records }
  /// shadow::notice (shadow.rs:302-319): a dry run of upsert_scope on a clone.
  pure def notice(r: Routing, records: List[Scope], a: str, n: Network, origin: str, label: str, nonce: OptNonce): NoticeKind =
    if (activeAnonymizer(n) == NoAnonymizer or routeFor(r, n) == NoRoute) NoticeNoAnonymizer
    else if (isUpsertOk(upsertScope(records, scopeFor(a, n, routeOf(routeFor(r, n)).pool, origin, label, nonce), nonce))) NoNotice
    else NoticeRecordLimit
  pure def scopesOf(records: List[Scope], a: str, n: Network, pool: int): List[Scope] =
    records.select(x => x.account == a and x.chain == n and x.pool == pool)
  /// WalletCore::strk20_shadow_scopes (shadow.rs:44-60).
  pure def strk20ShadowScopes(r: Routing, records: List[Scope], a: str): List[ScopeListing] =
    if (not(known(a)) or routeFor(r, networkOf(a)) == NoRoute) List()
    else scopesOf(records, a, networkOf(a), routeOf(routeFor(r, networkOf(a))).pool)
           .foldl(List(), (acc, x) => acc.append({ scope: x, current: x.anonymizer == MAINNET_ANONYMIZER }))

  // ===================================================================== shadow target and read (shadow_balances.rs)
  pure def listable(n: int): bool = n < U64_MAX
  pure def anonMatches(c: AnonOpt, a: int): bool = match c { | NoAnonymizer => false | SomeAnonymizer(x) => x == a }
  /// shadow_target (shadow_balances.rs:120-167).
  pure def shadowTarget(records: List[Scope], origin: str, label: str, configured: AnonOpt, nonces: SweepNonces): TargetResult = {
    val named = records.select(x => x.origin == origin and x.label == label)
    val matching = named.select(x => anonMatches(configured, x.anonymizer))
    if (matching.length() == 0) { if (named.length() > 0) AnonymizerChanged else ScopeNotRecorded }
    else {
      val recorded = listToSet(matching.nth(0).nonces)
      val unlisted = recorded.filter(n => not(listable(n)))
      match nonces {
        | ScanDefault =>
          TargetOk({ wanted: recorded.union(0.to(SCAN_NONCES - 1)).filter(n => listable(n)), recorded: recorded, unlisted: unlisted })
        | Sweep(ns) =>
          if (ns.exists(n => not(recorded.contains(n)) and n >= SCAN_NONCES)) ScopeNotRecorded
          else TargetOk({ wanted: ns.filter(n => listable(n)), recorded: recorded, unlisted: unlisted })
      }
    }
  }
  pure def isTargetOk(t: TargetResult): bool = match t { | TargetOk(_) => true | _ => false }
  pure def targetOf(t: TargetResult): Target =
    match t { | TargetOk(x) => x | _ => { wanted: Set(), recorded: Set(), unlisted: Set() } }
  /// nonce_windows, abstracted: one window per maximal run of consecutive wanted nonces.
  pure def runEnd(s: Set[int], lo: int): int =
    s.filter(w => w >= lo and s.filter(x => x >= lo and x <= w).size() == w - lo + 1).fold(lo, (m, x) => maxInt(m, x))
  pure def windowsOf(wanted: Set[int]): List[Window] = {
    val starts = wanted.filter(w => not(wanted.contains(w - 1)))
    sortSet(starts).foldl(List(), (acc, lo) => acc.append({ lo: lo, hi: runEnd(wanted, lo) + 1 }))
  }
  /// ShadowBalanceRead::new (shadow_balances.rs:196-213).
  pure def newShadowRead(a: str, gen: int, source: Set[int], t: Target, tokens: List[Token]): SRead =
    { accountId: a, generation: gen, anonymizer: MAINNET_ANONYMIZER, sourceNonces: source,
      windows: windowsOf(t.wanted), tokens: tokens, target: t, infos: List(), read: List(),
      accounts: List(), phase: SWindows({ win: 0, attempt: 1 }), lastStep: SNoStep, tokenReadFailed: false,
      lastStepEpoch: gen }
  pure def trackedTokens(tracked: Set[str]): List[Token] = TOKEN_ORDER.select(t => tracked.contains(t.id))
  pure def bodyOf(responses: List[Response], id: int): Body = {
    val m = responses.select(r => r.id == id)
    if (m.length() == 0) EmptyBody else m.nth(0).body
  }
  pure def batchIds(fromIdx: int, len: int): List[int] =
    range(fromIdx, minInt(fromIdx + BALANCE_READ_CONCURRENCY, len)).foldl(List(), (acc, i) => acc.append(i + 1))
  pure def sFail(s: SRead, e: SError): SRead = { ...s, phase: SOver, lastStep: SFailed(e) }
  pure def sDone(s: SRead): SRead =
    { ...s, phase: SOver, accounts: List(), lastStep: SDone({ accounts: s.accounts, unlisted: s.target.unlisted }) }
  pure def firstIndexOf(tokens: List[Token], addr: int): int =
    tokens.indices().filter(j => tokens.nth(j).address == addr).fold(tokens.length(), (m, j) => minInt(m, j))
  /// list() balances (shadow_balances.rs:337-356): a shared address reads as its first token.
  pure def entryBalances(tokens: List[Token], read: List[int]): List[Balance] =
    tokens.foldl(List(), (acc, t) => {
      val first = firstIndexOf(tokens, t.address)
      if (first < read.length() and read.nth(first) != 0) acc.append({ tokenId: t.id, balance: read.nth(first) }) else acc
    })
  /// ShadowBalanceRead::list (shadow_balances.rs:337-366).
  pure def sList(s: SRead, idx: int): SRead = {
    val account = s.infos.nth(idx)
    val balances = entryBalances(s.tokens, s.read)
    val recorded = s.target.recorded.contains(account.nonce)
    val entry = { nonce: account.nonce, deployed: account.deployed, recorded: recorded, balances: balances }
    { ...s, read: List(),
      accounts: if (recorded or account.deployed or balances.length() > 0) s.accounts.append(entry) else s.accounts }
  }
  pure def sBalancesNext(s: SRead, info: int, fromIdx: int): SRead =
    if (info >= s.infos.length()) sDone(s)
    else if (s.tokens.length() == 0) sDone(range(info, s.infos.length()).foldl(s, (acc, i) => sList(acc, i)))
    else if (fromIdx >= s.tokens.length()) {
      val s1 = sList(s, info)
      if (info + 1 >= s1.infos.length()) sDone(s1)
      else { ...s1, phase: SBalances({ info: info + 1, fromIdx: 0 }),
             lastStep: SReadStep({ ids: batchIds(0, s1.tokens.length()), delay: 0 }) }
    }
    else { ...s, phase: SBalances({ info: info, fromIdx: fromIdx }),
           lastStep: SReadStep({ ids: batchIds(fromIdx, s.tokens.length()), delay: 0 }) }
  /// ShadowBalanceRead::next (shadow_balances.rs:276-333).
  pure def sNext(s: SRead, delay: int): SRead =
    match s.phase {
      | SWindows(w) =>
        if (w.win < s.windows.length()) { ...s, lastStep: SReadStep({ ids: List(WINDOW_ID), delay: delay }) }
        else sBalancesNext(s, 0, 0)
      | SBalances(b) => sBalancesNext(s, b.info, b.fromIdx)
      | SOver => sFail(s, EBalancesUnavailable)
    }
  /// judge_shadow_accounts over one window.
  pure def judge(body: Body, w: Window): JudgeResult =
    match body {
      | AccountsBody(offs) =>
        if (offs.foldl(true, (ok, o) => ok and o.offset < w.hi - w.lo))
          JudgedOk(offs.foldl(List(), (acc, o) => acc.append({ nonce: w.lo + o.offset, deployed: o.deployed })))
        else JudgedRefused(RNonceOutOfRange)
      | EmptyBody => JudgedRefused(RUnavailable)
      | NodeErrorBody => JudgedRefused(RUnavailable)
      | ThrottleBody => JudgedRefused(RUnavailable)
      | _ => JudgedRefused(RShape)
    }
  /// balance() (shadow_balances.rs:390-396).
  pure def balanceOf(body: Body): BalanceJudge =
    match body {
      | BalBody(v) => BalOk(v)
      | EmptyBody => BalErr(EBalancesUnavailable)
      | NodeErrorBody => BalErr(EBalancesUnavailable)
      | ThrottleBody => BalErr(EBalancesUnavailable)
      | _ => BalErr(EInvalidBalance)
    }
  /// ShadowBalanceRead::answer (shadow_balances.rs:223-268).
  pure def sAnswer(s: SRead, responses: List[Response]): SRead = {
    val s0 = { ...s, phase: SOver }
    match s.phase {
      | SOver => sFail(s0, EBalancesUnavailable)
      | SWindows(w) =>
        if (w.win >= s.windows.length()) sFail(s0, EBalancesUnavailable)
        else {
          val reply = bodyOf(responses, WINDOW_ID)
          if (w.attempt < SHADOW_MAX_ATTEMPTS and reply == ThrottleBody)
            { ...s0, phase: SWindows({ win: w.win, attempt: w.attempt + 1 }),
              lastStep: SReadStep({ ids: List(WINDOW_ID), delay: w.attempt * 1000 }) }
          else {
            match judge(reply, s.windows.nth(w.win)) {
              | JudgedOk(infos) => sNext({ ...s0, infos: s.infos.concat(infos), phase: SWindows({ win: w.win + 1, attempt: 1 }) }, 0)
              | JudgedRefused(rf) => sFail(s0, EUnlisted(rf))
            }
          }
        }
      | SBalances(b) => {
        val upTo = minInt(b.fromIdx + BALANCE_READ_CONCURRENCY, s.tokens.length())
        val res = range(b.fromIdx, upTo).foldl({ read: s.read, err: NoErr }, (acc, i) =>
          if (acc.err != NoErr) acc
          else match balanceOf(bodyOf(responses, i + 1)) {
            | BalOk(v) => { ...acc, read: acc.read.append(v) }
            | BalErr(e) => { ...acc, err: SomeErr(e) }
          })
        match res.err {
          | NoErr => sNext({ ...s0, read: res.read, phase: SBalances({ info: b.info, fromIdx: upTo }) }, 0)
          | SomeErr(e) => sFail({ ...s0, read: res.read, tokenReadFailed: true }, e)
        }
      }
    }
  }
  pure def readOf(slot: SReadSlot): SRead =
    match slot {
      | NoShadowRead => newShadowRead("", 0, Set(), { wanted: Set(), recorded: Set(), unlisted: Set() }, List())
      | AShadowRead(s) => s
    }
  pure def buildResponses(st: SStep, bodies: List[Body], dup: bool, stray: bool): List[Response] = {
    val ids = match st { | SReadStep(x) => x.ids | _ => List() }
    val listed = range(0, ids.length()).foldl(List(), (acc, i) =>
      if (bodies.nth(i) == EmptyBody) acc else acc.append({ id: ids.nth(i), body: bodies.nth(i) }))
    val withDup = if (dup) listed.append({ id: WINDOW_ID, body: BalBody(7) }) else listed
    if (stray) withDup.append({ id: 9, body: BalBody(5) }) else withDup
  }

  // ===================================================================== commitment read (shadow_commitment.rs)
  pure def commitOf(slot: CReadSlot): CRead =
    match slot {
      | NoCommitment => { accountId: "", generation: 0, network: Mainnet, origin: "", label: "", nonce: NoNonce, pool: 0,
                          phase: CDone, id: 0, deadline: 0, outcome: CNotYet, chainChecked: false,
                          registrationChecked: false, walkComplete: false }
      | ACommitment(c) => c
    }
  pure def honestCommitReplyKind(ph: CPhase): ReplyKind =
    match ph { | CStart => RStart | CIncoming(_) => RHttp | _ => RRpc }
  /// CommitmentRead::advance (shadow_commitment.rs:79-180). recordOk/recordedScopes: record_scope.
  pure def cAdvance(c: CRead, r: CReply, now: int, keyOk: bool, recordOk: bool, scopes: List[Scope], recordedScopes: List[Scope]): CAdvanced = {
    val ended = { read: { ...c, phase: CDone, outcome: CEnded }, scopes: scopes }
    val fresh = r.id == c.id and now < c.deadline
    match c.phase {
      | CStart =>
        if (r.kind == RStart)
          { read: { ...c, id: c.id + 1, deadline: now + RPC_TIMEOUT_MS, phase: CChain, outcome: CRequested }, scopes: scopes }
        else ended
      | CChain =>
        if (r.kind == RRpc and fresh and r.result == OGood)
          { read: { ...c, id: c.id + 1, deadline: now + RPC_TIMEOUT_MS, phase: CRegistration, outcome: CRequested, chainChecked: true }, scopes: scopes }
        else ended
      | CRegistration =>
        if (r.kind == RRpc and fresh and keyOk and r.result == OGood)
          { read: { ...c, id: c.id + 1, deadline: now + DISCOVERY_BUDGET_MS, phase: CIncoming(0), outcome: CRequested, registrationChecked: true }, scopes: scopes }
        else ended
      | CIncoming(pages) =>
        if (r.kind == RHttp and fresh and keyOk and r.result == OAlt)
          { read: { ...c, id: c.id + 1, phase: CIncoming(pages + 1), outcome: CRequested }, scopes: scopes }
        else if (r.kind == RHttp and fresh and keyOk and r.result == OGood and recordOk)
          { read: { ...c, phase: CDone, outcome: CShared, walkComplete: true }, scopes: recordedScopes }
        else ended
      | CDone => ended
    }
  }

  // ===================================================================== property helpers
  pure def entryQualifies(e: Entry): bool = e.recorded or e.deployed or e.balances.length() > 0
  pure def tokenIndex(tokens: List[Token], id: str): int =
    tokens.indices().filter(j => tokens.nth(j).id == id).fold(99, (m, j) => minInt(m, j))
  pure def entryInTokenOrder(tokens: List[Token], e: Entry): bool =
    e.balances.indices().forall(i => e.balances.nth(i).balance != 0
      and tokenIndex(tokens, e.balances.nth(i).tokenId) < 99
      and (i == 0 or tokenIndex(tokens, e.balances.nth(i - 1).tokenId) < tokenIndex(tokens, e.balances.nth(i).tokenId)))
  pure def tokenAddress(id: str): int = TOKEN_ORDER.foldl(0, (a, t) => if (t.id == id) t.address else a)
  pure def aliasesAgree(e: Entry): bool =
    e.balances.indices().forall(i => e.balances.indices().forall(j =>
      tokenAddress(e.balances.nth(i).tokenId) == tokenAddress(e.balances.nth(j).tokenId)
        implies e.balances.nth(i).balance == e.balances.nth(j).balance))

  // ===================================================================== state
  var routing: Routing
  var session: Session
  var tracked: Set[str]
  var planSlot: PlanSlot
  var poolKeys: PoolKeyId -> int
  var scopes: List[Scope]
  var shadowRead: SReadSlot
  var commitment: CReadSlot
  var ghosts: Ghosts

  // ===================================================================== invariants
  /// An override on an unrouted network would route Sepolia or an OHTTP network through a plain discovery URL.
  invariant overrides_only_on_routed_networks: bool =
    NETWORKS.forall(n => routing.overrides.get(n) != NoOverride implies catalogHasPlainRoute(routing.catalog, n))

  /// A stored override that is not a service URL would leak credentials or queries to the discovery service.
  invariant overrides_are_service_urls: bool =
    NETWORKS.forall(n => match routing.overrides.get(n) { | NoOverride => true | Override(u) => isServiceUrl(u) })

  /// A release build holding an override would let anyone redirect discovery traffic in production.
  invariant release_build_keeps_no_overrides: bool =
    routing.build == ReleaseBuild implies NETWORKS.forall(n => routing.overrides.get(n) == NoOverride)

  /// A network routed without a plain catalog entry would send OHTTP-only traffic through plain discovery.
  invariant no_ohttp_network_routed: bool =
    NETWORKS.forall(n => routeFor(routing, n) != NoRoute implies catalogHasPlainRoute(routing.catalog, n))

  /// An override that moved a network's pool would send private reads and scopes to another pool.
  invariant routed_pool_comes_from_catalog: bool =
    NETWORKS.forall(n => match routeFor(routing, n) {
      | NoRoute => true
      | Routed(rt) => routing.catalog.select(e => e.network == n and not(e.ohttp) and e.pool != 0 and isServiceUrl(e.url)).nth(0).pool == rt.pool
    })

  /// A plan left open after OutOfOrder would let a host keep feeding replies to a desynchronised read.
  invariant out_of_order_closes_plan: bool =
    match planSlot { | NoPlan => true | APlan(p) => p.result == ErrOutOfOrder implies p.cursor == Closed }

  /// A plan still open after Finished or Failed would let the host resume a terminal read.
  invariant terminal_steps_close_plan: bool =
    match planSlot {
      | NoPlan => true
      | APlan(p) => match p.result {
          | StepFinished(_) => p.cursor == Closed
          | StepFailed(_) => p.cursor == Closed
          | _ => true
        }
    }

  /// A closed plan that produced a step again would resume a canceled or terminal read.
  invariant closed_plan_never_resumes: bool = not(ghosts.resumedAfterClose)

  /// A canceled plan that is not closed keeps its cursor and totals alive.
  invariant canceled_plan_is_closed: bool =
    match planSlot { | NoPlan => true | APlan(p) => p.canceled implies p.cursor == Closed }

  /// A finished private read with upkeep that reports untracked tokens shows the user balances the wallet does not track.
  invariant finished_balances_are_tracked: bool =
    match planSlot {
      | NoPlan => true
      | APlan(p) => match p.result {
          | StepFinished(st) => hasUpkeep(p.mode) implies st.balances.foldl(true, (ok, t) => ok and tracked.contains(t))
          | _ => true
        }
    }

  /// An unregistered account reporting private balances would show funds it cannot hold in the pool.
  invariant unregistered_state_has_no_balances: bool =
    match planSlot {
      | NoPlan => true
      | APlan(p) => match p.result { | StepFinished(st) => not(st.registered) implies st.balances.length() == 0 | _ => true }
    }

  /// A settled state naming another account or network would display another account's privacy state.
  invariant settled_state_names_plan_account: bool =
    match planSlot {
      | NoPlan => true
      | APlan(p) => match p.result {
          | StepFinished(st) => st.accountId == p.accountId and st.network == p.network
                                and (not(isMultisig(p.account)) implies st.network == networkOf(st.accountId))
          | _ => true
        }
    }

  /// A read whose stages ran out of order could report balances before the chain or pool key was verified.
  invariant stages_follow_read_order: bool =
    match planSlot {
      | NoPlan => true
      | APlan(p) => {
          val full = List(SChain, SPoolKey, SDiscovery, SFee)
          val short = List(SChain, SPoolKey, SFee)
          val n = p.visited.length()
          (n <= 4 and p.visited == full.slice(0, n) and (n >= 3 implies p.registered))
          or (n == 3 and p.visited == short and not(p.registered))
        }
    }

  /// Marking an account OtherWallet or RegistrationUnchecked anywhere but at the pool key would mislabel a wallet.
  invariant registration_verdicts_come_from_pool_key: bool =
    match planSlot {
      | NoPlan => true
      | APlan(p) => match p.result {
          | StepFailed(f) => (f == FOtherWallet or f == FRegistrationUnchecked)
                             implies (p.visited.length() == 2 and p.visited.nth(1) == SPoolKey)
          | _ => true
        }
    }

  /// Two vault records with one identity would split a scope's nonces and confuse later reads.
  invariant scope_identities_unique: bool =
    scopes.indices().forall(i => scopes.indices().forall(j => i < j implies not(sameScope(scopes.nth(i), scopes.nth(j)))))

  /// Unsorted or duplicated nonces would make reads repeat or miss shadow accounts.
  invariant scope_nonces_sorted_unique: bool =
    scopes.foldl(true, (ok, x) => ok and x.nonces.indices().forall(i => i == 0 or x.nonces.nth(i - 1) < x.nonces.nth(i)))

  /// A vault growing past its scope or nonce limits breaks the vault's size bounds.
  invariant scope_limits_respected: bool =
    scopes.length() <= MAX_SHADOW_SCOPES and scopes.foldl(true, (ok, x) => ok and x.nonces.length() <= MAX_SHADOW_NONCES)

  /// A scope reported as recorded but missing from the vault would lose the user's shadow account.
  invariant recorded_scope_is_persisted: bool =
    match ghosts.lastRecorded {
      | NothingRecorded => true
      | Recorded(rec) => scopes.foldl(false, (found, x) => found or (sameScope(x, rec.scope)
          and match rec.nonce { | NoNonce => true | SomeNonce(n) => x.nonces.foldl(false, (f, v) => f or v == n) }))
    }

  /// Entries in progress and in Done that are neither recorded, deployed nor funded clutter the shadow view.
  invariant listed_shadow_accounts_qualify: bool = {
    val s = readOf(shadowRead)
    s.accounts.foldl(true, (a, e) => a and entryQualifies(e))
    and match s.lastStep { | SDone(d) => d.accounts.foldl(true, (a, e) => a and entryQualifies(e)) | _ => true }
  }

  /// A zero or out-of-order balance in an entry would show wrong holdings.
  invariant shadow_entry_balances_nonzero_in_token_order: bool = {
    val s = readOf(shadowRead)
    s.accounts.foldl(true, (a, e) => a and entryInTokenOrder(s.tokens, e))
    and match s.lastStep { | SDone(d) => d.accounts.foldl(true, (a, e) => a and entryInTokenOrder(s.tokens, e)) | _ => true }
  }

  /// Aliased tokens with different balances in one entry would double-count or mismatch the same asset.
  invariant shadow_aliases_share_first_balance: bool =
    match readOf(shadowRead).lastStep { | SDone(d) => d.accounts.foldl(true, (a, e) => a and aliasesAgree(e)) | _ => true }

  /// A wrong recorded flag hides a recorded shadow account or claims an unrecorded one.
  invariant shadow_entry_recorded_flag_matches_scope: bool = {
    val s = readOf(shadowRead)
    match s.lastStep {
      | SDone(d) => d.accounts.foldl(true, (a, e) => a and e.recorded == s.sourceNonces.contains(e.nonce))
      | _ => true
    }
  }

  /// A Done or Failed shadow read that keeps running would hand the host more requests after the end.
  invariant shadow_terminal_steps_end_read: bool =
    match readOf(shadowRead).lastStep {
      | SDone(_) => readOf(shadowRead).phase == SOver
      | SFailed(_) => readOf(shadowRead).phase == SOver
      | _ => true
    }

  /// A read that completes after a token balance failed would show partial balances as if complete.
  invariant shadow_token_failure_fails_read: bool =
    readOf(shadowRead).tokenReadFailed implies match readOf(shadowRead).lastStep { | SDone(_) => false | _ => true }

  /// Done must report recorded nonces no window can include, else those shadow accounts silently vanish.
  invariant shadow_done_reports_unlisted_recorded: bool = {
    val s = readOf(shadowRead)
    match s.lastStep { | SDone(d) => d.unlisted == s.sourceNonces.filter(n => n >= U64_MAX) | _ => true }
  }

  /// A target not drawn from the scope's recorded nonces would read accounts the user never recorded or skip recorded ones.
  invariant shadow_target_matches_scope: bool = {
    val s = readOf(shadowRead)
    shadowRead == NoShadowRead or (
      s.target.recorded == s.sourceNonces
      and s.target.wanted.forall(n => listable(n) and (s.sourceNonces.contains(n) or n < SCAN_NONCES))
      and s.target.unlisted == s.sourceNonces.filter(n => not(listable(n))))
  }

  /// A shadow read over untracked tokens or out of stored order would list balances the user did not ask for.
  invariant shadow_read_uses_tracked_tokens_in_order: bool = {
    val s = readOf(shadowRead)
    s.tokens.foldl(true, (ok, t) => ok and tracked.contains(t.id))
    and s.tokens.indices().forall(i => i == 0 or firstIndexOf(TOKEN_ORDER, s.tokens.nth(i - 1).address) <= firstIndexOf(TOKEN_ORDER, s.tokens.nth(i).address))
    and s.anonymizer == MAINNET_ANONYMIZER
  }

  /// A shadow read that steps under another session would read a locked or re-unlocked wallet's accounts with a stale binding.
  invariant shadow_read_steps_only_in_its_session: bool =
    readOf(shadowRead).lastStepEpoch == readOf(shadowRead).generation

  /// A Read step whose ids do not match the phase would make the host's replies be judged against the wrong requests.
  invariant shadow_read_step_matches_phase: bool = {
    val s = readOf(shadowRead)
    match s.lastStep {
      | SReadStep(x) => match s.phase {
          | SWindows(_) => x.ids == List(WINDOW_ID)
          | SBalances(b) => x.ids == batchIds(b.fromIdx, s.tokens.length())
          | SOver => false
        }
      | _ => true
    }
  }

  /// A commitment shared before the chain, registration and walk checks, or without its scope in the vault, discloses an unverifiable or unrecoverable commitment.
  invariant commitment_shared_only_after_checks_and_persist: bool =
    match commitment {
      | NoCommitment => true
      | ACommitment(c) =>
        c.outcome == CShared implies (c.chainChecked and c.registrationChecked and c.walkComplete
          and scopes.foldl(false, (found, x) => found or (sameScope(x, scopeFor(c.accountId, c.network, c.pool, c.origin, c.label, NoNonce))
            and match c.nonce { | NoNonce => true | SomeNonce(n) => x.nonces.foldl(false, (f, v) => f or v == n) })))
    }

  // ===================================================================== observations
  /// A debug override replaced a routed network's discovery URL.
  observation override_installed: bool =
    NETWORKS.exists(n => routing.overrides.get(n) != NoOverride)

  /// An override was cleared back to the bundled route.
  observation override_restored: bool = ghosts.overrideRestored

  /// A plan prepared for disclosure kept the bundled URL while an override is active.
  observation disclosure_ignores_override: bool =
    match planSlot {
      | NoPlan => false
      | APlan(p) => p.mode == DisclosureMode and routeFor(routing, p.network) != NoRoute
                    and routeOf(routeFor(routing, p.network)).discovery != p.discovery
    }

  /// A read finished for a registered account.
  observation plan_finished_registered: bool =
    match planOf(planSlot).result { | StepFinished(st) => st.registered | _ => false }

  /// A read finished for an unregistered account.
  observation plan_finished_unregistered: bool =
    match planOf(planSlot).result { | StepFinished(st) => not(st.registered) | _ => false }

  /// A read ended because the pool holds another wallet's key.
  observation plan_failed_other_wallet: bool = planOf(planSlot).result == StepFailed(FOtherWallet)

  /// A Software read failed because its viewing key was no longer bound to the session.
  observation plan_failed_key_unbound: bool = planOf(planSlot).result == StepFailed(FLocked)

  /// A reply out of order closed the plan.
  observation plan_out_of_order: bool = planOf(planSlot).result == ErrOutOfOrder

  /// A plan is sleeping before retrying a throttled request.
  observation plan_waiting_to_retry: bool =
    match planOf(planSlot).cursor { | Sleeping(_) => true | _ => false }

  /// A multisig plan was closed because its key was no longer held.
  observation plan_closed_locked: bool = planOf(planSlot).result == ErrLocked

  /// The host canceled a plan.
  observation plan_canceled: bool = planOf(planSlot).canceled

  /// A privately held curated token became tracked.
  observation curated_token_now_tracked: bool =
    planOf(planSlot).curated.contains("ETH") and tracked.contains("ETH")

  /// A finished read with upkeep dropped a discovered balance of an untracked token.
  observation untracked_balance_dropped: bool =
    match planOf(planSlot).result {
      | StepFinished(st) => st.registered and st.balances.length() < planOf(planSlot).held.length()
      | _ => false
    }

  /// A cached pool key was overwritten with a different key.
  observation pool_key_replaced: bool = ghosts.poolKeyReplaced

  /// A pool key write was silently dropped because the wallet was gone.
  observation pool_key_write_dropped: bool = ghosts.poolKeyWriteDropped

  /// A pool key stays cached after its plan was closed.
  observation pool_key_kept_after_close: bool =
    poolKeys.keys().size() > 0 and planOf(planSlot).cursor == Closed

  /// The padded spelling of a pool finds the key remembered for the account (canonical pool ids).
  observation pool_key_found_under_padded_spelling: bool =
    rememberedPoolKey(poolKeys, session.alive, Mainnet, { value: 5, padded: true }, "A") == OWN_POOL_KEY

  /// An account's scope listing shows a scope kept under an old anonymizer.
  observation stale_anonymizer_scope_listed: bool =
    strk20ShadowScopes(routing, scopes, "A").foldl(false, (f, l) => f or not(l.current))
      and shadowRead != NoShadowRead

  /// The approval precheck now warns that a new scope would exceed the record limit.
  observation notice_warns_record_limit: bool =
    notice(routing, scopes, "A", Mainnet, ORIGIN_B, "Other", NoNonce) == NoticeRecordLimit

  /// A commitment read targets a pool other than the first configured pool entry of its network.
  observation commitment_pool_differs_from_configured_pool: bool =
    commitment != NoCommitment and configuredPool(routing.catalog, commitOf(commitment).network) != SomePool(commitOf(commitment).pool)

  /// A scope now holds three or more nonces.
  observation scope_holds_several_nonces: bool =
    scopes.foldl(false, (f, x) => f or x.nonces.length() >= 3)

  /// A scope was recorded without any nonce.
  observation scope_recorded_without_nonce: bool =
    scopes.foldl(false, (f, x) => f or x.nonces.length() == 0)

  /// The vault holds the maximum number of scopes.
  observation scope_store_full: bool = scopes.length() == MAX_SHADOW_SCOPES

  /// A shadow balance read finished listing at least one account.
  observation shadow_read_done_with_accounts: bool =
    match readOf(shadowRead).lastStep { | SDone(d) => d.accounts.length() > 0 | _ => false }

  /// A shadow balance read finished with no account listed.
  observation shadow_read_done_empty: bool =
    match readOf(shadowRead).lastStep { | SDone(d) => d.accounts.length() == 0 | _ => false }

  /// A throttled window is being retried.
  observation shadow_window_retrying: bool =
    match readOf(shadowRead).phase { | SWindows(w) => w.attempt > 1 | _ => false }

  /// A shadow read failed on an invalid uint256 balance.
  observation shadow_failed_invalid_balance: bool = readOf(shadowRead).lastStep == SFailed(EInvalidBalance)

  /// A shadow read failed because a window could not be listed.
  observation shadow_failed_unlisted: bool =
    match readOf(shadowRead).lastStep { | SFailed(e) => e != EBalancesUnavailable and e != EInvalidBalance | _ => false }

  /// A shadow read awaits a per-account balance batch.
  observation shadow_reading_balances: bool =
    match readOf(shadowRead).phase { | SBalances(_) => true | _ => false }

  /// A Done shadow read reported recorded nonces no window can include.
  observation shadow_unlisted_reported: bool =
    match readOf(shadowRead).lastStep { | SDone(d) => d.unlisted.size() > 0 | _ => false }

  /// A shadow commitment was shared.
  observation commitment_shared: bool = commitOf(commitment).outcome == CShared

  /// A commitment read walked at least one more incoming page.
  observation commitment_walking_pages: bool =
    match commitOf(commitment).phase { | CIncoming(n) => n > 0 | _ => false }

  /// A commitment read ended after passing the chain check without sharing.
  observation commitment_ended_after_chain_check: bool =
    commitOf(commitment).outcome == CEnded and commitOf(commitment).chainChecked

  // ===================================================================== frame helpers
  action keepRouting = routing' = routing
  action keepSession = session' = session
  action keepTracked = tracked' = tracked
  action keepPlan = planSlot' = planSlot
  action keepPoolKeys = poolKeys' = poolKeys
  action keepScopes = scopes' = scopes
  action keepShadow = shadowRead' = shadowRead
  action keepCommitment = commitment' = commitment
  action keepGhosts = ghosts' = ghosts

  // ===================================================================== actions: routing
  /// config::set_override(network, url) (config.rs:195-209).
  action config_set_override(network: Network, url: UrlArg): bool = all {
    routing.build == DebugBuild,
    overrideAccepted(routing.catalog, network, url),
    routing' = { ...routing, overrides: applySetOverride(routing.overrides, network, url) },
    ghosts' = { ...ghosts, overrideRestored: ghosts.overrideRestored or (url == ClearOverride and routing.overrides.get(network) != NoOverride) },
    keepSession, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepCommitment,
  }

  // ===================================================================== actions: read plan
  /// WalletCore::prepare_privacy_disclosure (wallet_ext.rs:66-114); prepare_privacy_read is ReadMode.
  action WalletCore_prepare_privacy_disclosure(accountId: str, mode: PlanMode): bool = all {
    session.alive and session.unlocked,
    known(accountId),
    not(isLedger(accountId)),
    planRoute(routing, networkOf(accountId), mode) != NoRoute,
    planSlot' = APlan(newPlan(SoftwareAcct(accountId), accountId, networkOf(accountId), session.epoch, mode,
                              routeOf(planRoute(routing, networkOf(accountId), mode)),
                              if (hasUpkeep(mode)) CURATED.exclude(tracked) else Set())),
    keepRouting, keepSession, keepTracked, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }

  /// PrivacyReadPlan::for_multisig (plan.rs:136-150), as the multisig caller prepares it.
  action PrivacyReadPlan_for_multisig(binding: str): bool = all {
    multisigKeyHeld(session, session.epoch),
    routeFor(routing, Mainnet) != NoRoute,
    planSlot' = APlan(newPlan(MultisigAcct(binding), binding, Mainnet, session.epoch, ReadMode,
                              routeOf(routeFor(routing, Mainnet)), CURATED.exclude(tracked))),
    keepRouting, keepSession, keepTracked, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }

  /// PrivacyReadPlan::advance(reply) = advance_core(reply) mapped to the FFI step.
  action PrivacyReadPlan_advance(reply: Reply): bool = all {
    hasPlan(planSlot),
    reply.kind != RWaitElapsed or reply.slept,
    postReplyHonored(planSlot, reply),
    planSlot' = APlan(advancePlan(planOf(planSlot), reply, session.alive, multisigKeyHeld(session, planOf(planSlot).generation),
                                  planViewKey(planOf(planSlot), session), tracked).plan),
    tracked' = advancePlan(planOf(planSlot), reply, session.alive, multisigKeyHeld(session, planOf(planSlot).generation),
                           planViewKey(planOf(planSlot), session), tracked).tracked,
    ghosts' = { ...ghosts, resumedAfterClose: ghosts.resumedAfterClose or (planOf(planSlot).cursor == Closed and
                isProgress(advancePlan(planOf(planSlot), reply, session.alive, multisigKeyHeld(session, planOf(planSlot).generation),
                                       planViewKey(planOf(planSlot), session), tracked).plan.result)) },
    keepRouting, keepSession, keepPoolKeys, keepScopes, keepShadow, keepCommitment,
  }

  /// PrivacyReadPlan::close, exported as cancel (plan.rs:212-214). Idempotent.
  action PrivacyReadPlan_close: bool = all {
    hasPlan(planSlot),
    planSlot' = APlan({ ...planOf(planSlot), cursor: Closed, canceled: true }),
    keepRouting, keepSession, keepTracked, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }

  /// PrivacyHost::remember_pool_key (plan.rs:249-255); a dropped wallet silently drops the write.
  action PrivacyReadPlan_remember_pool_key(chainId: Network, poolAddress: PoolSpelling, address: str, key: int): bool = all {
    hasPlan(planSlot),
    poolKeys' = rememberPoolKey(poolKeys, session.alive, chainId, poolAddress, address, key),
    ghosts' = { ...ghosts,
      poolKeyReplaced: ghosts.poolKeyReplaced or (session.alive and poolKeys.keys().contains(poolKeyId(chainId, poolAddress, address))
                                                   and poolKeys.get(poolKeyId(chainId, poolAddress, address)) != key),
      poolKeyWriteDropped: ghosts.poolKeyWriteDropped or not(session.alive) },
    keepRouting, keepSession, keepTracked, keepPlan, keepScopes, keepShadow, keepCommitment,
  }

  // ===================================================================== actions: shadow scopes
  /// shadow::record_scope (shadow.rs:246-272), as the wallet's own sweep or a dApp flow calls it.
  action shadow_record_scope(acting: Acting, pool: int, grant: Grant, origin: str, label: str, nonce: OptNonce): bool = all {
    session.alive and session.unlocked,
    session.epoch == acting.generation,
    grantHolds(session.grants, acting.accountId, grant),
    known(acting.accountId),
    isUpsertOk(upsertScope(scopes, scopeFor(acting.accountId, acting.network, pool, origin, label, nonce), nonce)),
    scopes' = upserted(upsertScope(scopes, scopeFor(acting.accountId, acting.network, pool, origin, label, nonce), nonce), scopes),
    ghosts' = { ...ghosts, lastRecorded: Recorded({ scope: scopeFor(acting.accountId, acting.network, pool, origin, label, nonce), nonce: nonce }) },
    keepRouting, keepSession, keepTracked, keepPlan, keepPoolKeys, keepShadow, keepCommitment,
  }

  // ===================================================================== actions: shadow balance read
  /// shadow::open_scope_read (shadow.rs:187-241) as the shadow sweep opens a read at given nonces.
  action shadow_open_scope_read(accountId: str, origin: str, label: str, nonces: SweepNonces): bool = all {
    session.alive and session.unlocked,
    known(accountId),
    routeFor(routing, networkOf(accountId)) != NoRoute,
    isTargetOk(shadowTarget(scopesOf(scopes, accountId, networkOf(accountId), routeOf(routeFor(routing, networkOf(accountId))).pool),
                            origin, label, activeAnonymizer(networkOf(accountId)), nonces)),
    activeAnonymizer(networkOf(accountId)) != NoAnonymizer and validDappName(origin, label),
    shadowRead' = AShadowRead(newShadowRead(accountId, session.epoch,
      scopes.foldl(Set(), (acc, x) => if (sameScope(x, scopeFor(accountId, networkOf(accountId), routeOf(routeFor(routing, networkOf(accountId))).pool, origin, label, NoNonce))) acc.union(listToSet(x.nonces)) else acc),
      targetOf(shadowTarget(scopesOf(scopes, accountId, networkOf(accountId), routeOf(routeFor(routing, networkOf(accountId))).pool),
                            origin, label, activeAnonymizer(networkOf(accountId)), nonces)),
      trackedTokens(tracked))),
    keepRouting, keepSession, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepCommitment, keepGhosts,
  }

  /// WalletCore::prepare_strk20_shadow_balances (shadow.rs:140-166): validates, then open_scope_read at the scan window.
  action WalletCore_prepare_strk20_shadow_balances(accountId: str, origin: str, label: str): bool = all {
    isWalletOrigin(origin) and isShadowDappName(label),
    shadow_open_scope_read(accountId, origin, label, ScanDefault),
  }

  /// Strk20ShadowBalanceRead::start (shadow.rs:116-118).
  action Strk20ShadowBalanceRead_start: bool = all {
    shadowRead != NoShadowRead,
    session.alive,
    session.epoch == readOf(shadowRead).generation,
    shadowRead' = AShadowRead({ ...sNext(readOf(shadowRead), 0), lastStepEpoch: session.epoch }),
    keepRouting, keepSession, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepCommitment, keepGhosts,
  }

  /// Strk20ShadowBalanceRead::answer (shadow.rs:122-127).
  action Strk20ShadowBalanceRead_answer(host: HostConduct, responses: List[Response]): bool = all {
    shadowRead != NoShadowRead,
    session.alive,
    session.epoch == readOf(shadowRead).generation,
    host.waited and host.toAccountRpc,
    // bodyOf looks up only the requested IDs and ignores unrelated replies.
    shadowRead' = AShadowRead({ ...sAnswer(readOf(shadowRead), responses), lastStepEpoch: session.epoch }),
    keepRouting, keepSession, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepCommitment, keepGhosts,
  }

  // ===================================================================== actions: commitment read
  /// CommitmentRead::new (shadow_commitment.rs:47-67), as the dApp flow opens it.
  action CommitmentRead_new(accountId: str, origin: str, label: str, nonce: OptNonce): bool = all {
    session.alive and session.unlocked,
    known(accountId),
    routeFor(routing, networkOf(accountId)) != NoRoute,
    activeAnonymizer(networkOf(accountId)) != NoAnonymizer,
    validDappName(origin, label),
    commitment' = ACommitment({ accountId: accountId, generation: session.epoch, network: networkOf(accountId),
      origin: origin, label: label, nonce: nonce, pool: routeOf(routeFor(routing, networkOf(accountId))).pool,
      phase: CStart, id: 0, deadline: 0, outcome: CNotYet, chainChecked: false, registrationChecked: false, walkComplete: false }),
    keepRouting, keepSession, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepGhosts,
  }

  /// CommitmentRead::advance(core, origin, reply) (shadow_commitment.rs:79-180).
  action CommitmentRead_advance(reply: CReply): bool = {
    val c = commitOf(commitment)
    val ns = scopeFor(c.accountId, c.network, c.pool, c.origin, c.label, c.nonce)
    val up = upsertScope(scopes, ns, c.nonce)
    val recordOk = session.alive and session.unlocked and session.epoch == c.generation
                   and grantHolds(session.grants, c.accountId, SiteGrant(c.origin)) and known(c.accountId) and isUpsertOk(up)
    val res = cAdvance(c, reply, session.clock, viewingKeyBound(session, c.generation, c.accountId, SiteGrant(c.origin)),
                       recordOk, scopes, upserted(up, scopes))
    all {
      commitment != NoCommitment,
      commitment' = ACommitment(res.read),
      scopes' = res.scopes,
      ghosts' = if (res.read.outcome == CShared) { ...ghosts, lastRecorded: Recorded({ scope: ns, nonce: c.nonce }) } else ghosts,
      keepRouting, keepSession, keepTracked, keepPlan, keepPoolKeys, keepShadow,
    }
  }

  // ===================================================================== environment
  /// The wallet locks: the lock epoch moves on.
  action env_lock: bool = all {
    session.alive, session.unlocked, session.epoch < MAX_EPOCH,
    session' = { ...session, unlocked: false, epoch: session.epoch + 1 },
    keepRouting, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }
  /// The wallet unlocks a new session.
  action env_unlock: bool = all {
    session.alive, not(session.unlocked),
    session' = { ...session, unlocked: true },
    keepRouting, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }
  /// The wallet core is destroyed; weak references stop upgrading.
  action env_drop_wallet: bool = all {
    session.alive,
    session' = { ...session, alive: false },
    keepRouting, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }
  /// A site's grant for an account is given or revoked.
  action env_set_grant(account: str, origin: str, granted: bool): bool = all {
    session.alive,
    session' = { ...session, grants: if (granted) session.grants.union(Set((account, origin))) else session.grants.exclude(Set((account, origin))) },
    keepRouting, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }
  /// The multisig shared key is replaced or put in conflict, or restored.
  action env_set_multisig_key(ok: bool): bool = all {
    session.alive,
    session' = { ...session, multisigKeyOk: ok },
    keepRouting, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }
  /// The host monotonic clock advances.
  action env_tick(delta: int): bool = all {
    session' = { ...session, clock: session.clock + delta },
    keepRouting, keepTracked, keepPlan, keepPoolKeys, keepScopes, keepShadow, keepCommitment, keepGhosts,
  }

  // ===================================================================== init and step
  action initWith(build: BuildMode, cat: List[RouteEntry], vault: List[Scope], trackedInit: Set[str]): bool = all {
    routing' = { build: build, catalog: cat, overrides: NETWORKS.mapBy(n => NoOverride) },
    session' = { alive: true, unlocked: true, epoch: 0, grants: Set(("A", ORIGIN_A)), multisigKeyOk: true, clock: 0 },
    tracked' = trackedInit,
    planSlot' = NoPlan,
    poolKeys' = Map(),
    scopes' = vault,
    shadowRead' = NoShadowRead,
    commitment' = NoCommitment,
    ghosts' = { overrideRestored: false, poolKeyReplaced: false, poolKeyWriteDropped: false, resumedAfterClose: false, lastRecorded: NothingRecorded },
  }

  action init: bool = {
    nondet build = Set(DebugBuild, ReleaseBuild).oneOf()
    nondet cat = CATALOGS.oneOf()
    nondet vault = INIT_VAULTS.oneOf()
    nondet trackedInit = TRACKED_INITS.oneOf()
    initWith(build, cat, vault, trackedInit)
  }

  pure def planLive(slot: PlanSlot): bool = hasPlan(slot) and planOf(slot).cursor != Closed
  pure def shadowLive(slot: SReadSlot): bool = slot != NoShadowRead and readOf(slot).phase != SOver
  pure def commitLive(slot: CReadSlot): bool = slot != NoCommitment and commitOf(slot).phase != CDone

  /// An honest host answers the plan's outstanding step; the network's verdict is the argument.
  action hostAnswersPlan(outcome: Outcome): bool = all {
    planLive(planSlot),
    PrivacyReadPlan_advance({ kind: honestPlanReplyKind(planOf(planSlot).cursor), id: outstandingId(planOf(planSlot).cursor),
                              outcome: outcome, slept: true, compliantPost: true }),
  }

  /// An honest host answers the commitment read's outstanding request.
  action hostAnswersCommitment(result: Outcome): bool = all {
    commitLive(commitment),
    CommitmentRead_advance({ kind: honestCommitReplyKind(commitOf(commitment).phase), id: commitOf(commitment).id, result: result }),
  }

  // The caller holds one live plan, shadow read and commitment read at a time: a new one is
  // prepared once the previous one has ended. Progress arms are the callers and an honest host;
  // the last arm gathers the misbehaving host, other callers and the environment.
  action step: bool = any {
    all {
      not(planLive(planSlot)),
      nondet accountId = ACCOUNT_PICKS.oneOf()
      nondet mode = PLAN_MODES.oneOf()
      any {
        WalletCore_prepare_privacy_disclosure(accountId, mode),
        PrivacyReadPlan_for_multisig("M"),
      }
    },
    // The host answers the step the plan gave it; one arm per network verdict.
    hostAnswersPlan(OGood),
    hostAnswersPlan(OAlt),
    hostAnswersPlan(OThrottled),
    hostAnswersPlan(OBad),
    all {
      not(shadowLive(shadowRead)),
      nondet accountId = ACCOUNT_PICKS.oneOf()
      nondet origin = ORIGINS.oneOf()
      nondet label = LABELS.oneOf()
      any {
        WalletCore_prepare_strk20_shadow_balances(accountId, origin, label),
        {
          nondet nonces = SWEEP_PICKS.oneOf()
          shadow_open_scope_read(accountId, origin, label, nonces)
        },
      }
    },
    all {
      readOf(shadowRead).lastStep == SNoStep,
      Strk20ShadowBalanceRead_start,
    },
    // The host relays the node's well-formed replies to the last Read: an account list, balances,
    // or a rate-limit answer.
    all {
      shadowLive(shadowRead),
      readOf(shadowRead).lastStep != SNoStep,
      nondet b1 = WINDOW_REPLIES.oneOf()
      Strk20ShadowBalanceRead_answer({ waited: true, toAccountRpc: true },
        buildResponses(readOf(shadowRead).lastStep, List(b1, EmptyBody, EmptyBody, EmptyBody), false, false))
    },
    all {
      shadowLive(shadowRead),
      readOf(shadowRead).lastStep != SNoStep,
      nondet b1 = GOOD_BALANCES.oneOf()
      nondet b2 = GOOD_BALANCES.oneOf()
      nondet b3 = GOOD_BALANCES.oneOf()
      nondet b4 = GOOD_BALANCES.oneOf()
      Strk20ShadowBalanceRead_answer({ waited: true, toAccountRpc: true },
        buildResponses(readOf(shadowRead).lastStep, List(b1, b2, b3, b4), false, false))
    },
    // The read plan, as the wallet_core plan's host during a read, remembers a pool key.
    all {
      planLive(planSlot),
      nondet chainId = NETWORKS.oneOf()
      nondet poolAddress = POOL_SPELLINGS.oneOf()
      nondet address = Set("A", "M").oneOf()
      nondet key = Set(OWN_POOL_KEY, OTHER_POOL_KEY).oneOf()
      PrivacyReadPlan_remember_pool_key(chainId, poolAddress, address, key)
    },
    all {
      not(commitLive(commitment)),
      nondet accountId = ACCOUNT_PICKS.oneOf()
      nondet origin = ORIGINS.oneOf()
      nondet label = LABELS.oneOf()
      nondet nonce = OPT_NONCES.oneOf()
      CommitmentRead_new(accountId, origin, label, nonce)
    },
    // The host answers the commitment read's outstanding request, with any verdict.
    hostAnswersCommitment(OGood),
    hostAnswersCommitment(OAlt),
    hostAnswersCommitment(OThrottled),
    hostAnswersCommitment(OBad),
    // Misbehaving hosts, other callers and the environment.
    any {
      {
        nondet network = NETWORKS.oneOf()
        nondet url = URL_ARGS.oneOf()
        config_set_override(network, url)
      },
      // A misbehaving host: any reply kind, stale or future id, skipped sleep, broken Post contract.
      all {
        hasPlan(planSlot),
        nondet kind = REPLY_KINDS.oneOf()
        nondet id = 0.to(planOf(planSlot).nextId).oneOf()
        nondet outcome = OUTCOMES.oneOf()
        nondet slept = BOOLS.oneOf()
        nondet compliant = BOOLS.oneOf()
        PrivacyReadPlan_advance({ kind: kind, id: id, outcome: outcome, slept: slept, compliantPost: compliant })
      },
      PrivacyReadPlan_close,
      // The wallet's own sweep or a dApp flow records a scope.
      all {
        session.alive and session.unlocked,
        nondet accountId = ACCOUNT_PICKS.oneOf()
        nondet generation = 0.to(session.epoch).oneOf()
        nondet pool = POOL_PICKS.oneOf()
        nondet grant = GRANT_PICKS.oneOf()
        nondet origin = ORIGINS.oneOf()
        nondet label = LABELS.oneOf()
        nondet nonce = OPT_NONCES.oneOf()
        shadow_record_scope({ accountId: accountId, generation: generation, network: networkOf(accountId) }, pool, grant, origin, label, nonce)
      },
      // Repeated or late start calls.
      Strk20ShadowBalanceRead_start,
      // A misbehaving host or node: any bodies, omitted, duplicated or stray replies, skipped waits.
      all {
        shadowRead != NoShadowRead,
        session.alive,
        nondet waited = BOOLS.oneOf()
        nondet toRpc = BOOLS.oneOf()
        all {
          waited and toRpc,
          nondet b1 = ALL_BODIES.oneOf()
          nondet b2 = BALANCE_BODIES.oneOf()
          nondet b3 = BALANCE_BODIES.oneOf()
          nondet b4 = BALANCE_BODIES.oneOf()
          nondet dup = BOOLS.oneOf()
          nondet stray = BOOLS.oneOf()
          Strk20ShadowBalanceRead_answer({ waited: waited, toAccountRpc: toRpc },
            buildResponses(readOf(shadowRead).lastStep, List(b1, b2, b3, b4), dup, stray))
        }
      },
      // A misbehaving host: any reply kind and a stale, current or future id.
      all {
        commitment != NoCommitment,
        nondet kind = REPLY_KINDS.oneOf()
        nondet id = 0.to(commitOf(commitment).id + 1).oneOf()
        nondet result = OUTCOMES.oneOf()
        CommitmentRead_advance({ kind: kind, id: id, result: result })
      },
      env_lock,
      env_unlock,
      env_drop_wallet,
      {
        nondet account = Set("A", "S").oneOf()
        nondet origin = Set(ORIGIN_A, ORIGIN_B).oneOf()
        nondet granted = BOOLS.oneOf()
        env_set_grant(account, origin, granted)
      },
      {
        nondet ok = BOOLS.oneOf()
        env_set_multisig_key(ok)
      },
      {
        nondet delta = CLOCK_STEPS.oneOf()
        env_tick(delta)
      },
    },
  }
}
