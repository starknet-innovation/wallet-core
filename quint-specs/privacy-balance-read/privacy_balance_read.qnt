module privacy_balance_read {
  // Privacy balance read: one PrivacyReadPlan (plan.rs / plan_steps.rs) driven by host replies,
  // the host-side cache / session / reading it is lent, and the pure presentation gates
  // (gates.rs, home.rs, mod.rs) evaluated over what the host records.
  //
  // Assumptions: one live plan at a time (a new read replaces the plan); replies are delivered by
  // the host in any order, with any id and any host clock value; the host may lock, unlock,
  // switch networks, change routes, hide tokens and poison its own pool-key cache.
  // String-level details (URL syntax, JSON bodies, decimal text) are abstracted into flags and
  // integers. Bounds marked "scaled" stand for the real constants at a size simulation reaches.

  // ---------------------------------------------------------------- types
  type Network = Mainnet | Sepolia
  type Addr = Hex(int) | Garbled
  /// `spelling` distinguishes alternate textual spellings of one numeric address ("0x1"/"0x01").
  type Token = { addr: Addr, spelling: int }
  type CatalogToken = { key: int, symbol: str }
  /// `urlOk` abstracts is_service_url(discovery_url); `poolMatches` abstracts
  /// felt::parse(pool_address) == Some(pool).
  type Route = { network: Network, ohttp: bool, urlOk: bool, poolMatches: bool }
  type RouteOpt = NoRoute | HasRoute(Route)
  type Limits = { tokens: int, balances: int, maxAttempts: int, budgetMs: int, maxPoolFee: int }
  type ReqKeys = NoKeys | Keys(Set[int])
  type Disclosure = NotDisclosure | Disclose(List[Token])
  type Read = RChain | RPoolKey | RPreflight | RDiscovery | RPoolFee
  type Outstanding = { id: int, read: Read }
  type Stage = Fresh | Awaiting(Outstanding) | Waiting(Read) | Closed
  type BlockOpt = NoBlock | Block(int)
  type Discovery = { totals: int -> int, cursor: bool, block: BlockOpt, pages: int }
  type Plan = {
    network: Network,
    account: int,
    address: int,
    route: Route,
    tokens: List[Token],
    requested: ReqKeys,
    disclosure: Disclosure,
    stage: Stage,
    nextId: int,
    attempt: int,
    attemptStartedMs: int,
    registered: bool,
    discovery: Discovery,
  }
  type KeyOpt = NoKey | Key(int)
  type Note = { token: int, amount: int }
  type NoteOpt = NoNote | HasNote(Note)
  type Cursor = CMissing | CGarbled | CMore | CDone
  type Page = { block: BlockOpt, note: NoteOpt, notesOk: bool, cursor: Cursor }
  type HttpBody = RetryText | PlainText | Verdict(bool) | PageBody(Page)
  type HttpReply = { id: int, status: int, body: HttpBody, now: int }
  type RpcBody = ChainAns(Network) | KeyAns(int) | FeeAns(int) | FeeRetry | Garbage
  type RpcReply = { id: int, body: RpcBody, now: int }
  type FailureReply = { id: int, now: int }
  type Reply =
    | Start(int)
    | Http(HttpReply)
    | Rpc(RpcReply)
    | TransportFailure(FailureReply)
    | WaitElapsed(int)
  type Failure =
    | FNotConfigured | FLocked | FOtherWallet | FRegistrationUnchecked | FWrongChain
    | FRpcUnavailable | FBudgetExceeded | FRateLimited | FReorg | FServiceUnavailable
    | FInvalidResponse | FPoolReadFailed
  type Reg = Registered | Unregistered
  type PrivateBalance = { token: Token, amount: int }
  type BalancesOpt = NoBalances | Balances(List[PrivateBalance])
  type PrivacyState = {
    network: Network,
    account: int,
    registration: Reg,
    balances: List[PrivateBalance],
    fee: int,
  }
  type StateOpt = NoState | HasState(PrivacyState)
  type DisclosedBalance = { token: Token, amount: int }
  type DisclosedOpt = NoDisclosed | DisclosedList(List[DisclosedBalance])
  type Out =
    | NoOut
    | ORpc(Outstanding)
    | OPost(Outstanding)
    | OWait(int)
    | OFailed(Failure)
    | OFinished(PrivacyState)
    | ODisclosed(List[DisclosedBalance])
    | EOutOfOrder
    | EPlanClosed
  type Event = EvChainMatched | EvPoolCleared | EvForeignKey | EvCacheHit
  type LogEntry = { block: int, counted: NoteOpt }
  type LogOpt = NoLog | Log(LogEntry)
  type Res = {
    p: Plan,
    out: Out,
    remember: KeyOpt,
    events: Set[Event],
    logged: LogOpt,
    restarted: bool,
  }
  type Env = { vk: bool, cached: KeyOpt, own: int }

  // presentation types
  type Reading = Idle | Loading | RFailed | Unconfigured | ROtherWallet | Settled(Reg)
  type Deployment = Deployed | Undeployed | DeployUnknown
  type Funded = FundedUnknown | FundedYes | FundedNo
  type Known = KDeployed | KUndeployed | KUnknown
  type Blocker = BNetwork | BOtherWallet | BFund | BDeploy | BService | BUnsupported
  type Outcome = Blocked(Blocker) | CheckDeployment | Discovering | OpenShield | Activate
  type Entry = EBlocked(Blocker) | ECheckDeployment | EDiscovering | EShield | EActivate
  type Capabilities = { canRegister: bool, canShield: bool, canSendPrivately: bool, canUnshield: bool }
  type ShieldTile = NoStrkToken | TileOtherWallet | TileFundFirst | TileDeployFirst | TileReady | TileActivate
  type PrivateLine = LineUnavailable | LineOtherWallet | LineShield | LineDiscovering | LineRegisterToStart | LineAmount(int)
  type PoolNotice = NoticeHidden | NoticeFundFirst | NoticeDeployFirst | NoticeRegister
  type DetailSummary = SumNotOnThisNetwork | SumOtherWallet | SumRetry | SumAmount(int) | SumRegisterToStart | SumNone
  type DetailAction = ActNone | ActShield | ActShieldUnshield | ActShieldFirst | ActGoPrivate
  type TokenDetail = { summary: DetailSummary, detailAction: DetailAction }
  type HomeRow = RowNotOnThisNetwork | RowRetry | RowNone
  type Status = StatusUnavailable | StatusOtherWallet | StatusRefreshing | StatusCurrent
  type PublicRow = { token: int, balance: int }
  type PrivRow = { token: int, amount: int }
  type URow = { token: int, balance: int, publicBalance: int, privateOnly: bool }
  type Journey = NoJourney | AwaitingRead | ReadRun
  type EntryRecord = {
    routes: List[Route],
    network: Network,
    reading: Reading,
    afterRead: bool,
    outcome: Outcome,
    entry: Entry,
  }
  type EntryOpt = NotAsked | Asked(EntryRecord)
  type Host = {
    cache: (Network, int) -> KeyOpt,
    unlocked: bool,
    vkLive: bool,
    reading: Reading,
    state: StateOpt,
    network: Network,
    routes: List[Route],
    hidden: Set[int],
    journey: Journey,
    deployment: Deployment,
    funded: Funded,
  }

  // ---------------------------------------------------------------- constants
  /// Caller-supplied limits; fixture values (config.rs:91) except tokens/balances, scaled from 64
  /// to 3 so the cap is exercised.
  pure val LIMITS: Limits = {
    tokens: 3,
    balances: 3,
    maxAttempts: 3,
    budgetMs: 60000,
    maxPoolFee: 2^128 - 1,
  }
  /// MAX_DISCOVERY_PAGES (plan.rs:24) is 256; scaled.
  pure val MAX_DISCOVERY_PAGES: int = 3
  /// FIELD_PRIME bound on discovery totals (notes.rs:116); scaled.
  pure val FIELD_PRIME: int = 8
  /// U256::MAX for Home sums (home.rs:110 checked_add); scaled.
  pure val U256_MAX: int = 8
  /// mod.rs:108-113.
  pure val CAPABILITIES: Capabilities =
    { canRegister: false, canShield: false, canSendPrivately: false, canUnshield: false }
  pure val NAMESPACE_SHIFT: int = 2^32
  pure val NETWORKS: Set[Network] = Set(Mainnet, Sepolia)
  pure val ADDRESSES: Set[int] = Set(1, 2)
  pure val FOREIGN_KEY: int = 999
  pure val STRK_KEY: int = 1
  pure val TOKEN_KEY_ORDER: List[int] = List(1, 2, 3, 10)
  pure val TOKEN_KEYS: Set[int] = Set(1, 2, 3, 10)
  pure val NOWS: Set[int] = Set(0, 1000, 60000, 120000)
  pure def ownKey(address: int): int = address + 100
  pure def tk(k: int): Token = { addr: Hex(k), spelling: 0 }
  pure def tkAlt(k: int): Token = { addr: Hex(k), spelling: 1 }

  pure def catalog(n: Network): List[CatalogToken] =
    if (n == Mainnet) List({ key: 1, symbol: "STRK" }, { key: 2, symbol: "ETH" })
    else List({ key: 1, symbol: "STRK" }, { key: 2, symbol: "ETH" }, { key: 3, symbol: "USDC" })
  pure def catalogTokens(n: Network): List[Token] =
    catalog(n).foldl(List(), (acc, c) => acc.append(tk(c.key)))
  /// The portfolio's visible public rows (another component), in their Home order.
  pure def publicRows(n: Network): List[PublicRow] =
    if (n == Mainnet) List({ token: 1, balance: 3 })
    else List({ token: 2, balance: 0 }, { token: 1, balance: 0 })

  pure val TOKEN_LISTS: Set[List[Token]] = Set(
    List(tk(1), tk(2)),
    List(tk(1), tk(10)),
    List(tk(0)),
    List(tk(1), tkAlt(1)),
    List(tk(1), tk(2), tk(10)),
    List(tk(1), tk(2), tk(3), tk(10)),
    List({ addr: Garbled, spelling: 0 }),
    List(tkAlt(2)),
    List(),
  )
  pure val MAINNET_ROUTE: Route = { network: Mainnet, ohttp: false, urlOk: true, poolMatches: true }
  pure val MAINNET_OHTTP: Route = { network: Mainnet, ohttp: true, urlOk: true, poolMatches: true }
  pure val SEPOLIA_ROUTE: Route = { network: Sepolia, ohttp: false, urlOk: true, poolMatches: true }
  pure val ROUTE_SETS: Set[List[Route]] = Set(
    List(MAINNET_ROUTE),
    List(MAINNET_OHTTP, MAINNET_ROUTE),
    List(MAINNET_ROUTE, SEPOLIA_ROUTE),
    List(),
  )
  pure val NOTE_OPTS: Set[NoteOpt] = Set(
    NoNote,
    HasNote({ token: 1, amount: 1 }),
    HasNote({ token: 1, amount: 5 }),
    HasNote({ token: 2, amount: 1 }),
    HasNote({ token: 10, amount: 1 }),
  )
  pure val ALL_HTTP_BODIES: Set[HttpBody] = Set(
    RetryText,
    PlainText,
    Verdict(true),
    Verdict(false),
    PageBody({ block: NoBlock, note: NoNote, notesOk: true, cursor: CDone }),
    PageBody({ block: Block(1), note: NoNote, notesOk: false, cursor: CDone }),
    PageBody({ block: Block(1), note: NoNote, notesOk: true, cursor: CMissing }),
    PageBody({ block: Block(1), note: NoNote, notesOk: true, cursor: CGarbled }),
    PageBody({ block: Block(2), note: NoNote, notesOk: true, cursor: CDone }),
  )
  pure val ALL_RPC_BODIES: Set[RpcBody] = Set(
    ChainAns(Mainnet), ChainAns(Sepolia), KeyAns(0), KeyAns(101), KeyAns(102), KeyAns(FOREIGN_KEY),
    FeeAns(5), FeeAns(2^128), FeeRetry, Garbage,
  )

  // ---------------------------------------------------------------- helpers
  pure def isKey(o: KeyOpt): bool = match o { | Key(_) => true | NoKey => false }
  pure def hasKeys(r: ReqKeys): bool = match r { | Keys(_) => true | NoKeys => false }
  pure def isDisclosure(d: Disclosure): bool = match d { | Disclose(_) => true | NotDisclosure => false }
  pure def isSelectAll(d: Disclosure): bool =
    match d { | Disclose(l) => l.length() == 0 | NotDisclosure => false }
  pure def requestedContains(r: ReqKeys, k: int): bool =
    match r { | Keys(s) => s.contains(k) | NoKeys => false }
  /// felt::parse_non_zero
  pure def parseNonZero(t: Token): KeyOpt =
    match t.addr { | Hex(k) => if (k != 0) Key(k) else NoKey | Garbled => NoKey }
  /// felt::parse (zero allowed)
  pure def parseFelt(t: Token): KeyOpt = match t.addr { | Hex(k) => Key(k) | Garbled => NoKey }
  pure def sameAs(t: Token, k: int): bool = parseFelt(t) == Key(k)
  pure def totalOf(totals: int -> int, k: int): int =
    if (totals.keys().contains(k)) totals.get(k) else 0
  pure val EMPTY_DISCOVERY: Discovery = { totals: Map(), cursor: false, block: NoBlock, pages: 0 }

  /// plan_steps.rs:38-49 requested_token_keys (also the rule for_disclosure applies, plan.rs:162-175).
  pure def requestedTokenKeys(tokens: List[Token]): ReqKeys =
    if (tokens.length() > LIMITS.tokens or tokens.length() > LIMITS.balances) NoKeys
    else if (not(tokens.foldl(true, (ok, t) => ok and isKey(parseNonZero(t))))) NoKeys
    else {
      val keySet = tokens.foldl(Set(), (s, t) =>
        match parseNonZero(t) { | Key(k) => s.union(Set(k)) | NoKey => s })
      if (keySet.size() != tokens.length()) NoKeys else Keys(keySet)
    }

  /// PrivacyReadPlan::new body (plan.rs:129-145).
  pure def newPlan(network: Network, address: int, route: Route): Plan = {
    network: network,
    account: address,
    address: address,
    route: route,
    tokens: catalogTokens(network),
    requested: requestedTokenKeys(catalogTokens(network)),
    disclosure: NotDisclosure,
    stage: Fresh,
    nextId: 0,
    attempt: 0,
    attemptStartedMs: 0,
    registered: false,
    discovery: EMPTY_DISCOVERY,
  }

  /// PrivacyHost::viewing_key and PrivacyHost::remembered_pool_key, as lent to one advance.
  pure def envFor(h: Host, p: Plan): Env =
    { vk: h.vkLive, cached: h.cache.get((p.network, p.address)), own: ownKey(p.address) }

  pure def mk(p: Plan, out: Out): Res =
    { p: p, out: out, remember: NoKey, events: Set(), logged: NoLog, restarted: false }
  pure def withEvent(r: Res, e: Event): Res = { ...r, events: r.events.union(Set(e)) }
  /// plan.rs:320 fail
  pure def failWith(p: Plan, f: Failure): Res = mk({ ...p, stage: Closed }, OFailed(f))
  /// plan.rs:293 rpc (next_id then Awaiting)
  pure def rpc(p: Plan, read: Read): Res = {
    val o = { id: p.nextId + 1, read: read }
    mk({ ...p, nextId: p.nextId + 1, stage: Awaiting(o) }, ORpc(o))
  }
  /// plan_steps.rs:139 post
  pure def post(p: Plan, read: Read): Res = {
    val o = { id: p.nextId + 1, read: read }
    mk({ ...p, nextId: p.nextId + 1, stage: Awaiting(o) }, OPost(o))
  }
  /// plan.rs:311 retry_or
  pure def retryOr(p: Plan, read: Read, last: Failure): Res =
    if (p.attempt >= LIMITS.maxAttempts) failWith(p, last)
    else mk({ ...p, stage: Waiting(read) }, OWait(p.attempt * 1000))
  /// plan_steps.rs:179 over_budget (saturating_sub, equality expires)
  pure def overBudget(p: Plan, now: int): bool = {
    val elapsed = if (now > p.attemptStartedMs) now - p.attemptStartedMs else 0
    elapsed >= LIMITS.budgetMs
  }

  // start_attempt per read (plan.rs:269-285) and begin (plan.rs:261-265)
  pure def startChain(p: Plan, now: int): Res = rpc({ ...p, attemptStartedMs: now }, RChain)
  pure def startPoolFee(p: Plan, now: int): Res = rpc({ ...p, attemptStartedMs: now }, RPoolFee)
  /// plan_steps.rs:152-163 post_preflight
  pure def startPreflight(p: Plan, env: Env, now: int): Res = {
    val p1 = { ...p, attemptStartedMs: now }
    val first = if (p1.tokens.length() > 0) parseNonZero(p1.tokens.nth(0)) else NoKey
    if (not(isKey(first))) failWith(p1, FNotConfigured)
    else if (not(env.vk)) failWith(p1, FLocked)
    else post(p1, RPreflight)
  }
  /// plan_steps.rs:167-175 post_incoming
  pure def postIncoming(p: Plan, env: Env): Res =
    if (not(env.vk)) failWith(p, FLocked) else post(p, RDiscovery)
  pure def startDiscovery(p: Plan, env: Env, now: int): Res =
    { ...postIncoming({ ...p, attemptStartedMs: now, discovery: EMPTY_DISCOVERY }, env), restarted: true }
  pure def beginPreflight(p: Plan, env: Env, now: int): Res =
    if (not(hasKeys(p.requested))) failWith(p, FNotConfigured) else startPreflight({ ...p, attempt: 1 }, env, now)
  pure def beginDiscovery(p: Plan, env: Env, now: int): Res =
    if (not(hasKeys(p.requested))) failWith(p, FNotConfigured) else startDiscovery({ ...p, attempt: 1 }, env, now)
  pure def beginPoolFee(p: Plan, now: int): Res =
    if (not(hasKeys(p.requested))) failWith(p, FNotConfigured) else startPoolFee({ ...p, attempt: 1 }, now)
  pure def beginChain(p: Plan, now: int): Res =
    if (not(hasKeys(p.requested))) failWith(p, FNotConfigured) else startChain({ ...p, attempt: 1 }, now)

  /// plan_steps.rs:101-125 check_registration (remember_pool_key happens before Preflight begins,
  /// so it stays even when that begin then fails).
  pure def checkRegistration(p: Plan, env: Env, k: int, now: int): Res =
    if (k == 0) withEvent(beginPreflight(p, env, now), EvPoolCleared)
    else if (not(env.vk)) failWith(p, FLocked)
    else if (k != env.own) withEvent(failWith(p, FOtherWallet), EvForeignKey)
    else { ...withEvent(beginPreflight(p, env, now), EvPoolCleared), remember: Key(k) }
  pure def startPoolKey(p: Plan, env: Env, now: int): Res = {
    val p1 = { ...p, attemptStartedMs: now }
    match env.cached {
      | Key(k) => withEvent(checkRegistration(p1, env, k, now), EvCacheHit)
      | NoKey => rpc(p1, RPoolKey)
    }
  }
  pure def beginPoolKey(p: Plan, env: Env, now: int): Res =
    if (not(hasKeys(p.requested))) failWith(p, FNotConfigured) else startPoolKey({ ...p, attempt: 1 }, env, now)
  pure def startAttempt(p: Plan, env: Env, read: Read, now: int): Res =
    match read {
      | RChain => startChain(p, now)
      | RPoolKey => startPoolKey(p, env, now)
      | RPreflight => startPreflight(p, env, now)
      | RDiscovery => startDiscovery(p, env, now)
      | RPoolFee => startPoolFee(p, now)
    }

  /// plan_steps.rs:314-329 private_balances, in plan token order.
  pure def privateBalances(p: Plan): BalancesOpt =
    if (not(p.tokens.foldl(true, (ok, t) => ok and isKey(parseNonZero(t))))) NoBalances
    else Balances(p.tokens.foldl(List(), (acc, t) =>
      match parseNonZero(t) {
        | Key(k) => acc.append({ token: t, amount: totalOf(p.discovery.totals, k) })
        | NoKey => acc
      }))
  /// plan_steps.rs:365-387 finish
  pure def finish(p: Plan, fee: int): Res = {
    val bals = if (p.registered) privateBalances(p) else Balances(List())
    match bals {
      | NoBalances => failWith(p, FNotConfigured)
      | Balances(list) => mk({ ...p, stage: Closed }, OFinished({
          network: p.network,
          account: p.account,
          registration: if (p.registered) Registered else Unregistered,
          balances: list,
          fee: fee,
        }))
    }
  }
  pure def disclosedRequested(p: Plan, req: List[Token]): DisclosedOpt =
    if (not(req.foldl(true, (ok, t) => ok and isKey(parseNonZero(t))))) NoDisclosed
    else DisclosedList(req.foldl(List(), (acc, t) =>
      match parseNonZero(t) {
        | Key(k) => acc.append({ token: t, amount: totalOf(p.discovery.totals, k) })
        | NoKey => acc
      }))
  pure def disclosedAll(p: Plan): List[DisclosedBalance] =
    TOKEN_KEY_ORDER.foldl(List(), (acc, k) =>
      if (p.discovery.totals.keys().contains(k)) acc.append({ token: tk(k), amount: p.discovery.totals.get(k) })
      else acc)
  /// plan_steps.rs:333-361 finish_disclosure (no stage write)
  pure def finishDisclosure(p: Plan): Res =
    match p.disclosure {
      | NotDisclosure => failWith(p, FNotConfigured)
      | Disclose(req) =>
          if (req.length() == 0) mk(p, ODisclosed(disclosedAll(p)))
          else {
            val d = disclosedRequested(p, req)
            match d {
              | NoDisclosed => failWith(p, FNotConfigured)
              | DisclosedList(l) => mk(p, ODisclosed(l))
            }
          }
    }

  pure def pinMismatch(pinned: BlockOpt, b: int): bool =
    match pinned { | Block(x) => x != b | NoBlock => false }
  pure def countedNote(p: Plan, note: NoteOpt): NoteOpt =
    match note {
      | HasNote(n) =>
          if (isSelectAll(p.disclosure) or requestedContains(p.requested, n.token)) note else NoNote
      | NoNote => NoNote
    }
  pure def foldTotals(totals: int -> int, counted: NoteOpt): int -> int =
    match counted {
      | HasNote(n) => totals.put(n.token, totalOf(totals, n.token) + n.amount)
      | NoNote => totals
    }
  pure def foldFits(totals: int -> int, counted: NoteOpt): bool =
    match counted {
      | HasNote(n) => totalOf(totals, n.token) + n.amount < FIELD_PRIME
      | NoNote => true
    }
  /// plan_steps.rs:223-272 on_page, after the block is known.
  pure def onPageAt(p: Plan, env: Env, page: Page, b: int, now: int): Res =
    if (pinMismatch(p.discovery.block, b)) failWith(p, FInvalidResponse)
    else if (not(hasKeys(p.requested))) failWith(p, FNotConfigured)
    else {
      val counted = countedNote(p, page.note)
      val folded = page.notesOk and foldFits(p.discovery.totals, counted)
      val p1 = { ...p, discovery: { ...p.discovery, totals: foldTotals(p.discovery.totals, counted) } }
      val p2 = { ...p1, discovery: { ...p1.discovery, pages: p1.discovery.pages + 1, block: Block(b) } }
      val entry = Log({ block: b, counted: counted })
      if (not(folded)) failWith(p, FInvalidResponse)
      else match page.cursor {
        | CMissing => failWith(p1, FInvalidResponse)
        | CGarbled => failWith(p1, FInvalidResponse)
        | CDone =>
            if (isDisclosure(p2.disclosure)) { ...finishDisclosure(p2), logged: entry }
            else { ...beginPoolFee(p2, now), logged: entry }
        | CMore =>
            if (p2.discovery.pages >= MAX_DISCOVERY_PAGES) { ...failWith(p2, FInvalidResponse), logged: entry }
            else { ...postIncoming({ ...p2, discovery: { ...p2.discovery, cursor: true } }, env), logged: entry }
      }
    }
  pure def onPage(p: Plan, env: Env, page: Page, now: int): Res =
    match page.block {
      | NoBlock => failWith(p, FInvalidResponse)
      | Block(b) => onPageAt(p, env, page, b, now)
    }
  /// plan_steps.rs:207-220 preflight verdict
  pure def onVerdict(p: Plan, env: Env, v: bool, now: int): Res =
    if (v) beginDiscovery({ ...p, registered: true }, env, now)
    else if (isDisclosure(p.disclosure)) failWith(p, FNotConfigured)
    else beginPoolFee(p, now)
  /// plan_steps.rs:182-221 on_http
  pure def onHttp(p: Plan, env: Env, read: Read, status: int, body: HttpBody, now: int): Res =
    if (overBudget(p, now)) failWith(p, FBudgetExceeded)
    else if (status < 200 or status >= 300) {
      if (body == RetryText) retryOr(p, read, FRateLimited)
      else failWith(p, if (status == 409) FReorg else FServiceUnavailable)
    }
    else match body {
      | RetryText => failWith(p, FInvalidResponse)
      | PlainText => failWith(p, FInvalidResponse)
      | Verdict(v) => if (read == RPreflight) onVerdict(p, env, v, now) else failWith(p, FInvalidResponse)
      | PageBody(pg) => if (read == RPreflight) failWith(p, FInvalidResponse) else onPage(p, env, pg, now)
    }
  pure def onChain(p: Plan, env: Env, body: RpcBody, now: int): Res =
    match body {
      | ChainAns(n) =>
          if (n == p.network) withEvent(beginPoolKey(p, env, now), EvChainMatched)
          else failWith(p, FWrongChain)
      | _ => failWith(p, FRpcUnavailable)
    }
  pure def onPoolKey(p: Plan, env: Env, body: RpcBody, now: int): Res =
    match body {
      | KeyAns(k) => checkRegistration(p, env, k, now)
      | _ => retryOr(p, RPoolKey, FRegistrationUnchecked)
    }
  pure def onFee(p: Plan, body: RpcBody): Res =
    match body {
      | FeeAns(f) => if (f >= 0 and f <= LIMITS.maxPoolFee) finish(p, f) else failWith(p, FPoolReadFailed)
      | FeeRetry => retryOr(p, RPoolFee, FPoolReadFailed)
      | _ => failWith(p, FPoolReadFailed)
    }
  /// plan_steps.rs:274-297 on_rpc
  pure def onRpc(p: Plan, env: Env, read: Read, body: RpcBody, now: int): Res =
    if (read == RChain) onChain(p, env, body, now)
    else if (read == RPoolKey) onPoolKey(p, env, body, now)
    else onFee(p, body)
  /// plan_steps.rs:300-308 on_transport_failure
  pure def onTransportFailure(p: Plan, read: Read, now: int): Res =
    match read {
      | RChain => failWith(p, FRpcUnavailable)
      | RPoolKey => retryOr(p, RPoolKey, FRegistrationUnchecked)
      | RPoolFee => failWith(p, FPoolReadFailed)
      | _ => if (overBudget(p, now)) failWith(p, FBudgetExceeded) else failWith(p, FServiceUnavailable)
    }
  pure def isHttpRead(r: Read): bool = r == RPreflight or r == RDiscovery
  pure def stepAwaiting(p0: Plan, env: Env, o: Outstanding, reply: Reply): Res =
    match reply {
      | Http(h) =>
          if (h.id == o.id and isHttpRead(o.read)) onHttp(p0, env, o.read, h.status, h.body, h.now)
          else mk(p0, EOutOfOrder)
      | Rpc(r) =>
          if (r.id == o.id and not(isHttpRead(o.read))) onRpc(p0, env, o.read, r.body, r.now)
          else mk(p0, EOutOfOrder)
      | TransportFailure(t) =>
          if (t.id == o.id) onTransportFailure(p0, o.read, t.now) else mk(p0, EOutOfOrder)
      | _ => mk(p0, EOutOfOrder)
    }
  pure def stepFresh(p0: Plan, reply: Reply): Res =
    match reply { | Start(now) => beginChain(p0, now) | _ => mk(p0, EOutOfOrder) }
  pure def stepWaiting(p0: Plan, env: Env, read: Read, reply: Reply): Res =
    match reply {
      | WaitElapsed(now) => startAttempt({ ...p0, attempt: p0.attempt + 1 }, env, read, now)
      | _ => mk(p0, EOutOfOrder)
    }
  /// plan.rs:213-255 step: the stage is taken (replaced by Closed) before dispatch.
  pure def stepPlan(p: Plan, env: Env, reply: Reply): Res = {
    val p0 = { ...p, stage: Closed }
    match p.stage {
      | Fresh => stepFresh(p0, reply)
      | Awaiting(o) => stepAwaiting(p0, env, o, reply)
      | Waiting(read) => stepWaiting(p0, env, read, reply)
      | Closed => mk(p0, EOutOfOrder)
    }
  }
  pure def continues(o: Out): bool =
    match o { | ORpc(_) => true | OPost(_) => true | OWait(_) => true | _ => false }
  /// plan.rs:208-212 close
  pure def closePlan(p: Plan): Plan = { ...p, stage: Closed, discovery: EMPTY_DISCOVERY }
  /// plan.rs:190-206 advance (after the Closed check)
  pure def applyAdvance(p: Plan, env: Env, reply: Reply): Res = {
    val r = stepPlan(p, env, reply)
    if (continues(r.out)) r else { ...r, p: closePlan(r.p) }
  }
  pure def isTerminal(o: Out): bool =
    match o { | OFailed(_) => true | OFinished(_) => true | ODisclosed(_) => true | EOutOfOrder => true | _ => false }

  /// What the host records after a plan step (the host's PrivacyReading, types.rs:233).
  pure def readingAfter(o: Out, prev: Reading): Reading =
    match o {
      | OFinished(st) => Settled(st.registration)
      | OFailed(f) => if (f == FOtherWallet) ROtherWallet else RFailed
      | ORpc(_) => Loading
      | OPost(_) => Loading
      | OWait(_) => Loading
      | _ => prev
    }
  pure def stateAfter(o: Out, prev: StateOpt): StateOpt =
    match o { | OFinished(st) => HasState(st) | _ => prev }
  pure def journeyAfterRead(j: Journey, o: Out): Journey =
    if (j == AwaitingRead and isTerminal(o)) ReadRun else j
  pure def hostAfter(h: Host, p: Plan, r: Res): Host = {
    val cache1 = match r.remember {
      | Key(k) => h.cache.set((p.network, p.address), Key(k))
      | NoKey => h.cache
    }
    { ...h,
      cache: cache1,
      reading: readingAfter(r.out, h.reading),
      state: stateAfter(r.out, h.state),
      journey: journeyAfterRead(h.journey, r.out) }
  }
  pure def logAfter(log: List[LogEntry], r: Res): List[LogEntry] = {
    val base = if (r.restarted) List() else log
    match r.logged { | Log(e) => base.append(e) | NoLog => base }
  }

  // ---------------------------------------------------------------- gates (gates.rs)
  pure def firstRoute(routes: List[Route], n: Network): RouteOpt =
    routes.foldl(NoRoute, (acc, r) =>
      match acc { | NoRoute => if (r.network == n) HasRoute(r) else NoRoute | HasRoute(_) => acc })
  /// config.rs:77-80 route_for: the first route of the network, unless it uses OHTTP.
  pure def routeFor(routes: List[Route], n: Network): RouteOpt =
    match firstRoute(routes, n) { | NoRoute => NoRoute | HasRoute(r) => if (r.ohttp) NoRoute else HasRoute(r) }
  pure def routed(routes: List[Route], n: Network): bool =
    match routeFor(routes, n) { | NoRoute => false | HasRoute(_) => true }
  /// gates.rs:36-42
  pure def effective(routes: List[Route], n: Network, reading: Reading): Reading =
    if (routed(routes, n)) reading else Unconfigured
  pure def isRegisteredReading(r: Reading): bool = r == Settled(Registered)
  pure def isErrorReading(r: Reading): bool = r == RFailed or r == Unconfigured
  pure def isSettled(r: Reading): bool = match r { | Settled(_) => true | _ => false }
  pure def deployedKnown(d: Deployment, r: Reading): Known =
    if (isRegisteredReading(r)) KDeployed
    else match d { | Deployed => KDeployed | Undeployed => KUndeployed | DeployUnknown => KUnknown }
  /// gates.rs:91-93
  pure def inScope(n: Network, st: StateOpt): StateOpt =
    match st { | HasState(s) => if (s.network == n) st else NoState | NoState => NoState }
  pure def catalogHasStrk(n: Network): bool = catalog(n).foldl(false, (acc, c) => acc or c.symbol == "STRK")
  pure def catalogHas(n: Network, k: int): bool = catalog(n).foldl(false, (acc, c) => acc or c.key == k)
  pure def privateAmount(st: StateOpt, token: int): int =
    match st {
      | HasState(s) => s.balances.foldl((false, 0), (acc, b) =>
          if (not(acc._1) and sameAs(b.token, token)) (true, b.amount) else acc)._2
      | NoState => 0
    }
  /// gates.rs:109-137
  pure def shieldTile(routes: List[Route], n: Network, d: Deployment, funded: Funded, reading0: Reading): ShieldTile = {
    val reading = effective(routes, n, reading0)
    val needsDeploy = deployedKnown(d, reading) == KUndeployed
    if (not(catalogHasStrk(n))) NoStrkToken
    else if (reading == ROtherWallet) TileOtherWallet
    else if (needsDeploy and funded == FundedNo) TileFundFirst
    else if (needsDeploy) TileDeployFirst
    else if (isRegisteredReading(reading)) TileReady
    else TileActivate
  }
  /// gates.rs:141-176
  pure def privateLine(routes: List[Route], n: Network, d: Deployment, reading0: Reading, token: int, st0: StateOpt): PrivateLine = {
    val reading = effective(routes, n, reading0)
    val st = inScope(n, st0)
    if (reading == Unconfigured) LineUnavailable
    else if (reading == ROtherWallet) LineOtherWallet
    else if (deployedKnown(d, reading) == KUndeployed) LineShield
    else if (reading == RFailed) LineUnavailable
    else if (reading == Idle or reading == Loading) LineDiscovering
    else if (reading == Settled(Unregistered)) LineRegisterToStart
    else LineAmount(privateAmount(st, token))
  }
  /// gates.rs:179-198
  pure def receivePoolNotice(d: Deployment, funded: Funded, reading: Reading): PoolNotice =
    if (reading != Settled(Unregistered)) NoticeHidden
    else if (funded != FundedYes) NoticeFundFirst
    else if (d == Undeployed) NoticeDeployFirst
    else NoticeRegister
  /// gates.rs:204-242 entry_outcome
  pure def entryOutcome(routes: List[Route], n: Network, d: Deployment, funded: Funded, reading0: Reading, afterRead: bool): Outcome = {
    val reading = effective(routes, n, reading0)
    if (reading == Unconfigured) Blocked(BNetwork)
    else if (reading == ROtherWallet) Blocked(BOtherWallet)
    else if (d == DeployUnknown) CheckDeployment
    else if (deployedKnown(d, reading) == KUndeployed) {
      if ((reading == Idle or reading == Loading) and not(afterRead)) Discovering
      else if (funded == FundedNo) Blocked(BFund)
      else Blocked(BDeploy)
    }
    else if (reading == Settled(Registered)) OpenShield
    else if (isSettled(reading)) Activate
    else if (not(afterRead)) Discovering
    else Blocked(BService)
  }
  /// mod.rs:143-149 entry_for
  pure def entryFor(o: Outcome, caps: Capabilities): Entry =
    match o {
      | Blocked(b) => EBlocked(b)
      | CheckDeployment => ECheckDeployment
      | Discovering => EDiscovering
      | OpenShield => if (caps.canShield) EShield else EBlocked(BUnsupported)
      | Activate => if (caps.canRegister) EActivate else EBlocked(BUnsupported)
    }
  /// mod.rs:128-136 privacy_entry
  pure def privacyEntry(routes: List[Route], n: Network, d: Deployment, funded: Funded, reading: Reading, afterRead: bool): Entry =
    entryFor(entryOutcome(routes, n, d, funded, reading, afterRead), CAPABILITIES)
  /// gates.rs:246-295
  pure def tokenDetail(routes: List[Route], n: Network, d: Deployment, reading0: Reading, token: int, st0: StateOpt): TokenDetail = {
    val reading = effective(routes, n, reading0)
    val st = inScope(n, st0)
    val seen = deployedKnown(d, reading)
    val summary =
      if (reading == Unconfigured) SumNotOnThisNetwork
      else if (reading == ROtherWallet) SumOtherWallet
      else if (isErrorReading(reading) and d != Undeployed) SumRetry
      else if (seen != KUndeployed and isRegisteredReading(reading)) SumAmount(privateAmount(st, token))
      else if (isSettled(reading)) SumRegisterToStart
      else SumNone
    val act =
      if (reading == Unconfigured or reading == ROtherWallet) ActNone
      else if (seen == KUndeployed) ActShield
      else if (isErrorReading(reading)) ActNone
      else if (isRegisteredReading(reading)) ActShieldUnshield
      else if (seen == KDeployed and isSettled(reading)) ActShieldFirst
      else ActGoPrivate
    { summary: summary, detailAction: act }
  }
  /// gates.rs:299-310
  pure def homePrivateRow(routes: List[Route], n: Network, reading: Reading): HomeRow = {
    val r = effective(routes, n, reading)
    if (r == Unconfigured) RowNotOnThisNetwork
    else if (r == RFailed or r == ROtherWallet) RowRetry
    else RowNone
  }
  /// gates.rs:313-320
  pure def status(routes: List[Route], n: Network, reading: Reading): Status = {
    val r = effective(routes, n, reading)
    if (r == RFailed or r == Unconfigured) StatusUnavailable
    else if (r == ROtherWallet) StatusOtherWallet
    else if (r == Idle or r == Loading) StatusRefreshing
    else StatusCurrent
  }

  // ---------------------------------------------------------------- home (home.rs, mod.rs)
  /// home.rs:41-57 visible_private (no network check here)
  pure def visiblePrivate(reading: Reading, st: StateOpt, hidden: Set[int]): List[PrivateBalance] =
    match st {
      | HasState(s) =>
          if (isRegisteredReading(reading) and s.registration == Registered)
            s.balances.select(b => not(hidden.exists(h => sameAs(b.token, h))))
          else List()
      | NoState => List()
    }
  /// mod.rs:159-161 shielded_balances_included
  pure def shieldedBalancesIncluded(reading: Reading, st: StateOpt, hidden: Set[int]): bool =
    visiblePrivate(reading, st, hidden).foldl(false, (acc, b) => acc or b.amount > 0)
  /// home.rs:89-100: catalogued private rows of the network.
  pure def privateRows(n: Network, vp: List[PrivateBalance]): List[PrivRow] =
    vp.foldl(List(), (acc, b) =>
      match parseFelt(b.token) {
        | Key(k) => if (catalogHas(n, k)) acc.append({ token: k, amount: b.amount }) else acc
        | NoKey => acc
      })
  pure def firstIndexOf(l: List[PrivRow], token: int): int =
    l.indices().fold(l.length(), (m, i) => if (l.nth(i).token == token and i < m) i else m)
  pure def removeAt(l: List[PrivRow], i: int): List[PrivRow] =
    l.slice(0, i).concat(l.slice(i + 1, l.length()))
  /// home.rs:101-119: one public row, consuming the first private row with the same token.
  pure def mergeRow(acc: (List[URow], List[PrivRow]), pub: PublicRow): (List[URow], List[PrivRow]) = {
    val priv = acc._2
    val idx = firstIndexOf(priv, pub.token)
    if (idx >= priv.length())
      (acc._1.append({ token: pub.token, balance: pub.balance, publicBalance: pub.balance, privateOnly: false }), priv)
    else {
      val sum = pub.balance + priv.nth(idx).amount
      val bal = if (sum > U256_MAX) pub.balance else sum
      (acc._1.append({ token: pub.token, balance: bal, publicBalance: pub.balance, privateOnly: false }), removeAt(priv, idx))
    }
  }
  /// home.rs:81-134 unified
  pure def unified(n: Network, visible: List[PublicRow], hidden: Set[int], reading: Reading, st: StateOpt): List[URow] = {
    val priv = privateRows(n, visiblePrivate(reading, inScope(n, st), hidden))
    val merged = visible.foldl((List(), priv), (acc, pub) => mergeRow(acc, pub))
    val rows = merged._1.concat(merged._2.foldl(List(), (acc, p) =>
      acc.append({ token: p.token, balance: p.amount, publicBalance: 0, privateOnly: true })))
    if (catalogHasStrk(n)) rows.select(r => r.token == STRK_KEY).concat(rows.select(r => r.token != STRK_KEY))
    else rows
  }
  pure def sumRows(rows: List[URow]): int = rows.foldl(0, (s, r) => s + r.balance)
  pure def sumPublic(rows: List[PublicRow]): int = rows.foldl(0, (s, r) => s + r.balance)
  pure def sumPriv(rows: List[PrivRow]): int = rows.foldl(0, (s, r) => s + r.amount)

  // ---------------------------------------------------------------- state
  var plan: Plan
  var host: Host
  /// ghost: the step (or error) the last plan call returned
  var lastOut: Out
  /// ghost: every (address, key) the plan passed to remember_pool_key
  var rememberLog: Set[(int, int)]
  /// ghost: the discovery pages accepted in the current discovery attempt
  var pageLog: List[LogEntry]
  /// ghost: checks the current plan has passed
  var planEvents: Set[Event]
  /// ghost: the last privacy_entry question and its answers
  var lastEntry: EntryOpt

  // ---------------------------------------------------------------- actions
  action PrivacyReadPlan_new(network: Network, address: int, route: Route): bool = all {
    not(route.ohttp),
    route.network == network,
    route.urlOk,
    route.poolMatches,
    plan' = newPlan(network, address, route),
    host' = { ...host, vkLive: host.unlocked },
    lastOut' = NoOut,
    rememberLog' = rememberLog,
    pageLog' = List(),
    planEvents' = Set(),
    lastEntry' = lastEntry,
  }

  action PrivacyReadPlan_with_tokens(tokens: List[Token]): bool = all {
    hasKeys(requestedTokenKeys(tokens)),
    plan' = { ...plan, requested: requestedTokenKeys(tokens), tokens: tokens },
    host' = host,
    lastOut' = NoOut,
    rememberLog' = rememberLog,
    pageLog' = pageLog,
    planEvents' = planEvents,
    lastEntry' = lastEntry,
  }

  action PrivacyReadPlan_for_disclosure(tokens: List[Token]): bool = all {
    plan.stage == Fresh,
    hasKeys(requestedTokenKeys(tokens)),
    plan' = { ...plan, requested: requestedTokenKeys(tokens), disclosure: Disclose(tokens) },
    host' = host,
    lastOut' = NoOut,
    rememberLog' = rememberLog,
    pageLog' = pageLog,
    planEvents' = planEvents,
    lastEntry' = lastEntry,
  }

  action PrivacyReadPlan_with_request_namespace(namespace: int): bool = all {
    plan' = { ...plan, nextId: namespace * NAMESPACE_SHIFT },
    host' = host,
    lastOut' = NoOut,
    rememberLog' = rememberLog,
    pageLog' = pageLog,
    planEvents' = planEvents,
    lastEntry' = lastEntry,
  }

  action PrivacyReadPlan_advance(reply: Reply): bool =
    if (plan.stage == Closed) all {
      plan' = plan,
      host' = host,
      lastOut' = EPlanClosed,
      rememberLog' = rememberLog,
      pageLog' = pageLog,
      planEvents' = planEvents,
      lastEntry' = lastEntry,
    } else {
      val r = applyAdvance(plan, envFor(host, plan), reply)
      all {
        plan' = r.p,
        host' = hostAfter(host, plan, r),
        lastOut' = r.out,
        rememberLog' = match r.remember {
          | Key(k) => rememberLog.union(Set((plan.address, k)))
          | NoKey => rememberLog
        },
        pageLog' = logAfter(pageLog, r),
        planEvents' = planEvents.union(r.events),
        lastEntry' = lastEntry,
      }
    }

  action PrivacyReadPlan_close: bool = all {
    plan' = closePlan(plan),
    host' = host,
    lastOut' = NoOut,
    rememberLog' = rememberLog,
    pageLog' = pageLog,
    planEvents' = planEvents,
    lastEntry' = lastEntry,
  }

  /// privacy_entry / gates::entry_outcome, asked by the host with its current reading.
  action privacy_entry(routes: List[Route], network: Network, deployment: Deployment, strkFunded: Funded, afterRead: bool): bool = all {
    not(afterRead) or host.journey == ReadRun,
    lastEntry' = Asked({
      routes: routes,
      network: network,
      reading: host.reading,
      afterRead: afterRead,
      outcome: entryOutcome(routes, network, deployment, strkFunded, host.reading, afterRead),
      entry: privacyEntry(routes, network, deployment, strkFunded, host.reading, afterRead),
    }),
    host' = { ...host,
      journey: if (entryOutcome(routes, network, deployment, strkFunded, host.reading, afterRead) == Discovering)
        AwaitingRead else NoJourney },
    plan' = plan,
    lastOut' = lastOut,
    rememberLog' = rememberLog,
    pageLog' = pageLog,
    planEvents' = planEvents,
  }

  // host environment (adversarial or scope-changing)
  /// The wallet locks (ending the session the plan was prepared in) or unlocks (a new session,
  /// which does not revive the plan's viewing key).
  action host_set_session(unlocked: bool): bool = all {
    host' = if (unlocked) { ...host, unlocked: true } else { ...host, unlocked: false, vkLive: false },
    plan' = plan, lastOut' = lastOut, rememberLog' = rememberLog, pageLog' = pageLog,
    planEvents' = planEvents, lastEntry' = lastEntry,
  }
  /// A hostile or stale host cache entry (threat-3).
  action host_poison_cache(network: Network, address: int, key: KeyOpt): bool = all {
    host' = { ...host, cache: host.cache.set((network, address), key) },
    plan' = plan, lastOut' = lastOut, rememberLog' = rememberLog, pageLog' = pageLog,
    planEvents' = planEvents, lastEntry' = lastEntry,
  }
  /// The host switches network without resetting its reading (the reset is the host's job).
  action host_switch_network(network: Network): bool = all {
    host' = { ...host, network: network },
    plan' = plan, lastOut' = lastOut, rememberLog' = rememberLog, pageLog' = pageLog,
    planEvents' = planEvents, lastEntry' = lastEntry,
  }
  action host_toggle_hidden(token: int): bool = all {
    host' = { ...host, hidden: if (host.hidden.contains(token)) host.hidden.exclude(Set(token)) else host.hidden.union(Set(token)) },
    plan' = plan, lastOut' = lastOut, rememberLog' = rememberLog, pageLog' = pageLog,
    planEvents' = planEvents, lastEntry' = lastEntry,
  }
  action host_set_routes(routes: List[Route]): bool = all {
    host' = { ...host, routes: routes },
    plan' = plan, lastOut' = lastOut, rememberLog' = rememberLog, pageLog' = pageLog,
    planEvents' = planEvents, lastEntry' = lastEntry,
  }

  /// The host learns the account's deployment and STRK funding (wallet-portfolio facts).
  action host_set_account_facts(deployment: Deployment, funded: Funded): bool = all {
    host' = { ...host, deployment: deployment, funded: funded },
    plan' = plan, lastOut' = lastOut, rememberLog' = rememberLog, pageLog' = pageLog,
    planEvents' = planEvents, lastEntry' = lastEntry,
  }

  action init: bool = all {
    plan' = newPlan(Mainnet, 1, MAINNET_ROUTE),
    host' = {
      cache: tuples(NETWORKS, ADDRESSES).mapBy(_ => NoKey),
      unlocked: true,
      vkLive: true,
      reading: Idle,
      state: NoState,
      network: Mainnet,
      routes: List(MAINNET_ROUTE),
      hidden: Set(),
      journey: NoJourney,
      deployment: DeployUnknown,
      funded: FundedUnknown,
    },
    lastOut' = NoOut,
    rememberLog' = Set(),
    pageLog' = List(),
    planEvents' = Set(),
    lastEntry' = NotAsked,
  }

  // step helpers (read the plan, so they are defs over state)
  pure def outstandingId(p: Plan): int = match p.stage { | Awaiting(o) => o.id | _ => p.nextId }
  pure def awaitingRead(p: Plan, isHttp: bool): bool =
    match p.stage { | Awaiting(o) => isHttpRead(o.read) == isHttp | _ => false }
  pure def isWaiting(s: Stage): bool = match s { | Waiting(_) => true | _ => false }
  pure def otherNetwork(n: Network): Network = if (n == Mainnet) Sepolia else Mainnet
  /// Well-formed RPC answers for the outstanding read, each with its delay after the attempt start.
  pure def wellRpcReplies(p: Plan): Set[(RpcBody, int)] =
    match p.stage {
      | Awaiting(o) =>
          if (o.read == RChain)
            tuples(Set(ChainAns(p.network)), Set(0, 1000, 2000)).union(Set((ChainAns(otherNetwork(p.network)), 0)))
          else if (o.read == RPoolKey)
            tuples(Set(KeyAns(0), KeyAns(ownKey(p.address)), Garbage), Set(0, 1000))
          else tuples(Set(FeeAns(0), FeeAns(5), FeeRetry), Set(0, 1000))
      | _ => Set((Garbage, 0))
    }
  pure def wellHttpBodies(p: Plan): Set[HttpBody] =
    match p.stage {
      | Awaiting(o) =>
          if (o.read == RPreflight) Set(Verdict(true), Verdict(false))
          else tuples(Set(1, 2), NOTE_OPTS.exclude(Set(NoNote)), Set(CMore, CDone))
            .map(t => PageBody({ block: Block(t._1), note: t._2, notesOk: true, cursor: t._3 }))
            .union(Set(RetryText))
      | _ => Set(PlainText)
    }
  pure def statusFor(b: HttpBody): int = if (b == RetryText) 429 else 200
  pure def mkReply(kind: int, id: int, now: int, status: int, hb: HttpBody, rb: RpcBody): Reply =
    if (kind == 0) Start(now)
    else if (kind == 1) Http({ id: id, status: status, body: hb, now: now })
    else if (kind == 2) Rpc({ id: id, body: rb, now: now })
    else if (kind == 3) TransportFailure({ id: id, now: now })
    else WaitElapsed(now)

  action step: bool = any {
    all {
      plan.stage == Fresh,
      nondet now = NOWS.oneOf()
      PrivacyReadPlan_advance(Start(now)),
    },
    all {
      awaitingRead(plan, false),
      nondet answer = wellRpcReplies(plan).oneOf()
      PrivacyReadPlan_advance(Rpc({ id: outstandingId(plan), body: answer._1, now: plan.attemptStartedMs + answer._2 })),
    },
    all {
      awaitingRead(plan, true),
      nondet body = wellHttpBodies(plan).oneOf()
      nondet dt = Set(0, 1000, 2000, 60000).oneOf()
      PrivacyReadPlan_advance(Http({ id: outstandingId(plan), status: statusFor(body), body: body, now: plan.attemptStartedMs + dt })),
    },
    all {
      isWaiting(plan.stage),
      nondet now = NOWS.oneOf()
      PrivacyReadPlan_advance(WaitElapsed(now)),
    },
    all {
      plan.stage == Closed,
      nondet network = NETWORKS.oneOf()
      nondet address = ADDRESSES.oneOf()
      nondet ohttp = Bool.oneOf()
      nondet urlOk = Bool.oneOf()
      nondet poolMatches = Bool.oneOf()
      nondet routeNet = NETWORKS.oneOf()
      PrivacyReadPlan_new(network, address, { network: routeNet, ohttp: ohttp, urlOk: urlOk, poolMatches: poolMatches }),
    },
    any {
      {
        nondet kind = 0.to(4).oneOf()
        nondet id = Set(outstandingId(plan) - 1, outstandingId(plan), outstandingId(plan) + 1).oneOf()
        nondet now = NOWS.oneOf()
        nondet status = Set(200, 409, 503).oneOf()
        nondet hb = ALL_HTTP_BODIES.oneOf()
        nondet rb = ALL_RPC_BODIES.oneOf()
        PrivacyReadPlan_advance(mkReply(kind, id, now, status, hb, rb))
      },
      {
        nondet network = NETWORKS.oneOf()
        nondet address = ADDRESSES.oneOf()
        nondet ohttp = Bool.oneOf()
        nondet urlOk = Bool.oneOf()
        nondet poolMatches = Bool.oneOf()
        nondet routeNet = NETWORKS.oneOf()
        PrivacyReadPlan_new(network, address, { network: routeNet, ohttp: ohttp, urlOk: urlOk, poolMatches: poolMatches })
      },
      {
        nondet tokens = TOKEN_LISTS.oneOf()
        PrivacyReadPlan_with_tokens(tokens)
      },
      {
        nondet tokens = TOKEN_LISTS.oneOf()
        PrivacyReadPlan_for_disclosure(tokens)
      },
      {
        nondet ns = Set(0, 1).oneOf()
        PrivacyReadPlan_with_request_namespace(ns)
      },
      PrivacyReadPlan_close,
      {
        nondet deployment = Set(Deployed, Undeployed, DeployUnknown).oneOf()
        nondet funded = Set(FundedUnknown, FundedYes, FundedNo).oneOf()
        nondet afterRead = Bool.oneOf()
        privacy_entry(host.routes, host.network, deployment, funded, afterRead)
      },
      {
        nondet unlocked = Bool.oneOf()
        host_set_session(unlocked)
      },
      {
        nondet network = NETWORKS.oneOf()
        nondet address = ADDRESSES.oneOf()
        nondet key = Set(NoKey, Key(0), Key(101), Key(102), Key(FOREIGN_KEY)).oneOf()
        host_poison_cache(network, address, key)
      },
      {
        nondet network = NETWORKS.oneOf()
        host_switch_network(network)
      },
      {
        nondet token = Set(1, 2, 3).oneOf()
        host_toggle_hidden(token)
      },
      {
        nondet routes = ROUTE_SETS.oneOf()
        host_set_routes(routes)
      },
      {
        nondet deployment = Set(Deployed, Undeployed, DeployUnknown).oneOf()
        nondet funded = Set(FundedUnknown, FundedYes, FundedNo).oneOf()
        host_set_account_facts(deployment, funded)
      },
    },
  }

  // ---------------------------------------------------------------- invariants
  pure def recount(log: List[LogEntry], k: int): int =
    log.foldl(0, (s, e) => match e.counted { | HasNote(n) => if (n.token == k) s + n.amount else s | NoNote => s })
  pure def tokenKeysOf(l: List[PrivateBalance]): List[Token] = l.foldl(List(), (acc, b) => acc.append(b.token))
  pure def disclosedTokens(l: List[DisclosedBalance]): List[Token] = l.foldl(List(), (acc, b) => acc.append(b.token))
  val homeRows: List[URow] = unified(host.network, publicRows(host.network), host.hidden, host.reading, host.state)
  val homePrivate: List[PrivRow] =
    privateRows(host.network, visiblePrivate(host.reading, inScope(host.network, host.state), host.hidden))

  /// The plan never hands the host a zero or foreign pool key to remember; otherwise a later read
  /// would skip the pool read and trust another wallet's registration.
  invariant only_own_pool_keys_remembered: bool =
    rememberLog.forall(e => e._2 != 0 and e._2 == ownKey(e._1))

  /// A viewing-key-bearing body is only built after the chain matched and the pool key cleared
  /// (zero or own) in this plan; otherwise the key would go to a service for the wrong chain or
  /// for another wallet's registration.
  invariant reads_follow_order: bool =
    match lastOut {
      | OPost(_) => planEvents.contains(EvChainMatched) and planEvents.contains(EvPoolCleared)
          and not(planEvents.contains(EvForeignKey))
      | ORpc(o) =>
          (o.read == RPoolKey implies planEvents.contains(EvChainMatched))
          and (o.read == RPoolFee implies (planEvents.contains(EvChainMatched) and planEvents.contains(EvPoolCleared)))
      | _ => true
    }

  /// OtherWallet (final, never retried) only follows a foreign pool key; otherwise an unreadable
  /// key would permanently lock the user out of privacy instead of offering a retry.
  invariant other_wallet_only_from_foreign_key: bool =
    lastOut == OFailed(FOtherWallet) implies planEvents.contains(EvForeignKey)

  /// Locked is only reported when the session's viewing key is gone; otherwise a live wallet would
  /// be told to unlock.
  invariant locked_failure_only_without_key: bool =
    lastOut == OFailed(FLocked) implies not(host.vkLive)

  /// Running discovery totals equal the sum of the counted notes of the pages accepted in this
  /// attempt; otherwise a retry would double-count balances from the abandoned attempt.
  invariant discovery_totals_match_pages: bool =
    plan.stage != Closed implies
      TOKEN_KEYS.forall(k => totalOf(plan.discovery.totals, k) == recount(pageLog, k))

  /// The page counter equals the pages accepted in this attempt; otherwise the page cap is wrong.
  invariant discovery_pages_match_log: bool =
    plan.stage != Closed implies plan.discovery.pages == pageLog.length()

  /// Every accepted page of one discovery attempt answers from the one pinned block; otherwise
  /// totals mix notes from different chain heights.
  invariant discovery_block_pinned: bool =
    pageLog.indices().forall(i => pageLog.nth(i).block == pageLog.nth(0).block)
    and ((plan.stage != Closed and pageLog.length() > 0) implies plan.discovery.block == Block(pageLog.nth(0).block))

  /// Discovery never accepts more than MAX_DISCOVERY_PAGES pages; otherwise a hostile service can
  /// keep a read (and a viewing key) busy forever.
  invariant discovery_pages_bounded: bool =
    plan.discovery.pages <= MAX_DISCOVERY_PAGES and pageLog.length() <= MAX_DISCOVERY_PAGES

  /// A read never runs more attempts than the limit; otherwise a failing service is hammered.
  invariant attempts_within_limit: bool = plan.attempt <= LIMITS.maxAttempts

  /// A retry pause lasts attempt × 1 s and only happens with attempts left.
  invariant retry_wait_matches_attempt: bool =
    match lastOut {
      | OWait(d) => isWaiting(plan.stage) and d == plan.attempt * 1000 and plan.attempt < LIMITS.maxAttempts
      | _ => true
    }

  /// Finished, Failed, Disclosed and OutOfOrder leave the plan closed; otherwise a replayed reply
  /// could drive a finished read again.
  invariant terminal_results_close_plan: bool =
    isTerminal(lastOut) implies plan.stage == Closed

  /// A closed plan keeps no cursor or totals; otherwise private discovery progress outlives the read.
  invariant closed_plan_drops_discovery: bool =
    plan.stage == Closed implies plan.discovery == EMPTY_DISCOVERY

  /// A finished state belongs to the plan's account and network, has a fee below 2^128, lists the
  /// requested tokens in order with their discovered totals when registered, and nothing otherwise;
  /// otherwise Home shows wrong or misattributed private balances.
  invariant finished_state_well_formed: bool =
    match lastOut {
      | OFinished(st) =>
          st.network == plan.network and st.account == plan.account
          and st.fee >= 0 and st.fee < 2^128
          and (if (st.registration == Registered)
                tokenKeysOf(st.balances) == plan.tokens
                and st.balances.foldl(true, (ok, b) => ok and
                  (match parseNonZero(b.token) { | Key(k) => b.amount == recount(pageLog, k) | NoKey => false }))
              else st.balances.length() == 0)
      | _ => true
    }

  /// Disclosed only comes from a disclosure read and stays within the approved scope; otherwise a
  /// site learns balances it was not approved for.
  invariant disclosed_within_approved_scope: bool =
    match lastOut {
      | ODisclosed(l) =>
          match plan.disclosure {
            | NotDisclosure => false
            | Disclose(req) =>
                (req.length() > 0 implies disclosedTokens(l) == req)
                and l.foldl(true, (ok, b) => ok and
                  (match parseNonZero(b.token) { | Key(k) => b.amount == recount(pageLog, k) | NoKey => false }))
          }
      | _ => true
    }

  /// A disclosure read never asks for the pool fee; otherwise it does work (and reveals intent)
  /// the disclosure mode promises not to.
  invariant no_pool_fee_in_disclosure: bool =
    match lastOut {
      | ORpc(o) => o.read == RPoolFee implies not(isDisclosure(plan.disclosure))
      | _ => true
    }

  /// No request leaves a plan whose token list was rejected; otherwise a refused list still
  /// probes the chain or carries the viewing key.
  invariant no_request_without_valid_tokens: bool =
    match lastOut {
      | ORpc(_) => hasKeys(plan.requested)
      | OPost(_) => hasKeys(plan.requested)
      | _ => true
    }

  /// A plan's route is plain HTTPS, of the plan's network, with one pool; otherwise viewing-key
  /// bodies could go through OHTTP, to another network's service or to an invalid URL.
  invariant plan_route_configured: bool =
    not(plan.route.ohttp) and plan.route.network == plan.network and plan.route.urlOk and plan.route.poolMatches

  /// Failed reads offer retry only on a routed network. OtherWallet has its own status.
  invariant failed_read_shown_unavailable: bool =
    (host.reading == RFailed implies
      (status(host.routes, host.network, host.reading) == StatusUnavailable
       and homePrivateRow(host.routes, host.network, host.reading) ==
         (if (routed(host.routes, host.network)) RowRetry else RowNotOnThisNetwork)))
    and ((host.reading == ROtherWallet and routed(host.routes, host.network)) implies
      status(host.routes, host.network, host.reading) == StatusOtherWallet)

  /// An unrouted network is refused in every view, whatever the reading.
  invariant unrouted_network_refused: bool =
    not(routed(host.routes, host.network)) implies
      (status(host.routes, host.network, host.reading) == StatusUnavailable
       and homePrivateRow(host.routes, host.network, host.reading) == RowNotOnThisNetwork)

  /// Unconfigured routes and other-wallet registration take precedence in the journey.
  invariant entry_precedence: bool =
    match lastEntry {
      | Asked(e) =>
          (not(routed(e.routes, e.network)) implies e.outcome == Blocked(BNetwork))
          and ((routed(e.routes, e.network) and e.reading == ROtherWallet) implies e.outcome == Blocked(BOtherWallet))
          and (e.outcome == OpenShield implies e.reading == Settled(Registered))
          and (e.outcome == Activate implies e.reading == Settled(Unregistered))
      | NotAsked => true
    }

  /// Shield and Activate are offered only when the capabilities allow them; otherwise the user
  /// starts an operation the core cannot carry out.
  invariant entry_capabilities_respected: bool =
    match lastEntry {
      | Asked(e) =>
          (e.entry == EShield implies (CAPABILITIES.canShield and e.outcome == OpenShield))
          and (e.entry == EActivate implies (CAPABILITIES.canRegister and e.outcome == Activate))
          and ((e.outcome == OpenShield and not(CAPABILITIES.canShield)) implies e.entry == EBlocked(BUnsupported))
          and ((e.outcome == Activate and not(CAPABILITIES.canRegister)) implies e.entry == EBlocked(BUnsupported))
      | NotAsked => true
    }

  /// Without a settled registered reading of the selected network, Home shows the public rows
  /// only; otherwise another network's (same-address) balance inflates the hero total.
  invariant home_public_only_without_registered_scope: bool =
    (not(isRegisteredReading(host.reading)) or inScope(host.network, host.state) == NoState) implies
      homeRows.foldl(true, (ok, r) => ok and r.balance == r.publicBalance and not(r.privateOnly))

  /// Hidden tokens contribute no private value to Home.
  invariant home_hidden_excluded: bool =
    homeRows.foldl(true, (ok, r) => ok and
      (host.hidden.contains(r.token) implies (r.balance == r.publicBalance and not(r.privateOnly))))

  /// Home's total equals public value plus every visible, catalogued private amount; otherwise a
  /// matched private balance silently disappears from the user's total.
  invariant home_private_value_conserved: bool =
    sumRows(homeRows) == sumPublic(publicRows(host.network)) + sumPriv(homePrivate)

  /// STRK rows come first in Home.
  invariant home_strk_first: bool =
    homeRows.indices().forall(i => homeRows.indices().forall(j =>
      (i < j and homeRows.nth(j).token == STRK_KEY) implies homeRows.nth(i).token == STRK_KEY))

  /// An unrouted network and another wallet's registration take precedence over deployment and
  /// availability in every privacy view; otherwise the user is sent to deploy or shield into a
  /// pool that is not there or that another wallet owns.
  invariant views_refuse_unconfigured_and_other_wallet: bool = {
    val n = host.network
    val rs = host.routes
    val line = privateLine(rs, n, host.deployment, host.reading, STRK_KEY, host.state)
    val detail = tokenDetail(rs, n, host.deployment, host.reading, STRK_KEY, host.state)
    val tile = shieldTile(rs, n, host.deployment, host.funded, host.reading)
    (not(routed(rs, n)) implies
      (line == LineUnavailable and detail.summary == SumNotOnThisNetwork and detail.detailAction == ActNone
       and tile != TileReady))
    and ((routed(rs, n) and host.reading == ROtherWallet) implies
      (line == LineOtherWallet and detail.summary == SumOtherWallet and detail.detailAction == ActNone
       and tile == TileOtherWallet))
  }

  /// The receive pool notice only shows for a settled unregistered reading, and Home only counts
  /// shielded balances for a settled registered reading.
  invariant notices_follow_registration: bool =
    (receivePoolNotice(host.deployment, host.funded, host.reading) != NoticeHidden implies
      host.reading == Settled(Unregistered))
    and (shieldedBalancesIncluded(host.reading, host.state, host.hidden) implies
      isRegisteredReading(host.reading))

  // ---------------------------------------------------------------- observations
  /// A registered read finished with its private balances.
  observation read_finished_registered: bool =
    match lastOut {
      | OFinished(st) => st.registration == Registered
      | _ => false
    }
  /// An unregistered read finished with no balances.
  observation read_finished_unregistered: bool =
    match lastOut { | OFinished(st) => st.registration == Unregistered | _ => false }
  /// A disclosure read returned its balances.
  observation read_disclosed: bool = match lastOut { | ODisclosed(_) => true | _ => false }
  /// A foreign pool key ended the read OtherWallet.
  observation read_failed_other_wallet: bool = lastOut == OFailed(FOtherWallet)
  /// An unreadable pool key exhausted its retries.
  observation read_failed_registration_unchecked: bool = lastOut == OFailed(FRegistrationUnchecked)
  /// The chain answered for another network.
  observation read_failed_wrong_chain: bool = lastOut == OFailed(FWrongChain)
  /// The viewing key was gone when a body needed it.
  observation read_failed_locked: bool = lastOut == OFailed(FLocked)
  /// A discovery reply arrived after the attempt's budget.
  observation read_failed_budget: bool = lastOut == OFailed(FBudgetExceeded)
  /// A token list rejected before any request.
  observation read_failed_not_configured: bool = lastOut == OFailed(FNotConfigured)
  /// A read is pausing before its next attempt.
  observation retry_waiting: bool = isWaiting(plan.stage)
  /// A reply with a stale id or wrong kind closed the plan.
  observation out_of_order_closed: bool = lastOut == EOutOfOrder
  /// A reply to a closed plan was refused.
  observation closed_plan_refused: bool = lastOut == EPlanClosed
  /// Discovery stored a cursor and is asking for a later page.
  observation discovery_following_cursor: bool = plan.stage != Closed and plan.discovery.cursor
  /// A remembered own pool key let the read skip the pool fetch and reach preflight.
  observation cached_key_skipped_pool_read: bool =
    planEvents.contains(EvCacheHit) and planEvents.contains(EvPoolCleared)
  /// A matching pool key was remembered by the host.
  observation own_key_remembered: bool = rememberLog.size() > 0
  /// Home merged a private amount into a public row.
  observation home_private_merged: bool =
    homeRows.foldl(false, (a, r) => a or (r.balance > r.publicBalance and not(r.privateOnly)))
  /// Home appended a private-only row.
  observation home_private_only_row: bool = homeRows.foldl(false, (a, r) => a or r.privateOnly)
  /// The entry answered Unsupported for a gate that chose Shield or Activate.
  observation entry_unsupported: bool =
    match lastEntry { | Asked(e) => e.entry == EBlocked(BUnsupported) | NotAsked => false }
  /// The journey asked again after the read it waited for.
  observation entry_asked_after_read: bool =
    match lastEntry { | Asked(e) => e.afterRead | NotAsked => false }
}
