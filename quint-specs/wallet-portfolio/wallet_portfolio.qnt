module wallet_portfolio {
  // Wallet portfolio: token preferences (wallet-core TokenPreferences behind Bramble's mutex
  // wrapper), the held-token curated probe, the price/chart book and balance snapshots.
  //
  // Abstractions:
  //  * addresses are felts (ints); 0 stands for the zero / non-felt address. A token id is
  //    (network, symbol, canonical felt), as with_token_id derives it; names are reduced to a
  //    validity flag (a config-valid name is never blank, so EmptyName spam cannot arise).
  //  * a price triple (usd/eur/gbp) is one int; currency only selects inside the triple.
  //  * persisted documents are sum types (absent, corrupt, other schema, saved contents).
  //  * capacity bounds that a small model cannot fill are scaled down (noted at each constant).
  //  * Bramble's wrappers forward under a mutex to the single core instance modeled here.

  // ---------------------------------------------------------------- types
  type NetworkId = Mainnet | Sepolia
  type Currency = Usd | Eur | Gbp
  type OptInt = NoInt | SomeInt(int)

  type Token = { network: NetworkId, felt: int, symbol: str, decimals: int }
  type TokenInput = { network: NetworkId, felt: int, symbol: str, decimals: int, nameOk: bool }
  type TokenId = { network: NetworkId, symbol: str, felt: int }
  type IdArg = Id(TokenId) | BadId
  type RemovedKey = { network: NetworkId, felt: int }
  type Removed = NoRemovals | Removals(List[RemovedKey])
  type Prefs = {
    tokens: List[Token],
    hidden: List[TokenId],
    dapp: List[TokenId],
    removed: Removed,
    currency: Currency,
    explorer: List[(NetworkId, bool)],
  }
  type TokenPrefs = { prefs: Prefs, readOnly: bool }
  type PrefsDoc = PrefsAbsent | PrefsCorrupt | PrefsNewerSchema | PrefsSaved(Prefs)
  type PrefsOut = NotPersisted | PersistPrefs(Prefs)
  type LoadKind = NotLoaded | FreshDefaults | BadDocReset | Restored | NewerSchemaReadOnly
  type BalText = BalNum(int) | BalJunk

  // prices
  type OptNumMap = NoMap | NumMap(int -> int)
  type OptChecked = NoChecked | Checked(List[int])
  type PriceCache = {
    prices: int -> int,
    changes: OptNumMap,
    attempted: OptNumMap,
    refreshed: OptNumMap,
    checked: OptChecked,
    fetchedAt: int,
  }
  type ChartKey = { felt: int, currency: Currency }
  type ChartEntry = { attemptedAt: OptInt, fetchedAt: int, points: List[int] }
  type OptChart = NoChart | SomeChart(ChartEntry)
  type PriceState = { cache: PriceCache, charts: List[(ChartKey, ChartEntry)] }
  type PriceDoc = PriceAbsent | PriceCorrupt | PriceSaved(PriceState)
  type Quote = { price: OptInt, change: OptInt }
  type Reply = Failed | Answered(Quote)
  type PriceOutcome = { felt: int, reply: Reply }
  type Answer = Unanswered | Ans(Quote)
  type PriceView = { prices: int -> int, changes: int -> int, asOf: OptInt, stale: bool }
  type PricePlan = Serve(PriceView) | Fetch(List[int])
  type ChartOutcome = ChartFailed | ChartSeries(List[int])
  type ChartPlanResult = ChartServe(List[int]) | ChartFetch

  // snapshots
  type AccountId = { network: NetworkId, n: int }
  type BalRow = { network: NetworkId, felt: int, ok: bool }
  type Snapshot = { account: AccountId, network: NetworkId, balances: List[BalRow], fetchedAt: int }
  type SnapDoc = SnapAbsent | SnapCorrupt | SnapWrongSchema | SnapSaved(List[Snapshot])
  type BalanceView = { balances: List[BalRow], asOf: int, stale: bool }
  type OptView = NoView | SomeView(BalanceView)
  type SnapPlan = SnapServe(BalanceView) | SnapEmpty | SnapLoad

  // ghosts
  type PrefOp =
    | NoPrefOp
    | UserAdded({ token: Token, prev: Prefs })
    | SiteAdded({ token: Token, prev: Prefs })
    | SiteIgnored({ token: Token, prev: Prefs })
    | TokenRemoved({ token: Token, prev: Prefs })
    | HeldTracked({ network: NetworkId, held: Set[int], prev: Prefs, added: List[Token] })
    | OtherPrefOp
  type PriceOp =
    | NoPriceOp
    | PricesApplied({ network: NetworkId, addresses: List[int], currency: Currency, outcomes: List[PriceOutcome], prev: PriceCache, at: int })
    | ChartApplied({ key: ChartKey, prev: OptChart, outcome: ChartOutcome, now: int })
    | OtherPriceOp
  type LoadOp =
    | NoLoad
    | Loaded({ account: AccountId, network: NetworkId, balances: List[BalRow], now: int, view: BalanceView })
  type Read =
    | NoRead
    | PricePlanRead({ network: NetworkId, addresses: List[int], currency: Currency, now: int, cachedOnly: bool, cache: PriceCache, result: PricePlan })
    | ChartPlanRead({ key: ChartKey, result: ChartPlanResult })
    | SnapPlanRead({ account: AccountId, network: NetworkId, now: int, cachedOnly: bool, force: bool, store: List[Snapshot], result: SnapPlan })
    | SnapFailedRead({ account: AccountId, network: NetworkId, store: List[Snapshot], result: OptView })
    | ProbeDueRead({ scope: int, now: int, forced: bool, last: List[(int, int)], result: bool })
    | PrivateRead({ network: NetworkId, limit: int, trackedCount: int, result: List[Token] })
    | ExplorerRead({ network: NetworkId, rpcOverride: bool, stored: List[(NetworkId, bool)], result: bool })
    | HomeRead({ total: int, visible: List[Token], notShown: int, prefs: Prefs })
  type Ghost = {
    prefOp: PrefOp,
    removedHist: List[RemovedKey],
    prefsLoad: LoadKind,
    prefsFromDisk: bool,
    removalEvicted: bool,
    priceOp: PriceOp,
    chartsEvicted: bool,
    loadOp: LoadOp,
    savedViews: Set[(AccountId, NetworkId, List[BalRow], int)],
    snapEvicted: bool,
    completedReads: Set[(int, int)],
    ranHistory: List[int],
    probeEvicted: bool,
    read: Read,
  }

  // ---------------------------------------------------------------- constants
  pure val NETWORKS: Set[NetworkId] = Set(Mainnet, Sepolia)
  pure val CURRENCIES: Set[Currency] = Set(Usd, Eur, Gbp)
  pure val FELTS: Set[int] = 0.to(6)
  /// PortfolioPolicy.price_network (lib.rs:133).
  pure val PRICE_NETWORK: NetworkId = Mainnet
  /// PortfolioPolicy.max_added_tokens: a caller-supplied policy value (Bramble 50, TEST_POLICY 3);
  /// the model's policy uses 2 so a small address domain fills it.
  pure val MAX_ADDED_TOKENS: int = 2
  /// MAX_REMOVED_TOKENS = 64 (token_removal.rs:13), scaled to 3 so eviction is reachable.
  pure val MAX_REMOVED_TOKENS: int = 3
  /// HELD_TOKEN_PROBE (bramble portfolio/mod.rs:23-25): 600000 ms, 60000 ms, 64 scopes (scaled to 2).
  pure val PROBE_INTERVAL_MS: int = 600000
  pure val PROBE_FORCED_MIN_MS: int = 60000
  pure val MAX_PROBE_SCOPES: int = 2
  /// prices.rs:20-25.
  pure val PRICE_TTL_MS: int = 300000
  pure val PRICE_RETRY_BACKOFF_MS: int = 60000
  pure val CHART_TTL_MS: int = 1800000
  /// MAX_CHART_ENTRIES = 50, scaled to 2.
  pure val MAX_CHART_ENTRIES: int = 2
  /// price_cache.rs:18: at most 50 wanted addresses.
  pure val MAX_WANTED: int = 50
  /// snapshots.rs:17-18: MAX_SCOPES = 50 (scaled to 2), TTL 60000 ms.
  pure val MAX_SNAPSHOT_SCOPES: int = 2
  pure val BALANCE_SNAPSHOT_TTL_MS: int = 60000
  /// registry.rs:15.
  pure val MAX_PLAUSIBLE_DECIMALS: int = 24

  pure val VALID_SYMBOLS: Set[str] = Set("ETH", "STRK", "USDC", "ZZT", "NEW", "AAA", "5TRK")

  /// The network's own tokens (network_info tokens): defaults and built-ins.
  pure def builtIns(n: NetworkId): List[Token] =
    List({ network: n, felt: 1, symbol: "ETH", decimals: 18 },
         { network: n, felt: 2, symbol: "STRK", decimals: 18 })

  /// The curated registry (known_tokens): Mainnet ETH, STRK, native USDC; Sepolia empty.
  pure def registry(n: NetworkId): List[Token] =
    if (n == Mainnet)
      List({ network: Mainnet, felt: 1, symbol: "ETH", decimals: 18 },
           { network: Mainnet, felt: 2, symbol: "STRK", decimals: 18 },
           { network: Mainnet, felt: 3, symbol: "USDC", decimals: 6 })
    else List()

  pure val DEFAULT_PREFS: Prefs = {
    tokens: builtIns(Mainnet).concat(builtIns(Sepolia)),
    hidden: List(),
    dapp: List(),
    removed: NoRemovals,
    currency: Usd,
    explorer: List(),
  }

  pure val TOKEN_INPUTS: Set[TokenInput] = Set(
    { network: Mainnet, felt: 1, symbol: "ETH", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 3, symbol: "USDC", decimals: 6, nameOk: true },
    { network: Mainnet, felt: 4, symbol: "ZZT", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 4, symbol: "NEW", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 5, symbol: "ZZT", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 6, symbol: "AAA", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 5, symbol: "USDC", decimals: 6, nameOk: true },
    { network: Mainnet, felt: 6, symbol: "5TRK", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 6, symbol: "AAA", decimals: 30, nameOk: true },
    { network: Mainnet, felt: 0, symbol: "ZZT", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 4, symbol: "bad", decimals: 18, nameOk: true },
    { network: Mainnet, felt: 4, symbol: "ZZT", decimals: 40, nameOk: true },
    { network: Mainnet, felt: 5, symbol: "ZZT", decimals: 18, nameOk: false },
    { network: Sepolia, felt: 4, symbol: "ZZT", decimals: 18, nameOk: true },
    { network: Sepolia, felt: 3, symbol: "USDC", decimals: 6, nameOk: true },
    { network: Sepolia, felt: 2, symbol: "STRK", decimals: 18, nameOk: true },
  )

  pure val FIXTURE_PREFS: Prefs = {
    tokens: builtIns(Mainnet).concat(builtIns(Sepolia))
              .append({ network: Mainnet, felt: 4, symbol: "ZZT", decimals: 18 })
              .append({ network: Sepolia, felt: 4, symbol: "ZZT", decimals: 18 }),
    hidden: List({ network: Mainnet, symbol: "AAA", felt: 6 }, { network: Mainnet, symbol: "ZZT", felt: 4 },
                 { network: Mainnet, symbol: "NEW", felt: 4 }),
    dapp: List({ network: Mainnet, symbol: "ZZT", felt: 4 }),
    removed: Removals(List({ network: Mainnet, felt: 4 }, { network: Mainnet, felt: 3 }, { network: Mainnet, felt: 5 })),
    currency: Gbp,
    explorer: List((Mainnet, true), (Sepolia, false)),
  }
  pure val PREFS_DOCS: Set[PrefsDoc] =
    Set(PrefsAbsent, PrefsCorrupt, PrefsNewerSchema, PrefsSaved(FIXTURE_PREFS))

  pure val EMPTY_CACHE: PriceCache = {
    prices: Map(), changes: NoMap, attempted: NoMap, refreshed: NoMap, checked: NoChecked, fetchedAt: 0,
  }
  pure val EMPTY_PRICE_STATE: PriceState = { cache: EMPTY_CACHE, charts: List() }
  /// A cache written before per-address refresh tracking.
  pure val LEGACY_PRICE_STATE: PriceState = {
    cache: { prices: Map(2 -> 5), changes: NoMap, attempted: NoMap, refreshed: NoMap, checked: NoChecked, fetchedAt: 1000 },
    charts: List(({ felt: 2, currency: Usd }, { attemptedAt: NoInt, fetchedAt: 1000, points: List(15) })),
  }
  pure val PRICE_DOCS: Set[PriceDoc] = Set(PriceAbsent, PriceCorrupt, PriceSaved(LEGACY_PRICE_STATE))

  pure val ACCOUNTS: Set[AccountId] = Set(
    { network: Mainnet, n: 0 }, { network: Mainnet, n: 1 }, { network: Mainnet, n: 2 },
    { network: Sepolia, n: 1 },
  )
  pure val BALANCE_LISTS: Set[List[BalRow]] = Set(
    List(),
    List({ network: Mainnet, felt: 2, ok: true }),
    List({ network: Mainnet, felt: 2, ok: true }, { network: Mainnet, felt: 1, ok: true }),
    List({ network: Mainnet, felt: 2, ok: true }, { network: Mainnet, felt: 2, ok: true }),
    List({ network: Mainnet, felt: 2, ok: false }),
    List({ network: Sepolia, felt: 2, ok: true }),
  )
  pure val FIXTURE_SNAPS: List[Snapshot] = List(
    { account: { network: Mainnet, n: 0 }, network: Mainnet, balances: List(), fetchedAt: 1 },
    { account: { network: Sepolia, n: 1 }, network: Sepolia, balances: List({ network: Sepolia, felt: 2, ok: true }), fetchedAt: 2000 },
    { account: { network: Mainnet, n: 1 }, network: Mainnet, balances: List({ network: Mainnet, felt: 2, ok: true }), fetchedAt: 1000 },
    { account: { network: Mainnet, n: 1 }, network: Mainnet, balances: List(), fetchedAt: 500 },
  )
  pure val SNAP_DOCS: Set[SnapDoc] = Set(SnapAbsent, SnapCorrupt, SnapWrongSchema, SnapSaved(FIXTURE_SNAPS))

  pure val TIMES: Set[int] = Set(0, 1000, 30000, 61000, 90000, 400000, 700000, 2000000)
  pure val SNAP_TIMES: Set[int] = Set(0, 1000, 30000, 61000, 90000)
  pure val PRICE_TIMES: Set[int] = Set(0, 1000, 30000, 61000, 400000)
  pure val CHART_TIMES: Set[int] = Set(0, 1000, 61000, 2000000)
  pure val SCOPES: Set[int] = 0.to(2)
  pure val CHART_FELTS: Set[int] = Set(0, 2, 3)
  pure val ADDRESS_LISTS: Set[List[int]] =
    Set(List(), List(2), List(1, 2), List(2, 2))
  pure val REPLIES: Set[Reply] = Set(
    Failed,
    Answered({ price: NoInt, change: NoInt }),
    Answered({ price: SomeInt(5), change: NoInt }),
    Answered({ price: SomeInt(7), change: SomeInt(1) }),
    Answered({ price: NoInt, change: SomeInt(1) }),
  )
  /// Outcome lists: per-address replies for felts 1 and 2 (or none), plus a late duplicate.
  pure val OUTCOME_LISTS: Set[List[PriceOutcome]] = {
    val singles: Set[List[PriceOutcome]] = REPLIES.map(r => List({ felt: 2, reply: r }))
    val pairs: Set[List[PriceOutcome]] = REPLIES.map(r =>
      List({ felt: 1, reply: Failed }, { felt: 2, reply: r }))
    val dups: Set[List[PriceOutcome]] = REPLIES.map(r =>
      List({ felt: 2, reply: Failed }, { felt: 2, reply: r }))
    singles.union(pairs).union(dups).union(Set(List()))
  }
  pure val CHART_OUTCOMES: Set[ChartOutcome] =
    Set(ChartFailed, ChartSeries(List()), ChartSeries(List(15, 20, 17)), ChartSeries(List(30)))
  pure val HELD_SETS: Set[Set[int]] = Set(Set(), Set(3), Set(1, 3), Set(3, 4))
  pure val DISCOVERED_LISTS: Set[List[(int, BalText)]] = Set(
    List((3, BalNum(5))),
    List((3, BalNum(0))),
    List((3, BalNum(5)), (4, BalJunk)),
    List((2, BalNum(-1))),
    List((3, BalNum(5)), (4, BalNum(2))),
  )
  pure val HOME_LISTS: Set[List[Token]] = Set(
    List({ network: Mainnet, felt: 2, symbol: "STRK", decimals: 18 }, { network: Mainnet, felt: 1, symbol: "ETH", decimals: 18 }),
    List({ network: Mainnet, felt: 4, symbol: "ZZT", decimals: 18 }, { network: Mainnet, felt: 6, symbol: "AAA", decimals: 18 }),
    List({ network: Mainnet, felt: 5, symbol: "USDC", decimals: 6 }, { network: Mainnet, felt: 2, symbol: "STRK", decimals: 18 }),
  )

  // ---------------------------------------------------------------- generic helpers
  pure def listHas(l: List[a], x: a): bool = l.indices().exists(i => l.nth(i) == x)
  pure def toSet(l: List[a]): Set[a] = l.foldl(Set(), (s, x) => s.union(Set(x)))
  pure def distinct(l: List[a]): bool =
    l.indices().forall(i => l.indices().forall(j => i == j or l.nth(i) != l.nth(j)))
  pure def without(l: List[a], x: a): List[a] = l.select(y => y != x)
  pure def lastN(l: List[a], k: int): List[a] =
    if (l.length() > k) l.slice(l.length() - k, l.length()) else l
  pure def mapWithout(m: int -> int, ks: Set[int]): int -> int =
    m.keys().exclude(ks).mapBy(k => m.get(k))
  pure def numMapOr(m: OptNumMap): int -> int = match m { | NoMap => Map() | NumMap(x) => x }
  pure def numMapGet(m: OptNumMap, k: int): OptInt =
    match m { | NoMap => NoInt | NumMap(x) => if (x.keys().contains(k)) SomeInt(x.get(k)) else NoInt }
  pure def checkedOr(c: OptChecked): List[int] = match c { | NoChecked => List() | Checked(l) => l }

  // ---------------------------------------------------------------- registry (registry.rs)
  pure def idOf(t: Token): TokenId = { network: t.network, symbol: t.symbol, felt: t.felt }
  /// with_token_id: regenerate the id from the canonical address.
  pure def withTokenId(i: TokenInput): Token =
    { network: i.network, felt: i.felt, symbol: i.symbol, decimals: i.decimals }
  /// is_token_config: non-zero felt, decimals <= 36, trimmed name 1..64, valid symbol.
  pure def isTokenConfig(i: TokenInput): bool =
    i.felt != 0 and i.decimals <= 36 and i.nameOk and VALID_SYMBOLS.contains(i.symbol)
  pure def foldSymbol(s: str): str = if (s == "5TRK") "STRK" else s
  /// spam_reasons: AbsurdDecimals or SymbolSpoof (a lookalike curated symbol at another address).
  pure def isSpam(t: Token): bool = {
    val lookalikes = registry(t.network).select(r => foldSymbol(r.symbol) == foldSymbol(t.symbol))
    val spoof = lookalikes.length() > 0 and not(lookalikes.indices().exists(i => lookalikes.nth(i).felt == t.felt))
    t.decimals > MAX_PLAUSIBLE_DECIMALS or spoof
  }
  pure def isExactCurated(t: Token): bool = listHas(registry(t.network), t)

  // ---------------------------------------------------------------- preferences (tokens.rs, token_sources.rs, token_removal.rs)
  pure def tracked(p: Prefs, n: NetworkId): List[Token] = p.tokens.select(t => t.network == n)
  pure def isTracked(p: Prefs, n: NetworkId, felt: int): bool =
    p.tokens.indices().exists(i => p.tokens.nth(i).network == n and p.tokens.nth(i).felt == felt)
  pure def hiddenFromHome(p: Prefs, t: Token): bool = listHas(p.hidden, idOf(t)) or isSpam(t)
  pure def trusted(p: Prefs, n: NetworkId): List[Token] =
    tracked(p, n).select(t => not(isSpam(t)) and (not(listHas(p.dapp, idOf(t))) or isExactCurated(t)))
  pure def isBuiltIn(n: NetworkId, felt: int): bool =
    builtIns(n).indices().exists(i => builtIns(n).nth(i).felt == felt)
  /// PortfolioPolicy.cap_exempt_tokens: (Mainnet, native USDC).
  pure def isCapExempt(n: NetworkId, felt: int): bool = n == Mainnet and felt == 3
  pure def countsAgainstCap(n: NetworkId, felt: int): bool = not(isBuiltIn(n, felt)) and not(isCapExempt(n, felt))
  pure def addedCount(p: Prefs, n: NetworkId): int =
    p.tokens.select(t => t.network == n and countsAgainstCap(t.network, t.felt)).length()
  /// require_room.
  pure def hasRoom(p: Prefs, t: Token): bool =
    isTracked(p, t.network, t.felt) or not(countsAgainstCap(t.network, t.felt))
      or addedCount(p, t.network) < MAX_ADDED_TOKENS
  pure def removedKey(t: Token): RemovedKey = { network: t.network, felt: t.felt }
  pure def wasRemoved(p: Prefs, n: NetworkId, felt: int): bool =
    match p.removed { | NoRemovals => false | Removals(l) => listHas(l, { network: n, felt: felt }) }
  pure def liftRemoval(p: Prefs, t: Token): Prefs =
    match p.removed {
      | NoRemovals => p
      | Removals(l) => { ...p, removed: Removals(without(l, removedKey(t))) }
    }
  /// add: upsert the person's token, replacing same-id or same-address records.
  pure def applyAdd(p: Prefs, t: Token): Prefs = {
    val id = idOf(t)
    val replaced: List[TokenId] = p.tokens
      .select(x => idOf(x) == id or (x.network == t.network and x.felt == t.felt))
      .foldl(List(), (acc, x) => acc.append(idOf(x)))
    val replacedHidden = replaced.indices().exists(i => listHas(p.hidden, replaced.nth(i)))
    val hidden1 = if (replacedHidden) p.hidden.select(h => not(listHas(replaced, h))).append(id) else p.hidden
    val tokens2 = p.tokens.select(x => not(listHas(replaced, idOf(x)))).append(t)
    val dapp2 = p.dapp.select(d => not(listHas(replaced, d)))
    val hidden2 = if (isSpam(t) and not(listHas(hidden1, id))) hidden1.append(id) else hidden1
    liftRemoval({ ...p, tokens: tokens2, hidden: hidden2, dapp: dapp2 }, t)
  }
  /// add_from_dapp: a site's token; an already-tracked address is left as it is.
  pure def applyDappAdd(p: Prefs, t: Token): Prefs =
    if (isTracked(p, t.network, t.felt)) p
    else {
      val id = idOf(t)
      val hidden2 = if (isSpam(t) and not(listHas(p.hidden, id))) p.hidden.append(id) else p.hidden
      liftRemoval({ ...p, tokens: p.tokens.append(t), dapp: p.dapp.append(id), hidden: hidden2 }, t)
    }
  pure def isTokenIdText(a: IdArg): bool = match a { | Id(_) => true | BadId => false }
  pure def tokensWithId(p: Prefs, a: IdArg): List[Token] =
    match a { | Id(id) => p.tokens.select(t => idOf(t) == id) | BadId => List() }
  pure def hasTokenWithId(p: Prefs, a: IdArg): bool = tokensWithId(p, a).length() > 0
  pure def removeTargetBuiltIn(p: Prefs, a: IdArg): bool = {
    val ts = tokensWithId(p, a)
    ts.length() > 0 and isBuiltIn(ts.nth(0).network, ts.nth(0).felt)
  }
  pure def removedList(p: Prefs): List[RemovedKey] =
    match p.removed { | NoRemovals => List() | Removals(l) => l }
  /// remove: drop the record, its hidden flag and dapp id, remember the removal (bounded).
  pure def applyRemove(p: Prefs, t: Token): Prefs = {
    val id = idOf(t)
    val key = removedKey(t)
    val l2 = without(removedList(p), key).append(key)
    { ...p,
      tokens: p.tokens.select(x => idOf(x) != id),
      hidden: without(p.hidden, id),
      dapp: without(p.dapp, id),
      removed: Removals(lastN(l2, MAX_REMOVED_TOKENS)) }
  }
  pure def removalEvicts(p: Prefs, t: Token): bool =
    without(removedList(p), removedKey(t)).length() + 1 > MAX_REMOVED_TOKENS
  pure def setHidden(p: Prefs, id: TokenId, hidden: bool): Prefs =
    if (not(hidden)) { ...p, hidden: without(p.hidden, id) }
    else if (listHas(p.hidden, id)) p
    else { ...p, hidden: p.hidden.append(id) }
  pure def idArgOf(a: IdArg): TokenId = match a { | Id(id) => id | BadId => { network: Mainnet, symbol: "", felt: 0 } }
  pure def discoveryCandidates(p: Prefs, n: NetworkId): List[Token] =
    registry(n).select(k => not(isTracked(p, n, k.felt)))
  pure def heldEligible(p: Prefs, n: NetworkId, held: Set[int], c: Token): bool =
    held.contains(c.felt) and not(wasRemoved(p, n, c.felt))
      and isTokenConfig({ network: c.network, felt: c.felt, symbol: c.symbol, decimals: c.decimals, nameOk: true })
      and not(isSpam(c))
  /// track_held: candidates in curated order; a cap refusal is skipped.
  pure def trackHeld(p: Prefs, n: NetworkId, held: Set[int]): (Prefs, List[Token]) =
    discoveryCandidates(p, n).foldl((p, List()), (acc, c) =>
      if (heldEligible(acc._1, n, held, c) and hasRoom(acc._1, c)) (applyAdd(acc._1, c), acc._2.append(c))
      else acc)
  /// privately_held: any unparsable balance gives None (Bramble substitutes []); else positive curated.
  pure def privatelyHeld(curated: List[Token], discovered: List[(int, BalText)]): Set[int] = {
    val junk = discovered.indices().exists(i => discovered.nth(i)._2 == BalJunk)
    if (junk) Set()
    else toSet(discovered.select(d => match d._2 { | BalNum(b) => b > 0 | BalJunk => false }
                                      and curated.indices().exists(i => curated.nth(i).felt == d._1))
                .foldl(List(), (acc, d) => acc.append(d._1)))
  }
  pure def privateReadTokens(trackedL: List[Token], curated: List[Token], limit: int): List[Token] = {
    val room = if (limit > trackedL.length()) limit - trackedL.length() else 0
    trackedL.concat(if (curated.length() > room) curated.slice(0, room) else curated)
  }
  pure def explorerFallbackAllowed(p: Prefs, n: NetworkId, rpcOverride: bool): bool = {
    val m = p.explorer.select(e => e._1 == n)
    if (m.length() > 0) m.nth(0)._2 else not(rpcOverride)
  }
  pure def homeVisible(p: Prefs, balances: List[Token]): List[Token] =
    balances.select(b => {
      val m = p.tokens.select(t => idOf(t) == idOf(b))
      if (m.length() > 0) not(hiddenFromHome(p, m.nth(0))) else true
    })
  /// parse_prefs: id lists must hold distinct ids, else the whole file reads as defaults.
  pure def prefsDocValid(p: Prefs): bool =
    distinct(p.hidden) and distinct(p.dapp) and distinct(removedList(p))
  pure def loadPrefs(doc: PrefsDoc): (TokenPrefs, LoadKind) =
    match doc {
      | PrefsAbsent => ({ prefs: DEFAULT_PREFS, readOnly: false }, FreshDefaults)
      | PrefsCorrupt => ({ prefs: DEFAULT_PREFS, readOnly: false }, BadDocReset)
      | PrefsNewerSchema => ({ prefs: DEFAULT_PREFS, readOnly: true }, NewerSchemaReadOnly)
      | PrefsSaved(p) => if (prefsDocValid(p)) ({ prefs: p, readOnly: false }, Restored)
                         else ({ prefs: DEFAULT_PREFS, readOnly: false }, BadDocReset)
    }
  pure def persistedPrefs(tp: TokenPrefs): PrefsOut =
    if (tp.readOnly) NotPersisted else PersistPrefs(tp.prefs)
  pure def isPersisted(out: PrefsOut): bool = out != NotPersisted
  pure def prefsOutDoc(out: PrefsOut): PrefsDoc = match out { | NotPersisted => PrefsAbsent | PersistPrefs(p) => PrefsSaved(p) }

  // ---------------------------------------------------------------- probe (held_tokens.rs)
  pure def probeDue(last: List[(int, int)], scope: int, now: int, forced: bool): bool = {
    val m = last.select(e => e._1 == scope)
    if (m.length() == 0) true
    else {
      val since = now - m.nth(0)._2
      since >= 0 and (since >= PROBE_INTERVAL_MS or (forced and since >= PROBE_FORCED_MIN_MS))
    }
  }
  pure def probeRan(last: List[(int, int)], scope: int, now: int): List[(int, int)] =
    lastN(last.select(e => e._1 != scope).append((scope, now)), MAX_PROBE_SCOPES)
  pure def probeRanEvicts(last: List[(int, int)], scope: int): bool =
    last.select(e => e._1 != scope).length() + 1 > MAX_PROBE_SCOPES

  // ---------------------------------------------------------------- prices (prices.rs, price_cache.rs)
  pure def wantedOf(addresses: List[int]): List[int] = {
    val d = addresses.foldl(List(), (acc, a) => if (listHas(acc, a)) acc else acc.append(a))
    if (d.length() > MAX_WANTED) d.slice(0, MAX_WANTED) else d
  }
  pure def withinWindow(at: OptInt, now: int, window: int): bool =
    match at { | NoInt => false | SomeInt(a) => a <= now and now - a < window }
  pure def pricesFresh(c: PriceCache, w: List[int], now: int): bool =
    w.indices().forall(i => withinWindow(numMapGet(c.refreshed, w.nth(i)), now, PRICE_TTL_MS))
  pure def refreshedOr0(c: PriceCache, a: int): int =
    match numMapGet(c.refreshed, a) { | NoInt => 0 | SomeInt(t) => t }
  pure def oldestRefresh(c: PriceCache, w: List[int]): OptInt = {
    val priced = w.select(a => c.prices.keys().contains(a))
    val basis = if (priced.length() > 0) priced else w.select(a => numMapGet(c.refreshed, a) != NoInt)
    if (basis.length() == 0) NoInt
    else {
      val oldest = basis.foldl(refreshedOr0(c, basis.nth(0)), (m, a) =>
        if (refreshedOr0(c, a) < m) refreshedOr0(c, a) else m)
      if (oldest > 0) SomeInt(oldest) else NoInt
    }
  }
  pure def cacheCovers(c: PriceCache, w: List[int]): bool =
    w.indices().forall(i => c.prices.keys().contains(w.nth(i)) or listHas(checkedOr(c.checked), w.nth(i)))
  pure def project(addresses: List[int], asOf: OptInt, c: PriceCache, stale: bool): PriceView = {
    val ch = numMapOr(c.changes)
    { prices: toSet(addresses).filter(a => c.prices.keys().contains(a)).mapBy(a => c.prices.get(a)),
      changes: toSet(addresses).filter(a => ch.keys().contains(a)).mapBy(a => ch.get(a)),
      asOf: asOf, stale: stale }
  }
  pure def pricePlan(c: PriceCache, network: NetworkId, addresses: List[int], now: int, cachedOnly: bool): PricePlan =
    if (network != PRICE_NETWORK) Serve(project(addresses, NoInt, EMPTY_CACHE, false))
    else {
      val w = wantedOf(addresses)
      if (w.length() == 0) Serve(project(addresses, NoInt, c, false))
      else {
        val fresh = pricesFresh(c, w, now)
        val asOf = oldestRefresh(c, w)
        if (cachedOnly) Serve(project(addresses, asOf, c, not(fresh)))
        else if (fresh and cacheCovers(c, w)) Serve(project(addresses, asOf, c, false))
        else if (w.indices().forall(i => withinWindow(numMapGet(c.attempted, w.nth(i)), now, PRICE_RETRY_BACKOFF_MS)))
          Serve(project(addresses, asOf, c, true))
        else Fetch(w)
      }
    }
  /// read_record + parse_answer, first exactly matching outcome only.
  pure def firstAnswer(outcomes: List[PriceOutcome], a: int): Answer = {
    val m = outcomes.select(o => o.felt == a)
    if (m.length() == 0) Unanswered
    else match m.nth(0).reply { | Failed => Unanswered | Answered(q) => Ans(q) }
  }
  pure def answerPrice(x: Answer): OptInt = match x { | Unanswered => NoInt | Ans(q) => q.price }
  pure def answerChange(x: Answer): OptInt = match x { | Unanswered => NoInt | Ans(q) => q.change }
  pure def applyPrices(c: PriceCache, network: NetworkId, addresses: List[int], outcomes: List[PriceOutcome], at: int): PriceCache =
    if (network != PRICE_NETWORK) c
    else {
      val w = wantedOf(addresses)
      if (w.length() == 0) c
      else {
        val attempted = w.foldl(numMapOr(c.attempted), (m, a) => m.put(a, at))
        val answered = w.select(a => firstAnswer(outcomes, a) != Unanswered)
        if (answered.length() == 0) { ...c, attempted: NumMap(attempted) }
        else {
          val noPrice = toSet(answered.select(a => answerPrice(firstAnswer(outcomes, a)) == NoInt))
          val prices1 = mapWithout(c.prices, noPrice)
          val changes1 = mapWithout(numMapOr(c.changes), noPrice)
          val checked = answered.foldl(checkedOr(c.checked), (l, a) => if (listHas(l, a)) l else l.append(a))
          val changes2 = answered.foldl(changes1, (m, a) =>
            match answerChange(firstAnswer(outcomes, a)) { | NoInt => m | SomeInt(v) => m.put(a, v) })
          val prices2 = answered.foldl(prices1, (m, a) =>
            match answerPrice(firstAnswer(outcomes, a)) { | NoInt => m | SomeInt(v) => m.put(a, v) })
          val refreshed = answered.foldl(numMapOr(c.refreshed), (m, a) => m.put(a, at))
          { prices: prices2, changes: NumMap(changes2), attempted: NumMap(attempted),
            refreshed: NumMap(refreshed), checked: Checked(checked), fetchedAt: at }
        }
      }
    }

  // ---- OrderedMap (ordered.rs) over chart entries
  pure def omGet(m: List[(ChartKey, ChartEntry)], k: ChartKey): OptChart = {
    val x = m.select(e => e._1 == k)
    if (x.length() > 0) SomeChart(x.nth(0)._2) else NoChart
  }
  pure def omInsert(m: List[(ChartKey, ChartEntry)], k: ChartKey, v: ChartEntry): List[(ChartKey, ChartEntry)] = {
    val idx = m.indices().filter(i => m.nth(i)._1 == k)
    if (idx.size() > 0) m.indices().fold(m, (acc, i) => if (m.nth(i)._1 == k) acc.replaceAt(i, (k, v)) else acc)
    else m.append((k, v))
  }
  pure def omFromEntries(entries: List[(ChartKey, ChartEntry)]): List[(ChartKey, ChartEntry)] =
    entries.foldl(List(), (m, e) => omInsert(m, e._1, e._2))
  /// Stable sort by fetched_at, descending.
  pure def sortByFetchedDesc(l: List[(ChartKey, ChartEntry)]): List[(ChartKey, ChartEntry)] =
    l.foldl(List(), (acc, x) =>
      acc.select(e => e._2.fetchedAt >= x._2.fetchedAt).append(x)
        .concat(acc.select(e => e._2.fetchedAt < x._2.fetchedAt)))
  pure def chartEntryAfter(cached: OptChart, outcome: ChartOutcome, now: int): ChartEntry = {
    val kept = match cached {
      | NoChart => { attemptedAt: SomeInt(now), fetchedAt: 0, points: List() }
      | SomeChart(e) => { attemptedAt: SomeInt(now), fetchedAt: e.fetchedAt, points: e.points }
    }
    match outcome {
      | ChartFailed => kept
      | ChartSeries(pts) => if (pts.length() > 0) { attemptedAt: SomeInt(now), fetchedAt: now, points: pts } else kept
    }
  }
  pure def applyChart(charts: List[(ChartKey, ChartEntry)], key: ChartKey, outcome: ChartOutcome, now: int): List[(ChartKey, ChartEntry)] = {
    val inserted = omInsert(charts, key, chartEntryAfter(omGet(charts, key), outcome, now))
    if (inserted.length() > MAX_CHART_ENTRIES) omFromEntries(sortByFetchedDesc(inserted).slice(0, MAX_CHART_ENTRIES))
    else inserted
  }
  pure def chartEvicts(charts: List[(ChartKey, ChartEntry)], key: ChartKey): bool =
    omGet(charts, key) == NoChart and charts.length() + 1 > MAX_CHART_ENTRIES
  pure def chartPlan(charts: List[(ChartKey, ChartEntry)], network: NetworkId, felt: int, cur: Currency, now: int): ChartPlanResult =
    if (network != PRICE_NETWORK) ChartServe(List())
    else match omGet(charts, { felt: felt, currency: cur }) {
      | NoChart => ChartFetch
      | SomeChart(e) =>
          if ((e.fetchedAt > 0 and now - e.fetchedAt < CHART_TTL_MS) or withinWindow(e.attemptedAt, now, PRICE_RETRY_BACKOFF_MS))
            ChartServe(e.points)
          else ChartFetch
    }
  pure def loadPrices(doc: PriceDoc): PriceState =
    match doc { | PriceAbsent => EMPTY_PRICE_STATE | PriceCorrupt => EMPTY_PRICE_STATE | PriceSaved(s) => s }

  // ---------------------------------------------------------------- snapshots (snapshots.rs)
  pure def accountValid(a: AccountId, n: NetworkId): bool = a.network == n and a.n != 0
  pure def isSnapshot(s: Snapshot): bool =
    accountValid(s.account, s.network) and s.fetchedAt >= 0
      and s.balances.indices().forall(i => s.balances.nth(i).ok and s.balances.nth(i).network == s.network)
      and distinct(s.balances.foldl(List(), (acc, b) => acc.append((b.network, b.felt))))
  pure def snapMatches(s: Snapshot, a: AccountId, n: NetworkId): bool = s.account == a and s.network == n
  pure def findSnap(store: List[Snapshot], a: AccountId, n: NetworkId): List[Snapshot] =
    store.select(s => snapMatches(s, a, n))
  pure def snapPlan(store: List[Snapshot], a: AccountId, n: NetworkId, now: int, cachedOnly: bool, force: bool): SnapPlan = {
    val m = findSnap(store, a, n)
    val fresh = m.length() > 0 and m.nth(0).fetchedAt > 0 and m.nth(0).fetchedAt <= now
                  and now - m.nth(0).fetchedAt < BALANCE_SNAPSHOT_TTL_MS
    if (cachedOnly or (fresh and not(force)))
      (if (m.length() > 0) SnapServe({ balances: m.nth(0).balances, asOf: m.nth(0).fetchedAt, stale: not(fresh) }) else SnapEmpty)
    else SnapLoad
  }
  pure def snapFailed(store: List[Snapshot], a: AccountId, n: NetworkId): OptView = {
    val m = findSnap(store, a, n)
    if (m.length() > 0) SomeView({ balances: m.nth(0).balances, asOf: m.nth(0).fetchedAt, stale: true }) else NoView
  }
  pure def applyLoaded(store: List[Snapshot], s: Snapshot): List[Snapshot] =
    if (isSnapshot(s)) lastN(store.select(x => not(snapMatches(x, s.account, s.network))).append(s), MAX_SNAPSHOT_SCOPES)
    else store
  pure def loadedEvicts(store: List[Snapshot], s: Snapshot): bool =
    isSnapshot(s) and store.select(x => not(snapMatches(x, s.account, s.network))).length() + 1 > MAX_SNAPSHOT_SCOPES
  pure def loadSnaps(doc: SnapDoc): List[Snapshot] =
    match doc {
      | SnapAbsent => List() | SnapCorrupt => List() | SnapWrongSchema => List()
      | SnapSaved(l) => lastN(l.select(s => isSnapshot(s)), MAX_SNAPSHOT_SCOPES)
    }
  pure def viewsOf(l: List[Snapshot]): Set[(AccountId, NetworkId, List[BalRow], int)] =
    toSet(l.foldl(List(), (acc, s) => acc.append((s.account, s.network, s.balances, s.fetchedAt))))

  // ---------------------------------------------------------------- state
  var tp: TokenPrefs
  var probeLast: List[(int, int)]
  var book: PriceState
  var snaps: List[Snapshot]
  var prefsDisk: PrefsDoc
  var priceDisk: PriceDoc
  var snapDisk: SnapDoc
  var g: Ghost

  pure val GHOST0: Ghost = {
    prefOp: NoPrefOp, removedHist: List(), prefsLoad: NotLoaded, prefsFromDisk: false,
    removalEvicted: false,
    priceOp: NoPriceOp, chartsEvicted: false,
    loadOp: NoLoad, savedViews: Set(), snapEvicted: false,
    completedReads: Set(), ranHistory: List(), probeEvicted: false,
    read: NoRead,
  }

  action init = all {
    tp' = { prefs: DEFAULT_PREFS, readOnly: false },
    probeLast' = List(),
    book' = EMPTY_PRICE_STATE,
    snaps' = List(),
    prefsDisk' = PrefsAbsent,
    priceDisk' = PriceAbsent,
    snapDisk' = SnapAbsent,
    g' = GHOST0,
  }

  // ---------------------------------------------------------------- token preference actions
  pure def ghostAfterPrefsLoad(gh: Ghost, doc: PrefsDoc, fromDisk: bool): Ghost = {
    val loaded = loadPrefs(doc)
    { ...gh,
      prefOp: OtherPrefOp,
      prefsLoad: loaded._2,
      prefsFromDisk: fromDisk,
      removedHist: removedList(loaded._1.prefs) }
  }

  /// models wallet::TokenPreferences::new(persisted, catalogs, policy)
  action wallet_TokenPreferences_new(persisted: PrefsDoc, fromDisk: bool): bool = all {
    tp' = loadPrefs(persisted)._1,
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = ghostAfterPrefsLoad(g, persisted, fromDisk),
  }

  /// models bramble::TokenPreferences::new(persisted): the core preferences plus a fresh probe.
  action bramble_TokenPreferences_new(persisted: PrefsDoc, fromDisk: bool): bool = all {
    tp' = loadPrefs(persisted)._1,
    probeLast' = List(),
    book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...ghostAfterPrefsLoad(g, persisted, fromDisk), ranHistory: List() },
  }

  /// models wallet::TokenPreferences::set_hidden(token_id, hidden)
  action wallet_TokenPreferences_set_hidden(token_id: IdArg, hidden: bool): bool = all {
    isTokenIdText(token_id),
    tp' = { ...tp, prefs: setHidden(tp.prefs, idArgOf(token_id), hidden) },
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, prefOp: OtherPrefOp },
  }

  /// models wallet::TokenPreferences::add(token)
  action wallet_TokenPreferences_add(token: TokenInput): bool = all {
    isTokenConfig(token),
    hasRoom(tp.prefs, withTokenId(token)),
    tp' = { ...tp, prefs: applyAdd(tp.prefs, withTokenId(token)) },
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g,
           prefOp: UserAdded({ token: withTokenId(token), prev: tp.prefs }),
           removedHist: without(g.removedHist, removedKey(withTokenId(token))) },
  }

  /// models wallet::TokenPreferences::add_from_dapp(token)
  action wallet_TokenPreferences_add_from_dapp(token: TokenInput): bool = all {
    isTokenConfig(token),
    isTracked(tp.prefs, token.network, token.felt) or hasRoom(tp.prefs, withTokenId(token)),
    tp' = { ...tp, prefs: applyDappAdd(tp.prefs, withTokenId(token)) },
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = if (isTracked(tp.prefs, token.network, token.felt))
           { ...g, prefOp: SiteIgnored({ token: withTokenId(token), prev: tp.prefs }) }
         else
           { ...g,
             prefOp: SiteAdded({ token: withTokenId(token), prev: tp.prefs }),
             removedHist: without(g.removedHist, removedKey(withTokenId(token))) },
  }

  /// models wallet::TokenPreferences::remove(token_id)
  action wallet_TokenPreferences_remove(token_id: IdArg): bool = all {
    isTokenIdText(token_id),
    hasTokenWithId(tp.prefs, token_id),
    not(removeTargetBuiltIn(tp.prefs, token_id)),
    tp' = { ...tp, prefs: applyRemove(tp.prefs, tokensWithId(tp.prefs, token_id).nth(0)) },
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g,
           prefOp: TokenRemoved({ token: tokensWithId(tp.prefs, token_id).nth(0), prev: tp.prefs }),
           removedHist: without(g.removedHist, removedKey(tokensWithId(tp.prefs, token_id).nth(0)))
                          .append(removedKey(tokensWithId(tp.prefs, token_id).nth(0))),
           removalEvicted: g.removalEvicted or removalEvicts(tp.prefs, tokensWithId(tp.prefs, token_id).nth(0)) },
  }

  /// models wallet::TokenPreferences::set_display_currency(currency)
  action wallet_TokenPreferences_set_display_currency(currency: Currency): bool = all {
    tp' = { ...tp, prefs: { ...tp.prefs, currency: currency } },
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, prefOp: OtherPrefOp },
  }

  pure def heldGhost(gh: Ghost, p: Prefs, network: NetworkId, held: Set[int]): Ghost = {
    val r = trackHeld(p, network, held)
    { ...gh,
      prefOp: HeldTracked({ network: network, held: held, prev: p, added: r._2 }),
      removedHist: r._2.foldl(gh.removedHist, (h, t) => without(h, removedKey(t))) }
  }

  /// models wallet::TokenPreferences::track_held(network, held)
  action wallet_TokenPreferences_track_held(network: NetworkId, held: Set[int]): bool = all {
    tp' = { ...tp, prefs: trackHeld(tp.prefs, network, held)._1 },
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = heldGhost(g, tp.prefs, network, held),
  }

  /// models bramble::TokenPreferences::track_privately_held(network, curated, discovered)
  action bramble_TokenPreferences_track_privately_held(network: NetworkId, curated: List[Token], discovered: List[(int, BalText)]): bool = all {
    tp' = { ...tp, prefs: trackHeld(tp.prefs, network, privatelyHeld(curated, discovered))._1 },
    probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = heldGhost(g, tp.prefs, network, privatelyHeld(curated, discovered)),
  }

  /// Host reads: private_read(network, limit) (the query has no guard; the read is recorded).
  action TokenPreferences_private_read(network: NetworkId, limit: int): bool = all {
    tp' = tp, probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: PrivateRead({ network: network, limit: limit,
                                     trackedCount: tracked(tp.prefs, network).length(),
                                     result: privateReadTokens(tracked(tp.prefs, network), discoveryCandidates(tp.prefs, network), limit) }) },
  }

  /// Host reads: explorer_fallback_allowed(network, rpc_override).
  action TokenPreferences_explorer_fallback_allowed(network: NetworkId, rpc_override: bool): bool = all {
    tp' = tp, probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: ExplorerRead({ network: network, rpcOverride: rpc_override, stored: tp.prefs.explorer,
                                      result: explorerFallbackAllowed(tp.prefs, network, rpc_override) }) },
  }

  /// Host reads: home_rows(balances).
  action TokenPreferences_home_rows(balances: List[Token]): bool = all {
    tp' = tp, probeLast' = probeLast, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: HomeRead({ total: balances.length(), visible: homeVisible(tp.prefs, balances),
                                  notShown: balances.length() - homeVisible(tp.prefs, balances).length(),
                                  prefs: tp.prefs }) },
  }

  /// Host writes preferences.json when persisted() returns a document.
  action host_persist_prefs: bool = all {
    isPersisted(persistedPrefs(tp)),
    prefsDisk' = prefsOutDoc(persistedPrefs(tp)),
    tp' = tp, probeLast' = probeLast, book' = book, snaps' = snaps,
    priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = g,
  }

  /// Another app (e.g. a newer version) or corruption replaces preferences.json.
  action host_external_prefs_write(doc: PrefsDoc): bool = all {
    prefsDisk' = doc,
    tp' = tp, probeLast' = probeLast, book' = book, snaps' = snaps,
    priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, prefsFromDisk: false },
  }

  // ---------------------------------------------------------------- probe actions
  /// models wallet::CuratedProbe::new(limits)
  action wallet_CuratedProbe_new: bool = all {
    probeLast' = List(),
    tp' = tp, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, ranHistory: List() },
  }

  /// models wallet::CuratedProbe::ran(scope, now_ms) (Bramble curated_probe_ran forwards here)
  action wallet_CuratedProbe_ran(scope: int, now_ms: int): bool = all {
    probeLast' = probeRan(probeLast, scope, now_ms),
    tp' = tp, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, ranHistory: g.ranHistory.append(scope),
           probeEvicted: g.probeEvicted or probeRanEvicts(probeLast, scope) },
  }

  /// Host reads: CuratedProbe::due(scope, now_ms, forced).
  action CuratedProbe_due(scope: int, now_ms: int, forced: bool): bool = all {
    probeLast' = probeLast, tp' = tp, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: ProbeDueRead({ scope: scope, now: now_ms, forced: forced, last: probeLast,
                                      result: probeDue(probeLast, scope, now_ms, forced) }) },
  }

  /// Host: a curated private read for the scope completed at now_ms (a failed one records nothing).
  action host_curated_read_completed(scope: int, now_ms: int): bool = all {
    probeLast' = probeLast, tp' = tp, book' = book, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, completedReads: g.completedReads.union(Set((scope, now_ms))) },
  }

  // ---------------------------------------------------------------- price actions
  /// models wallet::PriceBook::new(persisted, policy)
  action wallet_PriceBook_new(persisted: PriceDoc): bool = all {
    book' = loadPrices(persisted),
    tp' = tp, probeLast' = probeLast, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, priceOp: OtherPriceOp },
  }

  /// models wallet::PriceBook::apply(network, addresses, currency, outcomes, attempted_at_ms)
  action wallet_PriceBook_apply(network: NetworkId, addresses: List[int], currency: Currency, outcomes: List[PriceOutcome], attempted_at_ms: int): bool = all {
    book' = { ...book, cache: applyPrices(book.cache, network, addresses, outcomes, attempted_at_ms) },
    tp' = tp, probeLast' = probeLast, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, priceOp: PricesApplied({ network: network, addresses: addresses, currency: currency, outcomes: outcomes,
                                          prev: book.cache, at: attempted_at_ms }) },
  }

  /// models wallet::PriceBook::chart_apply(address, currency, outcome, now_ms)
  action wallet_PriceBook_chart_apply(address: int, currency: Currency, outcome: ChartOutcome, now_ms: int): bool = all {
    book' = { ...book, charts: applyChart(book.charts, { felt: address, currency: currency }, outcome, now_ms) },
    tp' = tp, probeLast' = probeLast, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g,
           priceOp: ChartApplied({ key: { felt: address, currency: currency },
                                   prev: omGet(book.charts, { felt: address, currency: currency }),
                                   outcome: outcome, now: now_ms }),
           chartsEvicted: g.chartsEvicted or chartEvicts(book.charts, { felt: address, currency: currency }) },
  }

  /// models wallet::PriceBook::clear()
  action wallet_PriceBook_clear: bool = all {
    book' = EMPTY_PRICE_STATE,
    tp' = tp, probeLast' = probeLast, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, priceOp: OtherPriceOp },
  }

  /// Host reads: PriceBook::plan(network, addresses, currency, now_ms, cached_only).
  action PriceBook_plan(network: NetworkId, addresses: List[int], currency: Currency, now_ms: int, cached_only: bool): bool = all {
    book' = book, tp' = tp, probeLast' = probeLast, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: PricePlanRead({ network: network, addresses: addresses, currency: currency, now: now_ms, cachedOnly: cached_only,
                                       cache: book.cache,
                                       result: pricePlan(book.cache, network, addresses, now_ms, cached_only) }) },
  }

  /// PriceBook::chart_plan(network, address, currency, now_ms): a query whose address must be a
  /// non-zero felt (both Bramble and wallet chart_plan).
  action PriceBook_chart_plan(network: NetworkId, address: int, currency: Currency, now_ms: int): bool = all {
    address != 0,
    book' = book, tp' = tp, probeLast' = probeLast, snaps' = snaps,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: ChartPlanRead({ key: { felt: address, currency: currency },
                                       result: chartPlan(book.charts, network, address, currency, now_ms) }) },
  }

  /// Host writes prices.json.
  action host_persist_prices: bool = all {
    priceDisk' = PriceSaved(book),
    book' = book, tp' = tp, probeLast' = probeLast, snaps' = snaps,
    prefsDisk' = prefsDisk, snapDisk' = snapDisk,
    g' = g,
  }

  // ---------------------------------------------------------------- snapshot actions
  /// models wallet::BalanceSnapshots::new(persisted, policy)
  action wallet_BalanceSnapshots_new(persisted: SnapDoc): bool = all {
    snaps' = loadSnaps(persisted),
    tp' = tp, probeLast' = probeLast, book' = book,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, loadOp: NoLoad, savedViews: g.savedViews.union(viewsOf(loadSnaps(persisted))) },
  }

  /// models wallet::BalanceSnapshots::loaded(account_id, network, balances, now_ms)
  action wallet_BalanceSnapshots_loaded(account_id: AccountId, network: NetworkId, balances: List[BalRow], now_ms: int): bool = all {
    snaps' = applyLoaded(snaps, { account: account_id, network: network, balances: balances, fetchedAt: now_ms }),
    tp' = tp, probeLast' = probeLast, book' = book,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g,
           loadOp: Loaded({ account: account_id, network: network, balances: balances, now: now_ms,
                            view: { balances: balances, asOf: now_ms, stale: false } }),
           savedViews: if (isSnapshot({ account: account_id, network: network, balances: balances, fetchedAt: now_ms }))
                         g.savedViews.union(Set((account_id, network, balances, now_ms)))
                       else g.savedViews,
           snapEvicted: g.snapEvicted or loadedEvicts(snaps, { account: account_id, network: network, balances: balances, fetchedAt: now_ms }) },
  }

  /// models wallet::BalanceSnapshots::clear()
  action wallet_BalanceSnapshots_clear: bool = all {
    snaps' = List(),
    tp' = tp, probeLast' = probeLast, book' = book,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, loadOp: NoLoad },
  }

  /// Host reads: BalanceSnapshots::plan(account_id, network, now_ms, cached_only, force).
  action BalanceSnapshots_plan(account_id: AccountId, network: NetworkId, now_ms: int, cached_only: bool, force: bool): bool = all {
    snaps' = snaps, tp' = tp, probeLast' = probeLast, book' = book,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: SnapPlanRead({ account: account_id, network: network, now: now_ms, cachedOnly: cached_only,
                                      force: force, store: snaps,
                                      result: snapPlan(snaps, account_id, network, now_ms, cached_only, force) }) },
  }

  /// Host reads after a failed load: BalanceSnapshots::failed(account_id, network).
  action BalanceSnapshots_failed(account_id: AccountId, network: NetworkId): bool = all {
    snaps' = snaps, tp' = tp, probeLast' = probeLast, book' = book,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk, snapDisk' = snapDisk,
    g' = { ...g, read: SnapFailedRead({ account: account_id, network: network, store: snaps,
                                        result: snapFailed(snaps, account_id, network) }) },
  }

  /// Host writes snapshots.json.
  action host_persist_snapshots: bool = all {
    snapDisk' = SnapSaved(snaps),
    snaps' = snaps, tp' = tp, probeLast' = probeLast, book' = book,
    prefsDisk' = prefsDisk, priceDisk' = priceDisk,
    g' = g,
  }

  // ---------------------------------------------------------------- step
  pure def idArgs(p: Prefs): Set[IdArg] =
    toSet(p.tokens).map(t => Id(idOf(t)))
      .union(TOKEN_INPUTS.map(i => Id(idOf(withTokenId(i)))))
      .union(Set(BadId))

  action step = any {
  // The token-preference store: the person, approved sites, the held-token reader and the host.
  any {
    nondet doc = PREFS_DOCS.union(Set(prefsDisk)).oneOf()
    any {
      wallet_TokenPreferences_new(doc, doc == prefsDisk),
      bramble_TokenPreferences_new(doc, doc == prefsDisk),
      host_external_prefs_write(doc),
    },
    nondet id = idArgs(tp.prefs).oneOf()
    nondet hidden = Set(true, false).oneOf()
    any {
      wallet_TokenPreferences_set_hidden(id, hidden),
      wallet_TokenPreferences_remove(id),
    },
    nondet token = TOKEN_INPUTS.oneOf()
    any {
      wallet_TokenPreferences_add(token),
      wallet_TokenPreferences_add_from_dapp(token),
    },
    nondet currency = CURRENCIES.oneOf()
    wallet_TokenPreferences_set_display_currency(currency),
    nondet network = NETWORKS.oneOf()
    nondet held = HELD_SETS.oneOf()
    wallet_TokenPreferences_track_held(network, held),
    nondet network = NETWORKS.oneOf()
    nondet curated = Set(registry(network), discoveryCandidates(tp.prefs, network)).oneOf()
    nondet discovered = DISCOVERED_LISTS.oneOf()
    bramble_TokenPreferences_track_privately_held(network, curated, discovered),
    nondet network = NETWORKS.oneOf()
    nondet limit = Set(0, 2, 5).oneOf()
    TokenPreferences_private_read(network, limit),
    nondet network = NETWORKS.oneOf()
    nondet rpcOverride = Set(true, false).oneOf()
    TokenPreferences_explorer_fallback_allowed(network, rpcOverride),
    nondet balances = HOME_LISTS.oneOf()
    TokenPreferences_home_rows(balances),
    host_persist_prefs,
  },
  // The held-token probe: the host's due checks, completed reads and ran records.
  any {
    wallet_CuratedProbe_new,
    nondet scope = SCOPES.oneOf()
    nondet now = TIMES.oneOf()
    nondet forced = Set(true, false).oneOf()
    any {
      wallet_CuratedProbe_ran(scope, now),
      CuratedProbe_due(scope, now, forced),
      host_curated_read_completed(scope, now),
    },
  },
  // The price book: plans, fetched outcomes, charts, restores and clears.
  any {
    nondet pdoc = PRICE_DOCS.union(Set(priceDisk)).oneOf()
    any {
      wallet_PriceBook_new(pdoc),
      wallet_PriceBook_clear,
      host_persist_prices,
    },
    nondet network = NETWORKS.oneOf()
    nondet addresses = ADDRESS_LISTS.oneOf()
    nondet currency = CURRENCIES.oneOf()
    nondet now = PRICE_TIMES.oneOf()
    nondet outcomes = OUTCOME_LISTS.oneOf()
    nondet cachedOnly = Set(true, false).oneOf()
    any {
      wallet_PriceBook_apply(network, addresses, currency, outcomes, now),
      PriceBook_plan(network, addresses, currency, now, cachedOnly),
    },
    nondet network = NETWORKS.oneOf()
    nondet address = CHART_FELTS.oneOf()
    nondet currency = Set(Usd, Eur).oneOf()
    nondet now = CHART_TIMES.oneOf()
    nondet outcome = CHART_OUTCOMES.oneOf()
    any {
      wallet_PriceBook_chart_apply(address, currency, outcome, now),
      PriceBook_chart_plan(network, address, currency, now),
    },
  },
  // The balance snapshots: loads, plans, failures, restores and clears.
  any {
    nondet sdoc = SNAP_DOCS.union(Set(snapDisk)).oneOf()
    any {
      wallet_BalanceSnapshots_new(sdoc),
      wallet_BalanceSnapshots_clear,
      host_persist_snapshots,
    },
    nondet account = ACCOUNTS.oneOf()
    nondet network = NETWORKS.oneOf()
    nondet balances = BALANCE_LISTS.oneOf()
    nondet now = SNAP_TIMES.oneOf()
    nondet cachedOnly = Set(true, false).oneOf()
    nondet force = Set(true, false).oneOf()
    any {
      wallet_BalanceSnapshots_loaded(account, network, balances, now),
      BalanceSnapshots_plan(account, network, now, cachedOnly, force),
      BalanceSnapshots_failed(account, network),
    },
  },
  }

  // ---------------------------------------------------------------- invariants: preferences
  /// A repeated hidden, dapp or removed id makes the next load refuse preferences.json, so the
  /// person silently loses every token choice.
  invariant preference_id_lists_distinct: bool =
    distinct(tp.prefs.hidden) and distinct(tp.prefs.dapp) and distinct(removedList(tp.prefs))

  /// Two records for one address on a network would show one token twice and split its trust.
  invariant one_record_per_address: bool =
    tp.prefs.tokens.indices().forall(i => tp.prefs.tokens.indices().forall(j =>
      i == j or tp.prefs.tokens.nth(i).network != tp.prefs.tokens.nth(j).network
             or tp.prefs.tokens.nth(i).felt != tp.prefs.tokens.nth(j).felt))

  /// A person's add must leave one owned record for the address, carry a replaced hidden flag,
  /// hide spam and make a non-spam token trusted, or Send reviews misjudge it.
  invariant user_add_upserts_owned_token: bool =
    match g.prefOp {
      | UserAdded(r) => {
          val id = idOf(r.token)
          val replaced = r.prev.tokens.select(x => idOf(x) == id or (x.network == r.token.network and x.felt == r.token.felt))
          val replacedHidden = replaced.indices().exists(i => listHas(r.prev.hidden, idOf(replaced.nth(i))))
          and {
            tp.prefs.tokens.select(x => x.network == r.token.network and x.felt == r.token.felt) == List(r.token),
            not(listHas(tp.prefs.dapp, id)),
            (replacedHidden or isSpam(r.token)) implies listHas(tp.prefs.hidden, id),
            not(isSpam(r.token)) implies listHas(trusted(tp.prefs, r.token.network), r.token),
          }
        }
      | _ => true
    }

  /// A person's own non-spam token whose replaced records were not hidden must show on home;
  /// otherwise a stale hidden id silently hides a freshly added token.
  invariant added_token_visible_unless_hidden_before: bool =
    match g.prefOp {
      | UserAdded(r) => {
          val id = idOf(r.token)
          val replaced = r.prev.tokens.select(x => idOf(x) == id or (x.network == r.token.network and x.felt == r.token.felt))
          val replacedHidden = replaced.indices().exists(i => listHas(r.prev.hidden, idOf(replaced.nth(i))))
          (not(replacedHidden) and not(isSpam(r.token))) implies not(listHas(tp.prefs.hidden, id))
        }
      | _ => true
    }

  /// A site's add must be recorded as the site's (hidden when spam); an already-tracked address
  /// must be left untouched, or a site could take over the person's record.
  invariant site_add_recorded_or_ignored: bool =
    match g.prefOp {
      | SiteAdded(r) => and {
          tp.prefs.tokens.select(x => x.network == r.token.network and x.felt == r.token.felt) == List(r.token),
          listHas(tp.prefs.dapp, idOf(r.token)),
          isSpam(r.token) implies listHas(tp.prefs.hidden, idOf(r.token)),
        }
      | SiteIgnored(r) => tp.prefs == r.prev and isTracked(r.prev, r.token.network, r.token.felt)
      | _ => true
    }

  /// Trusted tokens feed the Send review: a spam token or a site token that is not exactly
  /// curated must never be trusted.
  invariant trusted_tokens_are_vetted: bool =
    NETWORKS.forall(n => trusted(tp.prefs, n).indices().forall(i => {
      val t = trusted(tp.prefs, n).nth(i)
      and {
        t.network == n,
        listHas(tp.prefs.tokens, t),
        not(isSpam(t)),
        listHas(tp.prefs.dapp, idOf(t)) implies listHas(registry(n), t),
      }
    }))

  /// The person's own non-spam tokens, hidden or not, stay trusted, or a send of a token the
  /// person tracks is flagged as unknown.
  invariant owned_tokens_trusted_even_hidden: bool =
    tp.prefs.tokens.indices().forall(i => {
      val t = tp.prefs.tokens.nth(i)
      (not(isSpam(t)) and not(listHas(tp.prefs.dapp, idOf(t)))) implies listHas(trusted(tp.prefs, t.network), t)
    })

  /// track_held must only add eligible curated held tokens, and must add every eligible one the
  /// cap allows, or a removed token comes back or a held one stays invisible.
  invariant track_held_adds_exactly_eligible: bool =
    match g.prefOp {
      | HeldTracked(r) => and {
          r.added.indices().forall(i => {
            val a = r.added.nth(i)
            listHas(registry(r.network), a) and r.held.contains(a.felt)
              and not(wasRemoved(r.prev, r.network, a.felt)) and not(isSpam(a))
              and isTracked(tp.prefs, r.network, a.felt)
          }),
          registry(r.network).indices().forall(i => {
            val c = registry(r.network).nth(i)
            (r.held.contains(c.felt) and not(isTracked(r.prev, r.network, c.felt))
               and not(wasRemoved(r.prev, r.network, c.felt)) and not(isSpam(c)))
              implies (listHas(r.added, c)
                       or (countsAgainstCap(r.network, c.felt) and addedCount(tp.prefs, r.network) >= MAX_ADDED_TOKENS))
          }),
        }
      | _ => true
    }

  /// Storing a token again lifts its removal, and a file without removedTokens gains none.
  invariant stored_token_lifts_removal: bool =
    match g.prefOp {
      | UserAdded(r) => not(wasRemoved(tp.prefs, r.token.network, r.token.felt))
                          and (r.prev.removed == NoRemovals implies tp.prefs.removed == NoRemovals)
      | SiteAdded(r) => not(wasRemoved(tp.prefs, r.token.network, r.token.felt))
                          and (r.prev.removed == NoRemovals implies tp.prefs.removed == NoRemovals)
      | HeldTracked(r) => r.prev.removed == NoRemovals implies tp.prefs.removed == NoRemovals
      | _ => true
    }

  /// was_removed answers from the removal history: only tokens removed and not stored again
  /// since, and (until the bounded memory first evicts) all of them; otherwise held-token
  /// upkeep re-tracks tokens the person removed or never offers one back.
  invariant was_removed_matches_history: bool =
    NETWORKS.forall(n => FELTS.forall(f => and {
      wasRemoved(tp.prefs, n, f) implies listHas(g.removedHist, { network: n, felt: f }),
      (not(g.removalEvicted) and listHas(g.removedHist, { network: n, felt: f })) implies wasRemoved(tp.prefs, n, f),
    }))

  /// At most MAX_REMOVED_TOKENS removals are remembered.
  invariant removals_bounded: bool = removedList(tp.prefs).length() <= MAX_REMOVED_TOKENS

  /// The network's own ETH and STRK always stay tracked: fee guards and onboarding read them.
  invariant builtin_tokens_stay_tracked: bool =
    NETWORKS.forall(n => builtIns(n).indices().forall(i => isTracked(tp.prefs, n, builtIns(n).nth(i).felt)))

  /// A removal deletes the record, its hidden flag and its dapp id, and is remembered.
  invariant remove_forgets_token: bool =
    match g.prefOp {
      | TokenRemoved(r) => and {
          not(listHas(tp.prefs.tokens, r.token)),
          not(listHas(tp.prefs.hidden, idOf(r.token))),
          not(listHas(tp.prefs.dapp, idOf(r.token))),
          wasRemoved(tp.prefs, r.token.network, r.token.felt),
          listHas(r.prev.tokens, r.token),
          not(isBuiltIn(r.token.network, r.token.felt)),
        }
      | _ => true
    }

  /// No network holds more counted added tokens than the cap: a private read is bounded by it.
  invariant added_tokens_within_cap: bool =
    NETWORKS.forall(n => addedCount(tp.prefs, n) <= MAX_ADDED_TOKENS)

  /// A preferences file from a newer app, once loaded, is never overwritten.
  invariant newer_schema_file_never_overwritten: bool =
    (tp.readOnly and g.prefsFromDisk) implies prefsDisk == PrefsNewerSchema

  /// explorer_fallback_allowed returns the stored choice, else allows only without an override.
  invariant explorer_choice_respected: bool =
    match g.read {
      | ExplorerRead(r) => {
          val stored = r.stored.select(e => e._1 == r.network)
          if (stored.length() > 0) r.result == stored.nth(0)._2 else r.result == not(r.rpcOverride)
        }
      | _ => true
    }

  /// Home rows keep every balance accounted for and never show a hidden tracked token.
  invariant home_rows_hide_only_hidden: bool =
    match g.read {
      | HomeRead(r) => and {
          r.visible.length() + r.notShown == r.total,
          r.visible.indices().forall(i => {
            val m = r.prefs.tokens.select(t => idOf(t) == idOf(r.visible.nth(i)))
            m.length() == 0 or not(listHas(r.prefs.hidden, idOf(m.nth(0))) or isSpam(m.nth(0)))
          }),
        }
      | _ => true
    }

  // ---------------------------------------------------------------- invariants: probe
  /// The probe only records reads that completed; otherwise a failed read suppresses the next probe.
  invariant probe_ran_only_after_completed_read: bool =
    probeLast.indices().forall(i => g.completedReads.contains(probeLast.nth(i)))

  /// The probe remembers at most MAX_PROBE_SCOPES scopes, most recently probed, once each.
  invariant probe_scopes_bounded_recent: bool = {
    val lru = g.ranHistory.foldl(List(), (acc, s) => without(acc, s).append(s))
    probeLast.length() <= MAX_PROBE_SCOPES
      and probeLast.foldl(List(), (acc, e) => acc.append(e._1)) == lastN(lru, MAX_PROBE_SCOPES)
  }

  /// A probe is due on a scope's first read, then after ten minutes, or after a minute when forced.
  invariant probe_due_follows_schedule: bool =
    match g.read {
      | ProbeDueRead(r) => {
          val m = r.last.select(e => e._1 == r.scope)
          if (m.length() == 0) r.result
          else r.result iff (r.now >= m.nth(0)._2 + PROBE_INTERVAL_MS
                             or (r.forced and r.now >= m.nth(0)._2 + PROBE_FORCED_MIN_MS))
        }
      | _ => true
    }

  // ---------------------------------------------------------------- invariants: prices
  /// Off the priced network no fiat is ever served, since prices are keyed only by address.
  invariant other_network_served_no_prices: bool =
    match g.read {
      | PricePlanRead(r) => r.network != PRICE_NETWORK implies
          (match r.result {
            | Serve(v) => v.prices.keys().size() == 0 and v.changes.keys().size() == 0 and v.asOf == NoInt
            | Fetch(_) => false
          })
      | _ => true
    }

  /// A non-stale price view means the feed answered for every wanted address within the TTL.
  invariant fresh_view_backed_by_refresh: bool =
    match g.read {
      | PricePlanRead(r) => (r.network == PRICE_NETWORK) implies
          (match r.result {
            | Serve(v) => not(v.stale) implies toSet(r.addresses).forall(a =>
                match numMapGet(r.cache.refreshed, a) {
                  | NoInt => false
                  | SomeInt(t) => t <= r.now and r.now - t < PRICE_TTL_MS
                })
            | Fetch(_) => true
          })
      | _ => true
    }

  /// A non-stale network answer requires every wanted address priced or known unlisted.
  invariant non_stale_view_covered: bool =
    match g.read {
      | PricePlanRead(r) => (r.network == PRICE_NETWORK and not(r.cachedOnly)) implies
          (match r.result {
            | Serve(v) => not(v.stale) implies toSet(r.addresses).forall(a =>
                r.cache.prices.keys().contains(a) or listHas(checkedOr(r.cache.checked), a))
            | Fetch(_) => true
          })
      | _ => true
    }

  /// The reported capture time is the oldest refresh among contributing addresses, never
  /// another token's age.
  invariant reported_capture_time_is_oldest_contributor: bool =
    match g.read {
      | PricePlanRead(r) => (r.network == PRICE_NETWORK) implies
          (match r.result {
            | Serve(v) => {
                val w = toSet(r.addresses)
                val priced = w.filter(a => r.cache.prices.keys().contains(a))
                val basis = if (priced.size() > 0) priced else w.filter(a => numMapGet(r.cache.refreshed, a) != NoInt)
                val times = basis.map(a => refreshedOr0(r.cache, a))
                if (basis.size() == 0) v.asOf == NoInt
                else {
                  val oldest = times.filter(t => times.forall(u => t <= u))
                  oldest.forall(t => if (t > 0) v.asOf == SomeInt(t) else v.asOf == NoInt)
                }
              }
            | Fetch(_) => true
          })
      | _ => true
    }

  /// After apply, a failed or missing leg keeps its previous refresh time and an answered one
  /// is stamped with the attempt time.
  invariant failed_leg_keeps_age: bool =
    match g.priceOp {
      | PricesApplied(r) => (r.network == PRICE_NETWORK) implies toSet(r.addresses).forall(a => {
          val first = r.outcomes.select(o => o.felt == a)
          val answered = first.length() > 0 and first.nth(0).reply != Failed
          if (answered) numMapGet(book.cache.refreshed, a) == SomeInt(r.at)
          else numMapGet(book.cache.refreshed, a) == numMapGet(r.prev.refreshed, a)
        })
      | _ => true
    }

  /// An address that answered without a usable price loses its cached price and its old change.
  invariant unquoted_answer_drops_price: bool =
    match g.priceOp {
      | PricesApplied(r) => (r.network == PRICE_NETWORK) implies toSet(r.addresses).forall(a => {
          val first = r.outcomes.select(o => o.felt == a)
          if (first.length() == 0) true
          else match first.nth(0).reply {
            | Failed => true
            | Answered(q) => (q.price == NoInt) implies and {
                not(book.cache.prices.keys().contains(a)),
                numMapGet(book.cache.changes, a) == q.change,
              }
          }
        })
      | _ => true
    }

  /// A failed chart response or an empty series keeps the cached series.
  invariant failed_chart_keeps_series: bool =
    match g.priceOp {
      | ChartApplied(r) => {
          val failed = match r.outcome { | ChartFailed => true | ChartSeries(p) => p.length() == 0 }
          (failed) implies (match omGet(book.charts, r.key) {
            | NoChart => true
            | SomeChart(e) => match r.prev { | NoChart => e.points == List() | SomeChart(p) => e.points == p.points }
          })
        }
      | _ => true
    }

  /// Every chart entry is keyed by a real token address; a zero-address entry takes a slot of
  /// the bounded chart cache.
  invariant chart_keys_are_token_addresses: bool =
    book.charts.indices().forall(i => book.charts.nth(i)._1.felt != 0)

  // ---------------------------------------------------------------- invariants: snapshots
  /// Planning serves fresh snapshots unless forced, any snapshot when cached-only, else loads.
  invariant snapshot_plan_respects_ttl: bool =
    match g.read {
      | SnapPlanRead(r) => {
          val m = findSnap(r.store, r.account, r.network)
          match r.result {
            | SnapServe(v) => m.length() > 0 and v.balances == m.nth(0).balances
                and (not(v.stale) implies (not(r.force) or r.cachedOnly) and r.now - v.asOf < BALANCE_SNAPSHOT_TTL_MS
                                           and v.asOf <= r.now and v.asOf > 0)
                and (v.stale implies r.cachedOnly)
            | SnapEmpty => r.cachedOnly and m.length() == 0
            | SnapLoad => not(r.cachedOnly)
          }
        }
      | _ => true
    }

  /// A failed load shows only saved balances, marked stale, or nothing when none are saved.
  invariant failed_load_returns_saved_stale: bool =
    match g.read {
      | SnapFailedRead(r) => match r.result {
          | SomeView(v) => v.stale and g.savedViews.contains((r.account, r.network, v.balances, v.asOf))
          | NoView => findSnap(r.store, r.account, r.network).length() == 0
        }
      | _ => true
    }

  /// A load that validates is recorded for its scope at its time.
  invariant valid_load_recorded: bool =
    match g.loadOp {
      | Loaded(r) => isSnapshot({ account: r.account, network: r.network, balances: r.balances, fetchedAt: r.now })
          implies findSnap(snaps, r.account, r.network) ==
                  List({ account: r.account, network: r.network, balances: r.balances, fetchedAt: r.now })
      | _ => true
    }

  /// A view returned as current is the one stored; otherwise the user sees balances the
  /// wallet refused and that vanish on the next read.
  invariant current_view_is_stored: bool =
    match g.loadOp {
      | Loaded(r) => not(r.view.stale) implies
          findSnap(snaps, r.account, r.network).indices().exists(i =>
            findSnap(snaps, r.account, r.network).nth(i).balances == r.view.balances
              and findSnap(snaps, r.account, r.network).nth(i).fetchedAt == r.view.asOf)
      | _ => true
    }

  /// Stored snapshots are valid for their account and network, and bounded in number.
  invariant stored_snapshots_valid_and_bounded: bool =
    snaps.length() <= MAX_SNAPSHOT_SCOPES and snaps.indices().forall(i => isSnapshot(snaps.nth(i)))

  // ---------------------------------------------------------------- observations
  /// A person's add replaced an existing record of the same address under another id.
  observation user_add_replaced_record: bool =
    match g.prefOp {
      | UserAdded(r) => r.prev.tokens.indices().exists(i =>
          r.prev.tokens.nth(i).network == r.token.network and r.prev.tokens.nth(i).felt == r.token.felt
            and idOf(r.prev.tokens.nth(i)) != idOf(r.token))
      | _ => false
    }

  /// A site's token was stored as the site's.
  observation site_token_added: bool =
    match g.prefOp { | SiteAdded(_) => true | _ => false }

  /// A site's add of an already-tracked address was ignored.
  observation site_add_ignored: bool =
    match g.prefOp { | SiteIgnored(_) => true | _ => false }

  /// A likely-spam token was stored and hidden.
  observation spam_token_hidden: bool =
    match g.prefOp {
      | UserAdded(r) => isSpam(r.token) | SiteAdded(r) => isSpam(r.token) | _ => false
    }

  /// A token was removed and its removal remembered.
  observation token_removed: bool =
    match g.prefOp { | TokenRemoved(_) => true | _ => false }

  /// The bounded removal memory dropped its oldest key.
  observation removal_evicted: bool = g.removalEvicted

  /// Held-token upkeep tracked a curated token.
  observation held_token_tracked: bool =
    match g.prefOp { | HeldTracked(r) => r.added.length() > 0 | _ => false }

  /// Held-token upkeep skipped a held token the person removed.
  observation held_removed_token_skipped: bool =
    match g.prefOp {
      | HeldTracked(r) => registry(r.network).indices().exists(i =>
          r.held.contains(registry(r.network).nth(i).felt) and wasRemoved(r.prev, r.network, registry(r.network).nth(i).felt)
            and not(isTracked(tp.prefs, r.network, registry(r.network).nth(i).felt)))
      | _ => false
    }

  /// A newer app's preferences file was loaded read-only.
  observation read_only_preferences_loaded: bool = tp.readOnly

  /// A corrupt or refused preferences file was replaced by defaults.
  observation corrupt_preferences_reset: bool = g.prefsLoad == BadDocReset

  /// Saved preferences were restored.
  observation preferences_restored: bool = g.prefsLoad == Restored and tp.prefs.currency == Gbp

  /// A hidden id names no tracked token.
  observation orphan_hidden_id: bool =
    tp.prefs.hidden.indices().exists(i => not(tp.prefs.tokens.indices().exists(j => idOf(tp.prefs.tokens.nth(j)) == tp.prefs.hidden.nth(i))))

  /// A network reached the added-token cap.
  observation network_at_cap: bool = NETWORKS.exists(n => addedCount(tp.prefs, n) == MAX_ADDED_TOKENS)

  /// The probe forgot its least recently probed scope.
  observation probe_scope_evicted: bool = g.probeEvicted

  /// A forced refresh was due before the ten-minute interval.
  observation forced_probe_due: bool =
    match g.read {
      | ProbeDueRead(r) => r.forced and r.result and r.last.indices().exists(i =>
          r.last.nth(i)._1 == r.scope and r.now - r.last.nth(i)._2 < PROBE_INTERVAL_MS)
      | _ => false
    }

  /// A private read listed more tokens than its limit.
  observation private_read_exceeds_limit: bool =
    match g.read { | PrivateRead(r) => r.result.length() > r.limit | _ => false }

  /// Explorer fallback answered from a stored choice that differs from the override default.
  observation explorer_stored_choice_used: bool =
    match g.read {
      | ExplorerRead(r) => r.stored.indices().exists(i => r.stored.nth(i)._1 == r.network) and r.result == r.rpcOverride
      | _ => false
    }

  /// Home rows left some balances out.
  observation home_rows_hid_balance: bool =
    match g.read { | HomeRead(r) => r.notShown > 0 | _ => false }

  /// An answered address without a price lost its cached quote.
  observation price_quote_dropped: bool =
    match g.priceOp {
      | PricesApplied(r) => r.network == PRICE_NETWORK and toSet(r.addresses).exists(a =>
          r.prev.prices.keys().contains(a) and not(book.cache.prices.keys().contains(a)))
      | _ => false
    }

  /// A partial answer: one address refreshed while another kept its age.
  observation partial_price_answer: bool =
    match g.priceOp {
      | PricesApplied(r) => r.network == PRICE_NETWORK and toSet(r.addresses).exists(a =>
          numMapGet(book.cache.refreshed, a) == SomeInt(r.at)) and toSet(r.addresses).exists(a =>
          numMapGet(book.cache.refreshed, a) != SomeInt(r.at))
      | _ => false
    }

  /// A price plan asked for a fetch.
  observation price_fetch_planned: bool =
    match g.read { | PricePlanRead(r) => match r.result { | Fetch(_) => true | Serve(_) => false } | _ => false }

  /// Fresh, covered prices were served without a fetch.
  observation fresh_prices_served: bool =
    match g.read {
      | PricePlanRead(r) => not(r.cachedOnly) and r.addresses.length() > 0 and r.network == PRICE_NETWORK and
          (match r.result { | Serve(v) => not(v.stale) and v.prices.keys().size() > 0 | Fetch(_) => false })
      | _ => false
    }

  /// A retry backoff served stale prices instead of fetching.
  observation price_backoff_served_stale: bool =
    match g.read {
      | PricePlanRead(r) => not(r.cachedOnly) and r.network == PRICE_NETWORK and
          (match r.result { | Serve(v) => v.stale | Fetch(_) => false })
      | _ => false
    }

  /// A legacy cache without per-address refresh times forced a fetch.
  observation legacy_cache_refetched: bool =
    match g.read {
      | PricePlanRead(r) => r.cache.refreshed == NoMap and r.cache.prices.keys().size() > 0 and
          (match r.result { | Fetch(_) => true | Serve(_) => false })
      | _ => false
    }

  /// A failed chart response kept the cached series.
  observation chart_failure_kept_series: bool =
    match g.priceOp {
      | ChartApplied(r) => r.outcome == ChartFailed and
          (match r.prev { | SomeChart(e) => e.points.length() > 0 | NoChart => false })
      | _ => false
    }

  /// A chart plan served a cached series.
  observation chart_served_from_cache: bool =
    match g.read {
      | ChartPlanRead(r) => match r.result { | ChartServe(p) => p.length() > 0 | ChartFetch => false }
      | _ => false
    }

  /// The bounded chart cache evicted an entry.
  observation charts_evicted: bool = g.chartsEvicted

  /// A fresh snapshot was served without loading.
  observation snapshot_served_fresh: bool =
    match g.read {
      | SnapPlanRead(r) => match r.result { | SnapServe(v) => not(v.stale) | _ => false }
      | _ => false
    }

  /// A cached-only plan served a stale snapshot.
  observation snapshot_served_stale: bool =
    match g.read {
      | SnapPlanRead(r) => match r.result { | SnapServe(v) => v.stale | _ => false }
      | _ => false
    }

  /// A cached-only plan found no snapshot.
  observation snapshot_cached_only_empty: bool =
    match g.read { | SnapPlanRead(r) => r.result == SnapEmpty | _ => false }

  /// A forced plan loaded despite a fresh snapshot.
  observation snapshot_forced_load: bool =
    match g.read {
      | SnapPlanRead(r) => r.force and r.result == SnapLoad and
          snapPlan(r.store, r.account, r.network, r.now, false, false) != SnapLoad
      | _ => false
    }

  /// A failed load fell back to saved balances.
  observation failed_load_served_saved: bool =
    match g.read { | SnapFailedRead(r) => r.result != NoView | _ => false }

  /// The bounded snapshot store evicted a scope.
  observation snapshot_scope_evicted: bool = g.snapEvicted
}
