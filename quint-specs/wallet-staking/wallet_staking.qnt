module wallet_staking {
  // Wallet staking: the pinned staged chain read (wallet-core staking/read.rs), the mobile
  // single-use staking preparation (bramble-core ffi_staking_action.rs), the chain-read object
  // (ffi_staking.rs), and the pending preparation store (wallet-core staking/prepare.rs).
  //
  // Abstraction: one account, one validator (staker) and one token per read. Every RPC answer is
  // an abstract code per call slot; an honest endpoint answers with the chain's truth (`chain`),
  // a lying one with any code. Text formatting (review sentences, summaries, percents, cursor
  // syntax) is out of scope.

  // ===================== Constants =====================
  /// read.rs:46
  pure val PIN_ATTEMPTS: int = 3
  /// bramble-core staking.rs:29-31
  pure val MAX_CHECKED_POSITIONS: int = 16
  pure val MAX_CATCHING_UP_LAG: int = 100
  pure val MAX_PREPARATIONS: int = 20
  pure val DIRECTORY_PAGE_SIZE: int = 50
  /// coverage.rs:11, positions.rs:23
  pure val MAX_COVERAGE_INTERVALS: int = 1024
  pure val MAX_STAKING_POSITIONS: int = 256
  pure val U64: int = 2^64
  pure val U128: int = 2^128
  /// The pool the staking contract really lists for (staker, token), and a forged one.
  pure val TRUE_POOL: int = 1
  pure val FORGED_POOL: int = 2
  /// The member exit time used by the member code 3 answer.
  pure val UNPOOL_TIME: int = 1000
  pure val MEMBER_AMOUNT: int = 2
  pure val CHAIN_BLOCK: int = 1

  // ===================== Types =====================
  type Slot = ChainSlot | PrepSlot | CheckSlot
  type Stage = Pin | Facts | Stakers | Pools | Done
  type Network = Mainnet | Sepolia
  type Account = MainAcc | SepoliaAcc | UnknownAcc
  type Endpoint = Bundled | Override
  type StakingAction = Stake | Claim | Unstake | Withdraw | CancelUnstake
  type StakerText = GoodStaker | ZeroStaker | BadStaker
  type TokenId = MainStrk | SepoliaStrk | UntrackedToken
  type AmountInput = NoAmt | BadText | Text({ units: int, precise: bool })
  type AmtOpt = NoParsed | Parsed(int)
  type FeeText = NoFee | GoodFee | BadFee
  type Fee = FeeKnown | FeeUnknown

  type Unpool = NoExit | ExitAt(int)
  type PoolMember = { amount: int, rewards: int, unpool: Unpool }
  type MemberOpt = NotMember | Member(PoolMember)
  type PositionState = NotStaked | Staked | ExitPending | Withdrawable

  type Refusal =
    | Unverified | NoPoolForToken | MemberUnreadable | Unreadable | PositionsUnreadable
    | TokenNotStakeable | Leaving | StakeAmount | NoRewards | MoreThanStaked | UnstakeAmount
    | NothingStaked | PendingExit | NoUnstake | NotWithdrawableYet | NothingToWithdraw
    | ReviewAgain | Unavailable

  type VerifiedPool = { pool: int, accepting: bool, member: MemberOpt }
  type PoolOutcome = Inactive | Refused(Refusal) | Verified(VerifiedPool)
  type OutcomeOpt = NoOutcome | Outcome(PoolOutcome)
  type FactsOpt = NoFacts | FactsRead({ listsToken: bool })
  type StakerReads = NoStakerReads | StakerReadsOf({ info: int, status: int })
  type Listed = NotListed | ListedPool(int)
  type Ans = Unanswered | Answered(int)

  /// StakingRead (read.rs:131-148), one pair. sentAt, answerBlocks and lastWasTransport are ghosts.
  type ReadState = {
    hasPair: bool,
    stage: Stage,
    failed: bool,
    pins: int,
    block: int,
    sent: bool,
    firstId: int,
    nextId: int,
    answers: int -> Ans,
    facts: FactsOpt,
    stakerReads: StakerReads,
    listed: Listed,
    outcome: OutcomeOpt,
    sentAt: int -> int,
    answerBlocks: Set[int],
    lastWasTransport: bool,
  }
  type ReadOpt = NoRead | SomeRead(ReadState)

  /// What the chain really holds, per call slot code.
  type Chain = { active: int, rewards: int, info: int, status: int, params: int, member: int }

  type ReplyKind = Honest | Lie(int) | NotArray | RTransport | RBlockNotFound | RSemantic
  type Reply = { id: int, kind: ReplyKind, source: Endpoint }
  type Payload = { array: bool, v: int }
  type Resolved = ResTransport | ResBlockNotFound | ResSemantic | ResResult(Payload)
  type ScanStep = Continue | Transport

  type Call =
    | Approve({ pool: int, amount: int })
    | EnterPool({ pool: int, amount: int })
    | AddToPool({ pool: int, amount: int })
    | ExitIntent({ pool: int, amount: int })
    | ClaimRewards(int)
    | ExitAction(int)
  type BuildRes = BuildErr(Refusal) | Calls(List[Call])

  type Plan = {
    act: StakingAction,
    pool: int,
    accepting: bool,
    calls: List[Call],
    member: MemberOpt,
    now: int,
    entered: AmountInput,
    feeText: FeeText,
    fee: Fee,
  }
  type PlanOpt = NoPlan | SomePlan(Plan)
  type PrepareRes = PrepErr(Refusal) | Prepared(Plan)
  type PoolRes = PoolErr(Refusal) | PoolOk(VerifiedPool)
  type CheckRes = CheckFine | CheckErr(Refusal)
  type VerifyRes = VerifyErr(Refusal) | VerifyOk({ pool: int, accepting: bool })

  /// The mobile StakingPreparation (ffi_staking_action.rs:58-71); its reads live in `reads`.
  type Prep = { account: Account, act: StakingAction, amount: AmountInput, spent: bool }
  type PrepOpt = NoPrep | SomePrep(Prep)

  type CovStatus = StatusPrepared | StatusCatchingUp | StatusUnavailable
  type CoverageBlock = {
    status: CovStatus, valid: bool, finalizedOnly: bool, lag: int, gaps: int, outstanding: int,
  }
  type Coverage = CovNone | CovUsable | CovIncomplete
  type Page = {
    wellFormed: bool, forAccount: bool, coverage: CoverageBlock, truncated: bool,
    candidates: int, tracked: bool,
  }
  type Shows = NotShown | ShowsOverview | ShowsPositions({ complete: bool, page: Page })
  type RowView = RowHeld(PositionState) | RowRefused(Refusal)
  type ViewRes = ViewRefused(Refusal) | ViewRows({ rows: List[RowView], complete: bool })

  /// wallet-core StakingPreparation as the store sees it: the invoke's sender and network.
  type Preparation = { sender: Account, network: Network }
  type Policy = { mainnetOn: bool, sepoliaOn: bool, maxPreparations: int }
  type Store = { pending: List[(int, Preparation)], lastId: int }
  type StoreOpt = NoStore | SomeStore(Store)
  type Found = NotFound | FoundPrep(Preparation)
  type ClaimRes =
    | NoClaim
    | ClaimReturned({ prep: Preparation, account: Account, network: Network, policy: Policy })
    | ClaimRefused({ refusal: Refusal, prep: Preparation })
  type StoreLog = {
    cap: int, claimed: Set[int], lastClaim: ClaimRes,
    evictedOldest: bool, putIdDropped: bool, idWrapped: bool,
  }

  type PositionsRequest = RequestRefused(Refusal) | RequestOff | RequestGet
  /// An explorer directory reply, abstracted to what parse_directory_page checks.
  type DirReply = {
    readable: bool, coverage: CoverageBlock, chainOk: bool, cursorOk: bool, items: int,
    itemsValid: bool, duplicates: bool, activeTracked: int,
  }
  type DirView = DirRefused(Refusal) | DirIncomplete | DirReady({ entries: int, hasNext: bool })

  // ===================== State =====================
  var reads: Slot -> ReadOpt
  var chain: Chain
  var unlocked: bool
  var chainObj: Shows
  var prep: PrepOpt
  /// ghost: plans returned by the current preparation and the last one
  var planLog: { count: int, last: PlanOpt }
  var store: StoreOpt
  /// ghost: cap of the last put, ids ever claimed, last claim result, latches
  var storeLog: StoreLog
  /// ghost latch: a reply to a call sent before a re-pin or restart was ignored
  var staleIgnored: bool

  pure val SLOTS: Set[Slot] = Set(ChainSlot, PrepSlot, CheckSlot)

  // ===================== Policy, addresses, inputs =====================
  /// StakingPolicy::network for STAKING_POLICY (mod.rs:92-94, staking.rs:13-32): only Mainnet.
  pure def stakingEnabled(n: Network): bool = n == Mainnet
  pure def policyNetwork(p: Policy, n: Network): bool =
    if (n == Mainnet) p.mainnetOn else p.sepoliaOn
  pure def accountNetwork(a: Account): Network = if (a == SepoliaAcc) Sepolia else Mainnet
  /// staker_address (mod.rs:101): a canonical non-zero felt.
  pure def stakerAddress(s: StakerText): bool = s == GoodStaker
  /// The staking contract pays its rewards in the catalog's STRK (StakingRead::new's precondition).
  pure def paysRewardsInStrk(c: Chain): bool = c.rewards == 1
  pure def tokenTracked(t: TokenId, n: Network): bool =
    (t == MainStrk and n == Mainnet) or (t == SepoliaStrk and n == Sepolia)
  pure def takesAmount(a: StakingAction): bool = a == Stake or a == Unstake
  /// PrepareInput::new amount shape (prepare.rs:64-69).
  pure def amountInputOk(a: StakingAction, amount: AmountInput): bool = match amount {
    | NoAmt => not(takesAmount(a))
    | BadText => false
    | Text(_) => takesAmount(a)
  }
  /// parse_token_amount: more fraction digits than decimals silently becomes None (prepare.rs:177).
  pure def parseAmount(amount: AmountInput): AmtOpt = match amount {
    | Text(t) => if (t.precise) Parsed(t.units) else NoParsed
    | _ => NoParsed
  }
  pure def amtValue(a: AmtOpt): int = match a { | Parsed(v) => v | NoParsed => 0 }
  /// valid_amount (calls.rs:74): 0 < amount < 2^128.
  pure def validAmount(a: AmtOpt): bool = match a {
    | Parsed(v) => v > 0 and v < U128
    | NoParsed => false
  }

  // ===================== Coverage, explorer, positions =====================
  /// staking_coverage (coverage.rs:32-58).
  pure def coverageOf(b: CoverageBlock, maxLag: int): Coverage =
    if (not(b.valid and b.lag >= 0 and b.gaps <= MAX_COVERAGE_INTERVALS
        and b.outstanding <= MAX_COVERAGE_INTERVALS)) CovNone
    else if (b.status == StatusPrepared) CovUsable
    else if (b.status == StatusCatchingUp and b.finalizedOnly and b.gaps == 0 and b.outstanding == 0
        and b.lag <= maxLag) CovUsable
    else CovIncomplete

  /// directory_request (directory.rs:403-424); STAKING_POLICY's Mainnet has starkscan on.
  pure def directoryRequestOf(n: Network, cursorOk: bool): PositionsRequest =
    if (not(cursorOk)) RequestRefused(Unavailable)
    else if (not(stakingEnabled(n))) RequestRefused(Unavailable)
    else RequestGet
  /// parse_directory_page + directory_entries + directory_view (directory.rs:269-300, 346-380, 441-455).
  pure def directoryViewOf(r: DirReply, pageSize: int): DirView = {
    val cov = coverageOf(r.coverage, MAX_CATCHING_UP_LAG)
    if (not(r.readable and cov != CovNone and r.chainOk and r.cursorOk and r.items <= pageSize
        and r.itemsValid and not(r.duplicates))) DirRefused(Unavailable)
    else if (cov == CovIncomplete) DirIncomplete
    else DirReady({ entries: r.activeTracked, hasNext: r.cursorOk })
  }
  pure def dirAnswered(v: DirView): bool = match v {
    | DirRefused(_) => false
    | _ => true
  }

  /// parse_positions + positions_page (positions.rs:52-85, 111-119): readable at all.
  pure def pageReadable(p: Page): bool =
    p.wellFormed and p.forAccount and coverageOf(p.coverage, MAX_CATCHING_UP_LAG) != CovNone
      and p.candidates <= MAX_STAKING_POSITIONS
  /// PositionsPage.complete (positions.rs:82-85).
  pure def pageComplete(p: Page): bool =
    coverageOf(p.coverage, MAX_CATCHING_UP_LAG) == CovUsable and not(p.truncated)
  /// positions_pairs (view.rs:166-181): one tracked candidate becomes the read's pair.
  pure def positionsComplete(p: Page): bool =
    pageComplete(p) and p.candidates <= MAX_CHECKED_POSITIONS and (p.candidates == 0 or p.tracked)
  pure def positionsHasPair(p: Page): bool = p.candidates > 0 and p.tracked
  /// positions_request (positions.rs:91-106): None when the explorer is not allowed (an RPC override).
  pure def positionsRequestOf(a: Account, overrideSet: bool): PositionsRequest =
    if (not(stakingEnabled(accountNetwork(a)))) RequestRefused(Unavailable)
    else if (overrideSet) RequestOff
    else RequestGet
  pure def requestAnswered(r: PositionsRequest): bool = match r {
    | RequestRefused(_) => false
    | _ => true
  }

  // ===================== Decoders and verification (decode.rs) =====================
  /// staker pool info code: 1 lists TRUE_POOL, 2 lists FORGED_POOL, 3 no pool for the token.
  pure def poolListed(info: int): Listed =
    if (info == 1) ListedPool(TRUE_POOL) else if (info == 2) ListedPool(FORGED_POOL) else NotListed
  /// decode_pool_member: 0 malformed, 1 not a member, 2 staked with rewards, 3 exit pending.
  pure def memberOfCode(c: int): MemberOpt =
    if (c == 1) NotMember
    else if (c == 2) Member({ amount: MEMBER_AMOUNT, rewards: 1, unpool: NoExit })
    else Member({ amount: MEMBER_AMOUNT, rewards: 0, unpool: ExitAt(UNPOOL_TIME) })
  pure def memberDecodes(c: int): bool = c >= 1 and c <= 3

  /// verify_staking_pool (decode.rs:228-255); status 1 Active, 2 Leaving, 3 Unknown;
  /// params 1 matching, 2 matching but staker removed, 3 naming another staker.
  pure def verifyReads(info: int, status: int, params: int): VerifyRes =
    if (not(info >= 1 and info <= 3) or not(status >= 1 and status <= 3)) VerifyErr(Unverified)
    else if (status == 3) VerifyErr(Unverified)
    else if (info == 3) VerifyErr(NoPoolForToken)
    else if (not(params == 1 or params == 2)) VerifyErr(Unverified)
    else VerifyOk({ pool: if (info == 1) TRUE_POOL else FORGED_POOL,
                    accepting: status == 1 and params == 1 })
  pure def verify(sr: StakerReads, params: int): VerifyRes = match sr {
    | NoStakerReads => VerifyErr(Unverified)
    | StakerReadsOf(s) => verifyReads(s.info, s.status, params)
  }
  pure def outcomeOf(v: VerifyRes, memberCode: int): PoolOutcome = match v {
    | VerifyErr(e) => Refused(e)
    | VerifyOk(p) =>
        if (memberDecodes(memberCode))
          Verified({ pool: p.pool, accepting: p.accepting, member: memberOfCode(memberCode) })
        else Refused(MemberUnreadable)
  }

  // ===================== StakingRead (read.rs) =====================
  pure def slotsOf(n: int): int -> Ans = 0.to(n - 1).mapBy(i => Unanswered)

  /// StakingRead::new (read.rs:164-193); STAKING_POLICY's contract is a valid felt.
  pure def newRead(hasPair: bool): ReadState = {
    hasPair: hasPair,
    stage: Pin,
    failed: false,
    pins: 0,
    block: 0,
    sent: false,
    firstId: 1,
    nextId: 1,
    answers: slotsOf(1),
    facts: NoFacts,
    stakerReads: NoStakerReads,
    listed: NotListed,
    outcome: NoOutcome,
    sentAt: Map(),
    answerBlocks: Set(),
    lastWasTransport: false,
  }
  pure def readOf(ro: ReadOpt): ReadState = match ro {
    | NoRead => newRead(false)
    | SomeRead(r) => r
  }
  pure def hasRead(ro: ReadOpt): bool = match ro {
    | NoRead => false
    | SomeRead(_) => true
  }
  pure def isDone(ro: ReadOpt): bool = match ro {
    | NoRead => false
    | SomeRead(r) => r.stage == Done
  }
  pure def lastWasTransport(ro: ReadOpt): bool = match ro {
    | NoRead => false
    | SomeRead(r) => r.lastWasTransport
  }

  /// enter (read.rs:203-215).
  pure def enterStage(r: ReadState, stage: Stage, n: int): ReadState = {
    val base = if (stage == Pin) { ...r, facts: NoFacts, outcome: NoOutcome, answerBlocks: Set() } else r
    { ...base, stage: stage, answers: slotsOf(if (stage == Pin) 1 else n), sent: false,
      firstId: r.nextId }
  }
  /// fail (read.rs:217-220).
  pure def failRead(r: ReadState): ReadState = { ...r, failed: true, stage: Done }
  /// StakingRead::finish (read.rs:480-482).
  pure def finish(r: ReadState): bool = r.stage == Done and not(r.failed)

  /// StakingRead::next_calls guard (read.rs:224-226).
  pure def canNextCalls(r: ReadState): bool = not(r.sent) and r.stage != Done
  /// StakingRead::next_calls writes (read.rs:227-230); requests after Pin carry the pinned block.
  pure def applyNextCalls(r: ReadState): ReadState = {
    val n = r.answers.keys().size()
    val blk = if (r.stage == Pin) 0 else r.block
    val sentAt = r.firstId.to(r.firstId + n - 1).fold(r.sentAt, (m, i) => m.put(i, blk))
    { ...r, sent: true, nextId: r.firstId + n, sentAt: sentAt }
  }

  pure def ansOf(r: ReadState, i: int): int =
    if (r.answers.keys().contains(i))
      match r.answers.get(i) {
        | Answered(v) => v
        | Unanswered => 0
      }
    else 0

  pure def isActive(r: ReadState): bool = r.hasPair and match r.facts {
    | NoFacts => false
    | FactsRead(f) => f.listsToken
  }

  /// finalize (read.rs:444-476).
  pure def finalize(r: ReadState, listed: Listed): ReadState = {
    val isListed = listed != NotListed
    val params = if (isListed) ansOf(r, 0) else 0
    val memberCode = if (isListed) ansOf(r, 1) else 0
    val o = if (not(isActive(r))) Inactive else outcomeOf(verify(r.stakerReads, params), memberCode)
    { ...r, outcome: if (r.hasPair) Outcome(o) else NoOutcome, stage: Done }
  }
  /// judge_facts (read.rs:349-397): invalid facts or non-STRK rewards end the read unfailed.
  pure def judgeFacts(r: ReadState): ReadState = {
    val a0 = ansOf(r, 0)
    val a1 = ansOf(r, 1)
    if (not((a0 == 1 or a0 == 2) and a1 == 1)) { ...r, stage: Done }
    else {
      val r2 = { ...r, facts: FactsRead({ listsToken: a0 == 1 }) }
      if (isActive(r2)) enterStage(r2, Stakers, 2)
      else finalize(enterStage(r2, Stakers, 0), NotListed)
    }
  }
  /// judge_stakers (read.rs:399-436).
  pure def judgeStakers(r: ReadState): ReadState = {
    val info = ansOf(r, 0)
    val r2 = { ...r, stakerReads: StakerReadsOf({ info: info, status: ansOf(r, 1) }) }
    val listed = poolListed(info)
    if (listed != NotListed) { ...enterStage(r2, Pools, 2), listed: listed }
    else finalize(enterStage(r2, Pools, 0), NotListed)
  }
  /// judge_pools (read.rs:438-441).
  pure def judgePools(r: ReadState): ReadState = finalize({ ...r, listed: NotListed }, r.listed)
  pure def advance(r: ReadState): ReadState =
    if (r.stage == Facts) judgeFacts(r)
    else if (r.stage == Stakers) judgeStakers(r)
    else if (r.stage == Pools) judgePools(r)
    else r

  /// The code an honest endpoint answers for a call slot.
  pure def truthOf(c: Chain, stage: Stage, idx: int): int =
    if (stage == Pin) CHAIN_BLOCK
    else if (stage == Facts) (if (idx == 0) c.active else c.rewards)
    else if (stage == Stakers) (if (idx == 0) c.info else c.status)
    else if (stage == Pools) (if (idx == 0) c.params else c.member)
    else 0
  pure def resolve(c: Chain, r: ReadState, reply: Reply): Resolved = match reply.kind {
    | Honest => ResResult({ array: true, v: truthOf(c, r.stage, reply.id - r.firstId) })
    | Lie(v) => ResResult({ array: true, v: v })
    | NotArray => ResResult({ array: false, v: 0 })
    | RTransport => ResTransport
    | RBlockNotFound => ResBlockNotFound
    | RSemantic => ResSemantic
  }
  pure def isLie(k: ReplyKind): bool = match k {
    | Lie(_) => true
    | _ => false
  }

  /// Semantic block-not-found branch (read.rs:273-282).
  pure def onBlockNotFound(r: ReadState): ReadState =
    if (r.stage != Pin) {
      val r2 = { ...r, pins: r.pins + 1 }
      if (r2.pins >= PIN_ATTEMPTS) failRead(r2) else enterStage(r2, Pin, 0)
    } else failRead(r)
  /// answered (read.rs:291-317).
  pure def answered(r: ReadState, id: int, p: Payload): ReadState =
    if (r.stage == Pin) (if (p.v > 0) enterStage({ ...r, block: p.v }, Facts, 2) else failRead(r))
    else if (not(p.array)) failRead(r)
    else {
      val idx = id - r.firstId
      val r2 = { ...r, answers: r.answers.set(idx, Answered(p.v)),
                 answerBlocks: r.answerBlocks.union(Set(r.sentAt.get(id))) }
      if (r2.answers.keys().forall(i => r2.answers.get(i) != Unanswered)) advance(r2) else r2
    }
  /// StakingRead::accept (read.rs:261-288).
  pure def acceptStep(r: ReadState, id: int, res: Resolved): (ReadState, ScanStep) =
    if (r.stage == Done or id < r.firstId) (r, Continue)
    else if (not(r.sent) or not(r.answers.keys().contains(id - r.firstId))) (r, Transport)
    else if (r.answers.get(id - r.firstId) != Unanswered) (r, Transport)
    else match res {
      | ResTransport => (r, Transport)
      | ResBlockNotFound => (onBlockNotFound(r), Continue)
      | ResSemantic => (failRead(r), Continue)
      | ResResult(p) => (answered(r, id, p), Continue)
    }
  pure def isStale(r: ReadState, id: int): bool = r.stage != Done and id >= 1 and id < r.firstId
  /// StakingRead::restart (read.rs:197-201).
  pure def restartRead(r: ReadState): ReadState =
    { ...enterStage({ ...r, failed: false, pins: 0 }, Pin, 0), lastWasTransport: false }

  // ===================== Calls (calls.rs) and prepare (prepare.rs) =====================
  /// position_state (calls.rs:47-56).
  pure def memberState(pm: PoolMember, now: int): PositionState = match pm.unpool {
    | NoExit => if (pm.amount > 0) Staked else NotStaked
    | ExitAt(t) => if (now >= t) Withdrawable else ExitPending
  }
  pure def positionState(m: MemberOpt, now: int): PositionState = match m {
    | NotMember => NotStaked
    | Member(pm) => memberState(pm, now)
  }
  pure def memberAmount(m: MemberOpt): int = match m { | NotMember => 0 | Member(pm) => pm.amount }
  pure def memberRewards(m: MemberOpt): int = match m { | NotMember => 0 | Member(pm) => pm.rewards }

  /// build_staking_calls (calls.rs:85-157), refusals in the code's order.
  pure def buildStakingCalls(act: StakingAction, amount: AmtOpt, member: MemberOpt, now: int,
                             pool: int, accepting: bool): BuildRes = {
    val st = positionState(member, now)
    val v = amtValue(amount)
    if (act == Stake)
      if (not(accepting)) BuildErr(Leaving)
      else if (not(validAmount(amount))) BuildErr(StakeAmount)
      else Calls(List(Approve({ pool: pool, amount: v }),
                      if (member != NotMember) AddToPool({ pool: pool, amount: v })
                      else EnterPool({ pool: pool, amount: v })))
    else if (act == Unstake)
      if (st == ExitPending or st == Withdrawable) BuildErr(PendingExit)
      else if (st != Staked) BuildErr(NothingStaked)
      else if (not(validAmount(amount))) BuildErr(UnstakeAmount)
      else if (v > memberAmount(member)) BuildErr(MoreThanStaked)
      else Calls(List(ExitIntent({ pool: pool, amount: v })))
    else if (act == Claim)
      if (memberRewards(member) > 0) Calls(List(ClaimRewards(pool))) else BuildErr(NoRewards)
    else if (act == CancelUnstake)
      if (st == ExitPending or st == Withdrawable) Calls(List(ExitIntent({ pool: pool, amount: 0 })))
      else BuildErr(NoUnstake)
    else
      if (st == Withdrawable) Calls(List(ExitAction(pool)))
      else if (st == ExitPending) BuildErr(NotWithdrawableYet)
      else BuildErr(NothingToWithdraw)
  }

  pure def outcomeToPool(o: PoolOutcome): PoolRes = match o {
    | Inactive => PoolErr(TokenNotStakeable)
    | Refused(e) => PoolErr(e)
    | Verified(v) => PoolOk(v)
  }
  pure def readPoolOutcome(r: ReadState): PoolRes =
    if (not(finish(r))) PoolErr(Unreadable)
    else if (r.facts == NoFacts) PoolErr(TokenNotStakeable)
    else match r.outcome {
      | NoOutcome => PoolErr(Unreadable)
      | Outcome(o) => outcomeToPool(o)
    }
  /// pool_outcome (prepare.rs:230-248).
  pure def poolOutcome(ro: ReadOpt): PoolRes = match ro {
    | NoRead => PoolErr(Unreadable)
    | SomeRead(r) => readPoolOutcome(r)
  }
  pure def checkPool(co: ReadOpt, pool: int): CheckRes = match poolOutcome(co) {
    | PoolErr(e) => if (e == Unreadable) CheckErr(Unreadable) else CheckErr(Unverified)
    | PoolOk(c) => if (c.pool == pool) CheckFine else CheckErr(Unverified)
  }
  /// The stake-only second reading (prepare.rs:164-170).
  pure def checkOutcome(act: StakingAction, co: ReadOpt, pool: int): CheckRes =
    if (act != Stake) CheckFine else checkPool(co, pool)
  pure def buildToPrep(act: StakingAction, amount: AmountInput, now: int, v: VerifiedPool,
                       b: BuildRes): PrepareRes = match b {
    | BuildErr(e) => PrepErr(e)
    | Calls(cs) => Prepared({ act: act, pool: v.pool, accepting: v.accepting, calls: cs,
                              member: v.member, now: now, entered: amount, feeText: NoFee,
                              fee: FeeUnknown })
  }
  pure def prepareVerified(act: StakingAction, amount: AmountInput, co: ReadOpt, now: int,
                           v: VerifiedPool): PrepareRes = match checkOutcome(act, co, v.pool) {
    | CheckErr(e) => PrepErr(e)
    | CheckFine => buildToPrep(act, amount, now, v,
        buildStakingCalls(act, parseAmount(amount), v.member, now, v.pool, v.accepting))
  }
  /// prepare (prepare.rs:146-210), for the one pair the preparation reads.
  pure def prepareOutcome(act: StakingAction, amount: AmountInput, ro: ReadOpt, co: ReadOpt,
                          now: int): PrepareRes = match poolOutcome(ro) {
    | PoolErr(e) => PrepErr(e)
    | PoolOk(v) => prepareVerified(act, amount, co, now, v)
  }
  pure def isPrepared(p: PrepareRes): bool = match p { | Prepared(_) => true | PrepErr(_) => false }
  pure def planOf(p: PrepareRes): Plan = match p {
    | Prepared(pl) => pl
    | PrepErr(_) => { act: Claim, pool: 0, accepting: false, calls: List(), member: NotMember,
                      now: 0, entered: NoAmt, feeText: NoFee, fee: FeeUnknown }
  }
  pure def hasPrep(p: PrepOpt): bool = match p { | NoPrep => false | SomePrep(_) => true }
  pure def prepOf(p: PrepOpt): Prep = match p {
    | NoPrep => { account: UnknownAcc, act: Claim, amount: NoAmt, spent: true }
    | SomePrep(x) => x
  }
  /// fee_balance that fails U256::from_decimal is silently ignored (ffi_staking_action.rs:177-179).
  pure def feeOf(f: FeeText): Fee = if (f == GoodFee) FeeKnown else FeeUnknown

  // ===================== Views (view.rs) =====================
  pure def usable(ro: ReadOpt): bool = match ro {
    | NoRead => false
    | SomeRead(r) => finish(r) and r.facts != NoFacts
  }
  pure def holds(m: MemberOpt): bool = match m {
    | NotMember => false
    | Member(pm) => pm.amount > 0 or pm.rewards > 0
  }
  pure def isVerified(o: PoolOutcome): bool = match o { | Verified(_) => true | _ => false }
  pure def allVerified(r: ReadState): bool = match r.outcome {
    | NoOutcome => true
    | Outcome(o) => isVerified(o)
  }
  pure def overviewRow(o: PoolOutcome, now: int): List[RowView] = match o {
    | Inactive => List()
    | Refused(e) => List(RowRefused(e))
    | Verified(v) => List(RowHeld(positionState(v.member, now)))
  }
  pure def positionsRow(o: PoolOutcome, now: int): List[RowView] = match o {
    | Verified(v) => if (holds(v.member)) List(RowHeld(positionState(v.member, now))) else List()
    | _ => List()
  }
  pure def overviewRows(oo: OutcomeOpt, now: int): List[RowView] = match oo {
    | NoOutcome => List()
    | Outcome(o) => overviewRow(o, now)
  }
  pure def positionsRows(oo: OutcomeOpt, now: int): List[RowView] = match oo {
    | NoOutcome => List()
    | Outcome(o) => positionsRow(o, now)
  }
  /// StakingChainRead::view (ffi_staking.rs:283-304) over overview / positions_view.
  pure def viewOf(shows: Shows, ro: ReadOpt, now: int): ViewRes = match shows {
    | NotShown => ViewRefused(Unreadable)
    | ShowsOverview =>
        if (usable(ro)) ViewRows({ rows: overviewRows(readOf(ro).outcome, now), complete: true })
        else ViewRefused(Unreadable)
    | ShowsPositions(s) =>
        if (usable(ro)) ViewRows({ rows: positionsRows(readOf(ro).outcome, now),
                                   complete: s.complete and allVerified(readOf(ro)) })
        else ViewRefused(PositionsUnreadable)
  }
  pure def viewReady(v: ViewRes): bool = match v { | ViewRows(_) => true | ViewRefused(_) => false }

  // ===================== Store (prepare.rs:255-299) =====================
  pure def storeOf(s: StoreOpt): Store = match s {
    | NoStore => { pending: List(), lastId: 0 }
    | SomeStore(st) => st
  }
  pure def hasStore(s: StoreOpt): bool = match s { | NoStore => false | SomeStore(_) => true }
  pure def evict(l: List[(int, Preparation)], max: int): List[(int, Preparation)] =
    if (l.length() > max) l.slice(l.length() - max, l.length()) else l
  pure def findPrep(l: List[(int, Preparation)], id: int): Found =
    l.foldl(NotFound, (acc, e) => if (acc == NotFound and e._1 == id) FoundPrep(e._2) else acc)
  pure def foundPrep(f: Found): Preparation = match f {
    | NotFound => { sender: UnknownAcc, network: Sepolia }
    | FoundPrep(p) => p
  }
  pure def removeFirst(l: List[(int, Preparation)], id: int): List[(int, Preparation)] =
    l.foldl({ out: List(), done: false }, (acc, e) =>
      if (not(acc.done) and e._1 == id) { out: acc.out, done: true }
      else { out: acc.out.append(e), done: acc.done }).out
  /// claim's checks after the removal (prepare.rs:294-297).
  pure def claimResult(p: Preparation, account: Account, network: Network, policy: Policy): ClaimRes =
    if (not(policyNetwork(policy, network))) ClaimRefused({ refusal: Unavailable, prep: p })
    else if (p.sender != account or p.network != network) ClaimRefused({ refusal: ReviewAgain, prep: p })
    else ClaimReturned({ prep: p, account: account, network: network, policy: policy })
  pure def pendingIds(s: Store): Set[int] = s.pending.foldl(Set(), (acc, e) => acc.union(Set(e._1)))

  // ===================== Actions =====================
  /// StakingRead::next_calls (read.rs:223-257), shared by StakingChainRead::next_calls,
  /// StakingPreparation::next_calls and StakingPreparation::check_next_calls (slot chooses which).
  action StakingRead_next_calls(slot: Slot): bool = all {
    hasRead(reads.get(slot)),
    canNextCalls(readOf(reads.get(slot))),
    reads' = reads.set(slot, SomeRead(applyNextCalls(readOf(reads.get(slot))))),
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// StakingRead::accept (read.rs:261-288), shared by StakingChainRead::accept,
  /// StakingPreparation::accept and StakingPreparation::check_accept.
  action StakingRead_accept(slot: Slot, reply: Reply): bool = {
    val r = readOf(reads.get(slot))
    val res = acceptStep(r, reply.id, resolve(chain, r, reply))
    all {
      hasRead(reads.get(slot)),
      slot != CheckSlot or reply.source == Bundled,
      reads' = reads.set(slot, SomeRead({ ...res._1, lastWasTransport: res._2 == Transport })),
      staleIgnored' = (staleIgnored or isStale(r, reply.id)),
      chain' = chain,
      unlocked' = unlocked,
      chainObj' = chainObj,
      prep' = prep,
      planLog' = planLog,
      store' = store,
      storeLog' = storeLog,
    }
  }

  /// StakingRead::restart (read.rs:197-201), shared by StakingChainRead::restart,
  /// StakingPreparation::restart and StakingPreparation::check_restart.
  action StakingRead_restart(slot: Slot): bool = all {
    hasRead(reads.get(slot)),
    lastWasTransport(reads.get(slot)),
    reads' = reads.set(slot, SomeRead(restartRead(readOf(reads.get(slot))))),
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// WalletCore::staking_overview (ffi_staking.rs:340-356): builds a StakingChainRead.
  action WalletCore_staking_overview(account_id: Account, staker: StakerText, tracksToken: bool): bool = all {
    stakerAddress(staker),
    account_id != UnknownAcc,
    unlocked,
    stakingEnabled(accountNetwork(account_id)),
    paysRewardsInStrk(chain),
    reads' = reads.set(ChainSlot, SomeRead(newRead(tracksToken))),
    chainObj' = ShowsOverview,
    chain' = chain,
    unlocked' = unlocked,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// WalletCore::staking_positions (ffi_staking.rs:376-390): reads the explorer's candidates on chain.
  action WalletCore_staking_positions(account_id: Account, outcome: Page): bool = all {
    account_id != UnknownAcc,
    unlocked,
    stakingEnabled(accountNetwork(account_id)),
    pageReadable(outcome),
    paysRewardsInStrk(chain),
    reads' = reads.set(ChainSlot, SomeRead(newRead(positionsHasPair(outcome)))),
    chainObj' = ShowsPositions({ complete: positionsComplete(outcome), page: outcome }),
    chain' = chain,
    unlocked' = unlocked,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// WalletCore::staking_positions_request (ffi_staking.rs:360-373): a query; changes nothing.
  action WalletCore_staking_positions_request(account_id: Account, overrideSet: bool): bool = all {
    account_id != UnknownAcc,
    unlocked,
    requestAnswered(positionsRequestOf(account_id, overrideSet)),
    reads' = reads,
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// staking_directory_request (ffi_staking.rs:220-228): a query; changes nothing.
  action staking_directory_request(network: Network, cursorOk: bool): bool = all {
    requestAnswered(directoryRequestOf(network, cursorOk)),
    reads' = reads,
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// staking_directory_view (ffi_staking.rs:233-240): a query; changes nothing.
  action staking_directory_view(network: Network, outcome: DirReply): bool = all {
    stakingEnabled(network),
    dirAnswered(directoryViewOf(outcome, DIRECTORY_PAGE_SIZE)),
    reads' = reads,
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// StakingChainRead::view (ffi_staking.rs:283-304): a query; changes nothing.
  action StakingChainRead_view(now_seconds: int): bool = all {
    isDone(reads.get(ChainSlot)),
    viewReady(viewOf(chainObj, reads.get(ChainSlot), now_seconds)),
    reads' = reads,
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// WalletCore::prepare_staking (ffi_staking_action.rs:201-240).
  action WalletCore_prepare_staking(account_id: Account, act: StakingAction, staker: StakerText,
                                    token_id: TokenId, amount: AmountInput): bool = all {
    stakerAddress(staker),
    amountInputOk(act, amount),
    account_id != UnknownAcc,
    unlocked,
    stakingEnabled(accountNetwork(account_id)),
    tokenTracked(token_id, accountNetwork(account_id)),
    paysRewardsInStrk(chain),
    reads' = reads.set(PrepSlot, SomeRead(newRead(true)))
                  .set(CheckSlot, if (act == Stake) SomeRead(newRead(true)) else NoRead),
    prep' = SomePrep({ account: account_id, act: act, amount: amount, spent: false }),
    planLog' = { count: 0, last: NoPlan },
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  action planPrep(p: Prep, now_seconds: int, fee_balance: FeeText): bool = {
    val res = prepareOutcome(p.act, p.amount, reads.get(PrepSlot), reads.get(CheckSlot), now_seconds)
    all {
      not(p.spent),
      unlocked,
      isDone(reads.get(PrepSlot)),
      p.act != Stake or isDone(reads.get(CheckSlot)),
      isPrepared(res),
      prep' = SomePrep({ ...p, spent: true }),
      planLog' = { count: planLog.count + 1,
                   last: SomePlan({ ...planOf(res), feeText: fee_balance, fee: feeOf(fee_balance) }) },
      reads' = reads,
      chain' = chain,
      unlocked' = unlocked,
      chainObj' = chainObj,
      store' = store,
      storeLog' = storeLog,
      staleIgnored' = staleIgnored,
    }
  }

  /// StakingPreparation::plan (ffi_staking_action.rs:133-190): spends only on success.
  action ffi_staking_action_StakingPreparation_plan(now_seconds: int, fee_balance: FeeText): bool = all {
    hasPrep(prep),
    planPrep(prepOf(prep), now_seconds, fee_balance),
  }

  /// StakingPreparations::new (prepare.rs:263-268): a random seed, which can fail.
  action StakingPreparations_new(seed: int, entropyOk: bool): bool = all {
    entropyOk,
    store' = SomeStore({ pending: List(), lastId: seed }),
    reads' = reads,
    chain' = chain,
    unlocked' = unlocked,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  /// StakingPreparations::put (prepare.rs:271-278): wrapping id, drop-oldest over the cap.
  action StakingPreparations_put(preparation: Preparation, policy: Policy): bool = {
    val s = storeOf(store)
    val newId = (s.lastId + 1) % U64
    val pushed = s.pending.append((newId, preparation))
    all {
      hasStore(store),
      store' = SomeStore({ pending: evict(pushed, policy.maxPreparations), lastId: newId }),
      storeLog' = { ...storeLog,
        cap: policy.maxPreparations,
        evictedOldest: storeLog.evictedOldest or (policy.maxPreparations > 0 and pushed.length() > policy.maxPreparations),
        putIdDropped: storeLog.putIdDropped or policy.maxPreparations == 0,
        idWrapped: storeLog.idWrapped or newId < s.lastId },
      reads' = reads,
      chain' = chain,
      unlocked' = unlocked,
      chainObj' = chainObj,
      prep' = prep,
      planLog' = planLog,
      staleIgnored' = staleIgnored,
    }
  }

  /// StakingPreparations::claim (prepare.rs:283-299): removes before checking.
  action StakingPreparations_claim(id: int, account: Account, network: Network, policy: Policy): bool = {
    val s = storeOf(store)
    val found = findPrep(s.pending, id)
    all {
      hasStore(store),
      found != NotFound,
      store' = SomeStore({ ...s, pending: removeFirst(s.pending, id) }),
      storeLog' = { ...storeLog, claimed: storeLog.claimed.union(Set(id)),
                    lastClaim: claimResult(foundPrep(found), account, network, policy) },
      reads' = reads,
      chain' = chain,
      unlocked' = unlocked,
      chainObj' = chainObj,
      prep' = prep,
      planLog' = planLog,
      staleIgnored' = staleIgnored,
    }
  }

  /// Environment: the person locks or unlocks the wallet.
  action Host_set_locked(locked: bool): bool = all {
    unlocked != not(locked),
    unlocked' = not(locked),
    reads' = reads,
    chain' = chain,
    chainObj' = chainObj,
    prep' = prep,
    planLog' = planLog,
    store' = store,
    storeLog' = storeLog,
    staleIgnored' = staleIgnored,
  }

  // ===================== Init and step =====================
  action initWith(c: Chain): bool = all {
    reads' = SLOTS.mapBy(s => NoRead),
    chain' = c,
    unlocked' = true,
    chainObj' = NotShown,
    prep' = NoPrep,
    planLog' = { count: 0, last: NoPlan },
    store' = NoStore,
    storeLog' = { cap: MAX_PREPARATIONS, claimed: Set(), lastClaim: NoClaim,
                  evictedOldest: false, putIdDropped: false, idWrapped: false },
    staleIgnored' = false,
  }

  pure val CHAINS: Set[Chain] =
    tuples(Set(1, 2), Set(1, 2), Set(1, 2), Set(1, 2, 3), Set(1, 2)).map(t =>
      { active: t._1, rewards: t._5, info: 1, status: t._2, params: t._3, member: t._4 })

  action init = {
    nondet c = CHAINS.oneOf()
    initWith(c)
  }

  pure val FAULTS: Set[ReplyKind] =
    Set(Lie(0), Lie(1), Lie(2), Lie(3), NotArray, RTransport, RBlockNotFound, RSemantic)
  pure val ACCOUNTS: Set[Account] = Set(MainAcc, SepoliaAcc, UnknownAcc)
  pure val ACTIONS: Set[StakingAction] = Set(Stake, Claim, Unstake, Withdraw, CancelUnstake)
  pure val STAKERS: Set[StakerText] = Set(GoodStaker, ZeroStaker, BadStaker)
  pure val TOKENS: Set[TokenId] = Set(MainStrk, SepoliaStrk, UntrackedToken)
  pure val AMOUNTS: Set[AmountInput] = Set(
    NoAmt, BadText,
    Text({ units: 0, precise: true }), Text({ units: 1, precise: true }),
    Text({ units: 2, precise: true }), Text({ units: 3, precise: true }),
    Text({ units: U128, precise: true }), Text({ units: 1, precise: false }))
  pure val NOWS: Set[int] = Set(UNPOOL_TIME - 1, UNPOOL_TIME)
  pure val FEES: Set[FeeText] = Set(NoFee, GoodFee, BadFee)
  pure val COVERAGES: Set[CoverageBlock] = Set(
    { status: StatusPrepared, valid: true, finalizedOnly: false, lag: 0, gaps: 1, outstanding: 0 },
    { status: StatusCatchingUp, valid: true, finalizedOnly: true, lag: 100, gaps: 0, outstanding: 0 },
    { status: StatusCatchingUp, valid: true, finalizedOnly: true, lag: 101, gaps: 0, outstanding: 0 },
    { status: StatusUnavailable, valid: false, finalizedOnly: true, lag: 0, gaps: 0, outstanding: 0 })
  pure val POLICIES: Set[Policy] = Set(
    { mainnetOn: true, sepoliaOn: false, maxPreparations: MAX_PREPARATIONS },
    { mainnetOn: false, sepoliaOn: false, maxPreparations: MAX_PREPARATIONS },
    { mainnetOn: true, sepoliaOn: true, maxPreparations: 2 },
    { mainnetOn: true, sepoliaOn: false, maxPreparations: 0 })
  pure val PREPARATIONS: Set[Preparation] =
    tuples(Set(MainAcc, SepoliaAcc), Set(Mainnet, Sepolia)).map(t => { sender: t._1, network: t._2 })
  pure val SEEDS: Set[int] = Set(0, 7, U64 - 1)

  action step = any {
    // The host drives a read and endpoints answer it.
    {
      nondet slot = SLOTS.oneOf()
      StakingRead_next_calls(slot)
    },
      // A reply to a call of the current window: honest, or any fault.
      {
        nondet slot = SLOTS.oneOf()
        val r = readOf(reads.get(slot))
        all {
          hasRead(reads.get(slot)),
          r.sent,
          r.stage != Done,
          // Weighting only: one reply in eight is faulty.
          nondet draw = 0.to(7).oneOf()
          nondet fault = FAULTS.oneOf()
          // Calls still awaiting a reply; repeated ids come from the arm below.
          nondet id = r.firstId.to(r.nextId - 1).filter(i => r.answers.get(i - r.firstId) == Unanswered).oneOf()
          nondet source = Set(Bundled, Override).oneOf()
          val kind = if (draw == 0) fault else Honest
          all {
            // The bundled endpoints answer from the chain; any endpoint may fail.
            source == Override or not(isLie(kind)),
            StakingRead_accept(slot, { id: id, kind: kind, source: source }),
          }
        }
      },
    // Everything else a caller or the environment does.
    any {
     any {
      // Any other reply: stale, unsent, beyond the window, or after the read ended.
      {
        nondet slot = SLOTS.oneOf()
        val r = readOf(reads.get(slot))
        all {
          hasRead(reads.get(slot)),
          nondet id = Set(0).union((r.firstId - 1).to(r.nextId)).oneOf()
          nondet kind = FAULTS.union(Set(Honest)).oneOf()
          nondet source = Set(Bundled, Override).oneOf()
          all {
            source == Override or not(isLie(kind)),
            StakingRead_accept(slot, { id: id, kind: kind, source: source }),
          }
        }
      },
      {
        nondet slot = SLOTS.oneOf()
        StakingRead_restart(slot)
      },
     },
      // The wallet builds a chain read or a staking preparation.
      any {
        {
          nondet account = ACCOUNTS.oneOf()
          nondet staker = STAKERS.oneOf()
          nondet tracksToken = Set(true, false).oneOf()
          WalletCore_staking_overview(account, staker, tracksToken)
        },
        {
          nondet account = ACCOUNTS.oneOf()
          nondet wellFormed = Set(true, false).oneOf()
          nondet forAccount = Set(true, false).oneOf()
          nondet coverage = COVERAGES.oneOf()
          nondet truncated = Set(true, false).oneOf()
          nondet candidates = Set(0, 1, 17).oneOf()
          nondet tracked = Set(true, false).oneOf()
          WalletCore_staking_positions(account, { wellFormed: wellFormed, forAccount: forAccount,
            coverage: coverage, truncated: truncated, candidates: candidates, tracked: tracked })
        },
        {
          nondet account = ACCOUNTS.oneOf()
          nondet act = ACTIONS.oneOf()
          nondet staker = STAKERS.oneOf()
          nondet token = TOKENS.oneOf()
          nondet amount = AMOUNTS.oneOf()
          WalletCore_prepare_staking(account, act, staker, token, amount)
        },
      },
      any {
        {
          nondet now = NOWS.oneOf()
          nondet fee = FEES.oneOf()
          ffi_staking_action_StakingPreparation_plan(now, fee)
        },
        {
          nondet now = NOWS.oneOf()
          StakingChainRead_view(now)
        },
        {
          nondet account = ACCOUNTS.oneOf()
          nondet overrideSet = Set(true, false).oneOf()
          WalletCore_staking_positions_request(account, overrideSet)
        },
        {
          nondet locked = Set(true, false).oneOf()
          Host_set_locked(locked)
        },
        {
          nondet network = Set(Mainnet, Sepolia).oneOf()
          nondet cursorOk = Set(true, false).oneOf()
          staking_directory_request(network, cursorOk)
        },
        {
          nondet network = Set(Mainnet, Sepolia).oneOf()
          nondet readable = Set(true, false).oneOf()
          nondet coverage = COVERAGES.oneOf()
          nondet chainOk = Set(true, false).oneOf()
          nondet items = Set(0, 2, 51).oneOf()
          nondet itemsValid = Set(true, false).oneOf()
          nondet duplicates = Set(true, false).oneOf()
          nondet cursorOk = Set(true, false).oneOf()
          staking_directory_view(network, { readable: readable, coverage: coverage, chainOk: chainOk,
            cursorOk: cursorOk, items: items, itemsValid: itemsValid, duplicates: duplicates,
            activeTracked: if (items > 0) 1 else 0 })
        },
      },
      // The wallet-core preparation store.
      any {
        {
          nondet seed = SEEDS.oneOf()
          nondet entropyOk = Set(true, false).oneOf()
          StakingPreparations_new(seed, entropyOk)
        },
        all {
          hasStore(store),
          nondet preparation = PREPARATIONS.oneOf()
          nondet policy = POLICIES.oneOf()
          StakingPreparations_put(preparation, policy)
        },
        all {
          hasStore(store),
          val s = storeOf(store)
          nondet id = pendingIds(s).union(Set((s.lastId + 1) % U64)).oneOf()
          nondet account = Set(MainAcc, SepoliaAcc).oneOf()
          nondet network = Set(Mainnet, Sepolia).oneOf()
          nondet policy = POLICIES.oneOf()
          StakingPreparations_claim(id, account, network, policy)
        },
      },
    },
  }


  // ===================== Invariants =====================
  /// Every answer kept in one attempt was read at the attempt's pinned block; otherwise pool and
  /// membership could describe different chain states.
  invariant pinned_reads_share_block: bool =
    SLOTS.forall(s => readOf(reads.get(s)).answerBlocks.forall(b => b == readOf(reads.get(s)).block))

  /// Every kept answer answers a call that was actually sent; otherwise an unsolicited reply
  /// becomes chain data.
  invariant answers_come_from_sent_calls: bool =
    SLOTS.forall(s => {
      val r = readOf(reads.get(s))
      r.answers.keys().forall(i => r.answers.get(i) == Unanswered or r.sentAt.keys().contains(r.firstId + i))
    })

  /// A read back at its pin holds no facts or pool outcome from an earlier attempt; otherwise a
  /// restarted read could finish with stale results.
  invariant pin_stage_holds_no_progress: bool =
    SLOTS.forall(s => {
      val r = readOf(reads.get(s))
      r.stage == Pin implies (r.facts == NoFacts and r.outcome == NoOutcome)
    })

  /// A read still in progress, or failed, holds no pool outcome a view could show; otherwise a
  /// view could present rows from an unfinished or abandoned attempt.
  invariant unfinished_read_holds_no_rows: bool =
    SLOTS.forall(s => {
      val r = readOf(reads.get(s))
      (r.stage != Done or r.failed) implies r.outcome == NoOutcome
    })

  /// A finished reading with facts carries the outcome of its pair; otherwise a view shows nothing
  /// for a stake that exists.
  invariant finished_reading_is_complete: bool =
    SLOTS.forall(s => {
      val r = readOf(reads.get(s))
      (finish(r) and r.facts != NoFacts and r.hasPair) implies r.outcome != NoOutcome
    })

  pure def verifiedListed(r: ReadState, v: VerifiedPool): bool = match r.stakerReads {
    | NoStakerReads => false
    | StakerReadsOf(sr) =>
        poolListed(sr.info) == ListedPool(v.pool) and (sr.status == 1 or sr.status == 2)
          and (ansOf(r, 0) == 1 or ansOf(r, 0) == 2)
          and (not(v.accepting) or (sr.status == 1 and ansOf(r, 0) == 1))
  }
  pure def outcomeListed(r: ReadState): bool = match r.outcome {
    | NoOutcome => true
    | Outcome(o) => match o {
        | Verified(v) => verifiedListed(r, v)
        | _ => true
      }
  }
  /// A verified pool is the one the staking contract lists for the token, with parameters naming
  /// the same staker, contract and token, and it accepts stake only from an active validator;
  /// otherwise the wallet stakes into an unlisted or leaving pool.
  invariant verified_pool_listed_and_named: bool =
    SLOTS.forall(s => outcomeListed(readOf(reads.get(s))))

  pure def callPool(c: Call): int = match c {
    | Approve(a) => a.pool
    | EnterPool(a) => a.pool
    | AddToPool(a) => a.pool
    | ExitIntent(a) => a.pool
    | ClaimRewards(p) => p
    | ExitAction(p) => p
  }
  pure def callAmount(c: Call): int = match c {
    | Approve(a) => a.amount
    | EnterPool(a) => a.amount
    | AddToPool(a) => a.amount
    | ExitIntent(a) => a.amount
    | ClaimRewards(_) => 0
    | ExitAction(_) => 0
  }
  pure def isApprove(c: Call): bool = match c { | Approve(_) => true | _ => false }
  pure def enteredUnits(a: AmountInput): int = match a { | Text(t) => t.units | _ => -1 }

  pure def stakeApprovalExact(p: Plan): bool =
    p.calls.select(c => isApprove(c)).length() == 1
      and p.calls.length() == 2
      and p.calls.foldl(true, (ok, c) => ok and callAmount(c) == enteredUnits(p.entered))
  /// A stake approves the pool for exactly the entered amount in the same batch; otherwise the
  /// person grants an open-ended or wrong allowance.
  invariant stake_approval_exact: bool = match planLog.last {
    | NoPlan => true
    | SomePlan(p) => p.act != Stake or stakeApprovalExact(p)
  }

  /// A stake's calls only target the pool the staking contract really lists; otherwise a lying
  /// RPC endpoint makes the person approve and send funds to an attacker's pool.
  invariant stake_plan_targets_true_pool: bool = match planLog.last {
    | NoPlan => true
    | SomePlan(p) => p.act != Stake or p.calls.foldl(p.pool == TRUE_POOL, (ok, c) => ok and callPool(c) == TRUE_POOL)
  }

  pure def respectsPosition(p: Plan): bool = {
    val st = positionState(p.member, p.now)
    if (p.act == Stake) p.accepting
    else if (p.act == Unstake)
      st == Staked and p.calls.foldl(true, (ok, c) => ok and callAmount(c) > 0 and callAmount(c) <= memberAmount(p.member))
    else if (p.act == Claim) memberRewards(p.member) > 0
    else if (p.act == Withdraw) st == Withdrawable
    else st == ExitPending or st == Withdrawable
  }
  /// A returned plan fits the membership it was built from; otherwise the person signs a call the
  /// pool rejects (nothing staked, exit not due, no rewards) or stakes into a leaving validator.
  invariant plan_respects_position: bool = match planLog.last {
    | NoPlan => true
    | SomePlan(p) => respectsPosition(p)
  }

  /// One preparation yields at most one plan; otherwise a double tap submits the act twice.
  invariant at_most_one_plan: bool = planLog.count <= 1

  pure def checkAgrees(co: ReadOpt, pool: int): bool = match poolOutcome(co) {
    | PoolErr(_) => false
    | PoolOk(c) => c.pool == pool
  }
  pure def spentBacked(act: StakingAction, ro: ReadOpt, co: ReadOpt): bool = match poolOutcome(ro) {
    | PoolErr(_) => false
    | PoolOk(v) => act != Stake or checkAgrees(co, v.pool)
  }
  /// A preparation is spent only by a plan over a finished, verified read (and, for a stake, an
  /// agreeing check read); otherwise a refused plan burns the review and the person must start over.
  invariant spent_requires_verified_read: bool = match prep {
    | NoPrep => true
    | SomePrep(p) => not(p.spent) or spentBacked(p.act, reads.get(PrepSlot), reads.get(CheckSlot))
  }

  /// The store never holds more than the cap it was last given; otherwise pending reviews pile up.
  invariant store_within_capacity: bool = match store {
    | NoStore => true
    | SomeStore(s) => s.pending.length() <= storeLog.cap
  }

  /// Pending ids are distinct; otherwise one claim could take the wrong preparation.
  invariant pending_ids_distinct: bool = match store {
    | NoStore => true
    | SomeStore(s) => s.pending.indices().forall(i => s.pending.indices().forall(j =>
        i == j or s.pending.nth(i)._1 != s.pending.nth(j)._1))
  }

  /// An id already claimed never names a pending preparation again; otherwise a stale or replayed
  /// confirm submits a different preparation.
  invariant old_ids_never_name_new_preparations: bool = match store {
    | NoStore => true
    | SomeStore(s) => pendingIds(s).intersect(storeLog.claimed) == Set()
  }

  /// A claim returns a preparation only while staking is on and for the account and network it
  /// was reviewed for; otherwise another account or chain signs the reviewed invoke.
  invariant claim_returns_only_matching: bool = match storeLog.lastClaim {
    | ClaimReturned(c) => c.prep.sender == c.account and c.prep.network == c.network
                          and policyNetwork(c.policy, c.network)
    | _ => true
  }

  /// A positions view is complete only when coverage, truncation, the check cap and tracking all
  /// allow it; otherwise the person is told they have no other stakes when some went unread.
  invariant positions_complete_requires_full_coverage: bool = match chainObj {
    | ShowsPositions(s) =>
        (usable(reads.get(ChainSlot)) and s.complete and allVerified(readOf(reads.get(ChainSlot))))
          implies (coverageOf(s.page.coverage, MAX_CATCHING_UP_LAG) == CovUsable
                   and not(s.page.truncated) and s.page.candidates <= MAX_CHECKED_POSITIONS
                   and (s.page.candidates == 0 or s.page.tracked))
    | _ => true
  }

  // ===================== Observations =====================
  pure def outcomeIs(r: ReadState, pred: PoolOutcome => bool): bool = match r.outcome {
    | NoOutcome => false
    | Outcome(o) => pred(o)
  }
  pure def isInactive(o: PoolOutcome): bool = o == Inactive

  /// A read re-pinned after a block-not-found answer and is still going.
  observation read_repinned: bool =
    SLOTS.exists(s => readOf(reads.get(s)).pins > 0 and not(readOf(reads.get(s)).failed))
  /// A read failed on a malformed or semantic-error reply.
  observation read_failed_on_bad_reply: bool =
    SLOTS.exists(s => readOf(reads.get(s)).failed and readOf(reads.get(s)).pins < PIN_ATTEMPTS)
  /// A read was restarted and is back at a fresh pin.
  observation read_restarted_fresh_pin: bool =
    SLOTS.exists(s => hasRead(reads.get(s)) and readOf(reads.get(s)).stage == Pin
      and readOf(reads.get(s)).pins == 0 and readOf(reads.get(s)).firstId > 1)
  /// A read finished unfailed but with no facts (invalid facts or non-STRK rewards).
  observation read_done_without_facts: bool =
    SLOTS.exists(s => finish(readOf(reads.get(s))) and readOf(reads.get(s)).facts == NoFacts)
  /// A read verified its pool on chain (accepting or not).
  observation pool_verified: bool =
    SLOTS.exists(s => outcomeIs(readOf(reads.get(s)), isVerified))
  /// A read found the token inactive for staking.
  observation token_inactive: bool =
    SLOTS.exists(s => outcomeIs(readOf(reads.get(s)), isInactive))
  /// A reply to a call sent before a re-pin or restart was ignored.
  observation stale_reply_ignored: bool = staleIgnored
  /// A claim returned its preparation.
  observation claim_returned_preparation: bool = match storeLog.lastClaim {
    | ClaimReturned(_) => true
    | _ => false
  }
  /// A claim refused after it had already consumed the preparation.
  observation claim_refused_after_consuming: bool = match storeLog.lastClaim {
    | ClaimRefused(_) => true
    | _ => false
  }
  /// A put dropped the oldest pending preparation.
  observation put_evicted_oldest: bool = storeLog.evictedOldest
  /// A put with a zero cap returned an id whose preparation was dropped at once.
  observation put_id_immediately_evicted: bool = storeLog.putIdDropped
  /// The preparation id wrapped around u64.
  observation preparation_id_wrapped: bool = storeLog.idWrapped
  /// A positions view is complete.
  observation positions_view_complete: bool = match chainObj {
    | ShowsPositions(s) => usable(reads.get(ChainSlot)) and s.complete and allVerified(readOf(reads.get(ChainSlot)))
    | _ => false
  }
  /// A positions view is readable but incomplete.
  observation positions_view_incomplete: bool = match chainObj {
    | ShowsPositions(s) => usable(reads.get(ChainSlot)) and not(s.complete and allVerified(readOf(reads.get(ChainSlot))))
    | _ => false
  }
  /// An overview is ready to show.
  observation overview_ready: bool =
    chainObj == ShowsOverview and usable(reads.get(ChainSlot))
}
