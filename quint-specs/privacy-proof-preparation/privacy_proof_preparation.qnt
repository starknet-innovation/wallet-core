module privacy_proof_preparation {
  // ProofPreparation (crates/wallet-core/src/privacy/prepare.rs:198) driven by
  // prepare_steps.rs, with the historical readiness reads of readiness.rs.
  //
  // Abstractions:
  // - The maturity wait (proof-submission-maturity) and the proof job (privacy-proof-job) are
  //   other components: their next step is an environment choice (`Ext`), except the wait's
  //   monotonic budget, which this component checks itself and which is modeled on the clock.
  // - JSON bodies are abstracted to the `Answer` judge::answer would produce.
  // - The chain is the ground truth an honest node answers from (deployment block, per-token
  //   balance before/after its funding block).

  // ---------------------------------------------------------------- constants
  pure val U128: int = 2^128
  pure val U256_MAX: int = 2^256 - 1
  /// maturity budget_ms (prepare_tests.rs)
  pure val MATURITY_BUDGET_MS: int = 300000
  /// proof_request_ms
  pure val PROOF_REQUEST_MS: int = 120000
  /// proving_ms
  pure val PROVING_MS: int = 180000
  /// retry pause is `round * 1_000` (prepare_steps.rs:382)
  pure val RETRY_PAUSE_UNIT_MS: int = 1000
  pure val TOKENS: Set[int] = Set(1, 2)
  pure val BLOCKS: Set[int] = Set(6990, 7000)
  pure val REGISTRIES: Set[int] = Set(1, 2)
  pure val TICKS: Set[int] = Set(-1000, 1, 1000, 100000, 120000, 179999, 300000)
  pure val BOOTS: Set[int] = Set(0, 1)

  // ---------------------------------------------------------------- types
  type Clock = { boot: int, ms: int }
  type Phase = BuildingProofRequest | Proving
  type MatRead = TipRead | OtherRead
  type MatPending = NoRead | ReadOut({ id: int, read: MatRead })
  type Wait = { started: Clock, owned: bool }
  type Read = ClassHash | Balance({ token: int, required: int })
  type Readiness = { reads: List[Read], next: int, block: int }
  type ReadinessOpt = NoReadiness | SomeReadiness(Readiness)
  type BodyOpt = NoBody | RpcBody({ id: int, read: Read, block: int })
  type Stage =
    | Fresh
    | Maturity({ wait: Wait, read: MatPending })
    | Ready({ wait: Wait, readiness: Readiness, id: int })
    | Gate
    | Job({ phase: Phase, started: Clock })
    | Pausing
    | Closed
  type HistState = Registration | Deposits | FirstShield
  type HistOpt = NoHist | Hist(HistState)
  /// Register stands for every non-deposit action: readiness skips them all alike.
  type ReviewedAction = Register | Deposit({ token: int, amount: int })
  type ResumeOpt = NoResume | Resumed(int)
  type ClaimOpt = NoClaim | ClaimIn(int)
  type ProofRefusal = Throttled | RateLimited | OtherProofRefusal
  type Refusal =
    | ServiceUnavailable
    | MaturityRefused
    | MaturityWaitExceeded
    | InvalidScope
    | WaitExceeded(Phase)
    | ProofRefused(ProofRefusal)
  type Request = MaturityRpc(int) | ReadinessRpc(int) | MaturityPause | RetryWait(int) | JobRequest
  type Outcome =
    | NoOutcome
    | Requested(Request)
    | AtGate
    | Proved({ claim: ClaimOpt, block: int })
    | Simulated
    | HeldForCoOwners
    | ExpiredOut
    | Failed(Refusal)
    | OutOfOrder
    | JobErrored
  type Limb = LimbStr(int) | LimbNotStr
  type Json = JArray(List[Limb]) | JScalar(int)
  type Answer = NoAnswer | AResult(Json) | AError(bool)
  type U256Opt = NoU256 | SomeU256(int)
  type AnswerKind =
    | Truthful
    | ZeroResult
    | ThrottledErr
    | OtherErr
    | Malformed
    | OneLimb
    | NonStringLimbs
    | ExtraLimb
    | OversizedLimb
  type Reply = Start | WaitElapsed | Rpc({ id: int, kind: AnswerKind }) | TransportFailure(int) | Http(int)
  type PollStep = PRead(MatRead) | PPause | PRefused(bool)
  type PriorOpt = NoPrior | Prior(int)
  type MatStep = MPoll(PollStep) | MReady({ block: int, prior: PriorOpt })
  type JobStep = JPostProve | JRequest | JFinished | JHeld | JExpired | JFailed(ProofRefusal) | JError
  /// What the maturity wait and the proof job answer this call with.
  type Ext = { mat: MatStep, again: PollStep, job: JobStep, rebuildOk: bool }
  type Inputs = {
    rounds: int,
    simulate: bool,
    named: HistOpt,
    actions: List[ReviewedAction],
    resume: ResumeOpt,
    claim: ClaimOpt,
  }
  type Prep = {
    stage: Stage,
    claim: ClaimOpt,
    round: int,
    nextId: int,
    provingBlock: int,
    historical: HistOpt,
  }
  type Host = { maturity: bool, registry: int, liveElsewhere: bool, clock: Clock }
  type Chain = { deployedAt: int, fundedAt: int -> int, before: int -> int, after: int -> int }
  type Judged = NotJudged | JudgedRead({ read: Read, answer: Answer, passed: bool, block: int })
  type ReadiedOpt = NotReadied | Readied(PriorOpt)
  type LastInput =
    | NoInput
    | AdvanceIn({ stage: Stage, reply: Reply, clock: Clock, maturity: bool })
    | GateIn({ stage: Stage, maturity: bool })
  type Ctx = { inp: Inputs, host: Host, chain: Chain, ext: Ext }
  /// ghost: which judgement the last call retried on
  type RetryCause = NoRetry | MaturityTipThrottle
  type Res = { p: Prep, out: Outcome, judged: Judged, readied: ReadiedOpt, retry: RetryCause }

  // ---------------------------------------------------------------- state
  var inputs: Inputs
  var prep: Prep
  var host: Host
  var chain: Chain
  /// ghost: what the last call returned
  var result: Outcome
  /// ghost: the gate was passed into a job start
  var gateCleared: bool
  /// ghost: the last call and the state it met
  var lastInput: LastInput
  /// ghost: the readiness read judged by the last call
  var lastJudged: Judged
  /// ghost: the prior accepted block the wait reported when it was last ready
  var readied: ReadiedOpt
  /// Successful reads for this candidate only. Never used to enable a transition.
  var visibleReads: Set[(int, Read)]
  /// ghost: the last call retried a round on the maturity tip read's throttle
  var lastRetry: RetryCause

  // ---------------------------------------------------------------- readiness.rs
  pure def isDeposit(a: ReviewedAction): bool = match a {
    | Deposit(_) => true
    | _ => false
  }

  /// HistoricalState::for_actions (readiness.rs:32)
  pure def forActions(named: HistOpt, actions: List[ReviewedAction]): HistOpt = match named {
    | Hist(s) => Hist(s)
    | NoHist => if (actions.foldl(false, (b, a) => b or isDeposit(a))) Hist(Deposits) else NoHist
  }

  pure def needsClassHash(s: HistState): bool = s == Registration or s == FirstShield
  pure def needsBalances(s: HistState): bool = s == Deposits or s == FirstShield

  type SumEntry = { token: int, sum: int }
  type SumAcc = { sums: List[SumEntry], overflow: bool }

  /// One step of the per-token sum, with `checked_add` on a repeated token (readiness.rs:79-89).
  pure def addDeposit(acc: SumAcc, a: ReviewedAction): SumAcc =
    if (acc.overflow) acc
    else match a {
      | Deposit(d) =>
          if (acc.sums.foldl(false, (b, e) => b or e.token == d.token))
            acc.sums.foldl({ sums: List(), overflow: false }, (inner, e) =>
              if (e.token == d.token)
                { sums: inner.sums.append({ token: e.token, sum: e.sum + d.amount }),
                  overflow: inner.overflow or e.sum + d.amount > U256_MAX }
              else { sums: inner.sums.append(e), overflow: inner.overflow })
          else { sums: acc.sums.append({ token: d.token, sum: d.amount }), overflow: false }
      | _ => acc
    }

  /// Readiness::new (readiness.rs:63)
  pure def readinessNew(s: HistState, actions: List[ReviewedAction], block: int): ReadinessOpt = {
    val empty: SumAcc = { sums: List(), overflow: false }
    val acc = if (needsBalances(s)) actions.foldl(empty, addDeposit) else empty
    val classReads: List[Read] = if (needsClassHash(s)) [ClassHash] else List()
    val balanceReads: List[Read] =
      acc.sums.foldl(List(), (l, e) => l.append(Balance({ token: e.token, required: e.sum })))
    if (acc.overflow) NoReadiness
    else SomeReadiness({ reads: classReads.concat(balanceReads), next: 0, block: block })
  }

  /// Readiness::next_body (readiness.rs:106): the read under `id`, or none once exhausted.
  pure def nextBody(r: Readiness, id: int): BodyOpt =
    if (r.next < r.reads.length()) RpcBody({ id: id, read: r.reads.nth(r.next), block: r.block })
    else NoBody

  pure def limbOk(l: Limb): bool = match l {
    | LimbStr(v) => v >= 0 and v < U128
    | LimbNotStr => false
  }
  pure def limbValue(l: Limb): int = match l {
    | LimbStr(v) => v
    | LimbNotStr => 0
  }

  /// decode_uint256 (readiness.rs:135): exactly two string limbs, each below 2^128.
  pure def decodeUint256(items: List[Limb]): U256Opt =
    if (items.length() == 2 and limbOk(items.nth(0)) and limbOk(items.nth(1)))
      SomeU256(limbValue(items.nth(1)) * U128 + limbValue(items.nth(0)))
    else NoU256

  pure def balanceCovers(items: List[Limb], required: int): bool = match decodeUint256(items) {
    | SomeU256(held) => held >= required
    | NoU256 => false
  }

  pure def judgeRead(r: Readiness, answer: Answer): bool =
    if (r.next >= r.reads.length()) false
    else match r.reads.nth(r.next) {
      | ClassHash => match answer {
          | AResult(_) => true
          | _ => false
        }
      | Balance(b) => match answer {
          | AResult(j) => match j {
              | JArray(items) => balanceCovers(items, b.required)
              | JScalar(_) => false
            }
          | _ => false
        }
    }

  /// Readiness::passed (readiness.rs:120): judges, and advances the cursor whatever the verdict.
  pure def readinessPassed(r: Readiness, answer: Answer): { readiness: Readiness, passed: bool } =
    { readiness: { ...r, next: r.next + 1 }, passed: judgeRead(r, answer) }

  // ---------------------------------------------------------------- environment truth
  pure def balanceAt(c: Chain, token: int, block: int): int =
    if (block >= c.fundedAt.get(token)) c.after.get(token) else c.before.get(token)

  pure def readBalance(c: Chain, r: Readiness): int =
    if (r.next < r.reads.length())
      match r.reads.nth(r.next) {
        | Balance(b) => balanceAt(c, b.token, r.block)
        | ClassHash => 0
      }
    else 0

  pure def truthfulAnswer(c: Chain, r: Readiness): Answer =
    if (r.next < r.reads.length())
      match r.reads.nth(r.next) {
        | ClassHash => if (c.deployedAt <= r.block) AResult(JScalar(1)) else AError(false)
        | Balance(_) =>
            AResult(JArray([LimbStr(readBalance(c, r) % U128), LimbStr(readBalance(c, r) / U128)]))
      }
    else NoAnswer

  /// The answer a node (honest or faulty) gives to the outstanding readiness read.
  pure def answerFor(kind: AnswerKind, r: Readiness, c: Chain): Answer = match kind {
    | Truthful => truthfulAnswer(c, r)
    | ZeroResult => AResult(JScalar(0))
    | ThrottledErr => AError(true)
    | OtherErr => AError(false)
    | Malformed => NoAnswer
    | OneLimb => AResult(JArray([LimbStr(readBalance(c, r))]))
    | NonStringLimbs => AResult(JArray([LimbNotStr, LimbNotStr]))
    | ExtraLimb => AResult(JArray([LimbStr(readBalance(c, r)), LimbStr(0), LimbStr(0)]))
    | OversizedLimb => AResult(JArray([LimbStr(U128), LimbStr(0)]))
  }

  // ---------------------------------------------------------------- prepare_steps.rs
  /// ClockReading::elapsed_since(..) strictly below the budget: same boot, clock not gone back.
  pure def withinBudget(now: Clock, started: Clock, budget: int): bool =
    now.boot == started.boot and now.ms >= started.ms and now.ms - started.ms < budget

  pure def phaseBudget(phase: Phase): int = if (phase == Proving) PROVING_MS else PROOF_REQUEST_MS

  pure def res(p: Prep, o: Outcome): Res = { p: p, out: o, judged: NotJudged, readied: NotReadied, retry: NoRetry }

  pure def closePrep(p: Prep): Prep = { ...p, stage: Closed, claim: NoClaim }

  pure def isRunning(o: Outcome): bool = match o {
    | Requested(_) => true
    | AtGate => true
    | _ => false
  }

  pure def isTerminal(o: Outcome): bool = o != NoOutcome and not(isRunning(o))

  /// close_unless_running (prepare_steps.rs:57)
  pure def closeUnlessRunning(r: Res): Res = if (isRunning(r.out)) r else { ...r, p: closePrep(r.p) }

  pure def isThrottle(r: ProofRefusal): bool = r == Throttled or r == RateLimited

  /// retry_or (prepare_steps.rs:363)
  pure def retryOr(p: Prep, c: Ctx, refusal: ProofRefusal): Res =
    if (not(isThrottle(refusal)) or p.round >= c.inp.rounds) res(p, Failed(ProofRefused(refusal)))
    else if (not(c.ext.rebuildOk)) res(p, Failed(ProofRefused(OtherProofRefusal)))
    else res({ ...p, round: p.round + 1, stage: Pausing }, Requested(RetryWait(p.round * RETRY_PAUSE_UNIT_MS)))

  /// job_step (prepare_steps.rs:327)
  pure def jobStep(p: Prep, c: Ctx, s: JobStep): Res = match s {
    | JPostProve => match p.stage {
        | Job(j) =>
            if (j.phase == BuildingProofRequest)
              res({ ...p, stage: Job({ phase: Proving, started: c.host.clock }) }, Requested(JobRequest))
            else res(p, Requested(JobRequest))
        | _ => res(p, Requested(JobRequest))
      }
    | JRequest => res(p, Requested(JobRequest))
    | JFinished =>
        if (c.inp.simulate) res(p, Simulated)
        else res({ ...p, claim: NoClaim }, Proved({ claim: p.claim, block: p.provingBlock }))
    | JHeld => res(p, HeldForCoOwners)
    | JExpired => res(p, ExpiredOut)
    | JFailed(r) => retryOr(p, c, r)
    | JError => res(p, JobErrored)
  }

  /// start_job (prepare_steps.rs:280)
  pure def startJob(p: Prep, c: Ctx): Res = {
    val phase = match c.inp.resume {
      | NoResume => BuildingProofRequest
      | Resumed(_) => Proving
    }
    val p1 = { ...p, stage: Job({ phase: phase, started: c.host.clock }) }
    if (c.ext.job == JError) res(p1, Failed(ServiceUnavailable)) else jobStep(p1, c, c.ext.job)
  }

  /// ready + gate_or_job (prepare_steps.rs:264-278)
  pure def ready(p: Prep, c: Ctx, block: int): Res = {
    val p1 = { ...p, provingBlock: block }
    if (c.inp.simulate) startJob(p1, c) else res({ ...p1, stage: Gate }, AtGate)
  }

  /// The maturity wait's Read / Pause / Refused (prepare_steps.rs:171-190, 208).
  pure def pollStep(p: Prep, wait: Wait, s: PollStep): Res = match s {
    | PRead(r) =>
        res({ ...p, nextId: p.nextId + 1,
              stage: Maturity({ wait: wait, read: ReadOut({ id: p.nextId + 1, read: r }) }) },
            Requested(MaturityRpc(p.nextId + 1)))
    | PPause => res({ ...p, stage: Maturity({ wait: wait, read: NoRead }) }, Requested(MaturityPause))
    | PRefused(exceeded) => res(p, Failed(if (exceeded) MaturityWaitExceeded else MaturityRefused))
  }

  /// MaturityWait's own budget check ahead of its next step.
  pure def guardedPoll(now: Clock, wait: Wait, s: PollStep): PollStep =
    if (withinBudget(now, wait.started, MATURITY_BUDGET_MS)) s else PRefused(true)

  pure def guardedMat(now: Clock, wait: Wait, s: MatStep): MatStep =
    if (withinBudget(now, wait.started, MATURITY_BUDGET_MS)) s else MPoll(PRefused(true))

  /// wait.not_ready, then the poll it asks for.
  pure def notReady(p: Prep, c: Ctx, wait: Wait): Res = pollStep(p, wait, guardedPoll(c.host.clock, wait, c.ext.again))

  /// read_readiness (prepare_steps.rs:218)
  pure def readReadiness(p: Prep, c: Ctx, wait: Wait, r: Readiness): Res = {
    val id = p.nextId + 1
    val p1 = { ...p, nextId: id }
    match nextBody(r, id) {
      | NoBody => ready(p1, c, r.block)
      | RpcBody(_) => res({ ...p1, stage: Ready({ wait: wait, readiness: r, id: id }) }, Requested(ReadinessRpc(id)))
    }
  }

  pure def priorSupersedes(prior: PriorOpt, held: int): bool = match prior {
    | Prior(x) => x >= held
    | NoPrior => false
  }

  /// The wait's Ready arm (prepare_steps.rs:191-211).
  pure def maturityReady(p: Prep, c: Ctx, wait: Wait, block: int, prior: PriorOpt): Res = match c.inp.resume {
    | Resumed(h) => if (priorSupersedes(prior, h)) res(p, ExpiredOut) else ready(p, c, h)
    | NoResume => match p.historical {
        | NoHist => ready(p, c, block)
        | Hist(s) => match readinessNew(s, c.inp.actions, block) {
            | SomeReadiness(r) => readReadiness(p, c, wait, r)
            | NoReadiness => notReady(p, c, wait)
          }
      }
  }

  /// maturity (prepare_steps.rs:163)
  pure def maturityStep(p: Prep, c: Ctx, wait: Wait, s: MatStep): Res = match s {
    | MPoll(ps) => pollStep(p, wait, ps)
    | MReady(rd) => { ...maturityReady(p, c, wait, rd.block, rd.prior), readied: Readied(rd.prior) }
  }

  /// on_readiness (prepare_steps.rs:237)
  pure def onReadiness(p: Prep, c: Ctx, wait: Wait, r: Readiness, answer: Answer): Res =
    if (not(withinBudget(c.host.clock, wait.started, MATURITY_BUDGET_MS))) res(p, Failed(MaturityWaitExceeded))
    else {
      val j = readinessPassed(r, answer)
      val out = if (j.passed) readReadiness(p, c, wait, j.readiness) else notReady(p, c, wait)
      { ...out, judged: JudgedRead({ read: r.reads.nth(r.next), answer: answer, passed: j.passed, block: r.block }) }
    }

  /// start_round (prepare_steps.rs:151)
  pure def startRound(p: Prep, c: Ctx): Res = {
    val foreignClaim = match p.claim {
      | ClaimIn(reg) => reg != c.host.registry
      | NoClaim => false
    }
    val wait = { started: c.host.clock, owned: p.claim == NoClaim and c.host.liveElsewhere }
    if (foreignClaim) res(p, Failed(InvalidScope)) else maturityStep(p, c, wait, c.ext.mat)
  }

  /// on_job (prepare_steps.rs:300)
  pure def onJob(p: Prep, c: Ctx, phase: Phase, started: Clock): Res =
    if (not(withinBudget(c.host.clock, started, phaseBudget(phase)))) res(p, Failed(WaitExceeded(phase)))
    else if (c.ext.job == JError) res(p, JobErrored)
    else jobStep({ ...p, stage: Job({ phase: phase, started: started }) }, c, c.ext.job)

  /// A reply in a Maturity stage (prepare_steps.rs:77-118).
  pure def onMaturityReply(p: Prep, c: Ctx, wait: Wait, read: MatPending, reply: Reply): Res = match read {
    | ReadOut(o) => match reply {
        | Rpc(x) =>
            if (x.id != o.id) res(p, OutOfOrder)
            else if (o.read == TipRead and x.kind == ThrottledErr)
              (if (not(withinBudget(c.host.clock, wait.started, MATURITY_BUDGET_MS))) res(p, Failed(MaturityWaitExceeded))
               else { ...retryOr(p, c, Throttled), retry: MaturityTipThrottle })
            else maturityStep(p, c, wait, guardedMat(c.host.clock, wait, c.ext.mat))
        | TransportFailure(id) =>
            if (id == o.id) maturityStep(p, c, wait, guardedMat(c.host.clock, wait, c.ext.mat))
            else res(p, OutOfOrder)
        | _ => res(p, OutOfOrder)
      }
    | NoRead =>
        if (reply == WaitElapsed) maturityStep(p, c, wait, guardedMat(c.host.clock, wait, c.ext.mat))
        else res(p, OutOfOrder)
  }

  /// step (prepare_steps.rs:62): the stage is replaced by Closed before dispatch.
  pure def advanceStep(p: Prep, c: Ctx, reply: Reply): Res =
    if (not(c.host.maturity)) res(p, Failed(ServiceUnavailable))
    else {
      val p0 = { ...p, stage: Closed }
      match p.stage {
        | Fresh => if (reply == Start) startRound(p0, c) else res(p0, OutOfOrder)
        | Pausing => if (reply == WaitElapsed) startRound(p0, c) else res(p0, OutOfOrder)
        | Maturity(m) => onMaturityReply(p0, c, m.wait, m.read, reply)
        | Ready(rd) => match reply {
            | Rpc(x) =>
                if (x.id == rd.id) onReadiness(p0, c, rd.wait, rd.readiness, answerFor(x.kind, rd.readiness, c.chain))
                else res(p0, OutOfOrder)
            | TransportFailure(id) =>
                if (id == rd.id) onReadiness(p0, c, rd.wait, rd.readiness, NoAnswer) else res(p0, OutOfOrder)
            | _ => res(p0, OutOfOrder)
          }
        | Job(j) => onJob(p0, c, j.phase, j.started)
        | Gate => res(p0, OutOfOrder)
        | Closed => res(p0, OutOfOrder)
      }
    }

  /// gate_passed's dispatch (prepare_steps.rs:44-53).
  pure def gatePassedStep(p: Prep, c: Ctx): Res = match p.stage {
    | Gate => if (c.host.maturity) startJob(p, c) else res(p, Failed(ServiceUnavailable))
    | _ => res(p, OutOfOrder)
  }

  /// gate_passed reaches start_job.
  pure def startsProof(p: Prep, h: Host): bool = p.stage == Gate and h.maturity

  /// Sum of the deposits of `token`, counted directly over the actions.
  pure def depositSum(actions: List[ReviewedAction], token: int): int =
    actions.foldl(0, (s, a) => match a {
      | Deposit(d) => if (d.token == token) s + d.amount else s
      | _ => s
    })

  /// Check the selected flow independently of the gate and readiness dispatcher.
  /// An unnamed flow defaults to checking deposits only when there are deposits.
  /// Class visibility here means the RPC reported success. The separate
  /// registration_read_passes_only_when_deployed checks that against chain truth.
  def historicalStateVisible(c: Chain, inp: Inputs, block: int): bool = {
    val classSeen = visibleReads.contains((block, ClassHash))
    val funded = TOKENS.forall(t => depositSum(inp.actions, t) == 0 or
      (visibleReads.contains((block, Balance({ token: t, required: depositSum(inp.actions, t) }))) and
       balanceAt(c, t, block) >= depositSum(inp.actions, t)))
    match inp.named {
      | NoHist => funded
      | Hist(policy) => match policy {
          | Registration => classSeen
          | Deposits => funded
          | FirstShield => classSeen and funded
        }
    }
  }

  def ctxOf(ext: Ext): Ctx = { inp: inputs, host: host, chain: chain, ext: ext }

  // ---------------------------------------------------------------- actions
  /// models ProofPreparation::advance(host, reply)
  action ProofPreparation_advance(reply: Reply, ext: Ext): bool = {
    val r = closeUnlessRunning(advanceStep(prep, ctxOf(ext), reply))
    all {
      prep.stage != Closed,
      prep' = r.p,
      result' = r.out,
      lastInput' = AdvanceIn({ stage: prep.stage, reply: reply, clock: host.clock, maturity: host.maturity }),
      lastJudged' = r.judged,
      visibleReads' = if (r.readied != NotReadied) Set() else match r.judged {
        | NotJudged => visibleReads
        | JudgedRead(j) => match j.answer {
            | AResult(_) => if (j.passed) visibleReads.union(Set((j.block, j.read))) else visibleReads
            | _ => visibleReads
          }
      },
      lastRetry' = r.retry,
      readied' = if (r.readied == NotReadied) readied else r.readied,
      gateCleared' = gateCleared,
      host' = host,
      chain' = chain,
      inputs' = inputs,
    }
  }

  /// models ProofPreparation::gate_passed(host)
  action ProofPreparation_gate_passed(ext: Ext): bool = {
    val r = closeUnlessRunning(gatePassedStep(prep, ctxOf(ext)))
    all {
      prep.stage != Closed,
      prep' = r.p,
      result' = r.out,
      lastInput' = GateIn({ stage: prep.stage, maturity: host.maturity }),
      lastJudged' = NotJudged,
      lastRetry' = NoRetry,
      visibleReads' = visibleReads,
      readied' = readied,
      gateCleared' = (gateCleared or startsProof(prep, host)),
      host' = host,
      chain' = chain,
      inputs' = inputs,
    }
  }

  // Environment: the host's clock, boot, maturity service and live-send registry.
  action envUnchanged: bool = all {
    prep' = prep,
    result' = result,
    lastInput' = lastInput,
    lastJudged' = lastJudged,
    lastRetry' = lastRetry,
    visibleReads' = visibleReads,
    readied' = readied,
    gateCleared' = gateCleared,
    chain' = chain,
    inputs' = inputs,
  }

  /// The host's monotonic clock moves (backwards too: a nonmonotonic host).
  action tick(d: int): bool = all {
    host' = { ...host, clock: { ...host.clock, ms: host.clock.ms + d } },
    envUnchanged,
  }

  /// The host reports a different boot ID.
  action reboot(b: int): bool = all {
    b != host.clock.boot,
    host' = { ...host, clock: { ...host.clock, boot: b } },
    envUnchanged,
  }

  /// The host's maturity service appears or disappears.
  action setHostMaturity(b: bool): bool = all {
    host' = { ...host, maturity: b },
    envUnchanged,
  }

  /// The host supplies another live-send registry.
  action setRegistry(reg: int): bool = all {
    host' = { ...host, registry: reg },
    envUnchanged,
  }

  /// Another, unclaimed send goes live (or stops) on the scope.
  action setLiveElsewhere(b: bool): bool = all {
    host' = { ...host, liveElsewhere: b },
    envUnchanged,
  }

  pure val ACTION_LISTS: Set[List[ReviewedAction]] = Set(
    [Register],
    [Register, Deposit({ token: 1, amount: 5 }), Deposit({ token: 1, amount: 6 })],
    [Deposit({ token: 1, amount: 5 }), Deposit({ token: 2, amount: 3 }), Deposit({ token: 1, amount: 6 })],
  )
  pure val HIST_OPTS: Set[HistOpt] = Set(NoHist, Hist(Registration), Hist(Deposits), Hist(FirstShield))
  pure val POLL_STEPS: Set[PollStep] = Set(PRead(TipRead), PRead(OtherRead), PPause, PRefused(false))
  pure val PRIORS: Set[PriorOpt] = Set(NoPrior, Prior(6995), Prior(7000))
  pure val MAT_STEPS: Set[MatStep] =
    POLL_STEPS.map(s => MPoll(s)).union(
      tuples(BLOCKS, PRIORS).map(((b, pr)) => MReady({ block: b, prior: pr })))
  pure val JOB_STEPS: Set[JobStep] =
    Set(JPostProve, JRequest, JFinished, JHeld, JExpired, JError,
        JFailed(Throttled), JFailed(RateLimited), JFailed(OtherProofRefusal))
  pure def extsWith(jobs: Set[JobStep]): Set[Ext] =
    tuples(MAT_STEPS, POLL_STEPS, jobs, Set(true, false))
      .map(((m, a, j, ok)) => { mat: m, again: a, job: j, rebuildOk: ok })
  /// The job keeps asking for requests.
  pure val EXTS_JOB_GOES_ON: Set[Ext] = extsWith(Set(JPostProve, JRequest))
  /// The job ends: finished, held, expired, failed or errored.
  pure val EXTS_JOB_ENDS: Set[Ext] = extsWith(JOB_STEPS.exclude(Set(JPostProve, JRequest)))
  pure val ANSWER_KINDS: Set[AnswerKind] =
    Set(Truthful, ZeroResult, ThrottledErr, OtherErr, Malformed, OneLimb, NonStringLimbs, ExtraLimb, OversizedLimb)

  action initWith(inp: Inputs, ch: Chain, h: Host): bool = all {
    inputs' = { ...inp, rounds: if (inp.rounds < 1) 1 else inp.rounds },
    prep' = {
      stage: Fresh,
      claim: inp.claim,
      round: 1,
      nextId: 0,
      provingBlock: 0,
      historical: forActions(inp.named, inp.actions),
    },
    host' = h,
    chain' = ch,
    result' = NoOutcome,
    gateCleared' = false,
    lastInput' = NoInput,
    lastJudged' = NotJudged,
    lastRetry' = NoRetry,
    visibleReads' = Set(),
    readied' = NotReadied,
  }

  action init = {
    nondet simulate = Set(true, false).oneOf()
    nondet named = HIST_OPTS.oneOf()
    nondet actions = ACTION_LISTS.oneOf()
    nondet resume = Set(NoResume, Resumed(7000)).oneOf()
    nondet claim = Set(NoClaim, ClaimIn(1)).oneOf()
    // PrepareInputs.rounds is required. The constructor normalizes zero to one.
    nondet rounds = Set(0, 1, 3).oneOf()
    nondet deployedAt = Set(0, 6995).oneOf()
    nondet f1 = Set(0, 6995).oneOf()
    nondet f2 = Set(0, 6995).oneOf()
    nondet a1 = Set(10, 11).oneOf()
    nondet registry = REGISTRIES.oneOf()
    nondet live = Set(true, false).oneOf()
    initWith(
      { rounds: rounds, simulate: simulate, named: named, actions: actions, resume: resume,
        claim: claim },
      { deployedAt: deployedAt, fundedAt: Map(1 -> f1, 2 -> f2), before: Map(1 -> 0, 2 -> 0),
        after: Map(1 -> a1, 2 -> 3) },
      { maturity: true, registry: registry, liveElsewhere: live, clock: { boot: 0, ms: 1000 } },
    )
  }

  /// Every reply a host can send: the outstanding id, an old one, and one never issued.
  def anyReplies: Set[Reply] = {
    val ids = Set(prep.nextId - 1, prep.nextId, prep.nextId + 1)
    Set(Start, WaitElapsed)
      .union(tuples(ids, ANSWER_KINDS).map(((i, k)) => Rpc({ id: i, kind: k })))
      .union(ids.map(i => TransportFailure(i)))
      .union(ids.map(i => Http(i)))
  }

  /// What a well-behaved node answers a maturity read with: the truth, or a throttle (which the
  /// tip read retries on). Every other answer, and any answer to a readiness read other than the
  /// truth, comes from the environment arm of `step`.
  pure val NODE_ANSWERS: Set[AnswerKind] = Set(Truthful, ThrottledErr)

  /// The answers a host following the protocol delivers to the step it was last given.
  def protocolAnswers: Set[Reply] = match result {
    | NoOutcome => Set(Start)
    | Requested(q) => match q {
        | MaturityRpc(i) => NODE_ANSWERS.map(k => Rpc({ id: i, kind: k }))
        | ReadinessRpc(i) => Set(Rpc({ id: i, kind: Truthful }))
        | MaturityPause => Set(WaitElapsed)
        | RetryWait(_) => Set(WaitElapsed)
        | JobRequest => Set(Rpc({ id: prep.nextId, kind: Truthful }), Http(prep.nextId), WaitElapsed)
      }
    | _ => Set()
  }

  /// The transport failure a host following the protocol reports for the request it was given.
  def protocolFailures: Set[Reply] = match result {
    | Requested(q) => match q {
        | MaturityRpc(i) => Set(TransportFailure(i))
        | ReadinessRpc(i) => Set(TransportFailure(i))
        | JobRequest => Set(TransportFailure(prep.nextId))
        | _ => Set()
      }
    | _ => Set()
  }

  action step = any {
    // the host delivers the answer to the step it was given
    all {
      prep.stage != Closed,
      protocolAnswers.size() > 0,
      nondet reply = protocolAnswers.oneOf()
      nondet jobGoesOn = Set(true, false).oneOf()
      nondet ext = (if (jobGoesOn) EXTS_JOB_GOES_ON else EXTS_JOB_ENDS).oneOf()
      ProofPreparation_advance(reply, ext),
    },
    // the host reports the request it was given failed in transport
    all {
      prep.stage != Closed,
      protocolFailures.size() > 0,
      nondet reply = protocolFailures.oneOf()
      nondet jobGoesOn = Set(true, false).oneOf()
      nondet ext = (if (jobGoesOn) EXTS_JOB_GOES_ON else EXTS_JOB_ENDS).oneOf()
      ProofPreparation_advance(reply, ext),
    },
    // the flow's gate passed
    all {
      prep.stage == Gate,
      nondet jobGoesOn = Set(true, false).oneOf()
      nondet ext = (if (jobGoesOn) EXTS_JOB_GOES_ON else EXTS_JOB_ENDS).oneOf()
      ProofPreparation_gate_passed(ext),
    },
    // the environment: the host misbehaves (any reply, gate_passed at any stage), or its
    // clock, boot, maturity service and registry change
    {
      nondet reply = anyReplies.oneOf()
      nondet jobGoesOn = Set(true, false).oneOf()
      nondet ext = (if (jobGoesOn) EXTS_JOB_GOES_ON else EXTS_JOB_ENDS).oneOf()
      nondet m = Set(true, false).oneOf()
      nondet reg = REGISTRIES.oneOf()
      nondet live = Set(true, false).oneOf()
      nondet d = TICKS.oneOf()
      nondet b = BOOTS.oneOf()
      any {
        all {
          prep.stage != Closed,
          any { ProofPreparation_advance(reply, ext), ProofPreparation_gate_passed(ext) },
        },
        setHostMaturity(m),
        setRegistry(reg),
        setLiveElsewhere(live),
        tick(d),
        reboot(b),
      }
    },
  }

  // ---------------------------------------------------------------- invariants
  /// A closed preparation still holding its scope claim would block every later send on the scope.
  invariant closed_preparation_holds_no_claim: bool =
    prep.stage == Closed implies prep.claim == NoClaim

  /// A proof handed back without the claim the preparation was given frees the scope while the proof is still to be submitted, letting a concurrent send race it.
  invariant proved_result_carries_claim: bool = match result {
    | Proved(x) => x.claim == inputs.claim
    | _ => true
  }

  /// A proof produced without the host's gate, or for a simulation, would let the user submit an unchecked proof.
  invariant proof_requires_gate: bool = match result {
    | Proved(_) => gateCleared and not(inputs.simulate)
    | _ => true
  }

  /// Fresh preparations must have the selected flow's successful reads at the same block
  /// before entering the gate or job, and at completion.
  /// Resumed proofs use the held block checked by resumed_proof_not_superseded.
  invariant proof_only_at_visible_state: bool = match result {
    | Proved(x) => inputs.resume != NoResume or
        (x.block == prep.provingBlock and historicalStateVisible(chain, inputs, x.block))
    | _ => inputs.resume != NoResume or (match prep.stage {
        | Gate => historicalStateVisible(chain, inputs, prep.provingBlock)
        | Job(_) => historicalStateVisible(chain, inputs, prep.provingBlock)
        | _ => true
      })
  }

  /// A resumed proof proving at a block a prior accepted write already reached is stale and gets rejected.
  invariant resumed_proof_not_superseded: bool = match result {
    | Proved(x) => match inputs.resume {
        | Resumed(h) => x.block == h and (match readied {
            | Readied(pr) => not(priorSupersedes(pr, h))
            | NotReadied => false
          })
        | NoResume => true
      }
    | _ => true
  }

  /// More rounds than configured would retry a throttled node without end.
  invariant rounds_bounded: bool = prep.round >= 1 and prep.round <= inputs.rounds

  /// A retry pause other than attempt × 1 s hammers a throttling node or stalls the user.
  invariant retry_pause_is_attempt_seconds: bool = match result {
    | Requested(q) => match q {
        | RetryWait(d) => prep.stage == Pausing and d == (prep.round - 1) * RETRY_PAUSE_UNIT_MS
        | _ => true
      }
    | _ => true
  }

  /// A terminal step that leaves the preparation open keeps its claim and job alive.
  invariant terminal_outcome_closes: bool = isTerminal(result) implies prep.stage == Closed

  /// A request or gate step from a closed preparation could never be answered.
  invariant running_outcome_stays_open: bool = isRunning(result) implies prep.stage != Closed

  /// The reply each stage is waiting for (independent of the dispatcher).
  pure def replyExpected(s: Stage, r: Reply): bool = match s {
    | Fresh => r == Start
    | Pausing => r == WaitElapsed
    | Maturity(m) => match m.read {
        | NoRead => r == WaitElapsed
        | ReadOut(o) => r == Rpc({ id: o.id, kind: Truthful }) or r == Rpc({ id: o.id, kind: ZeroResult })
            or r == Rpc({ id: o.id, kind: ThrottledErr }) or r == Rpc({ id: o.id, kind: OtherErr })
            or r == Rpc({ id: o.id, kind: Malformed }) or r == Rpc({ id: o.id, kind: OneLimb })
            or r == Rpc({ id: o.id, kind: NonStringLimbs }) or r == Rpc({ id: o.id, kind: ExtraLimb })
            or r == Rpc({ id: o.id, kind: OversizedLimb }) or r == TransportFailure(o.id)
      }
    | Ready(rd) => ANSWER_KINDS.exists(k => r == Rpc({ id: rd.id, kind: k })) or r == TransportFailure(rd.id)
    | Job(_) => true
    | Gate => false
    | Closed => false
  }

  /// A reply that is not the outstanding one must end the preparation, or a stale reply could drive it.
  invariant mismatched_reply_closes: bool = match lastInput {
    | AdvanceIn(a) =>
        (a.maturity and not(replyExpected(a.stage, a.reply))) implies (result == OutOfOrder and prep.stage == Closed)
    | _ => true
  }

  /// gate_passed at the gate must build and prove, and anywhere else must be OutOfOrder and close.
  invariant gate_call_outcome: bool = match lastInput {
    | GateIn(g) =>
        if (g.stage == Gate) (g.maturity implies (result != OutOfOrder and result != AtGate))
        else (result == OutOfOrder and prep.stage == Closed)
    | _ => true
  }

  pure def waitOf(s: Stage): { has: bool, started: Clock } = match s {
    | Maturity(m) => { has: true, started: m.wait.started }
    | Ready(rd) => { has: true, started: rd.wait.started }
    | _ => { has: false, started: { boot: 0, ms: 0 } }
  }

  /// A maturity or readiness reply acted on after the 300 s budget lets the user wait past the limit.
  invariant wait_replies_within_budget: bool = match lastInput {
    | AdvanceIn(a) =>
        (a.maturity and waitOf(a.stage).has and replyExpected(a.stage, a.reply) and isRunning(result))
          implies withinBudget(a.clock, waitOf(a.stage).started, MATURITY_BUDGET_MS)
    | _ => true
  }

  /// A job reply acted on past its phase budget (120 s request, 180 s proving) or across a reboot keeps a stuck job alive.
  invariant job_replies_within_phase_budget: bool = match lastInput {
    | AdvanceIn(a) => match a.stage {
        | Job(j) => (a.maturity and isRunning(result)) implies withinBudget(a.clock, j.started, phaseBudget(j.phase))
        | _ => true
      }
    | _ => true
  }

  pure def isMaturityStage(s: Stage): bool = match s {
    | Maturity(_) => true
    | _ => false
  }
  pure def isTransport(r: Reply): bool = match r {
    | TransportFailure(_) => true
    | _ => false
  }
  /// A transport failure carries no HTTP status, so it is never retried as a throttle.
  invariant transport_failure_never_retried: bool = match lastInput {
    | AdvanceIn(a) => (isMaturityStage(a.stage) and isTransport(a.reply)) implies lastRetry == NoRetry
    | _ => true
  }

  pure def isMaturityPoll(o: Outcome): bool = match o {
    | Requested(q) => match q {
        | MaturityRpc(_) => true
        | MaturityPause => true
        | _ => false
      }
    | Failed(r) => r == MaturityRefused or r == MaturityWaitExceeded
    | _ => false
  }

  /// A failed readiness read must poll again, not refuse the user's send outright.
  invariant readiness_failure_is_not_ready: bool = match lastJudged {
    | JudgedRead(j) => not(j.passed) implies isMaturityPoll(result)
    | NotJudged => true
  }

  /// A registration read passing where the account is not deployed lets the prover run against missing state.
  invariant registration_read_passes_only_when_deployed: bool = match lastJudged {
    | JudgedRead(j) => (j.passed and j.read == ClassHash) implies chain.deployedAt <= j.block
    | NotJudged => true
  }

  /// A balance read passing below the deposited sum lets the prover run before the funds are visible.
  invariant deposit_read_passes_only_when_funded: bool = match lastJudged {
    | JudgedRead(j) => match j.read {
        | Balance(b) => j.passed implies balanceAt(chain, b.token, j.block) >= b.required
        | ClassHash => true
      }
    | NotJudged => true
  }

  /// Tokens in first-seen order (recomputed independently of the sum).
  pure def firstSeenTokens(actions: List[ReviewedAction]): List[int] =
    actions.foldl(List(), (l, a) => match a {
      | Deposit(d) => if (l.foldl(false, (b, t) => b or t == d.token)) l else l.append(d.token)
      | _ => l
    })

  pure def expectedReads(s: HistState, actions: List[ReviewedAction]): List[Read] = {
    val cls: List[Read] = if (needsClassHash(s)) [ClassHash] else List()
    val bal: List[Read] =
      if (needsBalances(s))
        firstSeenTokens(actions).foldl(List(), (l, t) => l.append(Balance({ token: t, required: depositSum(actions, t) })))
      else List()
    cls.concat(bal)
  }

  /// Readiness must ask the policy's reads in the extension's order, one at a time, with the right sums, or a deposit goes unchecked.
  invariant readiness_reads_match_policy: bool = match prep.stage {
    | Ready(rd) => match prep.historical {
        | Hist(s) =>
            rd.readiness.reads == expectedReads(s, inputs.actions)
            and rd.readiness.next < rd.readiness.reads.length()
            and result == Requested(ReadinessRpc(rd.id))
        | NoHist => false
      }
    | _ => true
  }

  /// The historical policy is the named one, else Deposits exactly when the actions deposit.
  invariant historical_policy_follows_actions: bool =
    (inputs.named != NoHist implies prep.historical == inputs.named)
    and ((inputs.named == NoHist and inputs.actions.select(isDeposit).length() > 0) implies prep.historical == Hist(Deposits))
    and (prep.historical == NoHist implies inputs.actions.select(isDeposit).length() == 0)

  // ---------------------------------------------------------------- observations
  /// A proof was prepared and handed back with its claim.
  observation proof_prepared: bool = match result {
    | Proved(_) => true
    | _ => false
  }

  /// A simulation returned its call without a proof.
  observation simulation_returned_call: bool = result == Simulated

  /// The preparation waits on the host's gate.
  observation gate_reached: bool = prep.stage == Gate

  /// A throttled round is pausing before the next one.
  observation retry_round_pausing: bool = prep.stage == Pausing

  /// Throttles exhausted every round.
  observation throttle_rounds_exhausted: bool =
    (result == Failed(ProofRefused(Throttled)) or result == Failed(ProofRefused(RateLimited)))
    and prep.round == inputs.rounds

  /// A readiness read is outstanding.
  observation readiness_read_outstanding: bool = match prep.stage {
    | Ready(_) => true
    | _ => false
  }

  /// A readiness read failed and the maturity wait polls again.
  observation readiness_not_ready_polls_again: bool = match lastJudged {
    | JudgedRead(j) => not(j.passed) and isRunning(result)
    | NotJudged => false
  }

  /// A deposit balance read passed.
  observation deposit_readiness_passed: bool = match lastJudged {
    | JudgedRead(j) => j.passed and j.read != ClassHash
    | NotJudged => false
  }

  /// A registration read passed.
  observation registration_readiness_passed: bool = match lastJudged {
    | JudgedRead(j) => j.passed and j.read == ClassHash
    | NotJudged => false
  }

  /// A resumed held proof expired.
  observation resumed_proof_expired: bool = result == ExpiredOut and inputs.resume != NoResume

  /// The job was held for co-owners.
  observation held_for_co_owners: bool = result == HeldForCoOwners

  /// An unexpected reply ended the preparation.
  observation reply_out_of_order_closed: bool = result == OutOfOrder

  /// A job phase ran out of its budget.
  observation job_phase_budget_exceeded: bool =
    result == Failed(WaitExceeded(BuildingProofRequest)) or result == Failed(WaitExceeded(Proving))

  /// The maturity wait ran out of its budget.
  observation maturity_wait_exceeded: bool = result == Failed(MaturityWaitExceeded)

  /// The claim belongs to another registry.
  observation claim_in_other_registry: bool = result == Failed(InvalidScope)

  /// The host's maturity service was missing.
  observation maturity_service_unavailable: bool = result == Failed(ServiceUnavailable)

  /// A fresh job moved from building the request to proving.
  observation fresh_job_proving: bool = match prep.stage {
    | Job(j) => j.phase == Proving and inputs.resume == NoResume
    | _ => false
  }

  /// The job's error ended the preparation.
  observation job_error_closed: bool = result == JobErrored
}
