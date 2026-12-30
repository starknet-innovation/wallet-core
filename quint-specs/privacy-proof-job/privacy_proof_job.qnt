module privacy_proof_job {
  // ProofJob (crates/wallet-core/src/privacy/job.rs:176) with its stage machine (job.rs, job_steps.rs,
  // job_resume.rs), the held-proof redaction (held.rs), the compiler as one pure outcome
  // (compiler.rs, simulator.rs, entropy.rs, client_actions.rs, pool_actions.rs), the multisig
  // aggregate check (call_set.rs) and the prover verdict (prover.rs, proof.rs, proof_facts.rs).
  // ProofPreparation (prepare.rs) is modeled for its constructor, resume, relay flag and close; its
  // step machine lives in prepare_steps.rs (privacy-proof-preparation).
  //
  // Actors: the caller (constructs, advances, closes), the host (viewing-key lock, signing,
  // co-owner aggregate), the services (discovery, RPC, prover) whose replies arrive through
  // `advance`, and the wallet storage, which keeps the redacted held proof and can be tampered with.
  //
  // The spec tracks one job at a time: a new job is constructed once the tracked one has ended.

  // ---------------------------------------------------------------- constants

  pure val ACCOUNT: int = 1
  pure val POOL: int = 2
  pure val CHAIN: int = 4
  /// the viewing key the host returns while unlocked
  pure val VK: int = 5
  /// a felt the compiler emits for a spent note (UseNote bookkeeping)
  pure val NOTE: int = 7
  /// the wallet's redaction marker in the tests ('redacted')
  pure val MARKER: int = 9
  /// calldata slot of the viewing key (held.rs:26)
  pure val KEY_SLOT: int = 1
  /// reviewed actions: a shield (no deficit), a send (deficit), a zero amount, two invokes, a shadow invoke
  pure val SHIELD: int = 10
  pure val SEND: int = 11
  pure val ZERO_AMOUNT: int = 12
  pure val TWO_INVOKES: int = 13
  pure val SHADOW_INVOKE: int = 14
  pure val VALUE_MOVING: Set[int] = Set(SHIELD, SEND, SHADOW_INVOKE)
  /// multisig config: threshold 2 of signers 1..3, 4 is an outsider (call_set.rs tests)
  pure val SIGNERS: Set[int] = Set(1, 2, 3)
  pure val THRESHOLD: int = 2
  /// ProverRetry::CEILING.max_retries (prover.rs:75)
  pure val RETRY_CEILING: int = 5
  pure val BASE_DELAY_MS: int = 1000
  pure val MAX_DELAY_MS: int = 30000
  /// ProofLimits::CEILING.invoke_calldata_felts, scaled to the model's calldata lengths
  pure val CALLDATA_CEILING: int = 5
  /// OsEntropy never runs dry in the model
  pure val OS_ENTROPY: int = 1000
  pure val PROVING_BLOCK: int = 7000

  // ---------------------------------------------------------------- types

  type Signer = KeySigner | MultisigSigner

  type Inputs = {
    account: int, pool: int, chain: int, reviewed: int, anonymizer: bool,
    signer: Signer, calldataLimit: int, maxRetries: int, provingBlock: int,
  }

  /// the constructor's route checks (job.rs:231-236)
  type Route = { chainParses: bool, ohttp: bool, networkMatches: bool, urlsValid: bool, poolParses: bool }

  /// call_set_hash modeled structurally: the digest is what it commits to
  type Digest = { account: int, pool: int, chain: int, calldata: List[int] }

  type SigEntry = { signer: int, onDigest: bool }
  type Aggregate = { shaped: bool, entries: List[SigEntry] }
  type AggregateOpt = NoAggregate | HasAggregate(Aggregate)
  type KeySig = SigValid | SigWrongKey | SigWrongHash | SignFailed
  type Host = { locked: bool, keySig: KeySig, aggregate: AggregateOpt }

  type Signature = SigByKey({ keyMatches: bool, onDigest: bool }) | SigByAggregate(List[SigEntry])
  type Invocation = { calldata: List[int], digest: Digest, nonce: int, signature: Signature, resumed: bool }
  type HeldRecord = { digest: Digest, nonce: int, provingBlock: int, calldata: List[int] }
  type Proof = { pool: int, block: int, entrypointOk: bool, complete: bool, oversize: bool, call: int }

  type NoteOutcome = NotesEnough | NotesInsufficient | NotesTooMany | NotesForged
  /// what a walk reports: channels (outgoing) and notes (incoming)
  type Discovered = {
    hostKnows: bool, genuine: bool, compilerKeyOk: bool, opens: int, totalKnown: bool,
    notes: NoteOutcome, noteCount: int, index: int, nonce: int,
  }

  type HttpBody =
    | WalkMore | WalkDone(Discovered) | WalkReorg | WalkMalformed
    | ProverProved(Proof) | ProverBusy(bool) | ProverError(bool) | ProverGarbage | ErrorEnvelope({answers:bool,busy:bool,throttled:bool})
  type RpcBody = RpcNonce(int) | RpcBlock(int) | RpcValidity(int) | RpcError | RpcThrottled
  type Reply =
    | Start
    | Http({ id: int, body: HttpBody })
    | Rpc({ id: int, body: RpcBody })
    | WaitElapsed
    | TransportFailure(int)

  type Stage =
    | SFresh
    | SResume({ held: HeldRecord, marker: int })
    | SOutgoing(int)
    | SIncoming({ id: int, channels: Discovered })
    | SNonce({ id: int, calldata: List[int] })
    | SBlockNumber({ id: int, inv: Invocation })
    | SProofValidity({ id: int, current: int, inv: Invocation })
    | SProving({ id: int, attempt: int, inv: Invocation })
    | SWaiting({ attempt: int, inv: Invocation })
    | SClosed

  type WindowOpt = NoWindow | WindowRead({ current: int, validity: int })

  type Job = {
    inputs: Inputs, stage: Stage, restarted: bool, nextId: int, deficit: bool,
    entropyLeft: int, bindRelayInvoke: bool,
    // ghosts
    sourceRecord: RedactOpt, nonceReply: int, reorgs: int, knownKeyMismatch: bool, entropyBurned: bool, window: WindowOpt,
  }
  type JobSlot = NoJob | ActiveJob(Job)

  type CompileRefusal =
    | IndexOverflow | InvalidAmount | MultipleInvokes | NoAnonymizer | WitnessMismatch | InsufficientBalance
    | TooManyNotes | CompilerKeyMismatch | MissingChannelTotal | EntropyFailed
  type AuthRefusal = Malformed | BelowThreshold | NotASigner | RepeatedSigner | Unordered | InvalidSignature
  type Refusal =
    | Locked | SigningFailed | DiscoveryUnavailable | DiscoveryReorg | DiscoveryFailed
    | NonceUnavailable | Throttled | WindowUnavailable | ProverUnavailable | ProverFailed
    | InvalidProverReply | InvalidCallOrProof | UnboundCallOrProof | UnboundSignRequest
    | HeldMismatch | HeldUnbound | PrivacyLeak | ChannelKeyMismatch
    | CompileRefused(CompileRefusal) | AuthRefused(AuthRefusal)

  type Purpose = PurOutgoing | PurIncoming | PurNonce | PurBlockNumber | PurValidity | PurProve
  type StepOut =
    | NoStep | PostStep(Purpose) | RpcStep(Purpose) | WaitStep(int)
    | FinishedStep({ proof: Proof, inv: Invocation }) | HeldStep(HeldRecord)
    | ExpiredStep | FailedStep(Refusal) | PlanClosedErr | OutOfOrderErr

  type AdvanceResult = { job: Job, out: StepOut }

  type WalkResult = WalkErr(CompileRefusal) | WalkOk(bool)
  type CompileOutcome =
    | CompileErr({ refusal: CompileRefusal, left: int, drew: bool })
    | CompileOk({ calldata: List[int], left: int, linkage: bool })
  type AggVerdict = AggAccepted | AggRefused(AuthRefusal)
  type AuthOutcome = AuthorizedBy(Signature) | AwaitingCosigners | AuthFailed(Refusal)
  type Verdict = Proved(Proof) | Busy(bool) | Refused(Refusal)
  type DelayOpt = NoDelay | Delay(int)
  type CalldataOpt = NoCalldata | SomeCalldata(List[int])
  type RedactOpt = NotRedacted | Redacted(HeldRecord)
  type InvOpt = NoInv | HasInv(Invocation)

  type Caller = WalletCaller | ReplayHarness
  type Claim = NoClaim | ClaimSameScope | ClaimOtherScope
  type PrepStage = PFresh | PClosed
  type Prep = {
    stage: PrepStage, rounds: int, round: int, claimHeld: bool, resumeInstalled: bool,
    bindRelayInvoke: bool, nextId: int, proofRequestMs: int, provingMs: int,
  }
  type PrepSlot = NoPrep | ActivePrep(Prep)

  type Tamper = TamperDigest | TamperNonce | TamperBlock | TamperPayload | TamperMarkerSlot | TamperInsertKey
  type Stored = { held: HeldRecord, marker: int, origin: Inputs, tampered: bool }
  type WalletSlot = WalletEmpty | WalletHolds(Stored)

  // ---------------------------------------------------------------- state

  type Response = NoRead | ReadFee(FeeResult) | HeldBorrow | InvokeBorrow | ReadChange(List[(int,int)]) | CheckedStored(bool) | ReadShadow({addr:(((int,int,int,int),int),int),compute:List[int],invoke:List[int]})
  type Seen = NotAdvanced | Advanced({stage:Stage,reply:Reply,out:StepOut,restarted:bool,locked:bool,inputs:Inputs,aggregate:AggregateOpt})
  var seen:Seen
  var response: Response
  var job: JobSlot
  var prep: PrepSlot
  var host: Host
  var wallet: WalletSlot
  /// what the last `advance` returned
  var lastStep: StepOut
  /// ghost: every held proof a job has handed out
  var issuedHeld: Set[HeldRecord]

  // ---------------------------------------------------------------- pure helpers

  pure def min2(a: int, b: int): int = if (a < b) a else b
  pure def max2(a: int, b: int): int = if (a > b) a else b

  /// the constructor's route validation (job.rs:231-236)
  pure def validRoute(r: Route): bool =
    r.chainParses and not(r.ohttp) and r.networkMatches and r.urlsValid and r.poolParses

  /// ProofLimits::clamped and ProverRetry::clamped (proof.rs:148, prover.rs:82)
  pure def clampInputs(i: Inputs): Inputs =
    { ...i, calldataLimit: min2(i.calldataLimit, CALLDATA_CEILING), maxRetries: min2(i.maxRetries, RETRY_CEILING) }

  /// ProofJob::with_entropy's writes (job.rs:240-254)
  pure def newJob(i: Inputs, entropy: int): Job = {
    inputs: clampInputs(i), stage: SFresh, restarted: false, nextId: 0, deficit: false,
    entropyLeft: entropy, bindRelayInvoke: false,
    sourceRecord: NotRedacted, nonceReply: -1, reorgs: 0, knownKeyMismatch: false, entropyBurned: false, window: NoWindow,
  }

  /// the job is not live: none, or closed
  pure def slotIdle(s: JobSlot): bool = match s { | NoJob => true | ActiveJob(j) => j.stage == SClosed }

  /// ProofJob::viewing_key(host): None while locked
  pure def viewingKeyAvailable(h: Host): bool = not(h.locked)

  /// walk_inputs (compiler.rs:303): collect's refusals, then whether a token is in deficit
  pure def walkInputs(i: Inputs): WalkResult =
    if (not(i.anonymizer) and i.reviewed == SHADOW_INVOKE) WalkErr(NoAnonymizer)
    else if (i.reviewed == ZERO_AMOUNT) WalkErr(InvalidAmount)
    else if (i.reviewed == TWO_INVOKES) WalkErr(MultipleInvokes)
    else WalkOk(i.reviewed == SEND)

  /// call_set_hash (call_set.rs:35), structural
  pure def callSetHash(i: Inputs, calldata: List[int]): Digest =
    { account: i.account, pool: i.pool, chain: i.chain, calldata: calldata }

  pure def noteFelts(n: int): List[int] = range(0, n).foldl([], (acc, k) => acc.append(NOTE))

  /// compile_actions_calldata (client_actions.rs:330): [user, key, actions...]
  pure def compileActionsCalldata(i: Inputs, noteCount: int): List[int] =
    [i.account, VK, i.reviewed].concat(noteFelts(noteCount))

  /// decode_compile_actions header checks (pool_actions.rs:206-210)
  pure def decodes(cd: List[int], account: int, key: int): bool =
    if (cd.length() < 3) false else cd.nth(0) == account and cd.nth(1) == key

  /// matches_review (pool_actions.rs:355): moves exactly the review, plus spent-note bookkeeping
  pure def matchesReview(cd: List[int], reviewed: int): bool =
    if (cd.length() < 3) false
    else VALUE_MOVING.contains(reviewed) and cd.nth(2) == reviewed
      and cd.indices().forall(at => at < 3 or cd.nth(at) == NOTE)

  /// bound_sign_request (pool_actions.rs:420)
  pure def boundSignRequest(cd: List[int], i: Inputs, key: int): bool =
    cd.length() <= i.calldataLimit and decodes(cd, i.account, key) and matchesReview(cd, i.reviewed)

  /// entropy draws for one compile: generate_random/generate_random120 per opened channel and note
  pure def drawsNeeded(ch: Discovered): int = ch.opens + 1

  // Local pool restricted to the recipient/token pair touched by this fixture.
  type Count = MissingCount | SomeCount(int)
  type Channel = { keyed:bool, nonce:Count }
  type Sim = { total:Count, entries:int -> Channel }
  pure def simNew(d:Discovered):Sim = {total:if(d.totalKnown) SomeCount(d.index) else MissingCount,entries:Map()}
  pure def setupChannel(pool:Sim,recipient:int,keyed:bool,nonce:int):Sim =
    {...pool,entries:pool.entries.put(recipient,{keyed:keyed,nonce:if(keyed) SomeCount(nonce) else MissingCount})}
  pure def simChannel(pool:Sim,recipient:int):Channel = pool.entries.get(recipient)
  pure def nextIndex(pool:Sim):Count = pool.total
  pure def simExecute(pool:Sim,recipient:int,opens:int,creates:bool):Sim = {
    val ch=simChannel(pool,recipient)
    val n=match ch.nonce { | SomeCount(k)=>k | MissingCount=>0 }
    {total:match nextIndex(pool) { | SomeCount(k)=>SomeCount(k+opens) | MissingCount=>MissingCount },entries:pool.entries.put(recipient,{keyed:ch.keyed or opens>0,nonce:if(creates) SomeCount(n+1) else ch.nonce})}
  }
  pure def overflows(pool:Sim,recipient:int):bool = (match nextIndex(pool) { | SomeCount(n)=>n>=2^32 | MissingCount=>false }) or match simChannel(pool,recipient).nonce { | SomeCount(n)=>n>=2^32 | MissingCount=>false }
  /// compile + simulator::transform (compiler.rs:325, simulator.rs:254), refusal order kept
  pure def compileOutcome(i: Inputs, ch: Discovered, notes: Discovered, left: int): CompileOutcome =
    match (if (reportedNoteId(notes) != noteId(VK,4,0)) NotesForged else notes.notes) {
      | NotesForged => CompileErr({ refusal: WitnessMismatch, left: left, drew: false })
      | NotesInsufficient => CompileErr({ refusal: InsufficientBalance, left: left, drew: false })
      | NotesTooMany => CompileErr({ refusal: TooManyNotes, left: left, drew: false })
      | NotesEnough =>
        if (not(ch.compilerKeyOk)) CompileErr({ refusal: CompilerKeyMismatch, left: left, drew: false })
        else if (ch.opens > 0 and not(ch.totalKnown)) CompileErr({ refusal: MissingChannelTotal, left: left, drew: false })
        else if (left < drawsNeeded(ch)) CompileErr({ refusal: EntropyFailed, left: 0, drew: left > 0 })
        else if(overflows(simExecute(setupChannel(simNew(ch),i.account,ch.opens==0,ch.nonce),i.account,ch.opens,i.reviewed==SEND),i.account)) CompileErr({refusal:IndexOverflow,left:left-drawsNeeded(ch),drew:true})
        else CompileOk({
          calldata: compileActionsCalldata(i, notes.noteCount),
          left: left - drawsNeeded(ch),
          linkage: ch.opens > 1,
        })
    }

  /// authorized_aggregate (call_set.rs:98), first failure wins
  pure def authorizedAggregate(a: Aggregate): AggVerdict =
    if (not(a.shaped) or a.entries.length() > THRESHOLD) AggRefused(Malformed)
    else if (a.entries.length() < THRESHOLD) AggRefused(BelowThreshold)
    else {
      val init = { verdict: AggAccepted, prior: 0, seen: Set(0).exclude(Set(0)) }
      val r = a.entries.foldl(init, (acc, e) =>
        if (acc.verdict != AggAccepted) acc
        else if (not(SIGNERS.contains(e.signer))) { ...acc, verdict: AggRefused(NotASigner) }
        else if (acc.seen.contains(e.signer)) { ...acc, verdict: AggRefused(RepeatedSigner) }
        else if (e.signer <= acc.prior) { ...acc, verdict: AggRefused(Unordered) }
        else if (not(e.onDigest)) { ...acc, verdict: AggRefused(InvalidSignature) }
        else { verdict: AggAccepted, prior: e.signer, seen: acc.seen.union(Set(e.signer)) })
      r.verdict
    }

  /// sign_call_set (call_set.rs:73) over ProofHost::sign
  pure def signCallSet(h: Host): AuthOutcome =
    if (h.locked) AuthFailed(Locked)
    else match h.keySig {
      | SigValid => AuthorizedBy(SigByKey({ keyMatches: true, onDigest: true }))
      | SigWrongKey => AuthFailed(SigningFailed)
      | SigWrongHash => AuthFailed(SigningFailed)
      | SignFailed => AuthFailed(SigningFailed)
    }

  /// ProofJob::authorize (job_steps.rs:219) over ProofHost::authorization
  pure def authorize(i: Inputs, h: Host): AuthOutcome =
    match i.signer {
      | KeySigner => signCallSet(h)
      | MultisigSigner =>
        if (h.locked) AuthFailed(Locked)
        else match h.aggregate {
          | NoAggregate => AwaitingCosigners
          | HasAggregate(a) => match authorizedAggregate(a) {
              | AggAccepted => AuthorizedBy(SigByAggregate(a.entries))
              | AggRefused(r) => AuthFailed(AuthRefused(r))
            }
        }
    }

  /// HeldProof::redact (held.rs:70)
  pure def redact(h: HeldRecord, marker: int): RedactOpt =
    if (h.calldata.length() <= KEY_SLOT) NotRedacted
    else {
      val key = heldCalldata(h).nth(KEY_SLOT)
      val ok = h.calldata.indices().forall(at =>
        h.calldata.nth(at) != marker and (at == KEY_SLOT or h.calldata.nth(at) != key))
      if (ok) Redacted({ ...h, calldata: h.calldata.replaceAt(KEY_SLOT, marker) }) else NotRedacted
    }

  /// restore_calldata (held.rs:123)
  pure def restoreCalldata(cd: List[int], key: int, marker: int): CalldataOpt =
    if (cd.length() <= KEY_SLOT) NoCalldata
    else if (cd.nth(KEY_SLOT) != marker or key == marker) NoCalldata
    else if (cd.indices().exists(at => cd.nth(at) == key or (at != KEY_SLOT and cd.nth(at) == marker))) NoCalldata
    else SomeCalldata(cd.replaceAt(KEY_SLOT, key))

  /// within_proof_window (job_resume.rs:22)
  pure def withinProofWindow(provingBlock: int, current: int, validity: int): bool =
    current > provingBlock and current - provingBlock <= validity

  /// ProverRetry::delay_ms (prover.rs:93)
  pure def delayMs(attempt: int, maxRetries: int): DelayOpt =
    if (attempt < maxRetries) Delay(min2(BASE_DELAY_MS * (2 ^ attempt), MAX_DELAY_MS)) else NoDelay

  /// judge_job_reply (prover.rs:208) with judge_proof (proof.rs:233) and binds_pool_message
  pure def judgeJobReply(body: HttpBody, i: Inputs): Verdict =
    match body {
      | ProverProved(p) =>
        if (p.oversize) Refused(InvalidCallOrProof)
        else if (p.pool != i.pool or not(p.entrypointOk) or not(p.complete)) Refused(UnboundCallOrProof)
        else if (p.block != i.provingBlock) Refused(UnboundCallOrProof)
        else Proved(p)
      | ErrorEnvelope(e) => if(e.busy) Busy(e.throttled) else if(e.throttled) Refused(Throttled) else if(e.answers) Refused(ProverFailed) else Refused(InvalidProverReply)
      | ProverBusy(t) => Busy(t)
      | ProverError(t) => Refused(if (t) Throttled else ProverFailed)
      | _ => Refused(InvalidProverReply)
    }

  /// relay_invoke::matches (relay_invoke.rs:9): the proved call is the signed invoke
  pure def relayInvokeMatches(inv: Invocation, p: Proof): bool =
    invokeCalldata(inv).length() > 6 and invokeCalldata(inv).nth(6) == p.call

  pure def stageInvocation(s: Stage): InvOpt =
    match s {
      | SBlockNumber(b) => HasInv(b.inv)
      | SProofValidity(v) => HasInv(v.inv)
      | SProving(p) => HasInv(p.inv)
      | SWaiting(w) => HasInv(w.inv)
      | _ => NoInv
    }

  pure def stageId(s: Stage): int =
    match s {
      | SOutgoing(id) => id
      | SIncoming(r) => r.id
      | SNonce(r) => r.id
      | SBlockNumber(r) => r.id
      | SProofValidity(r) => r.id
      | SProving(r) => r.id
      | _ => -1
    }

  // ---------------------------------------------------------------- job handlers (pure)

  pure def closeJob(j: Job): Job = { ...j, stage: SClosed }
  pure def failed(j: Job, r: Refusal): AdvanceResult = { job: closeJob(j), out: FailedStep(r) }
  pure def outOfOrder(j: Job): AdvanceResult = { job: closeJob(j), out: OutOfOrderErr }
  /// ProofJob::next_id (job.rs:401): pre-increment
  pure def bump(j: Job): Job = { ...j, nextId: j.nextId + 1 }

  /// post_outgoing / start_walks (job_steps.rs:44-62)
  pure def postOutgoing(j: Job, h: Host): AdvanceResult =
    if (not(viewingKeyAvailable(h))) failed(j, Locked)
    else { val j1 = bump(j) { job: { ...j1, stage: SOutgoing(j1.nextId) }, out: PostStep(PurOutgoing) } }

  /// post_incoming (job_steps.rs:64)
  pure def postIncoming(j: Job, h: Host, ch: Discovered): AdvanceResult =
    if (not(viewingKeyAvailable(h))) failed(j, Locked)
    else { val j1 = bump(j) { job: { ...j1, stage: SIncoming({ id: j1.nextId, channels: ch }) }, out: PostStep(PurIncoming) } }

  /// on_walk_failure (job_steps.rs:80): one reorg restart, anything else ends the job
  pure def onWalkFailure(j: Job, h: Host, isReorg: bool): AdvanceResult =
    if (isReorg and not(j.restarted)) postOutgoing({ ...j, restarted: true, reorgs: j.reorgs + 1 }, h)
    else if (isReorg) failed({ ...j, reorgs: j.reorgs + 1 }, DiscoveryReorg)
    else failed(j, DiscoveryFailed)

  /// Fresh + Start (job.rs:320-326): walk_inputs, then step 1
  pure def freshStart(j: Job, h: Host): AdvanceResult =
    match walkInputs(j.inputs) {
      | WalkErr(r) => failed(j, CompileRefused(r))
      | WalkOk(deficit) => postOutgoing({ ...j, deficit: deficit }, h)
    }

  pure val NO_NOTES: Discovered = {
    hostKnows: true, genuine: true, compilerKeyOk: true, opens: 0, totalKnown: true,
    notes: NotesEnough, index: 2, nonce: 0, noteCount: 0,
  }

  /// step 3, compile (job_steps.rs:132-182)
  pure def compileStep(j: Job, h: Host, ch: Discovered, notes: Discovered): AdvanceResult =
    if (not(viewingKeyAvailable(h))) failed(j, Locked)
    else if (ch.hostKnows and not(ch.genuine)) failed(j, ChannelKeyMismatch)
    else match compileOutcome(j.inputs, ch, notes, j.entropyLeft) {
      | CompileErr(e) =>
        failed({ ...j, entropyLeft: e.left, entropyBurned: j.entropyBurned or e.drew }, CompileRefused(e.refusal))
      | CompileOk(c) =>
        val j1 = { ...j, entropyLeft: c.left }
        if (c.linkage) failed({ ...j1, entropyBurned: true }, PrivacyLeak)
        else if (not(boundSignRequest(c.calldata, j.inputs, VK))) failed({ ...j1, entropyBurned: true }, UnboundSignRequest)
        else {
          val j2 = bump({ ...j1, knownKeyMismatch: (j1.knownKeyMismatch or (ch.hostKnows and not(ch.genuine))) })
          { job: { ...j2, stage: SNonce({ id: j2.nextId, calldata: c.calldata }) }, out: RpcStep(PurNonce) }
        }
    }

  pure def onOutgoing(j: Job, h: Host, body: HttpBody): AdvanceResult =
    match body {
      | WalkMore => postOutgoing(j, h)
      | WalkDone(d) => if (j.deficit) postIncoming(j, h, d) else compileStep(j, h, d, NO_NOTES)
      | WalkReorg => onWalkFailure(j, h, true)
      | _ => onWalkFailure(j, h, false)
    }

  pure def onIncoming(j: Job, h: Host, ch: Discovered, body: HttpBody): AdvanceResult =
    match body {
      | WalkMore => postIncoming(j, h, ch)
      | WalkDone(d) => compileStep(j, h, ch, d)
      | WalkReorg => onWalkFailure(j, h, true)
      | _ => onWalkFailure(j, h, false)
    }

  /// prove (job_steps.rs:241): re-reads the key on every attempt
  pure def prove(j: Job, h: Host, inv: Invocation, attempt: int): AdvanceResult =
    if (not(viewingKeyAvailable(h))) failed(j, Locked)
    else {
      val j1 = bump(j)
      { job: { ...j1, stage: SProving({ id: j1.nextId, attempt: attempt, inv: inv }) }, out: PostStep(PurProve) }
    }

  /// on_nonce (job_steps.rs:192): digest, authorize, then prove or hold
  pure def onNonce(j: Job, h: Host, cd: List[int], body: RpcBody): AdvanceResult =
    match body {
      | RpcNonce(n) =>
        val digest = callSetHash(j.inputs, cd)
        match authorize(j.inputs, h) {
          | AuthFailed(r) => failed(j, r)
          | AwaitingCosigners =>
            { job: closeJob(j), out: HeldStep({ digest: digest, nonce: n, provingBlock: j.inputs.provingBlock, calldata: cd }) }
          | AuthorizedBy(sig) =>
            prove(j, h, { calldata: cd, digest: digest, nonce: n, signature: sig, resumed: false }, 0)
        }
      | RpcThrottled => failed(j, Throttled)
      | _ => failed(j, NonceUnavailable)
    }

  /// on_prove (job_steps.rs:267)
  pure def onProve(j: Job, inv: Invocation, attempt: int, body: HttpBody): AdvanceResult =
    match judgeJobReply(body, j.inputs) {
      | Proved(p) =>
        if (j.bindRelayInvoke and not(relayInvokeMatches(inv, p))) failed(j, UnboundCallOrProof)
        else { job: closeJob(j), out: FinishedStep({ proof: p, inv: inv }) }
      | Busy(t) => match delayMs(attempt, j.inputs.maxRetries) {
          | NoDelay => failed(j, if (t) Throttled else ProverFailed)
          | Delay(d) => { job: { ...j, stage: SWaiting({ attempt: attempt + 1, inv: inv }) }, out: WaitStep(d) }
        }
      | Refused(r) => failed(j, r)
    }

  /// start_resume (job_resume.rs:36)
  pure def startResume(j: Job, h: Host, held: HeldRecord, marker: int): AdvanceResult =
    if (j.inputs.signer != MultisigSigner) failed(j, HeldMismatch)
    else if (not(viewingKeyAvailable(h))) failed(j, Locked)
    else match restoreCalldata(held.calldata, VK, marker) {
      | NoCalldata => failed(j, HeldMismatch)
      | SomeCalldata(cd) =>
        if (callSetHash(j.inputs, cd) != held.digest) failed(j, HeldMismatch)
        else if (not(boundSignRequest(cd, j.inputs, VK))) failed(j, HeldUnbound)
        else match authorize(j.inputs, h) {
          | AuthFailed(r) => failed(j, r)
          | AwaitingCosigners => failed(j, AuthRefused(BelowThreshold))
          | AuthorizedBy(sig) =>
            val j1 = bump({ ...j, inputs: { ...j.inputs, provingBlock: held.provingBlock } })
            val inv = { calldata: cd, digest: held.digest, nonce: held.nonce, signature: sig, resumed: true }
            { job: { ...j1, stage: SBlockNumber({ id: j1.nextId, inv: inv }) }, out: RpcStep(PurBlockNumber) }
        }
    }

  /// on_block_number (job_resume.rs:91)
  pure def onBlockNumber(j: Job, inv: Invocation, body: RpcBody): AdvanceResult =
    match body {
      | RpcBlock(b) =>
        val j1 = bump(j)
        { job: { ...j1, stage: SProofValidity({ id: j1.nextId, current: b, inv: inv }) }, out: RpcStep(PurValidity) }
      | _ => failed(j, WindowUnavailable)
    }

  /// on_validity (job_resume.rs:110)
  pure def onValidity(j: Job, h: Host, inv: Invocation, current: int, body: RpcBody): AdvanceResult =
    match body {
      | RpcValidity(v) =>
        val j1 = { ...j, window: WindowRead({ current: current, validity: v }) }
        if (withinProofWindow(j.inputs.provingBlock, current, v)) prove(j1, h, inv, 0)
        else { job: closeJob(j1), out: ExpiredStep }
      | _ => failed(j, WindowUnavailable)
    }

  /// ProofJob::advance's dispatcher (job.rs:261-330): exact stage, kind and id matching
  pure def advanceJob(j: Job, h: Host, reply: Reply): AdvanceResult =
    match j.stage {
      | SClosed => { job: j, out: PlanClosedErr }
      | SFresh => match reply { | Start => freshStart(j, h) | _ => outOfOrder(j) }
      | SResume(t) => match reply { | Start => startResume(j, h, t.held, t.marker) | _ => outOfOrder(j) }
      | SOutgoing(id) => match reply {
          | Http(r) => if (r.id == id) onOutgoing(j, h, r.body) else outOfOrder(j)
          | TransportFailure(fid) => if (fid == id) failed(j, DiscoveryUnavailable) else outOfOrder(j)
          | _ => outOfOrder(j)
        }
      | SIncoming(s) => match reply {
          | Http(r) => if (r.id == s.id) onIncoming(j, h, s.channels, r.body) else outOfOrder(j)
          | TransportFailure(fid) => if (fid == s.id) failed(j, DiscoveryUnavailable) else outOfOrder(j)
          | _ => outOfOrder(j)
        }
      | SNonce(s) => match reply {
          | Rpc(r) => if (r.id == s.id) onNonce({ ...j, nonceReply: match r.body { | RpcNonce(n) => n | _ => -1 } }, h, s.calldata, r.body) else outOfOrder(j)
          | TransportFailure(fid) => if (fid == s.id) failed(j, NonceUnavailable) else outOfOrder(j)
          | _ => outOfOrder(j)
        }
      | SBlockNumber(s) => match reply {
          | Rpc(r) => if (r.id == s.id) onBlockNumber(j, s.inv, r.body) else outOfOrder(j)
          | TransportFailure(fid) => if (fid == s.id) failed(j, WindowUnavailable) else outOfOrder(j)
          | _ => outOfOrder(j)
        }
      | SProofValidity(s) => match reply {
          | Rpc(r) => if (r.id == s.id) onValidity(j, h, s.inv, s.current, r.body) else outOfOrder(j)
          | TransportFailure(fid) => if (fid == s.id) failed(j, WindowUnavailable) else outOfOrder(j)
          | _ => outOfOrder(j)
        }
      | SProving(s) => match reply {
          | Http(r) => if (r.id == s.id) onProve(j, s.inv, s.attempt, r.body) else outOfOrder(j)
          | TransportFailure(fid) => if (fid == s.id) failed(j, ProverUnavailable) else outOfOrder(j)
          | _ => outOfOrder(j)
        }
      | SWaiting(s) => match reply { | WaitElapsed => prove(j, h, s.inv, s.attempt) | _ => outOfOrder(j) }
    }

  /// ProofJob::resumed (job.rs:208): Fresh takes the held proof, any other stage closes
  pure def applyResumed(j: Job, held: HeldRecord, marker: int): Job =
    if (j.stage == SFresh) { ...j, sourceRecord: Redacted(held), stage: SResume({ held: held, marker: marker }) } else closeJob(j)

  /// the held action's network, account, signers, review, route and limits
  pure def resumeInputsMatch(i: Inputs, origin: Inputs): bool =
    i.maxRetries == min2(origin.maxRetries,RETRY_CEILING) and
    i.account == origin.account and i.pool == origin.pool and i.chain == origin.chain
      and i.reviewed == origin.reviewed and i.anonymizer == origin.anonymizer
      and i.signer == origin.signer and i.calldataLimit == min2(origin.calldataLimit, CALLDATA_CEILING)

  /// the wallet storage being altered between Held and resume
  pure def applyTamper(s: Stored, t: Tamper): Stored = {
    val h = s.held
    val swapped = if (h.calldata.length() > 2 and h.calldata.nth(2) == SHIELD) SEND else SHIELD
    val h2 = match t {
      | TamperDigest => { ...h, digest: { ...h.digest, chain: h.digest.chain + 1 } }
      | TamperNonce => { ...h, nonce: h.nonce + 1 }
      | TamperBlock => { ...h, provingBlock: h.provingBlock - 10 }
      | TamperPayload => if (h.calldata.length() > 2) { ...h, calldata: h.calldata.replaceAt(2, swapped) } else h
      | TamperMarkerSlot =>
        if (h.calldata.length() > 2) { ...h, calldata: h.calldata.replaceAt(1, h.calldata.nth(2)).replaceAt(2, h.calldata.nth(1)) } else h
      | TamperInsertKey => { ...h, calldata: h.calldata.append(VK) }
    }
    { ...s, held: h2, tampered: true }
  }

  // ---------------------------------------------------------------- domains

  pure val ROUTES: Set[Route] = Set(
    { chainParses: true, ohttp: false, networkMatches: true, urlsValid: true, poolParses: true },
    { chainParses: false, ohttp: false, networkMatches: true, urlsValid: true, poolParses: true },
    { chainParses: true, ohttp: true, networkMatches: true, urlsValid: true, poolParses: true },
    { chainParses: true, ohttp: false, networkMatches: false, urlsValid: true, poolParses: true },
    { chainParses: true, ohttp: false, networkMatches: true, urlsValid: false, poolParses: true },
    { chainParses: true, ohttp: false, networkMatches: true, urlsValid: true, poolParses: false },
  )

  pure val INPUTS: Set[Inputs] =
    tuples(Set(SHIELD, SEND, ZERO_AMOUNT, TWO_INVOKES, SHADOW_INVOKE), Set(true, false),
           Set(KeySigner, MultisigSigner), Set(3, 6), Set(0, 1, 6))
      .map(t => {
        account: ACCOUNT, pool: POOL, chain: CHAIN, reviewed: t._1, anonymizer: t._2,
        signer: t._3, calldataLimit: t._4, maxRetries: t._5, provingBlock: PROVING_BLOCK,
      })

  /// the inputs a wallet typically builds: a valid review under generous limits
  pure val TYPICAL_INPUTS: Set[Inputs] =
    INPUTS.filter(i => (i.reviewed == SHIELD or i.reviewed == SEND) and i.calldataLimit == 6 and i.maxRetries == 1 and not(i.anonymizer))

  pure val ENTROPIES: Set[int] = Set(0, 1, 2, OS_ENTROPY)

  pure val GOOD_DISCOVERIES: Set[Discovered] = Set(0, 1).map(n => {
    hostKnows: true, genuine: true, compilerKeyOk: true, opens: 1, totalKnown: true,
    notes: NotesEnough, index: 2, nonce: 0, noteCount: n,
  })
  pure val GOOD: Discovered = {
    hostKnows: true, genuine: true, compilerKeyOk: true, opens: 1, totalKnown: true,
    notes: NotesEnough, index: 2, nonce: 0, noteCount: 0,
  }
  pure val DISCOVERIES: Set[Discovered] = GOOD_DISCOVERIES.union(Set(
    { ...GOOD, opens: 0 },
    { ...GOOD, noteCount: 2 },
    { ...GOOD, opens: 2 },
    { ...GOOD, genuine: false },
    { ...GOOD, hostKnows: false, genuine: false },
    { ...GOOD, compilerKeyOk: false },
    { ...GOOD, totalKnown: false }, { ...GOOD, index: 4294967295 }, { ...GOOD, opens: 0, nonce: 4294967295 },
    { ...GOOD, notes: NotesInsufficient },
    { ...GOOD, notes: NotesTooMany },
    { ...GOOD, notes: NotesForged },
  ))

  pure val WALK_BODIES: Set[HttpBody] =
    Set(WalkMore, WalkReorg, WalkMalformed).union(DISCOVERIES.map(d => WalkDone(d)))

  pure def goodProof(j: Job): Proof = {
    pool: j.inputs.pool, block: j.inputs.provingBlock, entrypointOk: true, complete: true,
    oversize: false, call: j.inputs.reviewed,
  }

  pure def proverBodies(j: Job): Set[HttpBody] = {
    val p = goodProof(j)
    val other = if (j.inputs.reviewed == SHIELD) SEND else SHIELD
    Set(
      ProverProved(p), ProverProved({ ...p, pool: p.pool + 1 }), ProverProved({ ...p, block: p.block + 1 }),
      ProverProved({ ...p, call: other }), ProverProved({ ...p, complete: false }),
      ProverProved({ ...p, oversize: true }), ProverProved({ ...p, entrypointOk: false }),
      ErrorEnvelope({answers:false,busy:true,throttled:false}), ErrorEnvelope({answers:false,busy:false,throttled:true}), ErrorEnvelope({answers:false,busy:false,throttled:false}),ProverBusy(true), ProverBusy(false), ProverError(true), ProverError(false), ProverGarbage, WalkMore,
    )
  }

  pure val BLOCKS: Set[int] = Set(6999, 7000, 7010, 7100, 7101)

  /// the reply that moves the pending request on
  pure def happyReplies(j: Job): Set[Reply] =
    match j.stage {
      | SOutgoing(id) => GOOD_DISCOVERIES.map(d => WalkDone(d)).union(Set(WalkReorg)).map(b => Http({ id: id, body: b }))
      | SIncoming(s) => GOOD_DISCOVERIES.map(d => WalkDone(d)).union(Set(WalkReorg)).map(b => Http({ id: s.id, body: b }))
      | SNonce(s) => Set(Rpc({ id: s.id, body: RpcNonce(42) }))
      | SBlockNumber(s) => Set(7010, 7050, 7101).map(b => Rpc({ id: s.id, body: RpcBlock(b) }))
      | SProofValidity(s) => Set(Rpc({ id: s.id, body: RpcValidity(100) }))
      | SProving(s) => Set(Http({ id: s.id, body: ProverProved(goodProof(j)) }), Http({ id: s.id, body: ProverBusy(false) }))
      | SWaiting(_) => Set(WaitElapsed)
      | _ => Set(Start)
    }

  /// every reply of the kind the pending request expects, with its id
  pure def expectedReplies(j: Job): Set[Reply] =
    match j.stage {
      | SOutgoing(id) => WALK_BODIES.union(Set(ProverGarbage)).map(b => Http({ id: id, body: b }))
      | SIncoming(s) => WALK_BODIES.union(Set(ProverGarbage)).map(b => Http({ id: s.id, body: b }))
      | SNonce(s) => Set(RpcNonce(42), RpcNonce(43), RpcError, RpcThrottled, RpcBlock(7010)).map(b => Rpc({ id: s.id, body: b }))
      | SBlockNumber(s) => BLOCKS.map(b => RpcBlock(b)).union(Set(RpcError, RpcNonce(42))).map(b => Rpc({ id: s.id, body: b }))
      | SProofValidity(s) => Set(RpcValidity(0), RpcValidity(100), RpcError, RpcBlock(7010)).map(b => Rpc({ id: s.id, body: b }))
      | SProving(s) => proverBodies(j).map(b => Http({ id: s.id, body: b }))
      | SWaiting(_) => Set(WaitElapsed)
      | _ => Set(Start)
    }

  /// replies of the wrong kind or id, and transport failures
  pure def unexpectedReplies(j: Job): Set[Reply] = Set(
    Start, WaitElapsed, TransportFailure(j.nextId), TransportFailure(j.nextId + 1),
    Http({ id: j.nextId + 1, body: WalkMore }), Http({ id: j.nextId, body: ProverGarbage }),
    Rpc({ id: j.nextId + 1, body: RpcError }), Rpc({ id: j.nextId, body: RpcBlock(7010) }),
  )

  pure def repliesFor(j: Job, lane: int): Set[Reply] =
    if (lane < 8) happyReplies(j) else if (lane == 8) expectedReplies(j) else unexpectedReplies(j)

  /// signers 1 and 3 in GUID order, both over the digest
  pure val COMPLETE_AGGREGATE: Aggregate =
    { shaped: true, entries: [{ signer: 1, onDigest: true }, { signer: 3, onDigest: true }] }
  pure val AGGREGATES: Set[Aggregate] = Set(
    COMPLETE_AGGREGATE,
    { shaped: true, entries: [{ signer: 1, onDigest: true }, { signer: 2, onDigest: true }] },
    { shaped: true, entries: [{ signer: 1, onDigest: true }] },
    { shaped: true, entries: [] },
    { shaped: false, entries: [{ signer: 1, onDigest: true }, { signer: 3, onDigest: true }] },
    { shaped: true, entries: [{ signer: 1, onDigest: true }, { signer: 2, onDigest: true }, { signer: 3, onDigest: true }] },
    { shaped: true, entries: [{ signer: 1, onDigest: true }, { signer: 4, onDigest: true }] },
    { shaped: true, entries: [{ signer: 1, onDigest: true }, { signer: 1, onDigest: true }] },
    { shaped: true, entries: [{ signer: 3, onDigest: true }, { signer: 1, onDigest: true }] },
    { shaped: true, entries: [{ signer: 1, onDigest: true }, { signer: 3, onDigest: false }] },
  )
  pure val AGG_OPTIONS: Set[AggregateOpt] = Set(NoAggregate).union(AGGREGATES.map(a => HasAggregate(a)))
  pure val KEY_SIGS: Set[KeySig] = Set(SigValid, SigWrongKey, SigWrongHash, SignFailed)
  pure val MARKERS: Set[int] = Set(MARKER, VK, ACCOUNT, NOTE)
  pure val TAMPERS: Set[Tamper] = Set(TamperDigest, TamperNonce, TamperBlock, TamperPayload, TamperMarkerSlot, TamperInsertKey)

  /// a multisig shield that went Held before the run began
  pure val ORIGIN: Inputs = {
    account: ACCOUNT, pool: POOL, chain: CHAIN, reviewed: SHIELD, anonymizer: false,
    signer: MultisigSigner, calldataLimit: 4, maxRetries: 1, provingBlock: PROVING_BLOCK,
  }
  pure val ORIGIN_HELD: HeldRecord = {
    digest: callSetHash(ORIGIN, [ACCOUNT, VK, SHIELD]), nonce: 42, provingBlock: PROVING_BLOCK,
    calldata: [ACCOUNT, VK, SHIELD],
  }

  /// the wallet's record of ORIGIN_HELD, redacted under the test marker
  pure val PRESTORED: WalletSlot = match redact(ORIGIN_HELD, MARKER) {
    | Redacted(r) => WalletHolds({ held: r, marker: MARKER, origin: ORIGIN, tampered: false })
    | NotRedacted => WalletEmpty
  }

  // ---------------------------------------------------------------- slot accessors

  /// the tracked job; a placeholder when there is none (every caller guards on `job != NoJob`)
  pure def jobOr(s: JobSlot): Job = match s { | NoJob => newJob(ORIGIN, 0) | ActiveJob(j) => j }
  /// the wallet's stored record; a placeholder when empty (callers guard on `wallet != WalletEmpty`)
  pure def storedOr(w: WalletSlot): Stored =
    match w { | WalletEmpty => { held: ORIGIN_HELD, marker: MARKER, origin: ORIGIN, tampered: false } | WalletHolds(s) => s }
  pure def prepFresh(p: PrepSlot): bool = match p { | NoPrep => false | ActivePrep(r) => r.stage == PFresh }
  /// ProofPreparation::resumed's own writes (prepare.rs:279-285)
  pure def applyPrepResumed(p: PrepSlot): PrepSlot =
    match p {
      | NoPrep => p
      | ActivePrep(r) =>
        if (r.stage == PFresh) ActivePrep({ ...r, resumeInstalled: true })
        else ActivePrep({ ...r, stage: PClosed, claimHeld: false })
    }
  /// the held proof of the last step, redacted under the wallet's marker
  pure def redactHeldStep(out: StepOut, marker: int): RedactOpt =
    match out { | HeldStep(h) => redact(h, marker) | _ => NotRedacted }

  // ---------------------------------------------------------------- actions

  // Decoded action atoms used by the co-signer display projection. Positive
  // fee amounts and per-recipient withdrawals are explicit, not booleans.
  type Move = TransferMove(int) | ChangeNote({ recipient: int, token: int, amount: int }) | Withdrawal({ recipient: int, token: int, amount: int }) | SpendNote
  type Fee = { recipient: int, token: int, amount: int }
  type FeeResult = NoFee | OneFee(Fee)
  pure def changeNotes(actions: List[Move], account: int): List[(int,int)] =
    actions.foldl([], (acc,a) => match a { | ChangeNote(n) => if(n.recipient == account) acc.append((n.token,n.amount)) else acc | _ => acc })
  pure def relayFee(actions: List[Move], reviewed: Move, account: int): FeeResult = {
    val moves = actions.foldl([], (acc,a) => if(match a { | ChangeNote(n) => n.recipient != account | SpendNote => false | _ => true }) acc.append(a) else acc)
    if(moves.length() != 2 or not(moves.indices().exists(i => moves.nth(i) == reviewed))) NoFee
    else match moves.nth(if(moves.nth(0) == reviewed) 1 else 0) {
      | Withdrawal(f) => if(f.recipient != account and f.amount > 0 and f.amount < 2^128) OneFee(f) else NoFee
      | _ => NoFee }
  }
  pure def decodedCallSet(s: Stored, key: int): CalldataOpt = match restoreCalldata(s.held.calldata,key,s.marker) {
    | NoCalldata => NoCalldata
    | SomeCalldata(cd) => if(callSetHash(s.origin,cd) == s.held.digest and decodes(cd,s.origin.account,key)) SomeCalldata(cd) else NoCalldata }
  pure def matchesCallSet(s: Stored,key: int): bool = match decodedCallSet(s,key) {
    | NoCalldata => false | SomeCalldata(cd) => matchesReview(cd,s.origin.reviewed) }
  action queryResult(r:Response):bool = all { seen'=seen, response'=r, job'=job, prep'=prep, host'=host, wallet'=wallet, lastStep'=lastStep, issuedHeld'=issuedHeld }
  pure def displayMoves(s:Stored,key:int):List[Move] = match decodedCallSet(s,key) {
    | NoCalldata=>[]
    | SomeCalldata(cd)=>cd.slice(2,cd.length()).foldl([], (acc,x)=>acc.append(if(x==NOTE) SpendNote else TransferMove(x))) }
  action DisplayChange(s: Stored,key: int,reviewBound: bool): bool = all {
    decodedCallSet(s,key) != NoCalldata,
    reviewBound,
    queryResult(ReadChange(changeNotes(displayMoves(s,key),s.origin.account))),
  }
  /// Extract a fee for review. Quote comparison and display belong to the consumer.
  action DisplayFee(actions: List[Move], reviewed: Move): bool =
    queryResult(ReadFee(relayFee(actions,reviewed,ACCOUNT)))
  pure def heldCalldata(h: HeldRecord): List[int] = h.calldata
  pure def invokeCalldata(i: Invocation): List[int] = [1,i.digest.pool,COMPILE_SELECTOR,i.calldata.length()].concat(i.calldata)
  pure val COMPILE_SELECTOR = 33
  /// Record the kind of borrow only. Consumer copies and storage are outside the job.
  action ReadHeldSecret: bool = all {
    match lastStep { | HeldStep(_) => true | _ => false },
    queryResult(HeldBorrow),
  }
  action ReadInvokeSecret: bool = all {
    stageInvocation(jobOr(job).stage) != NoInv,
    queryResult(InvokeBorrow),
  }
  pure def noteId(key:int,token:int,index:int): (int,int,int) = (key,token,index)
  pure def reportedNoteId(d:Discovered): (int,int,int) = noteId(if(d.notes==NotesForged) 1 else VK,4,0)
  pure def partialCommitment(user:int,key:int,anonymizer:int,name:int): (int,int,int,int) = (user,key,anonymizer,name)
  pure def shadowCommitment(partial:(int,int,int,int),nonce:int): ((int,int,int,int),int) = (partial,nonce)
  pure def shadowAddress(c:((int,int,int,int),int),anonymizer:int): (((int,int,int,int),int),int) = (c,anonymizer)
  pure def computeData(name:int,nonce:int): List[int] = [name,nonce]
  pure def invokeData(calls: List[{to:int,selector:int,data:List[int]}], notes:List[(int,int)], policy: List[int]):List[int] =
    calls.foldl([calls.length()],(a,c)=>a.concat([c.to,c.selector,c.data.length()]).concat(c.data)).append(notes.length()).concat(notes.foldl([], (a,n)=>a.concat([n._1,n._2]).concat(policy)))
  type Attestation = Unscreened | Screened({ issued:int,r:int,s:int })
  pure def screeningSuffix(a:Attestation):List[int] = match a { | Unscreened => [1] | Screened(v) => [0,v.issued,v.r,v.s] }
  type Facts = { length:int,version:int,variantOk:bool,outputVersionOk:bool,block:int,count:int,message:(int,List[int]) }
  type BlockOpt = BadFacts | BaseBlock(int)
  pure def baseBlock(f:Facts):BlockOpt = if(f.length==9 and Set(0,1,2).contains(f.version) and f.variantOk and f.outputVersionOk and f.count==1 and f.block<2^64) BaseBlock(f.block) else BadFacts
  pure def bindsMessage(f:Facts,b:int,pool:int,output:List[int]):bool = baseBlock(f)==BaseBlock(b) and f.message==(pool,output)
  pure def validStoredProof(p:Proof,b:int,pool:int,f:Facts,output:List[int],cd:List[int],a:Attestation):bool =
    p.pool==pool and p.entrypointOk and p.complete and not(p.oversize) and output.length()>=2 and bindsMessage(f,b,pool,output) and cd==output.slice(1,output.length()).concat(screeningSuffix(a)) and match a { | Unscreened=>true | Screened(v)=>v.issued<=9007199254740991 }
  /// models ProofJob::new(network, inputs): with_entropy over OsEntropy
  action ProofJob_new(route: Route, inputs: Inputs): bool = all {
    slotIdle(job),
    validRoute(route),
    job' = ActiveJob(newJob(inputs, OS_ENTROPY)),
    prep' = NoPrep,
    lastStep' = NoStep,
    host' = host, wallet' = wallet, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofJob::with_entropy(network, inputs, entropy)
  action ProofJob_with_entropy(route: Route, inputs: Inputs, entropy: int, caller: Caller): bool = all {
    slotIdle(job),
    caller != WalletCaller,
    validRoute(route),
    job' = ActiveJob(newJob(inputs, entropy)),
    prep' = NoPrep,
    lastStep' = NoStep,
    host' = host, wallet' = wallet, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofJob::resumed(held, marker)
  action ProofJob_resumed(held: HeldRecord, marker: int, origin: Inputs): bool = all {
    job != NoJob,
    resumeInputsMatch(jobOr(job).inputs, origin),
    job' = ActiveJob(applyResumed(jobOr(job), held, marker)),
    prep' = prep, host' = host, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofJob::advance(host, reply) with every stage handler behind it
  action ProofJob_advance(reply: Reply): bool = {
    // Preparation passes its relay policy to the job at Start (prepare_steps.rs).
    val j = jobOr(job)
    val bind = match prep { | NoPrep => j.bindRelayInvoke | ActivePrep(p) => p.bindRelayInvoke }
    val starting = reply == Start and (j.stage == SFresh or (match j.stage { | SResume(_) => true | _ => false }))
    val r = advanceJob(if (starting) { ...j, bindRelayInvoke: bind } else j, host, reply)
    all {
      job != NoJob,
      job' = ActiveJob(r.job),
      lastStep' = r.out,
      seen'=Advanced({stage:jobOr(job).stage,reply:reply,out:r.out,inputs:jobOr(job).inputs,aggregate:host.aggregate,restarted:jobOr(job).restarted,locked:host.locked}), response'=response, issuedHeld' = match r.out { | HeldStep(h) => issuedHeld.union(Set(h)) | _ => issuedHeld },
      prep' = prep, host' = host, wallet' = wallet,
    }
  }

  /// models ProofJob::close()
  action ProofJob_close: bool = all {
    job != NoJob,
    job' = match job { | NoJob => job | ActiveJob(j) => ActiveJob(closeJob(j)) },
    prep' = prep, host' = host, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofPreparation::with_entropy(network, inputs, claim, entropy); ::new passes OsEntropy
  action ProofPreparation_with_entropy(route: Route, inputs: Inputs, rounds: int, claim: Claim,
                                       scopeValid: bool, entropy: int): bool = all {
    slotIdle(job),
    not(not(inputs.anonymizer) and inputs.reviewed == SHADOW_INVOKE),
    scopeValid,
    claim != ClaimOtherScope,
    validRoute(route),
    prep' = ActivePrep({
      stage: PFresh, rounds: max2(rounds, 1), round: 1, claimHeld: claim == ClaimSameScope,
      resumeInstalled: false, bindRelayInvoke: false, nextId: 0, proofRequestMs: 120000, provingMs: 180000,
    }),
    job' = ActiveJob(newJob(inputs, entropy)),
    lastStep' = NoStep,
    host' = host, wallet' = wallet, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofPreparation::require_relay_invoke_binding()
  action ProofPreparation_require_relay_invoke_binding: bool = all {
    prep != NoPrep,
    prep' = match prep { | NoPrep => prep | ActivePrep(p) => ActivePrep({ ...p, bindRelayInvoke: true }) },
    job' = job, host' = host, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofPreparation::resumed(held, marker)
  action ProofPreparation_resumed(held: HeldRecord, marker: int, origin: Inputs): bool = all {
    prep != NoPrep,
    job != NoJob,
    resumeInputsMatch(jobOr(job).inputs, origin),
    prep' = applyPrepResumed(prep),
    job' = ActiveJob(if (prepFresh(prep)) applyResumed(jobOr(job), held, marker) else closeJob(jobOr(job))),
    host' = host, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofPreparation::close()
  action ProofPreparation_close: bool = all {
    prep != NoPrep,
    prep' = match prep { | NoPrep => prep | ActivePrep(p) => ActivePrep({ ...p, stage: PClosed, claimHeld: false }) },
    job' = match job { | NoJob => job | ActiveJob(j) => ActiveJob(closeJob(j)) },
    host' = host, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofHost::sign(hash): how the host's signer answers
  action ProofHost_sign(behavior: KeySig): bool = all {
    host' = { ...host, keySig: behavior },
    job' = job, prep' = prep, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// models ProofHost::authorization(hash): the co-owners' aggregate so far
  action ProofHost_authorization(aggregate: AggregateOpt): bool = all {
    host' = { ...host, aggregate: aggregate },
    job' = job, prep' = prep, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// the host locks or unlocks the viewing key between calls
  action Host_lock(locked: bool): bool = all {
    host' = { ...host, locked: locked },
    job' = job, prep' = prep, wallet' = wallet, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// the wallet keeps HeldProof::redact(marker) of a Held step
  action HeldProof_redact(marker: int, keepOnlyRedacted: bool): bool = {
    val r = redactHeldStep(lastStep, marker)
    all {
      job != NoJob,
      r != NotRedacted,
      keepOnlyRedacted,
      wallet' = match r {
        | Redacted(rec) => WalletHolds({ held: rec, marker: marker, origin: jobOr(job).inputs, tampered: false })
        | NotRedacted => wallet
      },
      job' = job, prep' = prep, host' = host, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
    }
  }

  /// the stored held record is altered between Held and resume
  action Wallet_tamper_held(t: Tamper): bool = all {
    wallet != WalletEmpty,
    wallet' = match wallet { | WalletEmpty => wallet | WalletHolds(s) => WalletHolds(applyTamper(s, t)) },
    job' = job, prep' = prep, host' = host, lastStep' = lastStep, seen'=seen, response'=response, issuedHeld' = issuedHeld,
  }

  /// the world before the first call: empty (0), a wallet holding a held record (1), or that
  /// wallet having already built a fresh job (2) or a resumed job (3) for the held action
  action Setup(scenario: int, agg: AggregateOpt): bool = all {
    job' = if (scenario == 2) ActiveJob(newJob(ORIGIN, OS_ENTROPY))
      else if (scenario == 3) ActiveJob(applyResumed(newJob(ORIGIN, OS_ENTROPY), storedOr(PRESTORED).held, MARKER))
      else NoJob,
    prep' = NoPrep,
    host' = { locked: false, keySig: SigValid, aggregate: agg },
    wallet' = if (scenario > 0) PRESTORED else WalletEmpty,
    lastStep' = NoStep,
    seen'=NotAdvanced, response'=NoRead, issuedHeld' = if (scenario > 0) Set(ORIGIN_HELD) else Set(),
  }

  action init = {
    nondet scenario = 0.to(3).oneOf()
    nondet aggLane = 0.to(3).oneOf()
    nondet agg = (if (aggLane == 0) AGG_OPTIONS else if (aggLane == 1) Set(NoAggregate) else Set(HasAggregate(COMPLETE_AGGREGATE))).oneOf()
    Setup(scenario, agg)
  }

  action step = {
    // which actor moves: the services answering, or the wallet resuming a fresh job (0-7), the
    // caller constructing (8), or the caller, host and wallet storage acting between replies (9)
    nondet actor = 0.to(9).oneOf()
    any {
    // the caller hands the job a reply, or hands a fresh job the wallet's held proof
    all {
      actor <= 7,
      not(slotIdle(job)),
      any {
        {
          nondet lane = 0.to(9).oneOf()
          nondet reply = repliesFor(jobOr(job), lane).oneOf()
          ProofJob_advance(reply)
        },
        all {
          jobOr(job).stage == SFresh,
          wallet != WalletEmpty,
          any {
            ProofJob_resumed(storedOr(wallet).held, storedOr(wallet).marker, storedOr(wallet).origin),
            ProofPreparation_resumed(storedOr(wallet).held, storedOr(wallet).marker, storedOr(wallet).origin),
          },
        },
      },
    },
    // the caller constructs a job or a preparation
    all {
      actor == 8,
      slotIdle(job),
      nondet route = ROUTES.oneOf()
      all {
        validRoute(route),
        nondet inputsLane = Set(0, 1).oneOf()
        nondet inputs = (if (inputsLane == 0) TYPICAL_INPUTS else INPUTS).oneOf()
        any {
          ProofJob_new(route, inputs),
          { nondet caller = Set(WalletCaller, ReplayHarness).oneOf()
            all {caller != WalletCaller, nondet entropy = ENTROPIES.oneOf() ProofJob_with_entropy(route,inputs,entropy,caller)} },
          all { wallet != WalletEmpty, ProofJob_new(route, storedOr(wallet).origin) },
          { nondet candidate = (if(wallet==WalletEmpty) Set(inputs) else Set(inputs,storedOr(wallet).origin)).oneOf()
            all {not(not(candidate.anonymizer) and candidate.reviewed==SHADOW_INVOKE),
              nondet scopeValid = Bool.oneOf() all {scopeValid,
                nondet claim = Set(NoClaim, ClaimSameScope, ClaimOtherScope).oneOf() all {claim!=ClaimOtherScope,
                  nondet rounds=Set(0,3).oneOf() nondet entropy=ENTROPIES.oneOf()
                  ProofPreparation_with_entropy(route,candidate,rounds,claim,scopeValid,entropy) } } } },
        },
      },
    },
    // everything else the caller, the host and the wallet storage do between replies
    all { actor == 9, any {
      all { job != NoJob, slotIdle(job), nondet reply = unexpectedReplies(jobOr(job)).oneOf()
        ProofJob_advance(reply) },
      any { ReadHeldSecret, ReadInvokeSecret },
      all { wallet != WalletEmpty, nondet key = Set(VK,MARKER).oneOf() DisplayChange(storedOr(wallet),key,matchesCallSet(storedOr(wallet),key)) },
      { nondet amt = Set(0,5,99).oneOf()
        nondet reviewed = Set(TransferMove(SEND),TransferMove(SHIELD)).oneOf()
        val fee = {recipient:3,token:4,amount:amt}
        nondet actions = Set([TransferMove(SEND),Withdrawal(fee)],[TransferMove(SHIELD),Withdrawal(fee),ChangeNote({...fee,recipient:ACCOUNT})],[Withdrawal(fee)]).oneOf()
        DisplayFee(actions,reviewed) },
      { nondet nonce = Set(0,1).oneOf()
        nondet name = Set(0xda99,1).oneOf()
        nondet anon = Set(2,3).oneOf()
        nondet policy = Set([0],[1],[2,100]).oneOf()
        queryResult(ReadShadow({addr:shadowAddress(shadowCommitment(partialCommitment(ACCOUNT,VK,anon,name),nonce),anon),compute:computeData(name,nonce),invoke:invokeData([{to:anon,selector:1,data:[nonce]}],[(1,4)],policy)})) },
      all { match lastStep { | FinishedStep(_) => true | _ => false },
        nondet tag = Set(Unscreened,Screened({issued:100,r:1,s:2})).oneOf()
        nondet suffix = Set([1],[0,100,1,2],[]).oneOf()
        nondet b = Set(PROVING_BLOCK,PROVING_BLOCK+1).oneOf()
        queryResult(match lastStep { | FinishedStep(f) => { val output=[1,f.proof.call]
          CheckedStored(validStoredProof(f.proof,b,POOL,{length:9,version:2,variantOk:true,outputVersionOk:true,block:f.proof.block,count:1,message:(f.proof.pool,output)},output,[f.proof.call].concat(suffix),tag)) } | _ => NoRead }) },
      ProofPreparation_require_relay_invoke_binding,
      // the caller closes rarely; otherwise the host keeps or flips its lock
      {
        nondet lockLane = 0.to(9).oneOf()
        nondet locked = (if (lockLane == 1) Set(true, false) else Set(false)).oneOf()
        any {
          all { lockLane == 0, ProofJob_close },
          all { lockLane == 0, ProofPreparation_close },
          // the wallet resumes its held proof into a job in any stage
          all {
            lockLane == 0,
            wallet != WalletEmpty,
            any {
              ProofJob_resumed(storedOr(wallet).held, storedOr(wallet).marker, storedOr(wallet).origin),
              ProofPreparation_resumed(storedOr(wallet).held, storedOr(wallet).marker, storedOr(wallet).origin),
            },
          },
          all { lockLane > 0, Host_lock(locked) },
        }
      },
      {
        nondet signLane = 0.to(1).oneOf()
        nondet behavior = (if (signLane == 0) KEY_SIGS else Set(SigValid)).oneOf()
        ProofHost_sign(behavior)
      },
      {
        nondet aggLane = 0.to(2).oneOf()
        nondet aggregate = (if (aggLane == 0) AGG_OPTIONS else if (aggLane == 1) Set(NoAggregate) else Set(HasAggregate(COMPLETE_AGGREGATE))).oneOf()
        ProofHost_authorization(aggregate)
      },
      { nondet marker = MARKERS.oneOf() nondet onlyRedacted = Bool.oneOf()
        HeldProof_redact(marker,onlyRedacted) },
      { nondet t = TAMPERS.oneOf() Wallet_tamper_held(t) },
    } },
    }
  }

  // ---------------------------------------------------------------- invariants

  /// A step that ends the job leaves it Closed; otherwise a later reply could drive a finished,
  /// failed or held job into sending again.
  invariant terminal_outcome_closes_job: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => match lastStep {
          | FinishedStep(_) => j.stage == SClosed
          | HeldStep(_) => j.stage == SClosed
          | ExpiredStep => j.stage == SClosed
          | FailedStep(_) => j.stage == SClosed
          | OutOfOrderErr => j.stage == SClosed
          | PlanClosedErr => j.stage == SClosed
          | _ => true
        }
    }

  /// A released proof is for the configured pool at the job's proving block, complete and within
  /// bounds; otherwise the user submits a proof the pool rejects or that proves another state.
  invariant finished_proof_valid_for_pool: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => match lastStep {
          | FinishedStep(f) =>
            f.proof.pool == j.inputs.pool and f.proof.block == j.inputs.provingBlock
              and f.proof.entrypointOk and f.proof.complete and not(f.proof.oversize)
          | _ => true
        }
    }

  /// The finished job must retain its signed invocation. Only the relay route
  /// requires equality between the proved invoke and the reviewed invoke.
  invariant finished_proof_proves_signed_call: bool =
    match lastStep {
      | FinishedStep(f) => match seen {
          | Advanced(a) => match a.stage {
              | SProving(p) => p.inv == f.inv and f.inv.digest == callSetHash(a.inputs, f.inv.calldata)
                and boundSignRequest(f.inv.calldata, a.inputs, VK)
                and (jobOr(job).bindRelayInvoke implies
                  (f.inv.calldata.length() > 2 and f.proof.call == f.inv.calldata.nth(2)))
              | _ => false
            }
          | NotAdvanced => false
        }
      | _ => true
    }

  /// Every invocation in flight carries the digest of its own calldata, and that calldata moves
  /// exactly the review for this account and key; otherwise the prover is asked to prove an
  /// unreviewed or unsigned call.
  invariant invocation_bound_to_review: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => match stageInvocation(j.stage) {
          | NoInv => true
          | HasInv(inv) =>
            inv.digest == { account: j.inputs.account, pool: j.inputs.pool, chain: j.inputs.chain, calldata: inv.calldata }
              and inv.calldata.length() >= 3 and inv.calldata.nth(0) == j.inputs.account
              and inv.calldata.nth(1) == VK and inv.calldata.nth(2) == j.inputs.reviewed
              and inv.calldata.length() <= j.inputs.calldataLimit
        }
    }

  /// Compare with the record supplied at resume. Wallet storage owns nonce and block history.
  invariant resumed_proof_matches_issued_held: bool =
    match lastStep {
      | FinishedStep(f) => not(f.inv.resumed) or (match jobOr(job).sourceRecord {
          | Redacted(h) => h.digest == f.inv.digest and h.nonce == f.inv.nonce and h.provingBlock == f.proof.block
          | NotRedacted => false
        })
      | _ => true
    }

  /// A signature reaching the prover is a valid key signature, or exactly threshold distinct
  /// configured signers in ascending order each over the digest; otherwise a short or forged
  /// aggregate spends the multisig's funds.
  invariant authorization_complete_before_prover: bool = {
    val stageOk = match job {
      | NoJob => true
      | ActiveJob(j) => match stageInvocation(j.stage) { | NoInv => true | HasInv(inv) => sigOk(inv.signature) }
    }
    val finishedOk = match lastStep { | FinishedStep(f) => sigOk(f.inv.signature) | _ => true }
    stageOk and finishedOk
  }

  /// an independent reading of a complete authorization
  pure def sigOk(s: Signature): bool =
    match s {
      | SigByKey(k) => k.keyMatches and k.onDigest
      | SigByAggregate(es) =>
        es.length() == THRESHOLD
          and es.indices().forall(a => SIGNERS.contains(es.nth(a).signer) and es.nth(a).onDigest)
          and es.indices().forall(a => a == 0 or es.nth(a - 1).signer < es.nth(a).signer)
    }

  /// A resumed proof is sent only after the pool's window was read and the held block lies inside
  /// it; otherwise the user pays to prove an expired request.
  invariant resumed_proving_inside_window: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => {
        val pb = j.inputs.provingBlock
        val inWindow = match j.window {
          | NoWindow => false
          | WindowRead(w) => pb < w.current and w.current <= pb + w.validity
        }
        val proving = match j.stage {
          | SProving(p) => p.inv.resumed
          | SWaiting(w) => w.inv.resumed
          | _ => false
        }
        val finished = match lastStep { | FinishedStep(f) => f.inv.resumed | _ => false }
        (proving or finished) implies inWindow
      }
    }

  /// Expired is reported only for a block the read window really excludes; otherwise the user
  /// drops a held proof that could still be proved.
  invariant expired_only_outside_window: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => lastStep == ExpiredStep implies match j.window {
          | NoWindow => false
          | WindowRead(w) => not(j.inputs.provingBlock < w.current and w.current <= j.inputs.provingBlock + w.validity)
        }
    }

  /// A second reorg ends the job; otherwise a reorganizing chain keeps the job walking forever.
  invariant reorg_restart_at_most_once: bool =
    match job { | NoJob => true | ActiveJob(j) => j.reorgs <= 1 or j.stage == SClosed }

  /// The pending request's id is the latest one allocated; otherwise a stale reply to an older
  /// request is accepted as the answer to the current one.
  invariant pending_request_is_latest_id: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => stageId(j.stage) == -1 or stageId(j.stage) == j.nextId
    }

  /// Prover attempts stay within the clamped retry budget; otherwise a busy prover is hammered
  /// without end.
  invariant prover_attempts_bounded: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => j.inputs.maxRetries <= RETRY_CEILING and match j.stage {
          | SProving(p) => p.attempt <= j.inputs.maxRetries
          | SWaiting(w) => w.attempt <= j.inputs.maxRetries
          | _ => true
        }
    }

  /// A supplied host reference must match before compilation can reach the nonce read.
  invariant channels_use_genuine_keys: bool =
    match job { | NoJob => true | ActiveJob(j) => not(j.knownKeyMismatch) }

  /// A Held step comes only from a multisig job and carries the digest of its own bound calldata;
  /// otherwise the wallet stores a record co-owners cannot sign or that resumes into another call.
  invariant held_only_for_multisig_bound_calldata: bool =
    match job {
      | NoJob => true
      | ActiveJob(j) => match lastStep {
          | HeldStep(h) =>
            j.inputs.signer == MultisigSigner
              and h.digest == { account: j.inputs.account, pool: j.inputs.pool, chain: j.inputs.chain, calldata: h.calldata }
              and h.calldata.length() >= 3 and h.calldata.nth(2) == j.inputs.reviewed
          | _ => true
        }
    }

  /// The wallet's untampered record has the marker in slot 1, no viewing key anywhere, and every
  /// other value of a held proof the job issued; otherwise the viewing key leaks into storage or
  /// the restored calldata differs from what was signed.
  invariant stored_held_hides_viewing_key: bool =
    match wallet {
      | WalletEmpty => true
      | WalletHolds(s) => s.tampered or {
        val cd = s.held.calldata
        cd.length() > KEY_SLOT and cd.nth(KEY_SLOT) == s.marker
          and cd.indices().forall(at => cd.nth(at) != VK)
          and issuedHeld.exists(h =>
            h.digest == s.held.digest and h.nonce == s.held.nonce and h.provingBlock == s.held.provingBlock
              and h.calldata.length() == cd.length()
              and cd.indices().forall(at => at == KEY_SLOT or h.calldata.nth(at) == cd.nth(at)))
      }
    }

  /// A closed preparation no longer holds its live claim; otherwise the claim on the user's pool
  /// scope leaks past close.
  invariant closed_preparation_releases_claim: bool =
    match prep {
      | NoPrep => true
      | ActivePrep(p) => (p.stage == PClosed implies not(p.claimHeld)) and p.rounds >= 1 and p.round >= 1
    }

  pure def replyMatches(stage:Stage,r:Reply):bool = match r {
    | Start => stage==SFresh or match stage { | SResume(_)=>true | _=>false }
    | WaitElapsed => match stage { | SWaiting(_)=>true | _=>false }
    | TransportFailure(id)=>stageId(stage)==id
    | Http(h)=>stageId(stage)==h.id and match stage { | SOutgoing(_)=>true | SIncoming(_)=>true | SProving(_)=>true | _=>false }
    | Rpc(v)=>stageId(stage)==v.id and match stage { | SNonce(_)=>true | SBlockNumber(_)=>true | SProofValidity(_)=>true | _=>false }
  }
  /// An unexpected reply must not be used to continue an unrelated request.
  invariant unexpected_reply_is_fatal:bool = match seen { | NotAdvanced=>true | Advanced(a)=> if(a.stage==SClosed) a.out==PlanClosedErr else replyMatches(a.stage,a.reply) or a.out==OutOfOrderErr }
  /// A discovery conflict must either restart both walks or exhaust the single restart allowance.
  invariant reorg_outcome_matches_history:bool = match seen { | NotAdvanced=>true | Advanced(a)=> match a.reply { | Http(h)=>
    ((match a.stage { | SIncoming(_)=>true | SOutgoing(_)=>true | _=>false }) and stageId(a.stage)==h.id and h.body==WalkReorg) implies a.out==(if(a.restarted) FailedStep(DiscoveryReorg) else if(a.locked) FailedStep(Locked) else PostStep(PurOutgoing)) | _=>true } }
  /// Only the reviewed movement and spent-note bookkeeping may survive the binding check before nonce lookup.
  invariant nonce_only_for_reviewed_movements:bool = match job { | NoJob=>true | ActiveJob(j)=>match j.stage { | SNonce(n)=> n.calldata.length()>=3 and n.calldata.length()<=j.inputs.calldataLimit and n.calldata.nth(0)==j.inputs.account and n.calldata.nth(1)==VK and VALUE_MOVING.contains(n.calldata.nth(2)) and n.calldata.nth(2)==j.inputs.reviewed and n.calldata.indices().forall(k=>k<=2 or n.calldata.nth(k)==NOTE) | _=>true } }
  /// Redacting a held proof must not introduce a second copy of the marker outside its reserved slot.
  invariant stored_marker_is_unique:bool = match wallet { | WalletEmpty=>true | WalletHolds(s)=>s.tampered or s.held.calldata.indices().forall(k=>k==KEY_SLOT or s.held.calldata.nth(k)!=s.marker) }
  /// A restored invocation must preserve the marker slot's surrounding signed values.
  invariant restoration_preserves_neighbors:bool = match seen { | NotAdvanced=>true | Advanced(a)=> match a.stage { | SResume(t)=> (a.out==RpcStep(PurBlockNumber)) implies (t.held.calldata.length()==t.held.digest.calldata.length() and t.held.calldata.length()>1 and t.marker!=VK and t.held.calldata.nth(1)==t.marker and t.held.calldata.indices().forall(k=>k==1 or (t.held.calldata.nth(k)==t.held.digest.calldata.nth(k) and t.held.calldata.nth(k)!=VK and t.held.calldata.nth(k)!=t.marker))) | _=>true } }
  /// Reading a pool nonce does not reserve it. Each fresh invocation must use
  /// the value returned for its own pending nonce request, including on retries.
  invariant invocation_uses_nonce_reply: bool = {
    val j = jobOr(job)
    val current = match lastStep {
      | FinishedStep(f) => HasInv(f.inv)
      | _ => stageInvocation(j.stage)
    }
    match current {
      | HasInv(i) => i.resumed or (j.nonceReply >= 0 and i.nonce == j.nonceReply)
      | NoInv => match lastStep { | HeldStep(h) => h.nonce == j.nonceReply | _ => true }
    }
  }
  /// An absent aggregate must hold the bound request rather than contact the prover.
  invariant missing_cosigners_hold_request:bool = match seen { | NotAdvanced=>true | Advanced(a)=> match a.stage { | SNonce(n)=>match a.reply { | Rpc(r)=>match r.body { | RpcNonce(v)=> (n.id==r.id and a.inputs.signer==MultisigSigner and not(a.locked) and a.aggregate==NoAggregate) implies match a.out { | HeldStep(h)=>h.nonce==v and h.calldata==n.calldata | _=>false } | _=>true } | _=>true } | _=>true } }
  /// Held records that cannot restore and rebind must never proceed to the block lookup.
  invariant invalid_held_record_refused:bool = match seen { | NotAdvanced=>true | Advanced(a)=>match a.stage { | SResume(t)=> (a.reply==Start) implies (if(a.inputs.signer!=MultisigSigner) a.out==FailedStep(HeldMismatch) else if(a.locked) a.out==FailedStep(Locked) else match restoreCalldata(t.held.calldata,VK,t.marker) { | NoCalldata=>a.out==FailedStep(HeldMismatch) | SomeCalldata(cd)=>if(callSetHash(a.inputs,cd)!=t.held.digest) a.out==FailedStep(HeldMismatch) else boundSignRequest(cd,a.inputs,VK) or a.out==FailedStep(HeldUnbound) }) | _=>true } }
  // ---------------------------------------------------------------- observations

  /// A single-key job released a proof.
  observation key_proof_finished: bool =
    match job {
      | NoJob => false
      | ActiveJob(j) => j.inputs.signer == KeySigner and match lastStep { | FinishedStep(f) => not(f.inv.resumed) | _ => false }
    }

  /// A multisig job released a proof without being held.
  observation multisig_proof_finished: bool =
    match job {
      | NoJob => false
      | ActiveJob(j) => j.inputs.signer == MultisigSigner and match lastStep { | FinishedStep(f) => not(f.inv.resumed) | _ => false }
    }

  /// A resumed held proof was proved.
  observation resumed_proof_finished: bool =
    match lastStep { | FinishedStep(f) => f.inv.resumed | _ => false }

  /// A multisig short of its threshold ended Held.
  observation held_returned: bool =
    match lastStep { | HeldStep(_) => true | _ => false }

  /// The wallet stored a redacted held record from a job's Held step.
  observation held_stored_redacted: bool =
    match wallet {
      | WalletEmpty => false
      | WalletHolds(s) => not(s.tampered) and match lastStep { | HeldStep(_) => true | _ => false }
    }

  /// A resumed proof's block fell outside the pool's window.
  observation proof_expired: bool = lastStep == ExpiredStep

  /// The one reorg restart happened and the job walks again.
  observation reorg_restarted: bool =
    match job { | NoJob => false | ActiveJob(j) => j.restarted and j.stage != SClosed }

  /// A second reorg ended the job.
  observation second_reorg_failed: bool = lastStep == FailedStep(DiscoveryReorg)

  /// The incoming walk ran because a token is in deficit.
  observation incoming_walk_started: bool =
    match job { | NoJob => false | ActiveJob(j) => match j.stage { | SIncoming(_) => true | _ => false } }

  /// A busy prover put the job in Waiting.
  observation prover_busy_waiting: bool =
    match job { | NoJob => false | ActiveJob(j) => match j.stage { | SWaiting(_) => true | _ => false } }

  /// The prover failed or throttled the job out.
  observation prover_refused: bool =
    lastStep == FailedStep(ProverFailed) or lastStep == FailedStep(Throttled)

  /// The prover's proof was refused as unbound or invalid.
  observation proof_reply_rejected: bool =
    lastStep == FailedStep(UnboundCallOrProof) or lastStep == FailedStep(InvalidCallOrProof)

  /// A wrong-kind or wrong-id reply closed the job.
  observation reply_out_of_order: bool = lastStep == OutOfOrderErr

  /// An advance on a closed job was refused.
  observation advance_after_close: bool = lastStep == PlanClosedErr

  /// A held record that did not restore or hash was refused.
  observation held_mismatch_refused: bool = lastStep == FailedStep(HeldMismatch)

  /// A co-owner aggregate was refused.
  observation aggregate_refused: bool =
    match lastStep { | FailedStep(r) => match r { | AuthRefused(_) => true | _ => false } | _ => false }

  /// A locked viewing key ended the job.
  observation viewing_key_locked: bool = lastStep == FailedStep(Locked)

  /// Compilation opened more than one channel and was refused for linkage.
  observation privacy_leak_refused: bool = lastStep == FailedStep(PrivacyLeak)

  /// The compiled calldata did not bind to the review (calldata bound).
  observation sign_request_unbound: bool = lastStep == FailedStep(UnboundSignRequest)

  /// A compile refusal left entropy consumed.
  observation entropy_burned_on_refusal: bool =
    match job { | NoJob => false | ActiveJob(j) => j.entropyBurned }

  /// A compiler refusal ended the job.
  observation compile_refused: bool =
    match lastStep { | FailedStep(r) => match r { | CompileRefused(_) => true | _ => false } | _ => false }

  /// A preparation took the held proof for resumption.
  observation prep_resume_installed: bool =
    match prep { | NoPrep => false | ActivePrep(p) => p.resumeInstalled }

}
