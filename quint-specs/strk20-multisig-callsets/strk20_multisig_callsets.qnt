module strk20_multisig_callsets {
  // One focused session (opening another selects a fresh object). Ids represent
  // parsed values, not key bytes. Faults partition the first failing dependency.
  type Kind = PrivateSend | Unshield
  type Request = { kind: Kind, token: int, amount: int, recipient: int }
  type Terms = { fee: int, recipientKey: int }
  type Quote = Absent | Frozen(Terms)
  type Stage = NoSession | Start | Review | Closed
  type Fault = Healthy | NoKey | BadNetwork | BadAddress | NoSend | NoWithdraw | BadAuthority | BadConfig | Locked | Dropped | NewGeneration | BadTrust | PoisonAddress | Reboot | Deadline | Late | PoisonMutex | RelayError | NewValidConfig | AuthorityExpired
  type Failure = WalletLocked | InvalidInput(str) | OpenError
  type Relay = { signer: int, operation: str, token: int, amount: int, recipient: int, terms: Terms }
  type Result = Waiting | Failed(Failure) | Handoff(Relay) | Prepared(Relay)
  type Session = { stage: Stage, multi: bool, req: Request, shared: bool, openFault: Fault, signer: int, frozen: Quote, reviewed: Quote, consumed: bool, result: Result, confirmFault: Fault, relayFault: Fault }
  var s: Session
  var env: Fault
  pure val REVIEW_MS = 300000
  pure def allows(f: Fault,k: Kind): bool = not((k == PrivateSend and f == NoSend) or (k == Unshield and f == NoWithdraw))
  pure def binding(f: Fault): bool = not(Set(NoKey,BadConfig,BadAuthority,BadNetwork,BadAddress,Locked,Dropped).contains(f))
  pure def trust(f: Fault): bool = f != BadTrust and f != PoisonAddress
  pure def config(f: Fault): int = if (f == NewValidConfig) 2 else 1
  pure def newSession(r: Request,f: Fault,m: bool): Session = {stage:Start,multi:m,req:r,shared:m,openFault:f,signer:config(f),frozen:Absent,reviewed:Absent,consumed:false,result:Waiting,confirmFault:Healthy,relayFault:Healthy}
  pure def request(k: Kind,t: int,a: int,r: int): Request = {kind:k,token:t,amount:a,recipient:r}
  pure val initial = newSession(request(PrivateSend,1,1,1),Healthy,false).with("stage",NoSession)
  action init = all { s' = initial, env' = Healthy }
  // Negative amount abstracts parse/range failure; zero address/id abstracts lookup failure.
  action open_multisig(multisig_id: int, read: bool, terms: Request): bool = all {
    allows(env,terms.kind), multisig_id != 0, read, binding(env), terms.token > 0, terms.amount >= 0, terms.recipient > 0, trust(env),
    s' = newSession(terms,env,true), env' = env }
  action selectSingle(r: Request): bool = all { s' = newSession(r,env,false), env' = env }
  action environment(f: Fault): bool = all { env' = f, s' = s }
  action advance(q: Quote): bool = all { s.stage == Start, s' = {...s,stage:Review,frozen:q,reviewed:q}, env' = env }
  pure def elapsed(f: Fault): int = if (f == Deadline) REVIEW_MS else if (f == Late) REVIEW_MS+1 else 0
  pure def live(f: Fault): bool = f != Reboot and elapsed(f) < REVIEW_MS
  pure def current(f: Fault): bool = not(Set(Locked,Dropped,NewGeneration).contains(f))
  pure def refused(locked: bool, msg: str): Failure = if (locked) WalletLocked else InvalidInput(msg)
  pure def pack(r: Request,q: Terms,signer: int): Relay = {signer:signer,operation:if (r.kind == PrivateSend) "transfer" else "withdraw", token:r.token,amount:r.amount,recipient:r.recipient,terms:q}
  pure def checked(x: Session,f: Fault): Result = if (not(current(f))) Failed(WalletLocked) else match x.frozen {
    | Absent => Failed(refused(false,"ReviewChanged"))
    | Frozen(q) => if (not(live(f))) Failed(refused(false,"ReviewChanged")) else if (not(trust(f))) Failed(refused(false,if (f == BadTrust) "TrustRead" else "PoisonedRecipient")) else Handoff(pack(x.req,q,x.signer)) }
  pure def consume(x: Session,f: Fault): Session = {...x,stage:Closed,frozen:Absent,consumed:true,result:checked(x,f),confirmFault:f}
  // File lock + mutex: no other confirmation can observe Review after take/close.
  type Admission = Acquired | Refusal(Failure)
  pure def lockResult(f: Fault): Admission = if (f == PoisonMutex) Refusal(refused(false,"PlanClosed")) else Acquired
  // The host calls confirm_multisig to deliver approval. This consumes Review once.
  action Strk20SpendSession_confirm_multisig = all {
    lockResult(env) == Acquired,
    s.multi,
    s.stage == Review,
    s' = consume(s,env),
    env' = env,
  }
  // The relay receives the same authority read as the review. A new on-chain
  // configuration does not replace that snapshot. Resume checks signers separately.
  pure def authorityCurrent(f: Fault): bool = current(f) and live(f) and f != AuthorityExpired
  pure def finish(x: Session,f: Fault): Session = match x.result {
    | Handoff(p) => {...x,relayFault:f,result:if (authorityCurrent(f) and binding(f) and allows(f,x.req.kind) and f != RelayError) Prepared(p) else Failed(OpenError)}
    | _ => x }
  val pending = match s.result { | Handoff(_) => true | _ => false }
  action openRelay = all { pending, s' = finish(s,env), env' = env }
  pure val faults = Set(Healthy,NoKey,BadNetwork,BadAddress,NoSend,NoWithdraw,BadAuthority,BadConfig,Locked,Dropped,NewGeneration,BadTrust,PoisonAddress,Reboot,Deadline,Late,PoisonMutex,RelayError,NewValidConfig,AuthorityExpired)
  // Follow one object through its lifetime. Select another only when this one
  // has no outstanding handoff (or explicitly abandon via release).
  action release = all { s.stage == Closed or (not(s.multi) and s.stage == Review), not(pending), s' = initial, env' = env }
  action step = any {
    nondet f = faults.oneOf() environment(f),
    all { s.stage == NoSession, nondet k = Set(PrivateSend,Unshield).oneOf() nondet id = 0.to(1).oneOf() nondet read = Bool.oneOf() nondet t = 0.to(2).oneOf() nondet a = (-1).to(2).oneOf() nondet r = 0.to(2).oneOf() open_multisig(id,read,request(k,t,a,r)) },
    all { s.stage == NoSession, nondet r = Set(request(PrivateSend,1,1,2),request(Unshield,2,2,1)).oneOf() selectSingle(r) }, release,
    nondet q = Set(Absent,Frozen({fee:1,recipientKey:2}),Frozen({fee:2,recipientKey:1})).oneOf() advance(q),Strk20SpendSession_confirm_multisig,openRelay }
  /// A consumed review must not remain available for another caller.
  invariant consumption_closes_review: bool = s.consumed implies (s.stage == Closed and s.frozen == Absent)
  /// A disabled spend must not open even when the UI allows it.
  invariant opening_authorized: bool = s.multi implies (allows(s.openFault,s.req.kind) and binding(s.openFault) and trust(s.openFault))
  /// Both kinds must use the shared balance rather than a single owner's balance.
  invariant multisig_review_uses_shared_key: bool = (s.multi and s.stage == Review) implies s.shared
  /// A returned preparation must not spend a different amount, send elsewhere or substitute a new fee.
  invariant preserves_review: bool = match s.result { | Prepared(p) => s.reviewed == Frozen(p.terms) and p.token == s.req.token and p.amount == s.req.amount and p.recipient == s.req.recipient and p.operation == (if (s.req.kind == PrivateSend) "transfer" else "withdraw") | _ => true }
  /// Preparation must use the reviewed signer snapshot while the authority read and quote are valid.
  invariant fresh_review: bool = match s.result { | Prepared(p) => p.signer == config(s.openFault) and authorityCurrent(s.relayFault) and live(s.confirmFault) | _ => true }
  /// Preparation must not bypass capability and binding checks or accept a stale wallet or poisoned destination.
  invariant relay_authorized: bool = match s.result { | Prepared(_) => allows(s.relayFault,s.req.kind) and binding(s.relayFault) and current(s.confirmFault) and trust(s.confirmFault) and s.consumed and s.multi | _ => true }
  /// A private transfer was returned.
  observation transfer_ready: bool = match s.result { | Prepared(p) => p.operation == "transfer" | _ => false }
  /// A public withdrawal was returned.
  observation withdrawal_ready: bool = match s.result { | Prepared(p) => p.operation == "withdraw" | _ => false }
  /// Frozen terms left the critical section before relay opening.
  observation awaiting_relay: bool = pending
  /// Recipient trust could not be established after consumption.
  observation trust_read_failed: bool = s.result == Failed(InvalidInput("TrustRead"))
  /// The trust recheck flagged address poisoning.
  observation recipient_rejected: bool = s.result == Failed(InvalidInput("PoisonedRecipient"))
  /// Loss of the current wallet burned the review.
  observation wallet_lost: bool = s.result == Failed(WalletLocked)
  /// Missing terms cannot be handed off.
  observation terms_missing: bool = s.reviewed == Absent and s.result == Failed(InvalidInput("ReviewChanged"))
  /// A present quote expired.
  observation quote_expired: bool = s.reviewed != Absent and elapsed(s.confirmFault) >= REVIEW_MS and s.result == Failed(InvalidInput("ReviewChanged"))
  /// A boot mismatch invalidated a present quote.
  observation boot_changed: bool = s.reviewed != Absent and s.confirmFault == Reboot and s.result == Failed(InvalidInput("ReviewChanged"))
  /// Downstream refusal did not restore the review.
  observation relay_refused: bool = s.stage == Closed and s.result == Failed(OpenError)
}
