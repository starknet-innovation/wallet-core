module wallet_multisig_signing_intents {
  // Model of the multisig signing-intent helpers (crates/wallet-core/src/send/multisig_*.rs).
  //
  // The component is a set of pure value transformations over `SigningIntent`
  // (multisig_intent.rs:80-106) plus three small request/reply state machines
  // (ProposePlan, SubmitPlan, HashLookups). The values it returns are held by a
  // host; the model keeps the host's copies in `wallet` so the component's
  // functions can be composed in every order a caller can drive them.
  //
  // Abstractions:
  //   * one wallet record (ACCOUNT on SEPOLIA); OTHER_ACCOUNT exercises wrong-account inputs;
  //   * felts are ints; a transaction hash is structural (the fields it commits to);
  //   * a signature is (signer GUID, hash it signs): verification = signs == prepared hash;
  //   * a summary is an int code; reviewSummary(calls) is the wallet's own review;
  //   * lookalike addresses share the last decimal digit;
  //   * the chain (authority, nonce, known hashes) is environment state.

  // ---------------------------------------------------------------------------
  // Types
  // ---------------------------------------------------------------------------

  type ConfigChange = AddSigner(int) | RemoveSigner(int) | SetThreshold(int)

  type Calls =
    | Transfer(int)
    | SelfChange(ConfigChange)
    | BatchSelfCall
    | UpgradeCallback
    | MalformedCalls

  type Config = { threshold: int, guids: Set[int] }

  type TxHash = { sender: int, chain: int, nonce: int, calls: Calls, facts: int }

  type Prepared = { sender: int, chain: int, nonce: int, calls: Calls, facts: int, hash: TxHash }

  type IntentId = { account: int, hash: TxHash }

  type Sig = { signer: int, signs: TxHash }

  type IntentState = Collecting | Ready | Stale | Submitted | Accepted | Rejected
  type StaleReason = ConfigReason | FeeReason | NonceReason | ProofReason
  type StaleOutcome = OutRejected | OutRejectedNonceUnused | OutReverted
  type ReasonOpt = NoReason | SomeReason(StaleReason)
  type OutcomeOpt = NoOutcome | SomeOutcome(StaleOutcome)
  type HashOpt = NoHash | SomeHash(TxHash)

  type Intent = {
    account: int,
    id: IntentId,
    prepared: Prepared,
    snapshot: Config,
    sigs: List[Sig],
    state: IntentState,
    broadcast: HashOpt,
    reason: ReasonOpt,
    outcome: OutcomeOpt,
    summary: int
  }

  type Package = { intent: Intent, kindOk: bool, strict: bool, textLen: int }

  type MergeResult = MergeNone | MergeSome(Intent)
  type SignatureError = NotCollecting | InvalidSignature | AlreadySigned | ThresholdReached
  type SignResult = SignErr(SignatureError) | SignOk(Intent)

  type ReviewError =
    | RInvalidCalls
    | RBatchSelfCall
    | RUpgradeCallback
    | RChange
    | RMissingCurrentConfig
    | RPoisonedRecipient
  type SafeVerdict = SafeCalls | UnsafeCalls(ReviewError)
  type ReviewResult = ReviewErr(ReviewError) | ReviewOk(int)
  type ConfigOpt = NoConfig | SomeConfig(Config)
  type ConfigResult = ConfigErr | ConfigOk(Config)

  type AuthorityRead = { address: int, network: int, available: bool, cfg: Config, fresh: bool }
  type NonceRead = { address: int, value: int }
  type ImportError =
    | UnknownAccount
    | ReadForAnotherAccount
    | AuthorityUnavailable
    | ConfigChanged
    | NonceNotCurrent
    | ImportReview(ReviewError)
    | ConflictingId
    | ImportConflict
    | ImportInvalid
  type ImportResult = ImportErr(ImportError) | ImportOk(Intent)
  type CurrentResult = CurrentErr(ImportError) | CurrentOk
  type StoredOpt = NoStored | Stored(Intent)

  type TxStatus = StAccepted | StPending | StPreconfirmed | StRejected | StReverted
  type Sighting = { status: TxStatus, seen: bool }
  type HashSighting = Sighted(Sighting) | NotFound | SightUnknown
  type Resolution = ResAbsent | ResUnknown | ResRejected | ResReverted | ResSubmitted
  type Recovered = { resolution: Resolution, store: StoredOpt, journal: bool }
  type NonceOpt = NoNonce | SomeNonce(int)
  type ResendDecision = ResendNone | ResendMaybe | ResendSent
  type CounterpartyOpt = NoCounterparty | Counterparty(int)
  type SettleResult = NotSettled | SettledAs(IntentState)

  type Lookups = { firstId: int, hashes: List[TxHash], answers: List[HashSighting], pending: bool }
  type LookupsSlot = NoLookups | ActiveLookups(Lookups)

  type Expect = ExpChain | ExpNonce | ExpEstimate | ExpWrite
  type Awaited = { id: int, expect: Expect }
  type Stage = Fresh | Awaiting(Awaited) | Closed
  type Answer =
    | AChain(int)
    | ANonce(int)
    | AEstimate(int)
    | ABoundsHigh
    | AWrite(TxHash)
    | AError
    | AFeeExpired
    | AGatewayRefused
    | AIndeterminate
    | AMalformed
  type AnswerOpt = NoAnswer | SomeAnswer(Answer)
  type UrlKind = NoUrl | GatewayUrl | OtherUrl
  type RpcReply = { id: int, answer: Answer, status: int, url: UrlKind }
  type Reply = Start | Rpc(RpcReply) | TransportFailure(int)
  type FailReason =
    | WrongChain
    | NodeError
    | PreparationUnavailable
    | BoundsOutOfRange
    | Locked
    | GatewayRefused
    | FeeExpired
    | HashMismatch
    | SubmissionIndeterminate
  type PlanOutcome =
    | InProgress
    | PlanPrepared(Prepared)
    | PlanFailed(FailReason)
    | PlanSubmitted(TxHash)
    | PlanOutOfOrder
  type Proof = { facts: int, hasData: bool }
  type ProofOpt = NoProof | WithProof(Proof)
  type ProposePlan = {
    calls: Calls, nonce: int, proof: ProofOpt, nextId: int, stage: Stage, outcome: PlanOutcome
  }
  type ProposeSlot = NoPropose | ActivePropose(ProposePlan)
  type WriteGate = { chainAnswer: int, authorized: bool }
  type SubmitPlan = {
    intentId: IntentId,
    hash: TxHash,
    proof: ProofOpt,
    nextId: int,
    stage: Stage,
    outcome: PlanOutcome,
    writes: int,
    gate: WriteGate
  }
  type SubmitSlot = NoSubmit | ActiveSubmit(SubmitPlan)
  type TakenAnswer = { expect: Expect, answer: AnswerOpt }
  type Taken = TakeStart | TakeAnswer(TakenAnswer) | TakeOutOfOrder | TakeClosed
  type ChainVerdict = ChainOk | ChainFail(FailReason)
  type NonceVerdict = NonceOk(int) | NonceFail(FailReason)
  type EstimateVerdict = EstimateOk | EstimateFail(FailReason)
  type Refusal = NoRefusal | RefuseRate | RefuseGateway

  type Tamper =
    | ForgeSignature
    | OutsiderSignature
    | DuplicateSignature
    | ClaimSubmitted
    | RemoteSummary(int)
    | ChangeNonce
    | RaiseThreshold
    | ExplicitNull
    | UnknownKind
    | Oversized
    | OtherAccount

  type Candidate = { change: ConfigChange, nonce: int, hash: TxHash }
  type Reconciliation = { reconciled: Config, applied: Set[TxHash] }
  type ReconcileResult = NoReconcile | Reconciled(Reconciliation)

  type ImportEvent = {
    raw: Intent, read: AuthorityRead, nonce: NonceRead, stored: StoredOpt, result: Intent
  }
  type ImportRecord = NoImport | Imported(ImportEvent)
  type SignEvent = { before: Intent, sig: Sig, result: Intent }
  type SignRecord = NoSignature | SignedWith(SignEvent)
  type ReconcileEvent = {
    current: Config,
    chainCfg: Config,
    accepted: Set[TxHash],
    candidates: Set[Candidate],
    reconciled: Config,
    applied: Set[TxHash]
  }
  type ReconcileRecord = NoReconcileRun | ReconcileRun(ReconcileEvent)

  type ChainState = { cfg: Config, nonce: int }
  type Env = {
    chain: ChainState, onchain: TxHash -> TxStatus, emitted: Set[TxHash], packages: Set[Package]
  }
  type Wallet = { held: IntentId -> Intent, recordConfig: Config }
  type Plans = { propose: ProposeSlot, submit: SubmitSlot, lookups: LookupsSlot }
  type Ghost = {
    lastImport: ImportRecord,
    lastSign: SignRecord,
    lastReconcile: ReconcileRecord,
    sighted: Set[TxHash],
    idWrapped: bool
  }

  // ---------------------------------------------------------------------------
  // Constants
  // ---------------------------------------------------------------------------

  pure val ACCOUNT: int = 1
  pure val OTHER_ACCOUNT: int = 2
  pure val ACCOUNTS: Set[int] = Set(ACCOUNT, OTHER_ACCOUNT)
  pure val SEPOLIA: int = 10
  pure val MAINNET: int = 11
  pure val KNOWN_CHAINS: Set[int] = Set(SEPOLIA, MAINNET)
  pure val MAX_SUMMARY: int = 3
  pure val SUMMARY_TRANSFER: int = 1
  pure val SUMMARY_CHANGE: int = 2
  pure val MAX_PACKAGE_TEXT: int = 4
  // proof facts are an id: 0 absent, 1..MAX_FACT_ID a within-budget fact list, above: over budget
  pure val MAX_FACT_ID: int = 2
  pure val TRUSTED: Set[int] = Set(2)
  pure val U64_MAX: int = 7
  pure val MAX_NONCE: int = 3
  pure val SIGNERS: Set[int] = Set(1, 2, 3, 4)
  pure val INITIAL_CONFIG: Config = { threshold: 2, guids: Set(1, 2, 3) }
  pure val RATE_LIMIT_STATUS: int = 429
  pure val GATEWAY_REFUSAL_STATUS: int = 400
  pure val HTTP_OK: int = 200

  pure val CALLS: Set[Calls] = Set(
    Transfer(2), Transfer(5), Transfer(11), Transfer(12),
    SelfChange(AddSigner(4)), SelfChange(RemoveSigner(3)), SelfChange(SetThreshold(3)),
    SelfChange(AddSigner(1)),
    BatchSelfCall, UpgradeCallback, MalformedCalls
  )

  pure val TAMPERS: Set[Tamper] = Set(
    ForgeSignature, OutsiderSignature, DuplicateSignature, ClaimSubmitted,
    RemoteSummary(0), RemoteSummary(3), RemoteSummary(4),
    ChangeNonce, RaiseThreshold, ExplicitNull, UnknownKind, Oversized, OtherAccount
  )

  pure val PROPOSE_PROOFS: Set[Proof] = Set(
    { facts: 1, hasData: true }, { facts: 2, hasData: true }, { facts: 1, hasData: false },
    { facts: 0, hasData: true }, { facts: 3, hasData: true }
  )

  pure val SUBMIT_PROOFS: Set[ProofOpt] = Set(
    NoProof, WithProof({ facts: 1, hasData: true }), WithProof({ facts: 2, hasData: true }),
    WithProof({ facts: 1, hasData: false })
  )

  pure val ALL_STATUSES: Set[TxStatus] = Set(StAccepted, StPending, StPreconfirmed, StRejected, StReverted)

  // ---------------------------------------------------------------------------
  // Prepared transaction (multisig_invoke.rs)
  // ---------------------------------------------------------------------------

  /// Recomputed hash over every committed field (PreparedInvoke::checked recomputes it).
  pure def hashOf(p: Prepared): TxHash =
    { sender: p.sender, chain: p.chain, nonce: p.nonce, calls: p.calls, facts: p.facts }

  /// PreparedInvoke::freeze: stores the fields and the hash computed over them.
  pure def freeze(sender: int, chainId: int, nonce: int, calls: Calls, facts: int): Prepared =
    { sender: sender, chain: chainId, nonce: nonce, calls: calls, facts: facts,
      hash: { sender: sender, chain: chainId, nonce: nonce, calls: calls, facts: facts } }

  /// is_calls / normalize_calls budgets and canonical form (abstract: one malformed call kind).
  pure def isCalls(c: Calls): bool = c != MalformedCalls

  /// PreparedInvoke::checked_proof_facts.
  pure def checkedProofFacts(f: int): bool = f >= 0 and f <= MAX_FACT_ID

  /// PreparedInvoke::is_valid (= checked().is_some()).
  pure def preparedValid(p: Prepared): bool = and {
    isCalls(p.calls),
    KNOWN_CHAINS.contains(p.chain),
    p.sender != 0,
    p.nonce >= 0,
    checkedProofFacts(p.facts),
    p.hash == hashOf(p),
  }

  /// signature_felts: exact threshold count, members, distinct keys (no hash verification).
  pure def signatureFeltsOk(sigs: List[Sig], cfg: Config): bool = and {
    sigs.length() == cfg.threshold,
    sigs.indices().forall(k => cfg.guids.contains(sigs.nth(k).signer)),
    sigs.indices().forall(k => sigs.indices().forall(j => j == k or sigs.nth(j).signer != sigs.nth(k).signer)),
  }

  // ---------------------------------------------------------------------------
  // SigningIntent (multisig_intent.rs, multisig_intent_sign.rs)
  // ---------------------------------------------------------------------------

  pure def isAuthority(c: Config): bool = c.threshold >= 1 and c.threshold <= c.guids.size()

  pure def summaryValid(s: int): bool = s >= 1 and s <= MAX_SUMMARY

  /// Strictly ascending GUIDs, starting above zero.
  pure def ascending(l: List[Sig]): bool =
    l.indices().forall(k => if (k == 0) l.nth(k).signer > 0 else l.nth(k - 1).signer < l.nth(k).signer)

  pure def holdsSigner(l: List[Sig], g: int): bool = l.indices().exists(k => l.nth(k).signer == g)

  pure def sigsValid(i: Intent): bool = and {
    i.sigs.length() <= i.snapshot.threshold,
    ascending(i.sigs),
    i.sigs.indices().forall(k =>
      i.snapshot.guids.contains(i.sigs.nth(k).signer) and i.sigs.nth(k).signs == i.prepared.hash),
  }

  pure def lifecycleValid(i: Intent): bool = {
    val n = i.sigs.length()
    val t = i.snapshot.threshold
    val sent = n == t and i.broadcast == SomeHash(i.prepared.hash)
    and {
      i.outcome == NoOutcome or i.state == Stale,
      match i.state {
        | Collecting => n < t and i.broadcast == NoHash
        | Ready => n == t and i.broadcast == NoHash
        | Stale => n <= t and i.broadcast == NoHash
        | Submitted => sent
        | Accepted => sent
        | Rejected => sent
      },
    }
  }

  /// SigningIntent::is_valid.
  pure def isValid(i: Intent): bool = and {
    lifecycleValid(i),
    ACCOUNTS.contains(i.account),
    isAuthority(i.snapshot),
    preparedValid(i.prepared),
    summaryValid(i.summary),
    i.id == { account: i.account, hash: i.prepared.hash },
    i.prepared.sender == i.account,
    i.prepared.chain == SEPOLIA,
    sigsValid(i),
  }

  pure def allowedTransition(a: IntentState, b: IntentState): bool = match a {
    | Accepted => b == Accepted
    | Collecting => Set(Collecting, Ready, Stale).contains(b)
    | Ready => Set(Accepted, Ready, Rejected, Stale, Submitted).contains(b)
    | Rejected => b == Rejected
    | Stale => Set(Stale, Submitted).contains(b)
    | Submitted => Set(Accepted, Rejected, Submitted).contains(b)
  }

  /// `a` is an ordered subsequence of `b` (full signature equality).
  pure def isSubsequence(a: List[Sig], b: List[Sig]): bool =
    b.foldl(0, (k, x) => if (k < a.length()) (if (a.nth(k) == x) k + 1 else k) else k) == a.length()

  /// SigningIntent::can_replace.
  pure def canReplace(old: Intent, nxt: Intent): bool = and {
    old.account == nxt.account,
    old.id == nxt.id,
    old.summary == nxt.summary,
    old.snapshot == nxt.snapshot,
    old.prepared == nxt.prepared,
    lifecycleValid(old),
    isSubsequence(old.sigs, nxt.sigs),
    isValid(nxt),
    allowedTransition(old.state, nxt.state),
  }

  /// SigningIntent::proposed.
  pure def proposed(account: int, snapshot: Config, p: Prepared, summary: int): Intent =
    { account: account, id: { account: account, hash: p.hash }, prepared: p, snapshot: snapshot,
      sigs: List(), state: Collecting, broadcast: NoHash, reason: NoReason, outcome: NoOutcome,
      summary: summary }

  pure def stateForCount(n: int, threshold: int): IntentState =
    if (n == threshold) Ready else Collecting

  /// SigningIntent::locally_derived_imported.
  pure def deriveImported(i: Intent): Intent =
    { ...i, broadcast: NoHash, outcome: NoOutcome, reason: NoReason,
      state: stateForCount(i.sigs.length(), i.snapshot.threshold) }

  /// Insert keeping GUID order (push then sort_by_cached_key).
  pure def insertSorted(l: List[Sig], s: Sig): List[Sig] =
    l.select(x => x.signer < s.signer).append(s).concat(l.select(x => x.signer >= s.signer))

  pure def mergeSigs(local: Intent, incoming: Intent): List[Sig] =
    incoming.sigs.foldl(local.sigs, (acc, s) =>
      if (acc.length() >= local.snapshot.threshold) acc
      else if (holdsSigner(acc, s.signer)) acc
      else insertSorted(acc, s))

  pure def withSigs(i: Intent, sigs: List[Sig], threshold: int): Intent =
    { ...i, sigs: sigs, state: stateForCount(sigs.length(), threshold) }

  /// SigningIntent::merge_imported.
  pure def mergeImported(local: Intent, incoming: Intent): MergeResult =
    if (local.id != incoming.id or local.account != incoming.account or local.prepared != incoming.prepared)
      MergeNone
    else if (not(Set(Collecting, Ready).contains(local.state)))
      MergeSome(local)
    else
      MergeSome({ ...withSigs(incoming, mergeSigs(local, incoming), local.snapshot.threshold),
                  snapshot: local.snapshot, summary: local.summary })

  /// with_signature's Invalid checks (multisig_intent_sign.rs:63-80).
  pure def signatureAccepted(i: Intent, s: Sig): bool = and {
    preparedValid(i.prepared),
    i.snapshot.guids.contains(s.signer),
    s.signs == i.prepared.hash,
  }

  pure def applyWithSignature(i: Intent, s: Sig): Intent =
    withSigs(i, insertSorted(i.sigs, s), i.snapshot.threshold)

  /// SigningIntent::with_signature (query form, errors included).
  pure def withSignature(i: Intent, s: Sig): SignResult =
    if (i.state != Collecting) SignErr(NotCollecting)
    else if (not(signatureAccepted(i, s))) SignErr(InvalidSignature)
    else if (holdsSigner(i.sigs, s.signer)) SignErr(AlreadySigned)
    else if (i.sigs.length() >= i.snapshot.threshold) SignErr(ThresholdReached)
    else SignOk(applyWithSignature(i, s))

  pure def keptReason(existing: ReasonOpt, requested: StaleReason): ReasonOpt =
    if (requested != FeeReason) NoReason
    else match existing {
      | SomeReason(r) => if (r != FeeReason) SomeReason(r) else NoReason
      | NoReason => NoReason
    }

  /// SigningIntent::marked_stale (no lifecycle guard; broadcast kept).
  pure def markedStale(i: Intent, reason: StaleReason): Intent = {
    val kept = keptReason(i.reason, reason)
    { ...i, reason: if (kept == NoReason) SomeReason(reason) else kept, state: Stale }
  }

  /// SigningIntent::package + IntentPackage::to_json: strips local stale metadata.
  pure def exportPackage(i: Intent): Package =
    { intent: { ...i, outcome: NoOutcome, reason: NoReason }, kindOk: true, strict: true, textLen: 1 }

  /// IntentPackage::parse: strict envelope (no unknown fields / explicit nulls), kind, version, is_valid.
  pure def parsePackage(p: Package): bool = p.strict and p.kindOk and isValid(p.intent)

  // ---------------------------------------------------------------------------
  // Call review (multisig_review.rs)
  // ---------------------------------------------------------------------------

  pure def lookalike(a: int, b: int): bool = a != b and a % 10 == b % 10

  /// refuse_poisoned: recipient lookalike of the account or of a trusted address.
  pure def poisonedRecipient(r: int, trusted: Set[int]): bool =
    lookalike(r, ACCOUNT) or trusted.exists(t => lookalike(r, t))

  /// require_safe_calls.
  pure def requireSafeCalls(c: Calls): SafeVerdict = match c {
    | MalformedCalls => UnsafeCalls(RInvalidCalls)
    | BatchSelfCall => UnsafeCalls(RBatchSelfCall)
    | UpgradeCallback => UnsafeCalls(RUpgradeCallback)
    | SelfChange(_) => SafeCalls
    | Transfer(_) => SafeCalls
  }

  /// next_public_config.
  pure def nextConfig(c: Config, ch: ConfigChange): ConfigResult = match ch {
    | AddSigner(g) =>
        if (c.guids.contains(g)) ConfigErr else ConfigOk({ ...c, guids: c.guids.union(Set(g)) })
    | RemoveSigner(g) =>
        if (c.guids.contains(g) and c.guids.size() - 1 >= c.threshold)
          ConfigOk({ ...c, guids: c.guids.exclude(Set(g)) })
        else ConfigErr
    | SetThreshold(t) =>
        if (t >= 1 and t <= c.guids.size() and t != c.threshold) ConfigOk({ ...c, threshold: t })
        else ConfigErr
  }

  pure def reviewChange(current: ConfigOpt, ch: ConfigChange): ReviewResult = match current {
    | NoConfig => ReviewErr(RMissingCurrentConfig)
    | SomeConfig(cfg) =>
        match nextConfig(cfg, ch) {
          | ConfigErr => ReviewErr(RChange)
          | ConfigOk(_) => ReviewOk(SUMMARY_CHANGE)
        }
  }

  pure def reviewSafe(c: Calls, current: ConfigOpt, trusted: Set[int]): ReviewResult = match c {
    | SelfChange(ch) => reviewChange(current, ch)
    | Transfer(r) =>
        if (poisonedRecipient(r, trusted)) ReviewErr(RPoisonedRecipient) else ReviewOk(SUMMARY_TRANSFER)
    | _ => ReviewErr(RInvalidCalls)
  }

  /// review_calls: safety gate, then self-call config review or ordinary summary.
  pure def reviewCalls(c: Calls, current: ConfigOpt, trusted: Set[int]): ReviewResult =
    match requireSafeCalls(c) {
      | UnsafeCalls(e) => ReviewErr(e)
      | SafeCalls => reviewSafe(c, current, trusted)
    }

  /// The summary the wallet's own review assigns to calls.
  pure def reviewSummary(c: Calls): int = match c {
    | Transfer(_) => SUMMARY_TRANSFER
    | SelfChange(_) => SUMMARY_CHANGE
    | _ => 0
  }

  /// The review inputs the must-enforce contract of review_calls requires: the complete trusted set.
  pure def reviewInputsComplete(trusted: Set[int]): bool = trusted == TRUSTED

  // ---------------------------------------------------------------------------
  // Import (multisig_import.rs)
  // ---------------------------------------------------------------------------

  /// held_config: stored config only when the record's authority matches the chain.
  pure def heldConfig(record: Config, chainCfg: Config): ConfigOpt =
    if (record == chainCfg) SomeConfig(record) else NoConfig

  /// require_current.
  pure def requireCurrent(i: Intent, read: AuthorityRead, nonce: NonceRead): CurrentResult =
    if (i.account != ACCOUNT or i.prepared.sender != ACCOUNT or i.prepared.chain != SEPOLIA)
      CurrentErr(UnknownAccount)
    else if (read.address != ACCOUNT or read.network != SEPOLIA) CurrentErr(ReadForAnotherAccount)
    else if (not(read.available)) CurrentErr(AuthorityUnavailable)
    else if (read.cfg != i.snapshot) CurrentErr(ConfigChanged)
    else if (nonce.value != i.prepared.nonce) CurrentErr(NonceNotCurrent)
    else CurrentOk

  pure def importMergeInto(st: Intent, incoming: Intent): ImportResult =
    match mergeImported(st, incoming) {
      | MergeNone => ImportErr(ImportConflict)
      | MergeSome(nx) =>
          if (not(isValid(nx))) ImportErr(ImportInvalid)
          else if (not(canReplace(st, nx))) ImportErr(ImportConflict)
          else ImportOk(nx)
    }

  pure def importMerge(stored: StoredOpt, incoming: Intent): ImportResult = match stored {
    | NoStored => if (isValid(incoming)) ImportOk(incoming) else ImportErr(ImportInvalid)
    | Stored(st) =>
        if (st.prepared != incoming.prepared) ImportErr(ConflictingId) else importMergeInto(st, incoming)
  }

  pure def importReviewed(incoming: Intent, stored: StoredOpt, recordCfg: Config,
                          read: AuthorityRead, trusted: Set[int]): ImportResult =
    match reviewCalls(incoming.prepared.calls, heldConfig(recordCfg, read.cfg), trusted) {
      | ReviewErr(e) => ImportErr(ImportReview(e))
      | ReviewOk(s) => importMerge(stored, { ...incoming, summary: s })
    }

  /// import_intent.
  pure def importIntent(raw: Intent, read: AuthorityRead, nonce: NonceRead, stored: StoredOpt,
                        recordCfg: Config, trusted: Set[int]): ImportResult = {
    val incoming = deriveImported(raw)
    match requireCurrent(incoming, read, nonce) {
      | CurrentErr(e) => ImportErr(e)
      | CurrentOk => importReviewed(incoming, stored, recordCfg, read, trusted)
    }
  }

  pure def isImportOk(r: ImportResult): bool = match r {
    | ImportOk(_) => true
    | ImportErr(_) => false
  }

  pure def importedIntent(r: ImportResult, fallback: Intent): Intent = match r {
    | ImportOk(i) => i
    | ImportErr(_) => fallback
  }

  pure def storedFor(held: IntentId -> Intent, id: IntentId): StoredOpt =
    if (held.keys().contains(id)) Stored(held.get(id)) else NoStored

  // ---------------------------------------------------------------------------
  // Stale recovery (multisig_stale.rs)
  // ---------------------------------------------------------------------------

  /// needs_lookup.
  pure def needsLookup(i: Intent): bool =
    i.state == Stale and i.sigs.length() == i.snapshot.threshold and i.outcome != SomeOutcome(OutReverted)

  pure def nonceIsPrepared(nonce: NonceOpt, prepared: int): bool = match nonce {
    | SomeNonce(n) => n == prepared
    | NoNonce => false
  }

  pure def recoverRejected(i: Intent, nonce: NonceOpt): Recovered = {
    val outcome =
      if (i.outcome != SomeOutcome(OutRejected) and nonceIsPrepared(nonce, i.prepared.nonce))
        OutRejectedNonceUnused
      else OutRejected
    { resolution: ResRejected,
      store: if (SomeOutcome(outcome) != i.outcome) Stored({ ...i, outcome: SomeOutcome(outcome) }) else NoStored,
      journal: false }
  }

  pure def recoverSighted(i: Intent, f: Sighting, nonce: NonceOpt): Recovered =
    if (not(f.seen)) { resolution: ResUnknown, store: NoStored, journal: false }
    else if (f.status == StRejected) recoverRejected(i, nonce)
    else if (f.status == StReverted)
      { resolution: ResReverted, store: Stored({ ...i, outcome: SomeOutcome(OutReverted) }), journal: true }
    else
      { resolution: ResSubmitted,
        store: Stored({ ...i, broadcast: SomeHash(i.prepared.hash), state: Submitted }),
        journal: true }

  /// recover_stale.
  pure def recoverStale(i: Intent, sight: HashSighting, nonce: NonceOpt): Recovered =
    if (i.state != Stale or i.sigs.length() != i.snapshot.threshold)
      { resolution: ResAbsent, store: NoStored, journal: false }
    else if (i.outcome == SomeOutcome(OutReverted))
      { resolution: ResReverted, store: NoStored, journal: false }
    else match sight {
      | SightUnknown => { resolution: ResUnknown, store: NoStored, journal: false }
      | NotFound => { resolution: ResAbsent, store: NoStored, journal: false }
      | Sighted(f) => recoverSighted(i, f, nonce)
    }

  pure def hasStore(r: Recovered): bool = match r.store {
    | Stored(_) => true
    | NoStored => false
  }

  pure def storedOr(s: StoredOpt, fallback: Intent): Intent = match s {
    | Stored(i) => i
    | NoStored => fallback
  }

  /// nonce_moved_past.
  pure def nonceMovedPast(nonce: NonceOpt, prepared: int): bool = match nonce {
    | SomeNonce(n) => n > prepared
    | NoNonce => false
  }

  /// fee_refused_reason.
  pure def feeRefusedReason(nonce: NonceOpt, prepared: int): StaleReason =
    if (nonceIsPrepared(nonce, prepared)) FeeReason else NonceReason

  /// same_calls (canonical felt comparison: structural equality here).
  pure def sameCalls(a: Calls, b: Calls): bool = a == b

  /// stale_versions.
  pure def staleVersions(held: IntentId -> Intent, account: int, calls: Calls): Set[Intent] =
    held.keys().map(k => held.get(k))
      .filter(i => i.account == account and i.state == Stale and sameCalls(i.prepared.calls, calls))

  /// resend.
  pure def resend(resolved: List[(Resolution, int)], nonce: int): ResendDecision =
    resolved.foldl(ResendNone, (acc, r) =>
      if (acc == ResendSent) acc
      else if (r._1 == ResSubmitted) ResendSent
      else if (r._1 == ResReverted) acc
      else if (r._2 != nonce) ResendMaybe
      else acc)

  /// paid_counterparty.
  pure def paidCounterparty(c: Calls): CounterpartyOpt = match c {
    | Transfer(r) => if (r != 0) Counterparty(r) else NoCounterparty
    | _ => NoCounterparty
  }

  /// settled.
  pure def settled(i: Intent, status: TxStatus): SettleResult =
    if (i.state != Submitted) NotSettled
    else if (status == StAccepted) SettledAs(Accepted)
    else if (status == StRejected or status == StReverted) SettledAs(Rejected)
    else NotSettled

  pure def settledState(r: SettleResult): IntentState = match r {
    | SettledAs(s) => s
    | NotSettled => Submitted
  }

  pure def isSettled(r: SettleResult): bool = r != NotSettled

  // HashLookups

  /// HashLookups::new.
  pure def newLookups(firstId: int, hashes: List[TxHash]): Lookups =
    { firstId: firstId, hashes: hashes, answers: List(), pending: false }

  pure def rawNextId(l: Lookups): int = l.firstId + l.answers.length()

  /// next_id: `first_id + answers.len() as u64` without an overflow guard (wraps).
  pure def lookupNextId(l: Lookups): int = rawNextId(l) % (U64_MAX + 1)

  /// HashLookups::done.
  pure def lookupsDone(l: Lookups): bool = l.answers.length() == l.hashes.length()

  /// HashLookups::result: first answered matching hash, else Unknown.
  pure def lookupResult(l: Lookups, h: TxHash): HashSighting = {
    val ks = l.answers.indices().filter(k => l.hashes.nth(k) == h)
    if (ks.size() == 0) SightUnknown
    else l.answers.nth(ks.fold(l.answers.length(), (m, k) => if (k < m) k else m))
  }

  pure def lookupStatus(slot: LookupsSlot, h: TxHash): HashSighting = match slot {
    | NoLookups => SightUnknown
    | ActiveLookups(l) => lookupResult(l, h)
  }

  /// signed_hash: a sighting of a positive status (accepted / pending / pre-confirmed).
  pure def positiveSighting(s: HashSighting): bool = match s {
    | Sighted(f) => f.seen and Set(StAccepted, StPending, StPreconfirmed).contains(f.status)
    | _ => false
  }

  pure def honestSighting(onchain: TxHash -> TxStatus, h: TxHash): HashSighting =
    if (onchain.keys().contains(h)) Sighted({ status: onchain.get(h), seen: true }) else NotFound

  pure def listOf(s: Set[TxHash]): List[TxHash] = s.fold(List(), (l, h) => l.append(h))

  // ---------------------------------------------------------------------------
  // Request plans (multisig_invoke_plan.rs, multisig_submit_plan.rs)
  // ---------------------------------------------------------------------------

  pure def matchAwaiting(a: Awaited, reply: Reply): Taken = match reply {
    | Rpc(r) =>
        if (r.id == a.id) TakeAnswer({ expect: a.expect, answer: SomeAnswer(r.answer) }) else TakeOutOfOrder
    | TransportFailure(id) =>
        if (id == a.id) TakeAnswer({ expect: a.expect, answer: NoAnswer }) else TakeOutOfOrder
    | Start => TakeOutOfOrder
  }

  /// take_reply: the stage is replaced by Closed before the reply is judged.
  pure def takeReply(stage: Stage, reply: Reply): Taken = match stage {
    | Closed => TakeClosed
    | Fresh => if (reply == Start) TakeStart else TakeOutOfOrder
    | Awaiting(a) => matchAwaiting(a, reply)
  }

  pure def stageOpen(stage: Stage): bool = stage != Closed

  pure def chainOfAnswer(a: Answer): ChainVerdict = match a {
    | AChain(c) => if (c == SEPOLIA) ChainOk else ChainFail(WrongChain)
    | AError => ChainFail(NodeError)
    | _ => ChainFail(PreparationUnavailable)
  }

  /// chain_matches.
  pure def chainVerdict(ans: AnswerOpt): ChainVerdict = match ans {
    | NoAnswer => ChainFail(PreparationUnavailable)
    | SomeAnswer(a) => chainOfAnswer(a)
  }

  pure def answeredChain(ans: AnswerOpt): int = match ans {
    | SomeAnswer(a) => match a {
        | AChain(c) => c
        | _ => 0
      }
    | NoAnswer => 0
  }

  pure def nonceOfAnswer(a: Answer): NonceVerdict = match a {
    | ANonce(n) => NonceOk(n)
    | AError => NonceFail(NodeError)
    | _ => NonceFail(PreparationUnavailable)
  }

  /// felt_result.
  pure def nonceVerdict(ans: AnswerOpt): NonceVerdict = match ans {
    | NoAnswer => NonceFail(PreparationUnavailable)
    | SomeAnswer(a) => nonceOfAnswer(a)
  }

  pure def estimateOfAnswer(a: Answer): EstimateVerdict = match a {
    | AEstimate(k) => if (k == 1) EstimateOk else EstimateFail(PreparationUnavailable)
    | ABoundsHigh => EstimateFail(BoundsOutOfRange)
    | AError => EstimateFail(NodeError)
    | _ => EstimateFail(PreparationUnavailable)
  }

  pure def estimateVerdict(ans: AnswerOpt): EstimateVerdict = match ans {
    | NoAnswer => EstimateFail(PreparationUnavailable)
    | SomeAnswer(a) => estimateOfAnswer(a)
  }

  pure def proofFacts(p: ProofOpt): int = match p {
    | NoProof => 0
    | WithProof(pr) => pr.facts
  }

  /// ProposePlan::ask / request.
  pure def proposeAsk(p: ProposePlan, e: Expect): ProposePlan =
    { ...p, nextId: p.nextId + 1, stage: Awaiting({ id: p.nextId + 1, expect: e }) }

  pure def proposeFreeze(p: ProposePlan): Prepared =
    freeze(ACCOUNT, SEPOLIA, p.nonce, p.calls, proofFacts(p.proof))

  /// ProposePlan::on_reply: chain -> nonce -> single estimate -> freeze.
  pure def proposeOnReply(p: ProposePlan, e: Expect, ans: AnswerOpt): ProposePlan =
    if (e == ExpChain)
      match chainVerdict(ans) {
        | ChainOk => proposeAsk(p, ExpNonce)
        | ChainFail(r) => { ...p, outcome: PlanFailed(r) }
      }
    else if (e == ExpNonce)
      match nonceVerdict(ans) {
        | NonceOk(n) => proposeAsk({ ...p, nonce: n }, ExpEstimate)
        | NonceFail(r) => { ...p, outcome: PlanFailed(r) }
      }
    else
      match estimateVerdict(ans) {
        | EstimateOk => { ...p, outcome: PlanPrepared(proposeFreeze(p)) }
        | EstimateFail(r) => { ...p, outcome: PlanFailed(r) }
      }

  /// ProposePlan::advance.
  pure def proposeAdvance(p: ProposePlan, reply: Reply): ProposePlan = {
    val closed = { ...p, stage: Closed }
    match takeReply(p.stage, reply) {
      | TakeClosed => p
      | TakeOutOfOrder => { ...closed, outcome: PlanOutOfOrder }
      | TakeStart => proposeAsk(closed, ExpChain)
      | TakeAnswer(t) => proposeOnReply(closed, t.expect, t.answer)
    }
  }

  /// ProposePlan::new (record/class/sender checks constant here; calls gate).
  pure def newProposePlan(calls: Calls): ProposePlan =
    { calls: calls, nonce: 0, proof: NoProof, nextId: 0, stage: Fresh, outcome: InProgress }

  /// ProposePlan::with_proof guard.
  pure def proofAcceptable(proof: Proof): bool =
    proof.hasData and proof.facts >= 1 and proof.facts <= MAX_FACT_ID

  /// with_optional_proof: proof facts must match the frozen facts exactly.
  pure def proofMatches(facts: int, proof: ProofOpt): bool = match proof {
    | NoProof => facts == 0
    | WithProof(pr) => facts != 0 and pr.facts == facts and pr.hasData
  }

  pure def submitAsk(sp: SubmitPlan, e: Expect): SubmitPlan =
    { ...sp, nextId: sp.nextId + 1, stage: Awaiting({ id: sp.nextId + 1, expect: e }) }

  /// write_refusal: rate limit by status, gateway refusal only from a known gateway URL.
  pure def writeRefusal(r: RpcReply): Refusal =
    if (r.status == RATE_LIMIT_STATUS) RefuseRate
    else if (r.answer == AGatewayRefused and r.status >= GATEWAY_REFUSAL_STATUS and r.url == GatewayUrl)
      RefuseGateway
    else NoRefusal

  pure def refusalReply(id: int, reply: Reply): Refusal = match reply {
    | Rpc(r) => if (r.id == id and r.status != 0) writeRefusal(r) else NoRefusal
    | _ => NoRefusal
  }

  pure def refusalOf(sp: SubmitPlan, reply: Reply): Refusal = match sp.stage {
    | Awaiting(a) => if (a.expect == ExpWrite) refusalReply(a.id, reply) else NoRefusal
    | _ => NoRefusal
  }

  /// judge_write.
  pure def judgeWriteAnswer(a: Answer, hash: TxHash): PlanOutcome = match a {
    | AFeeExpired => PlanFailed(FeeExpired)
    | AWrite(h) => if (h == hash) PlanSubmitted(h) else PlanFailed(HashMismatch)
    | AError => PlanFailed(NodeError)
    | AIndeterminate => PlanFailed(SubmissionIndeterminate)
    | AMalformed => PlanFailed(SubmissionIndeterminate)
    | _ => PlanFailed(NodeError)
  }

  pure def judgeWrite(ans: AnswerOpt, hash: TxHash): PlanOutcome = match ans {
    | NoAnswer => PlanFailed(SubmissionIndeterminate)
    | SomeAnswer(a) => judgeWriteAnswer(a, hash)
  }

  pure def submitOnReply(sp: SubmitPlan, e: Expect, ans: AnswerOpt, authorized: bool): SubmitPlan =
    if (e == ExpChain)
      match chainVerdict(ans) {
        | ChainOk =>
            if (authorized)
              { ...submitAsk(sp, ExpWrite), writes: sp.writes + 1,
                gate: { chainAnswer: answeredChain(ans), authorized: authorized } }
            else { ...sp, outcome: PlanFailed(Locked) }
        | ChainFail(r) => { ...sp, outcome: PlanFailed(r) }
      }
    else { ...sp, outcome: judgeWrite(ans, sp.hash) }

  /// SubmitPlan::advance.
  pure def submitAdvance(sp: SubmitPlan, reply: Reply, authorized: bool): SubmitPlan = {
    val closed = { ...sp, stage: Closed }
    match refusalOf(sp, reply) {
      | RefuseRate => { ...closed, outcome: PlanFailed(NodeError) }
      | RefuseGateway => { ...closed, outcome: PlanFailed(GatewayRefused) }
      | NoRefusal =>
          match takeReply(sp.stage, reply) {
            | TakeClosed => sp
            | TakeOutOfOrder => { ...closed, outcome: PlanOutOfOrder }
            | TakeStart => submitAsk(closed, ExpChain)
            | TakeAnswer(t) => submitOnReply(closed, t.expect, t.answer, authorized)
          }
    }
  }

  /// Must-enforce: a write reply carries the HTTP status and POST URL.
  pure def writeReplyCarriesMeta(sp: SubmitPlan, reply: Reply): bool = match sp.stage {
    | Awaiting(a) =>
        if (a.expect != ExpWrite) true
        else match reply {
          | Rpc(r) => r.status != 0 and r.url != NoUrl
          | _ => true
        }
    | _ => true
  }

  /// SubmitPlan::new / with_proof (shared with_optional_proof initializer).
  pure def newSubmitPlan(i: Intent, proof: ProofOpt): SubmitPlan =
    { intentId: i.id, hash: i.prepared.hash, proof: proof, nextId: 0, stage: Fresh,
      outcome: InProgress, writes: 0, gate: { chainAnswer: 0, authorized: false } }

  /// SubmitPlan::proof_fee_request: present only for a proof plan.
  pure def proofFeeRequest(sp: SubmitPlan): bool = sp.proof != NoProof

  /// The stale reason the host gives after a fee refusal.
  pure def refusalStaleReason(sp: SubmitPlan, nonce: NonceOpt, prepared: int): StaleReason =
    if (nonceMovedPast(nonce, prepared)) NonceReason
    else if (proofFeeRequest(sp)) ProofReason
    else feeRefusedReason(nonce, prepared)

  // ---------------------------------------------------------------------------
  // Reconciliation (multisig_reconcile.rs)
  // ---------------------------------------------------------------------------

  /// matches_chain: equal threshold and ordered signer GUIDs.
  pure def matchesChain(c: Config, chainCfg: Config): bool = c == chainCfg

  pure def broadcastIn(b: HashOpt, accepted: Set[TxHash]): bool = match b {
    | SomeHash(h) => accepted.contains(h)
    | NoHash => false
  }

  pure def isSelfChange(c: Calls): bool = match c {
    | SelfChange(_) => true
    | _ => false
  }

  pure def changeOf(c: Calls): ConfigChange = match c {
    | SelfChange(ch) => ch
    | _ => SetThreshold(0)
  }

  pure def candidates(held: IntentId -> Intent, accepted: Set[TxHash]): Set[Candidate] =
    held.keys().map(k => held.get(k))
      .filter(i => and {
        i.account == ACCOUNT,
        Set(Submitted, Accepted).contains(i.state),
        broadcastIn(i.broadcast, accepted),
        isSelfChange(i.prepared.calls),
      })
      .map(i => { change: changeOf(i.prepared.calls), nonce: i.prepared.nonce, hash: i.prepared.hash })

  pure def sortByNonce(cs: Set[Candidate]): List[Candidate] =
    range(0, MAX_NONCE + 1).foldl(List(), (l, n) =>
      cs.filter(c => c.nonce == n).fold(l, (acc, c) => acc.append(c)))

  pure def replay(current: Config, l: List[Candidate]): ConfigResult =
    l.foldl(ConfigOk(current), (acc, c) => match acc {
      | ConfigErr => ConfigErr
      | ConfigOk(cfg) => nextConfig(cfg, c.change)
    })

  pure def replayMatches(r: ConfigResult, chainCfg: Config): bool = match r {
    | ConfigOk(c) => matchesChain(c, chainCfg)
    | ConfigErr => false
  }

  pure def configOr(r: ConfigResult, d: Config): Config = match r {
    | ConfigOk(c) => c
    | ConfigErr => d
  }

  pure def hashesOf(l: List[Candidate]): Set[TxHash] = l.foldl(Set(), (s, c) => s.union(Set(c.hash)))

  /// reconcile: shortest matching suffix of nonce-sorted accepted changes; duplicate nonces refuse.
  pure def reconcileResult(current: Config, chainCfg: Config, held: IntentId -> Intent,
                           accepted: Set[TxHash]): ReconcileResult =
    if (matchesChain(current, chainCfg)) NoReconcile
    else {
      val cs = candidates(held, accepted)
      if (cs.map(c => c.nonce).size() < cs.size()) NoReconcile
      else {
        val sorted = sortByNonce(cs)
        val n = sorted.length()
        val best = range(0, n).foldl(-1, (b, s) =>
          if (replayMatches(replay(current, sorted.slice(s, n)), chainCfg)) s else b)
        if (best < 0) NoReconcile
        else Reconciled({
          reconciled: configOr(replay(current, sorted.slice(best, n)), current),
          applied: hashesOf(sorted.slice(best, n)),
        })
      }
    }

  pure def isReconciled(r: ReconcileResult): bool = r != NoReconcile

  pure def reconciliationOf(r: ReconcileResult, current: Config): Reconciliation = match r {
    | Reconciled(x) => x
    | NoReconcile => { reconciled: current, applied: Set() }
  }

  /// stale_on_config: open same-account intents whose snapshot differs from the chain, marked stale.
  pure def staleOnConfig(held: IntentId -> Intent, account: int, chainCfg: Config): Set[Intent] =
    held.keys().map(k => held.get(k))
      .filter(i => i.account == account and Set(Collecting, Ready).contains(i.state) and i.snapshot != chainCfg)
      .map(i => markedStale(i, ConfigReason))

  pure def storeAll(held: IntentId -> Intent, intents: Set[Intent]): IntentId -> Intent =
    intents.fold(held, (m, i) => m.put(i.id, i))

  // ---------------------------------------------------------------------------
  // Environment helpers
  // ---------------------------------------------------------------------------

  pure def applyCallsToConfig(c: Config, calls: Calls): Config = match calls {
    | SelfChange(ch) => configOr(nextConfig(c, ch), c)
    | _ => c
  }

  /// The node includes a received transaction: at the current nonce it is accepted or reverted
  /// (consuming the nonce), otherwise rejected.
  pure def includeTx(e: Env, h: TxHash, outcome: TxStatus): Env =
    if (h.nonce == e.chain.nonce and h.sender == ACCOUNT and h.chain == SEPOLIA)
      { ...e,
        onchain: e.onchain.put(h, outcome),
        chain: { cfg: if (outcome == StAccepted) applyCallsToConfig(e.chain.cfg, h.calls) else e.chain.cfg,
                 nonce: e.chain.nonce + 1 } }
    else { ...e, onchain: e.onchain.put(h, StRejected) }

  pure def unsettledOnChain(onchain: TxHash -> TxStatus, h: TxHash): bool =
    not(onchain.keys().contains(h)) or onchain.get(h) == StPending

  /// A co-signer's or attacker's alteration of a package.
  pure def tamper(p: Package, t: Tamper): Package = {
    val i = p.intent
    val wrongHash = { ...i.prepared.hash, nonce: i.prepared.nonce + 1 }
    match t {
      | ForgeSignature =>
          { ...p, intent: { ...i, sigs: insertSorted(i.sigs.select(s => s.signer != 3), { signer: 3, signs: wrongHash }) } }
      | OutsiderSignature =>
          { ...p, intent: { ...i, sigs: insertSorted(i.sigs.select(s => s.signer != 4), { signer: 4, signs: i.prepared.hash }) } }
      | DuplicateSignature =>
          { ...p, intent: { ...i, sigs: if (i.sigs.length() > 0) i.sigs.append(i.sigs.nth(0)) else i.sigs } }
      | ClaimSubmitted =>
          { ...p, intent: { ...i, state: Submitted, broadcast: SomeHash(i.prepared.hash) } }
      | RemoteSummary(s) => { ...p, intent: { ...i, summary: s } }
      | ChangeNonce =>
          { ...p, intent: { ...i, prepared: freeze(i.prepared.sender, i.prepared.chain, i.prepared.nonce + 1,
                                                    i.prepared.calls, i.prepared.facts) } }
      | RaiseThreshold =>
          { ...p, intent: { ...i, snapshot: { ...i.snapshot, threshold: i.snapshot.threshold + 1 },
                                  state: stateForCount(i.sigs.length(), i.snapshot.threshold + 1) } }
      | ExplicitNull => { ...p, strict: false }
      | UnknownKind => { ...p, kindOk: false }
      | Oversized => { ...p, textLen: MAX_PACKAGE_TEXT + 1 }
      | OtherAccount => {
          val op = freeze(OTHER_ACCOUNT, i.prepared.chain, i.prepared.nonce, i.prepared.calls, i.prepared.facts)
          { ...p, intent: { ...i, account: OTHER_ACCOUNT, id: { account: OTHER_ACCOUNT, hash: op.hash },
                                  prepared: op, sigs: List(), state: Collecting, broadcast: NoHash } }
        }
    }
  }

  // ---------------------------------------------------------------------------
  // Fixtures (tests construct local, ready and stale intents)
  // ---------------------------------------------------------------------------

  pure val PREP_A: Prepared = freeze(ACCOUNT, SEPOLIA, 1, Transfer(5), 0)
  pure val PREP_B: Prepared = freeze(ACCOUNT, SEPOLIA, 1, SelfChange(AddSigner(4)), 0)
  // C and E are two earlier versions of A's calls at nonce 0 (E with proof facts); C was accepted
  // on chain (a co-signer broadcast it), E was rejected.
  pure val PREP_C: Prepared = freeze(ACCOUNT, SEPOLIA, 0, Transfer(5), 0)
  pure val PREP_E: Prepared = freeze(ACCOUNT, SEPOLIA, 0, Transfer(5), 1)
  // F is a later version of A's calls at nonce 1 (proof facts 2) that a co-signer broadcast; the
  // node holds it pending.
  pure val PREP_F: Prepared = freeze(ACCOUNT, SEPOLIA, 1, Transfer(5), 2)
  // D is a co-signer's proposal the wallet does not hold yet.
  pure val PREP_D: Prepared = freeze(ACCOUNT, SEPOLIA, 1, SelfChange(SetThreshold(3)), 0)

  pure val INTENT_A: Intent =
    proposed(ACCOUNT, INITIAL_CONFIG, PREP_A, SUMMARY_TRANSFER)
  pure val INTENT_B: Intent =
    { ...proposed(ACCOUNT, INITIAL_CONFIG, PREP_B, SUMMARY_CHANGE),
      sigs: List({ signer: 1, signs: PREP_B.hash }, { signer: 2, signs: PREP_B.hash }),
      state: Ready }
  pure val INTENT_C: Intent =
    { ...proposed(ACCOUNT, INITIAL_CONFIG, PREP_C, SUMMARY_TRANSFER),
      sigs: List({ signer: 1, signs: PREP_C.hash }, { signer: 3, signs: PREP_C.hash }),
      state: Stale, reason: SomeReason(NonceReason) }
  pure val INTENT_E: Intent =
    { ...proposed(ACCOUNT, INITIAL_CONFIG, PREP_E, SUMMARY_TRANSFER),
      sigs: List({ signer: 2, signs: PREP_E.hash }, { signer: 3, signs: PREP_E.hash }),
      state: Stale, reason: SomeReason(FeeReason) }
  pure val INTENT_F: Intent =
    { ...proposed(ACCOUNT, INITIAL_CONFIG, PREP_F, SUMMARY_TRANSFER),
      sigs: List({ signer: 1, signs: PREP_F.hash }, { signer: 2, signs: PREP_F.hash }),
      state: Stale, reason: SomeReason(ProofReason) }
  pure val REMOTE_B: Intent =
    { ...INTENT_B, sigs: List({ signer: 2, signs: PREP_B.hash }), state: Collecting }
  pure val REMOTE_D: Intent =
    { ...proposed(ACCOUNT, INITIAL_CONFIG, PREP_D, 3), sigs: List({ signer: 3, signs: PREP_D.hash }) }

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------

  // Slot accessors: the actions guard on the slot being present before reading these.
  pure def proposeOf(slot: ProposeSlot): ProposePlan = match slot {
    | ActivePropose(p) => p
    | NoPropose => newProposePlan(MalformedCalls)
  }

  pure def submitOf(slot: SubmitSlot): SubmitPlan = match slot {
    | ActiveSubmit(sp) => sp
    | NoSubmit => newSubmitPlan(INTENT_A, NoProof)
  }

  pure def lookupsOf(slot: LookupsSlot): Lookups = match slot {
    | ActiveLookups(l) => l
    | NoLookups => newLookups(0, List())
  }

  pure def isPrepared(o: PlanOutcome): bool = match o {
    | PlanPrepared(_) => true
    | _ => false
  }

  pure def preparedOf(o: PlanOutcome): Prepared = match o {
    | PlanPrepared(p) => p
    | _ => PREP_A
  }

  pure def isPlanSubmitted(o: PlanOutcome): bool = match o {
    | PlanSubmitted(_) => true
    | _ => false
  }

  pure def isSignOk(r: SignResult): bool = match r {
    | SignOk(_) => true
    | SignErr(_) => false
  }

  var env: Env
  var wallet: Wallet
  var plans: Plans
  var ghost: Ghost

  val heldIntents: Set[Intent] = wallet.held.keys().map(k => wallet.held.get(k))

  // ---------------------------------------------------------------------------
  // Actions: proposal
  // ---------------------------------------------------------------------------

  /// ProposePlan::new(record, calls, config, class, overhead): host builds a fresh plan.
  action ProposePlan_new(calls: Calls): bool = all {
    requireSafeCalls(calls) == SafeCalls,
    plans' = { ...plans, propose: ActivePropose(newProposePlan(calls)) },
    env' = env, wallet' = wallet, ghost' = ghost,
  }

  /// ProposePlan::with_proof(self, proof).
  action ProposePlan_with_proof(proof: Proof): bool = {
    val p = proposeOf(plans.propose)
    all {
      plans.propose != NoPropose,
      p.stage == Fresh,
      proofAcceptable(proof),
      plans' = { ...plans, propose: ActivePropose({ ...p, proof: WithProof(proof) }) },
      env' = env, wallet' = wallet, ghost' = ghost,
    }
  }

  /// ProposePlan::advance(&mut self, reply).
  action ProposePlan_advance(reply: Reply): bool = {
    val p = proposeOf(plans.propose)
    all {
      plans.propose != NoPropose,
      stageOpen(p.stage),
      plans' = { ...plans, propose: ActivePropose(proposeAdvance(p, reply)) },
      env' = env, wallet' = wallet, ghost' = ghost,
    }
  }

  /// SigningIntent::proposed(account_id, config_snapshot, prepared, summary): host stores the
  /// proposal frozen by a finished ProposePlan, summarised by its own review.
  action SigningIntent_proposed(snapshot: Config): bool = {
    val prep = preparedOf(proposeOf(plans.propose).outcome)
    val i = proposed(ACCOUNT, snapshot, prep, reviewSummary(prep.calls))
    all {
      plans.propose != NoPropose,
      isPrepared(proposeOf(plans.propose).outcome),
      wallet' = { ...wallet, held: wallet.held.put(i.id, i) },
      env' = env, plans' = plans, ghost' = ghost,
    }
  }

  // ---------------------------------------------------------------------------
  // Actions: signing, export, import
  // ---------------------------------------------------------------------------

  /// SigningIntent::with_signature(&self, signature): host keeps the returned intent.
  action SigningIntent_with_signature(id: IntentId, sig: Sig): bool = {
    val i = wallet.held.get(id)
    val nxt = applyWithSignature(i, sig)
    all {
      wallet.held.keys().contains(id),
      i.state == Collecting,
      signatureAccepted(i, sig),
      not(holdsSigner(i.sigs, sig.signer)),
      i.sigs.length() < i.snapshot.threshold,
      wallet' = { ...wallet, held: wallet.held.put(id, nxt) },
      ghost' = { ...ghost, lastSign: SignedWith({ before: i, sig: sig, result: nxt }) },
      env' = env, plans' = plans,
    }
  }

  /// SigningIntent::package + IntentPackage::to_json: share a held intent with co-signers.
  action SigningIntent_package(id: IntentId): bool = all {
    wallet.held.keys().contains(id),
    env' = { ...env, packages: env.packages.union(Set(exportPackage(wallet.held.get(id)))) },
    wallet' = wallet, plans' = plans, ghost' = ghost,
  }

  /// Environment: an honest co-signer adds its signature (with_signature on its copy) and re-shares.
  action cosigner_sign(pkg: Package, sig: Sig): bool = all {
    parsePackage(pkg),
    isSignOk(withSignature(pkg.intent, sig)),
    env' = { ...env, packages: env.packages.union(Set(exportPackage(applyWithSignature(pkg.intent, sig)))) },
    wallet' = wallet, plans' = plans, ghost' = ghost,
  }

  /// Environment: an untrusted package is altered (forged/duplicate signatures, lifecycle claims,
  /// remote summary, inconsistent snapshot or transaction, nulls, unknown kind, oversize).
  action tamper_package(pkg: Package, t: Tamper): bool = all {
    env' = { ...env, packages: env.packages.union(Set(tamper(pkg, t))) },
    wallet' = wallet, plans' = plans, ghost' = ghost,
  }

  /// IntentPackage::parse then import_intent(package, read, nonce, wallet); the host stores Ok.
  action import_intent(pkg: Package, read: AuthorityRead, nonce: NonceRead, trusted: Set[int]): bool = {
    val incoming = deriveImported(pkg.intent)
    val stored = storedFor(wallet.held, incoming.id)
    val result = importIntent(pkg.intent, read, nonce, stored, wallet.recordConfig, trusted)
    val nxt = importedIntent(result, incoming)
    all {
      pkg.textLen <= MAX_PACKAGE_TEXT,
      parsePackage(pkg),
      read.fresh,
      nonce.address == ACCOUNT,
      reviewInputsComplete(trusted),
      isImportOk(result),
      wallet' = { ...wallet, held: wallet.held.put(nxt.id, nxt) },
      ghost' = { ...ghost, lastImport: Imported({ raw: pkg.intent, read: read, nonce: nonce, stored: stored, result: nxt }) },
      env' = env, plans' = plans,
    }
  }

  // ---------------------------------------------------------------------------
  // Actions: staleness, submission
  // ---------------------------------------------------------------------------

  /// stale_on_config(intents, account_id, chain): host stores every returned marked intent.
  action stale_on_config(observed: Config): bool = all {
    wallet' = { ...wallet, held: storeAll(wallet.held, staleOnConfig(wallet.held, ACCOUNT, observed)) },
    env' = env, plans' = plans, ghost' = ghost,
  }

  /// SigningIntent::marked_stale after a submission refused for its fee: the host names the reason
  /// (nonce_moved_past -> Nonce, a proof plan -> Proof, otherwise fee_refused_reason).
  action SigningIntent_marked_stale(nonce: NonceOpt): bool = {
    val sp = submitOf(plans.submit)
    val i = wallet.held.get(sp.intentId)
    all {
      plans.submit != NoSubmit,
      sp.outcome == PlanFailed(FeeExpired),
      wallet.held.keys().contains(sp.intentId),
      wallet' = { ...wallet, held: wallet.held.put(sp.intentId, markedStale(i, refusalStaleReason(sp, nonce, i.prepared.nonce))) },
      env' = env, plans' = plans, ghost' = ghost,
    }
  }

  /// SubmitPlan::new / SubmitPlan::with_proof over a held intent.
  action SubmitPlan_new(id: IntentId, proof: ProofOpt): bool = {
    val i = wallet.held.get(id)
    all {
      wallet.held.keys().contains(id),
      checkedProofFacts(i.prepared.facts),
      proofMatches(i.prepared.facts, proof),
      preparedValid(i.prepared),
      signatureFeltsOk(i.sigs, i.snapshot),
      Set(Ready, Stale, Submitted).contains(i.state),
      isValid(i),
      plans' = { ...plans, submit: ActiveSubmit(newSubmitPlan(i, proof)) },
      env' = env, wallet' = wallet, ghost' = ghost,
    }
  }

  /// SubmitPlan::advance(&mut self, reply, authorized); an emitted write reaches the node's inbox.
  action SubmitPlan_advance(reply: Reply, authorized: bool): bool = {
    val sp = submitOf(plans.submit)
    val nxt = submitAdvance(sp, reply, authorized)
    all {
      plans.submit != NoSubmit,
      stageOpen(sp.stage),
      writeReplyCarriesMeta(sp, reply),
      plans' = { ...plans, submit: ActiveSubmit(nxt) },
      env' = { ...env, emitted: if (nxt.writes > sp.writes) env.emitted.union(Set(sp.hash)) else env.emitted },
      ghost' = { ...ghost, sighted: if (isPlanSubmitted(nxt.outcome)) ghost.sighted.union(Set(sp.hash)) else ghost.sighted },
      wallet' = wallet,
    }
  }

  /// Host: persist a submission the plan reported Submitted (Ready -> Submitted with broadcast hash).
  action persist_submitted: bool = {
    val sp = submitOf(plans.submit)
    val i = wallet.held.get(sp.intentId)
    all {
      plans.submit != NoSubmit,
      sp.outcome == PlanSubmitted(sp.hash),
      wallet.held.keys().contains(sp.intentId),
      wallet' = { ...wallet, held: wallet.held.put(sp.intentId, { ...i, state: Submitted, broadcast: SomeHash(sp.hash) }) },
      env' = env, plans' = plans, ghost' = ghost,
    }
  }

  // ---------------------------------------------------------------------------
  // Actions: stale hash lookups and recovery
  // ---------------------------------------------------------------------------

  /// HashLookups::new(first_id, hashes) over the stale versions of `calls` that need a lookup.
  action HashLookups_new(firstId: int, calls: Calls): bool = all {
    plans' = { ...plans, lookups: ActiveLookups(newLookups(firstId, listOf(staleVersions(wallet.held, ACCOUNT, calls).filter(i => needsLookup(i)).map(i => i.prepared.hash)))) },
    env' = env, wallet' = wallet, ghost' = ghost,
  }

  /// HashLookups::next_request(&mut self): repeats the pending request; id may wrap.
  action HashLookups_next_request: bool = {
    val l = lookupsOf(plans.lookups)
    all {
      plans.lookups != NoLookups,
      l.answers.length() < l.hashes.length(),
      plans' = { ...plans, lookups: ActiveLookups({ ...l, pending: true }) },
      ghost' = { ...ghost, idWrapped: ghost.idWrapped or rawNextId(l) > U64_MAX },
      env' = env, wallet' = wallet,
    }
  }

  /// HashLookups::accept(&mut self, id, answer).
  action HashLookups_accept(id: int, answer: HashSighting): bool = {
    val l = lookupsOf(plans.lookups)
    all {
      plans.lookups != NoLookups,
      l.pending,
      id == lookupNextId(l),
      plans' = { ...plans, lookups: ActiveLookups({ ...l, pending: false, answers: l.answers.append(answer) }) },
      ghost' = { ...ghost, sighted: if (positiveSighting(answer)) ghost.sighted.union(Set(l.hashes.nth(l.answers.length()))) else ghost.sighted },
      env' = env, wallet' = wallet,
    }
  }

  /// recover_stale(intent, chain, nonce) with a hash sighting (a lookup result or a status read);
  /// the host applies the returned store.
  action recover_stale(id: IntentId, sight: HashSighting, nonce: NonceOpt): bool = {
    val i = wallet.held.get(id)
    val rec = recoverStale(i, sight, nonce)
    all {
      wallet.held.keys().contains(id),
      hasStore(rec),
      wallet' = { ...wallet, held: wallet.held.put(id, storedOr(rec.store, i)) },
      ghost' = { ...ghost, sighted: if (positiveSighting(sight)) ghost.sighted.union(Set(i.prepared.hash)) else ghost.sighted },
      env' = env, plans' = plans,
    }
  }

  /// settled(intent, status): host applies the settled state.
  action settle(id: IntentId, status: TxStatus): bool = {
    val i = wallet.held.get(id)
    val r = settled(i, status)
    all {
      wallet.held.keys().contains(id),
      isSettled(r),
      wallet' = { ...wallet, held: wallet.held.put(id, { ...i, state: settledState(r) }) },
      env' = env, plans' = plans, ghost' = ghost,
    }
  }

  /// reconcile(record, current, chain, intents, accepted, class): host stores the reconciled config.
  action reconcile(current: Config, accepted: Set[TxHash]): bool = {
    val r = reconcileResult(current, env.chain.cfg, wallet.held, accepted)
    val x = reconciliationOf(r, current)
    all {
      current == wallet.recordConfig,
      accepted.subseteq(env.onchain.keys().filter(h => env.onchain.get(h) == StAccepted)),
      isReconciled(r),
      wallet' = { ...wallet, recordConfig: x.reconciled },
      ghost' = { ...ghost, lastReconcile: ReconcileRun({
        current: current, chainCfg: env.chain.cfg, accepted: accepted,
        candidates: candidates(wallet.held, accepted), reconciled: x.reconciled, applied: x.applied }) },
      env' = env, plans' = plans,
    }
  }

  // ---------------------------------------------------------------------------
  // Actions: environment (chain, co-signers)
  // ---------------------------------------------------------------------------

  /// The node includes (accepted / reverted) or rejects an emitted transaction.
  action chain_includes(h: TxHash, outcome: TxStatus): bool = all {
    env.emitted.contains(h),
    unsettledOnChain(env.onchain, h),
    env' = includeTx(env, h, outcome),
    wallet' = wallet, plans' = plans, ghost' = ghost,
  }

  /// Another transaction of the account consumes the nonce.
  action external_nonce_bump: bool = all {
    env.chain.nonce < MAX_NONCE,
    env' = { ...env, chain: { ...env.chain, nonce: env.chain.nonce + 1 } },
    wallet' = wallet, plans' = plans, ghost' = ghost,
  }

  /// A co-signer broadcasts a fully signed package on its own.
  action cosigner_broadcasts(pkg: Package): bool = all {
    parsePackage(pkg),
    pkg.intent.sigs.length() == pkg.intent.snapshot.threshold,
    env' = { ...env, emitted: env.emitted.union(Set(pkg.intent.prepared.hash)) },
    wallet' = wallet, plans' = plans, ghost' = ghost,
  }

  // ---------------------------------------------------------------------------
  // init / step
  // ---------------------------------------------------------------------------

  action init: bool = all {
    env' = {
      chain: { cfg: INITIAL_CONFIG, nonce: 1 },
      onchain: Map(PREP_C.hash -> StAccepted, PREP_E.hash -> StRejected, PREP_F.hash -> StPending),
      emitted: Set(PREP_C.hash, PREP_E.hash, PREP_F.hash, PREP_B.hash),
      packages: Set(exportPackage(INTENT_A), exportPackage(REMOTE_B), exportPackage(REMOTE_D)),
    },
    wallet' = {
      held: Map(INTENT_A.id -> INTENT_A, INTENT_B.id -> INTENT_B, INTENT_C.id -> INTENT_C,
                INTENT_E.id -> INTENT_E, INTENT_F.id -> INTENT_F),
      recordConfig: INITIAL_CONFIG,
    },
    plans' = { propose: ActivePropose(newProposePlan(Transfer(5))), submit: NoSubmit, lookups: NoLookups },
    ghost' = { lastImport: NoImport, lastSign: NoSignature, lastReconcile: NoReconcileRun,
               sighted: Set(), idWrapped: false },
  }

  pure def answerSet(nonce: int, hash: TxHash): Set[Answer] = Set(
    AChain(SEPOLIA), AChain(MAINNET), ANonce(nonce), ANonce(nonce + 1), AEstimate(1), AEstimate(2),
    ABoundsHigh, AWrite(hash), AWrite({ ...hash, nonce: hash.nonce + 1 }), AError, AFeeExpired,
    AIndeterminate, AMalformed, AGatewayRefused
  )

  pure def replySet(id: int, nonce: int, hash: TxHash): Set[Reply] =
    Set(Start, TransportFailure(id), Rpc({ id: id + 1, answer: AError, status: HTTP_OK, url: GatewayUrl }),
        Rpc({ id: id, answer: AGatewayRefused, status: GATEWAY_REFUSAL_STATUS, url: GatewayUrl }),
        Rpc({ id: id, answer: AGatewayRefused, status: GATEWAY_REFUSAL_STATUS, url: OtherUrl }),
        Rpc({ id: id, answer: AError, status: RATE_LIMIT_STATUS, url: GatewayUrl }),
        Rpc({ id: id, answer: AWrite(hash), status: 0, url: NoUrl }))
      .union(answerSet(nonce, hash).map(a => Rpc({ id: id, answer: a, status: HTTP_OK, url: GatewayUrl })))

  pure def honestAnswer(e: Expect, nonce: int, hash: TxHash): Answer = match e {
    | ExpChain => AChain(SEPOLIA)
    | ExpNonce => ANonce(nonce)
    | ExpEstimate => AEstimate(1)
    | ExpWrite => AWrite(hash)
  }

  pure def honestReply(stage: Stage, nonce: int, hash: TxHash): Reply = match stage {
    | Awaiting(a) => Rpc({ id: a.id, answer: honestAnswer(a.expect, nonce, hash), status: HTTP_OK, url: GatewayUrl })
    | _ => Start
  }

  /// Well-formed replies with the awaited id that the stage judges as a failure.
  pure def stageFailures(stage: Stage, hash: TxHash): Set[Reply] = match stage {
    | Awaiting(a) => {
        val answers = match a.expect {
          | ExpChain => Set(AChain(MAINNET), AError, AMalformed)
          | ExpNonce => Set(AError, AMalformed)
          | ExpEstimate => Set(AEstimate(2), ABoundsHigh, AError)
          | ExpWrite => Set(AFeeExpired, AIndeterminate, AWrite({ ...hash, nonce: hash.nonce + 1 }), AError)
        }
        answers.map(x => Rpc({ id: a.id, answer: x, status: HTTP_OK, url: GatewayUrl }))
          .union(Set(TransportFailure(a.id),
                     Rpc({ id: a.id, answer: AGatewayRefused, status: GATEWAY_REFUSAL_STATUS, url: GatewayUrl }),
                     Rpc({ id: a.id, answer: AError, status: RATE_LIMIT_STATUS, url: GatewayUrl })))
      }
    | _ => Set(Start)
  }

  pure def sigChoices(i: Intent): Set[Sig] =
    SIGNERS.map(g => { signer: g, signs: i.prepared.hash })
      .union(SIGNERS.map(g => { signer: g, signs: { ...i.prepared.hash, nonce: i.prepared.nonce + 1 } }))

  pure def readChoices(chainCfg: Config): Set[AuthorityRead] = Set(
    { address: ACCOUNT, network: SEPOLIA, available: true, cfg: chainCfg, fresh: true },
    { address: ACCOUNT, network: SEPOLIA, available: true, cfg: INITIAL_CONFIG, fresh: false },
    { address: OTHER_ACCOUNT, network: SEPOLIA, available: true, cfg: chainCfg, fresh: true },
    { address: ACCOUNT, network: MAINNET, available: true, cfg: chainCfg, fresh: true },
    { address: ACCOUNT, network: SEPOLIA, available: false, cfg: chainCfg, fresh: true }
  )

  pure def nonceChoices(n: int): Set[NonceRead] = Set(
    { address: ACCOUNT, value: n }, { address: ACCOUNT, value: n + 1 },
    { address: ACCOUNT, value: if (n > 0) n - 1 else 0 }, { address: OTHER_ACCOUNT, value: n }
  )

  pure def nonceOptChoices(n: int): Set[NonceOpt] = Set(NoNonce, SomeNonce(n), SomeNonce(n + 1))

  pure def sightingChoices(honest: HashSighting): Set[HashSighting] =
    Set(honest, SightUnknown, NotFound, Sighted({ status: StPending, seen: false }))

  pure def proposeStage(slot: ProposeSlot): Stage = match slot {
    | ActivePropose(p) => p.stage
    | NoPropose => Closed
  }

  pure def proposeNextId(slot: ProposeSlot): int = match slot {
    | ActivePropose(p) => p.nextId
    | NoPropose => 0
  }

  pure def submitStage(slot: SubmitSlot): Stage = match slot {
    | ActiveSubmit(sp) => sp.stage
    | NoSubmit => Closed
  }

  pure def submitNextId(slot: SubmitSlot): int = match slot {
    | ActiveSubmit(sp) => sp.nextId
    | NoSubmit => 0
  }

  pure def submitHash(slot: SubmitSlot): TxHash = match slot {
    | ActiveSubmit(sp) => sp.hash
    | NoSubmit => PREP_A.hash
  }

  pure def lookupsPending(slot: LookupsSlot): bool = match slot {
    | ActiveLookups(l) => l.pending
    | NoLookups => false
  }

  pure def pendingLookupHash(slot: LookupsSlot): TxHash = match slot {
    | ActiveLookups(l) => if (l.answers.length() < l.hashes.length()) l.hashes.nth(l.answers.length()) else PREP_A.hash
    | NoLookups => PREP_A.hash
  }

  pure def lookupsIdle(slot: LookupsSlot): bool = match slot {
    | ActiveLookups(l) => lookupsDone(l)
    | NoLookups => true
  }

  pure def lookupIdChoices(slot: LookupsSlot): Set[int] = match slot {
    | ActiveLookups(l) => Set(lookupNextId(l), lookupNextId(l) + 1)
    | NoLookups => Set(0)
  }

  pure def planFinished(stage: Stage): bool = stage == Closed

  action step: bool = any {
    // proposal: the host drives one plan at a time
    any {
      all {
        planFinished(proposeStage(plans.propose)),
        nondet calls = CALLS.oneOf()
        ProposePlan_new(calls),
      },
      all {
        proposeStage(plans.propose) == Fresh,
        nondet proof = PROPOSE_PROOFS.oneOf()
        ProposePlan_with_proof(proof),
      },
      all {
        stageOpen(proposeStage(plans.propose)),
        nondet mode = 0.to(4).oneOf()
        nondet reply = (if (mode > 2) Set(honestReply(proposeStage(plans.propose), env.chain.nonce, PREP_A.hash))
                        else if (mode > 0) stageFailures(proposeStage(plans.propose), PREP_A.hash)
                        else replySet(proposeNextId(plans.propose), env.chain.nonce, PREP_A.hash)).oneOf()
        ProposePlan_advance(reply),
      },
      {
        nondet snapshot = Set(env.chain.cfg, wallet.recordConfig, { threshold: 0, guids: Set(1) }).oneOf()
        SigningIntent_proposed(snapshot)
      },
    },
    // local signing
    {
      nondet id = wallet.held.keys().oneOf()
      nondet sig = sigChoices(wallet.held.get(id)).oneOf()
      SigningIntent_with_signature(id, sig)
    },
    // sharing with co-signers and importing their packages
    any {
      {
        nondet id = wallet.held.keys().oneOf()
        all {
          not(env.packages.contains(exportPackage(wallet.held.get(id)))),
          SigningIntent_package(id),
        }
      },
      {
        nondet pkg = env.packages.oneOf()
        all {
          parsePackage(pkg),
          nondet sig = sigChoices(pkg.intent).oneOf()
          cosigner_sign(pkg, sig),
        }
      },
      all {
        env.packages.size() < 7,
        nondet pkg = env.packages.oneOf()
        nondet t = TAMPERS.oneOf()
        tamper_package(pkg, t),
      },
      {
        nondet pkg = env.packages.oneOf()
        all {
          pkg.textLen <= MAX_PACKAGE_TEXT,
          parsePackage(pkg),
          nondet read = readChoices(env.chain.cfg).oneOf()
          nondet nonce = nonceChoices(env.chain.nonce).oneOf()
          nondet trusted = Set(TRUSTED, Set()).oneOf()
          import_intent(pkg, read, nonce, trusted),
        }
      },
      {
        nondet pkg = env.packages.oneOf()
        cosigner_broadcasts(pkg)
      },
    },
    // submission: one plan at a time
    any {
      all {
        planFinished(submitStage(plans.submit)),
        nondet id = wallet.held.keys().oneOf()
        nondet proof = SUBMIT_PROOFS.oneOf()
        SubmitPlan_new(id, proof),
      },
      all {
        stageOpen(submitStage(plans.submit)),
        nondet authorized = Set(true, false).oneOf()
        nondet mode = 0.to(4).oneOf()
        nondet reply = (if (mode > 2) Set(honestReply(submitStage(plans.submit), env.chain.nonce, submitHash(plans.submit)))
                        else if (mode > 0) stageFailures(submitStage(plans.submit), submitHash(plans.submit))
                        else replySet(submitNextId(plans.submit), env.chain.nonce, submitHash(plans.submit))).oneOf()
        SubmitPlan_advance(reply, authorized),
      },
      persist_submitted,
      {
        nondet nonce = nonceOptChoices(env.chain.nonce).oneOf()
        SigningIntent_marked_stale(nonce)
      },
    },
    // staleness, lookups, recovery, settlement, reconciliation
    any {
      {
        nondet observed = Set(env.chain.cfg, wallet.recordConfig).oneOf()
        all {
          staleOnConfig(wallet.held, ACCOUNT, observed).size() > 0,
          stale_on_config(observed),
        }
      },
      all {
        lookupsIdle(plans.lookups),
        nondet firstId = Set(1, U64_MAX).oneOf()
        nondet calls = heldIntents.map(i => i.prepared.calls).oneOf()
        HashLookups_new(firstId, calls),
      },
      all {
        not(lookupsPending(plans.lookups)),
        HashLookups_next_request,
      },
      all {
        lookupsPending(plans.lookups),
        nondet id = lookupIdChoices(plans.lookups).oneOf()
        nondet answer = sightingChoices(honestSighting(env.onchain, pendingLookupHash(plans.lookups))).oneOf()
        HashLookups_accept(id, answer),
      },
      {
        nondet id = wallet.held.keys().oneOf()
        all {
          wallet.held.get(id).state == Stale,
          nondet sight = sightingChoices(honestSighting(env.onchain, wallet.held.get(id).prepared.hash))
                           .union(Set(lookupStatus(plans.lookups, wallet.held.get(id).prepared.hash))).oneOf()
          nondet nonce = nonceOptChoices(env.chain.nonce).oneOf()
          recover_stale(id, sight, nonce),
        }
      },
      {
        nondet id = wallet.held.keys().oneOf()
        nondet status = ALL_STATUSES.oneOf()
        settle(id, status)
      },
      {
        val acceptedNow = env.onchain.keys().filter(h => env.onchain.get(h) == StAccepted)
        nondet current = Set(wallet.recordConfig, env.chain.cfg).oneOf()
        nondet accepted = Set(acceptedNow, acceptedNow.union(Set(PREP_A.hash)), Set()).oneOf()
        reconcile(current, accepted)
      },
    },
    // chain
    any {
      all {
        env.emitted.size() > 0,
        nondet h = env.emitted.oneOf()
        nondet outcome = Set(StAccepted, StReverted).oneOf()
        chain_includes(h, outcome),
      },
      external_nonce_bump,
    },
  }

  // ---------------------------------------------------------------------------
  // Invariants
  // ---------------------------------------------------------------------------

  /// A held signature by a non-member or over another hash would let the wallet submit with authority the multisig never granted.
  invariant held_signatures_are_member_signatures_over_hash: bool =
    heldIntents.forall(i => i.sigs.indices().forall(k =>
      i.snapshot.guids.contains(i.sigs.nth(k).signer) and i.sigs.nth(k).signs == i.prepared.hash))

  /// A duplicated or out-of-order signer would count one co-signer twice toward the threshold.
  invariant held_signers_strictly_ordered: bool =
    heldIntents.forall(i => ascending(i.sigs))

  /// More signatures than the threshold would produce a transaction the account contract rejects.
  invariant held_signature_count_within_threshold: bool =
    heldIntents.forall(i => i.sigs.length() <= i.snapshot.threshold)

  /// A lifecycle state inconsistent with its signature count or broadcast hash would show the user a wrong status.
  invariant held_lifecycle_consistent: bool =
    heldIntents.forall(i => lifecycleValid(i))

  /// A summary other than the wallet's own review would let a co-signer describe a payment the user never reviewed.
  invariant held_summary_is_local_review: bool =
    heldIntents.forall(i => i.summary == reviewSummary(i.prepared.calls))

  /// An intent shown as sent without a positive sighting would make the user believe an unsent transaction was broadcast.
  invariant broadcast_claims_follow_positive_sighting: bool =
    heldIntents.forall(i =>
      Set(Submitted, Accepted, Rejected).contains(i.state) implies ghost.sighted.contains(i.prepared.hash))

  /// A settled state disagreeing with the chain would report a payment as done or failed when it was not.
  invariant settled_state_matches_chain: bool =
    heldIntents.forall(i => and {
      i.state == Accepted implies (env.onchain.keys().contains(i.prepared.hash) and env.onchain.get(i.prepared.hash) == StAccepted),
      i.state == Rejected implies (env.onchain.keys().contains(i.prepared.hash) and Set(StRejected, StReverted).contains(env.onchain.get(i.prepared.hash))),
    })

  /// An imported intent at a nonce other than the one read would collect signatures for a transaction that can never execute.
  invariant import_nonce_was_current: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => m.nonce.value == m.result.prepared.nonce
  }

  /// An import validated against another account's, network's or an unavailable authority would trust signers the account does not have.
  invariant import_read_targets_record_authority: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => m.read.address == ACCOUNT and m.read.network == SEPOLIA and m.read.available
  }

  /// An imported snapshot differing from the chain authority would let signatures of removed signers count.
  invariant import_snapshot_matched_authority: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => m.read.cfg == m.raw.snapshot
  }

  /// An imported intent bound to another account or chain would be stored under the wrong wallet record.
  invariant import_record_matches_account: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => and {
        m.result.account == ACCOUNT,
        m.result.prepared.sender == ACCOUNT,
        m.result.prepared.chain == SEPOLIA,
      }
  }

  /// Merging a different frozen transaction into a stored id would attach signatures to a transaction the user did not review.
  invariant import_stored_same_transaction: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => match m.stored {
        | Stored(st) => st.prepared == m.result.prepared
        | NoStored => true
      }
  }

  /// An import result that may not replace the stored intent would drop signatures or regress the lifecycle.
  invariant import_result_may_replace_stored: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => match m.stored {
        | Stored(st) => canReplace(st, m.result)
        | NoStored => true
      }
  }

  /// A remote summary surviving import would show the user the co-signer's description instead of the wallet's review.
  invariant import_summary_from_local_review: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => match m.stored {
        | Stored(st) => m.result.summary == st.summary
        | NoStored => m.result.summary == reviewSummary(m.result.prepared.calls)
      }
  }

  /// A fresh import keeping remote lifecycle claims would mark an unsent transaction as submitted.
  invariant import_discards_remote_lifecycle: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => match m.stored {
        | Stored(_) => true
        | NoStored => and {
            m.result.broadcast == NoHash,
            m.result.outcome == NoOutcome,
            m.result.reason == NoReason,
            m.result.state == stateForCount(m.result.sigs.length(), m.result.snapshot.threshold),
          }
      }
  }

  /// A merge replacing the stored snapshot or losing stored signatures would change who may authorize the transaction.
  invariant import_merge_keeps_stored_snapshot_and_signatures: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => match m.stored {
        | Stored(st) => and {
            m.result.snapshot == st.snapshot,
            isSubsequence(st.sigs, m.result.sigs),
            not(Set(Collecting, Ready).contains(st.state)) implies m.result == st,
          }
        | NoStored => true
      }
  }

  /// An import result that is not fully valid would be persisted and later submitted.
  invariant import_result_is_valid: bool = match ghost.lastImport {
    | NoImport => true
    | Imported(m) => isValid(m.result)
  }

  /// A signature added out of GUID order, to a non-collecting intent, or without updating readiness would break submission.
  invariant signature_added_in_guid_order: bool = match ghost.lastSign {
    | NoSignature => true
    | SignedWith(m) => and {
        m.before.state == Collecting,
        m.result.sigs.length() == m.before.sigs.length() + 1,
        ascending(m.result.sigs),
        holdsSigner(m.result.sigs, m.sig.signer),
        isSubsequence(m.before.sigs, m.result.sigs),
        (m.result.state == Ready) iff (m.result.sigs.length() == m.result.snapshot.threshold),
        Set(Collecting, Ready).contains(m.result.state),
      }
  }

  /// A submission plan emitting more than one write could broadcast the same effect twice.
  invariant submit_emits_at_most_one_write: bool = match plans.submit {
    | NoSubmit => true
    | ActiveSubmit(sp) => sp.writes <= 1
  }

  /// A write emitted before the chain check or without authorization would broadcast on the wrong network or while locked.
  invariant submit_write_follows_chain_and_authorization: bool = match plans.submit {
    | NoSubmit => true
    | ActiveSubmit(sp) => sp.writes > 0 implies (sp.gate.chainAnswer == SEPOLIA and sp.gate.authorized)
  }

  /// A Submitted outcome naming another hash would track a transaction the wallet did not send.
  invariant submit_success_reports_frozen_hash: bool = match plans.submit {
    | NoSubmit => true
    | ActiveSubmit(sp) => match sp.outcome {
        | PlanSubmitted(h) => h == sp.hash
        | _ => true
      }
  }

  /// A proposal frozen at another nonce or with invalid fields would collect signatures for an unexecutable transaction.
  invariant proposal_frozen_at_replied_nonce: bool = match plans.propose {
    | NoPropose => true
    | ActivePropose(p) => match p.outcome {
        | PlanPrepared(prep) => prep.nonce == p.nonce and prep.calls == p.calls and preparedValid(prep)
        | _ => true
      }
  }

  /// A plan left open after a final outcome would accept a further reply and act twice.
  invariant finished_plans_are_closed: bool = and {
    match plans.propose {
      | NoPropose => true
      | ActivePropose(p) => p.outcome != InProgress implies p.stage == Closed
    },
    match plans.submit {
      | NoSubmit => true
      | ActiveSubmit(sp) => sp.outcome != InProgress implies sp.stage == Closed
    },
  }

  /// More answers than hashes, or a pending request with nothing left to ask, would attribute a status to the wrong hash.
  invariant lookup_answers_bounded: bool = match plans.lookups {
    | NoLookups => true
    | ActiveLookups(l) => l.answers.length() <= l.hashes.length() and (l.pending implies l.answers.length() < l.hashes.length())
  }

  /// A reconciled authority built from unaccepted changes or not matching the chain would trust the wrong signer set.
  invariant reconcile_applies_accepted_changes_matching_chain: bool = match ghost.lastReconcile {
    | NoReconcileRun => true
    | ReconcileRun(m) => m.applied.subseteq(m.accepted) and m.reconciled == m.chainCfg
  }

  /// Reconciling over two accepted changes at one nonce would pick an arbitrary order and possibly the wrong authority.
  invariant reconcile_refuses_duplicate_nonces: bool = match ghost.lastReconcile {
    | NoReconcileRun => true
    | ReconcileRun(m) => m.candidates.map(c => c.nonce).size() == m.candidates.size()
  }

  // ---------------------------------------------------------------------------
  // Observations
  // ---------------------------------------------------------------------------

  /// A local signature brought an intent to its threshold.
  observation intent_became_ready: bool = match ghost.lastSign {
    | SignedWith(m) => m.result.state == Ready
    | NoSignature => false
  }

  /// An import merged at least one new co-signer signature into a stored intent.
  observation import_merged_new_signature: bool = match ghost.lastImport {
    | NoImport => false
    | Imported(m) => match m.stored {
        | Stored(st) => m.result.sigs.length() > st.sigs.length()
        | NoStored => false
      }
  }

  /// An import created an intent the wallet did not hold.
  observation import_created_new_intent: bool = match ghost.lastImport {
    | NoImport => false
    | Imported(m) => m.stored == NoStored
  }

  /// A re-import of a finished or stale local intent returned it unchanged.
  observation import_kept_closed_intent: bool = match ghost.lastImport {
    | NoImport => false
    | Imported(m) => match m.stored {
        | Stored(st) => not(Set(Collecting, Ready).contains(st.state))
        | NoStored => false
      }
  }

  /// An open intent was marked stale because the authority changed.
  observation intent_stale_on_config: bool =
    heldIntents.exists(i => i.state == Stale and i.reason == SomeReason(ConfigReason))

  /// A stale intent was recovered as submitted after a positive hash sighting.
  observation stale_intent_recovered_submitted: bool =
    heldIntents.exists(i => i.state == Submitted and i.reason != NoReason)

  /// An intent submitted by the wallet's own plan was persisted as submitted.
  observation intent_submitted_by_plan: bool =
    heldIntents.exists(i => i.state == Submitted and i.reason == NoReason)

  /// A submitted intent settled as accepted.
  observation intent_settled_accepted: bool = heldIntents.exists(i => i.state == Accepted)

  /// A payment to a counterparty is held as submitted while an earlier stale version of the same calls
  /// at another nonce is unresolved, so resend warns it may already be sent.
  observation resend_warns_unconfirmed: bool =
    heldIntents.exists(i => and {
      i.state == Submitted,
      paidCounterparty(i.prepared.calls) != NoCounterparty,
      resend(staleVersions(wallet.held, ACCOUNT, i.prepared.calls)
               .map(v => (recoverStale(v, lookupStatus(plans.lookups, v.prepared.hash), NoNonce).resolution, v.prepared.nonce))
               .fold(List(), (l, r) => l.append(r)), i.prepared.nonce) == ResendMaybe,
    })

  /// A submitted intent settled as rejected.
  observation intent_settled_rejected: bool = heldIntents.exists(i => i.state == Rejected)

  /// A stale intent recorded that its transaction reverted.
  observation stale_outcome_reverted: bool =
    heldIntents.exists(i => i.outcome == SomeOutcome(OutReverted))

  /// A stale intent recorded a rejection (nonce used or unused).
  observation stale_outcome_rejected: bool =
    heldIntents.exists(i => i.outcome == SomeOutcome(OutRejected) or i.outcome == SomeOutcome(OutRejectedNonceUnused))

  /// A proposal froze a prepared transaction.
  observation proposal_prepared: bool = match plans.propose {
    | ActivePropose(p) => match p.outcome {
        | PlanPrepared(_) => true
        | _ => false
      }
    | NoPropose => false
  }

  /// A proposal was closed by an out-of-order reply.
  observation proposal_closed_out_of_order: bool = match plans.propose {
    | ActivePropose(p) => p.outcome == PlanOutOfOrder
    | NoPropose => false
  }

  /// A proposal failed on a judged reply (wrong chain, node error, bounds, unavailable).
  observation proposal_failed: bool = match plans.propose {
    | ActivePropose(p) => match p.outcome {
        | PlanFailed(_) => true
        | _ => false
      }
    | NoPropose => false
  }

  /// A submission was accepted by the node with the frozen hash.
  observation submission_completed: bool = match plans.submit {
    | ActiveSubmit(sp) => match sp.outcome {
        | PlanSubmitted(_) => true
        | _ => false
      }
    | NoSubmit => false
  }

  /// A submission stopped because the wallet was locked after the chain check.
  observation submission_locked: bool = match plans.submit {
    | ActiveSubmit(sp) => sp.outcome == PlanFailed(Locked)
    | NoSubmit => false
  }

  /// A submission's write was refused by a known gateway or rate limit.
  observation submission_refused: bool = match plans.submit {
    | ActiveSubmit(sp) => sp.outcome == PlanFailed(GatewayRefused) or (sp.writes > 0 and sp.outcome == PlanFailed(NodeError))
    | NoSubmit => false
  }

  /// A submission's write ended uncertain or with a foreign hash: it may already have reached the node.
  observation submission_uncertain: bool = match plans.submit {
    | ActiveSubmit(sp) => sp.outcome == PlanFailed(SubmissionIndeterminate) or sp.outcome == PlanFailed(HashMismatch)
    | NoSubmit => false
  }

  /// A submission was refused because its fee bounds expired.
  observation submission_fee_expired: bool = match plans.submit {
    | ActiveSubmit(sp) => sp.outcome == PlanFailed(FeeExpired)
    | NoSubmit => false
  }

  /// Every stale hash lookup was answered.
  observation lookups_completed: bool = match plans.lookups {
    | ActiveLookups(l) => l.hashes.length() > 0 and lookupsDone(l)
    | NoLookups => false
  }

  /// A lookup request id wrapped past the u64 range.
  observation lookup_request_id_wrapped: bool = ghost.idWrapped

  /// The record's authority was reconciled from accepted signer changes.
  observation signer_config_reconciled: bool = ghost.lastReconcile != NoReconcileRun
}
