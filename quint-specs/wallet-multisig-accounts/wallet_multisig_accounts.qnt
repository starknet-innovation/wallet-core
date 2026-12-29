module wallet_multisig_accounts {
  // Assumptions
  // * Actors: one host drives each sans-IO read; it keeps one live instance per kind of read and may
  //   start a fresh one (`new`) at any time. The JSON-RPC endpoint is untrusted: the host passes in
  //   whatever it answered, late, twice, for another id, or reports a transport failure for any id.
  // * Communication: request/reply by id. No time; nothing forces a reply (liveness is out of scope).
  // * Felts are small ints. A spelling keeps its form so the spelling-sensitive checks stay visible.
  // * The pure planners (normalize, change review, deployment plan) leave no code state; their
  //   actions only record what they returned in ghost state so that properties can judge it.

  // ===================================================================================
  // Shared values
  // ===================================================================================

  /// How a felt is spelled: canonical lowercase hex, zero-padded lowercase hex, uppercase hex
  /// (BigInt accepts it, felt::parse refuses it) or not a number at all.
  type Form = Canon | Padded | Upper | Junk
  type Text = { v: int, form: Form }
  type MaybeId = NoId | Id(int)

  pure val MAINNET: int = 1
  pure val SEPOLIA: int = 2
  pure val NETWORKS: Set[int] = Set(MAINNET, SEPOLIA)

  pure def canon(v: int): Text = { v: v, form: Canon }
  /// felt::parse: lowercase 0x hex, leading zeros allowed.
  pure def strictFelt(t: Text): bool = t.form == Canon or t.form == Padded
  /// canonical_felt (BigInt): any hex case, padded or decimal.
  pure def lenientFelt(t: Text): bool = t.form != Junk

  pure def setOf(l: List[int]): Set[int] = l.foldl(Set(), (acc, x) => acc.union(Set(x)))
  pure def textVals(l: List[Text]): List[int] = l.foldl(List(), (acc, t) => acc.append(t.v))
  pure def asTexts(l: List[int]): List[Text] = l.foldl(List(), (acc, x) => acc.append(canon(x)))
  pure def textIn(l: List[Text], t: Text): bool = l.indices().exists(i => l.nth(i) == t)
  pure def listHas(l: List[int], x: int): bool = l.indices().exists(i => l.nth(i) == x)
  pure def ascending(l: List[int]): bool = l.indices().forall(i => i == 0 or l.nth(i - 1) < l.nth(i))
  pure def insertAsc(l: List[int], x: int): List[int] =
    l.select(y => y < x).append(x).concat(l.select(y => y >= x))
  pure def sortAsc(s: Set[int]): List[int] = s.fold(List(), (acc, x) => insertAsc(acc, x))
  pure def indexOf(l: List[int], x: int): int =
    l.indices().fold(-1, (acc, i) => if (acc == -1 and l.nth(i) == x) i else acc)
  /// `sub` lists members of `full` in the order `full` lists them.
  pure def inOrderOf(sub: List[int], full: List[int]): bool = and {
    sub.indices().forall(i => listHas(full, sub.nth(i))),
    sub.indices().forall(i => i == 0 or indexOf(full, sub.nth(i - 1)) < indexOf(full, sub.nth(i))),
  }

  /// signer_guid: an injective stand-in for the Poseidon GUID of a Stark key, not monotone in the key.
  pure def guidOf(key: int): int = 100 + (2 * key) % 5 + 5 * (key / 5)
  pure def insertByGuid(l: List[int], k: int): List[int] =
    l.select(y => guidOf(y) < guidOf(k)).append(k).concat(l.select(y => guidOf(y) >= guidOf(k)))
  pure def sortByGuid(ks: Set[int]): List[int] = ks.fold(List(), (acc, k) => insertByGuid(acc, k))
  pure def guidsOf(ks: List[int]): List[int] = ks.foldl(List(), (acc, k) => acc.append(guidOf(k)))

  type GuidResult = GuidOf(int) | GuidRefused
  /// signer_guid(public_key): refuses a zero key.
  pure def signerGuid(key: int): GuidResult = if (key == 0) GuidRefused else GuidOf(guidOf(key))
  /// signer_guid_hex(public_key): the key must be a non-zero felt::parse spelling.
  pure def signerGuidHex(key: Text): GuidResult =
    if (strictFelt(key) and key.v != 0) GuidOf(guidOf(key.v)) else GuidRefused

  // ----- JSON-RPC answers, as the host passes them in -----
  pure val CONTRACT_NOT_FOUND: int = 20
  pure val BLOCK_NOT_FOUND: int = 24
  pure val CLASS_NOT_FOUND: int = 28
  pure val OTHER_ERROR: int = 99

  type CasmHash = CasmOk(int) | CasmBad
  type Token = NoToken | StrToken | BadToken
  /// A SignerLinked event: keys 1 is the GUID, data 0 the scheme discriminator, data 1 the key.
  type Event = { guid: int, disc: int, key: int }
  /// An error whose meaning comes from its numeric code, or from its message when it has no code.
  type RpcError = { coded: bool, meaning: int }
  type Body =
    | Unreadable // no body, oversized, not JSON-RPC 2.0 or another id in the envelope
    | RpcErr(RpcError)
    | Chain(int)
    | BlockRes({ hash: int, number: int })
    | FeltText(Text)
    | NonFelt
    | Felts(List[int])
    | Obj
    | Casm(CasmHash)
    | Page({ events: List[Event], token: Token })

  pure def coded(m: int): Body = RpcErr({ coded: true, meaning: m })
  pure def codeless(m: int): Body = RpcErr({ coded: false, meaning: m })
  pure def errIs(b: Body, meaning: int): bool = match b {
    | RpcErr(e) => e.meaning == meaning
    | _ => false
  }
  pure def isStrictFelt(b: Body): bool = match b {
    | FeltText(t) => strictFelt(t)
    | _ => false
  }
  pure def strictFeltIs(b: Body, v: int): bool = match b {
    | FeltText(t) => strictFelt(t) and t.v == v
    | _ => false
  }
  /// one_felt / single: exactly one element, a non-zero felt.
  pure def oneNonZero(b: Body): bool = match b {
    | Felts(l) => l.length() == 1 and l.nth(0) != 0
    | _ => false
  }
  pure def firstFelt(b: Body): int = match b {
    | Felts(l) => if (l.length() > 0) l.nth(0) else 0
    | _ => 0
  }
  pure def isOneFelt(b: Body): bool = match b {
    | Felts(l) => l.length() == 1
    | _ => false
  }

  type Issue = { pending: MaybeId, nextId: int }
  /// next_request: a new id when nothing is pending, the same id again otherwise.
  pure def issue(pending: MaybeId, nextId: int): Issue = match pending {
    | NoId => { pending: Id(nextId), nextId: nextId + 1 }
    | Id(_) => { pending: pending, nextId: nextId }
  }
  pure def idDomain(nextId: int): Set[int] = 0.to(nextId)

  pure val PINNED_READ_ATTEMPTS: int = 3

  // ===================================================================================
  // ArgentMultisigClass (multisig.rs)
  // ===================================================================================

  type Klass = { hash: int, spelling: Text, maxSigners: int }
  type ClassSlot = NoClass | ClassOf(Klass)

  pure val MULTISIG_CLASS: int = 7
  pure val OTHER_CLASS: int = 8
  pure val OZ_CLASS: int = 5
  pure val ARGENT_CLASS: int = 6
  pure val BRAAVOS_CLASS: int = 9
  pure val BRAMBLE_OWN_CLASS: int = 13
  /// multisig_constants::argent_multisig_class(): the catalog class, padded spelling, limit 32.
  pure val CATALOG_CLASS: Klass = { hash: MULTISIG_CLASS, spelling: { v: MULTISIG_CLASS, form: Padded }, maxSigners: 32 }

  pure def newClass(class_hash: Text, max_signers: int): Klass =
    { hash: class_hash.v, spelling: class_hash, maxSigners: max_signers }
  pure def classChoices(slot: ClassSlot): Set[Klass] = match slot {
    | NoClass => Set(CATALOG_CLASS)
    | ClassOf(k) => Set(CATALOG_CLASS, k)
  }
  /// class_hash() / hash() / max_signers()
  pure def classSpelling(k: Klass): Text = k.spelling

  // ===================================================================================
  // normalize / constructor_calldata / predict (multisig.rs)
  // ===================================================================================

  type Config = { threshold: int, keys: List[Text] }
  type Normalized = { threshold: int, keys: List[int], guids: List[int] }

  /// normalize's checks, in order: counts and threshold, non-zero felt keys, unique keys and GUIDs.
  pure def canNormalize(c: Config, k: Klass): bool = {
    val n = c.keys.length()
    and {
      c.threshold >= 1,
      n >= 1,
      n <= k.maxSigners,
      c.threshold <= n,
      c.keys.foldl(true, (ok, t) => ok and signerGuidHex(t) != GuidRefused),
      setOf(textVals(c.keys)).size() == n,
      setOf(guidsOf(textVals(c.keys))).size() == n,
    }
  }
  /// normalize's result: canonical keys sorted by GUID, with their GUIDs.
  pure def normalizeConfig(c: Config): Normalized = {
    val sorted = sortByGuid(setOf(textVals(c.keys)))
    { threshold: c.threshold, keys: sorted, guids: guidsOf(sorted) }
  }
  /// constructor_calldata: [threshold, n, then 0 (Stark discriminator), key for each key].
  pure def constructorCalldata(n: Normalized): List[int] =
    n.keys.foldl(List(n.threshold, n.keys.length()), (acc, k) => acc.append(0).append(k))

  /// calculate_contract_address, structurally: the address IS its inputs (deployer zero).
  type Address = { salt: int, classHash: int, calldata: List[int] }
  type Prediction = { address: Address, classHash: Text, salt: int, calldata: List[int], config: Normalized }
  pure def canPredict(c: Config, salt: Text, k: Klass): bool = strictFelt(salt) and canNormalize(c, k)
  /// predict: the class keeps its spelling; address, salt and GUIDs come back canonical.
  pure def predict(c: Config, salt: Text, k: Klass): Prediction = {
    val n = normalizeConfig(c)
    val calldata = constructorCalldata(n)
    {
      address: { salt: salt.v, classHash: k.hash, calldata: calldata },
      classHash: k.spelling,
      salt: salt.v,
      calldata: calldata,
      config: n,
    }
  }

  // ===================================================================================
  // multisig_deploy.rs
  // ===================================================================================

  type Deployment = { classHash: int, salt: int, calldata: List[int] }
  type DeploymentOpt = NoDeployment | DeploymentOf(Deployment)
  type Plan = {
    network: int,
    address: Address,
    publicKey: int,
    querySigner: int,
    classHash: int,
    deployment: Deployment,
    policy: int,
    config: Normalized,
    maxSigners: int,
  }
  type PlanOpt = NoPlan | Planned(Plan)

  pure def deploymentOf(p: Prediction): Deployment =
    { classHash: p.classHash.v, salt: p.salt, calldata: p.calldata }
  /// deployment(prediction): None when the class spelling does not parse.
  pure def deployment(p: Prediction): DeploymentOpt =
    if (strictFelt(p.classHash)) DeploymentOf(deploymentOf(p)) else NoDeployment
  pure def deployerIsMember(c: Config, deployer: int): bool = listHas(normalizeConfig(c).keys, deployer)
  /// deployment_plan's Ok result. The query signer is the first GUID-sorted key, not the deployer.
  pure def deploymentPlan(network: int, c: Config, salt: Text, k: Klass, deployer: int, policy: int): Plan = {
    val p = predict(c, salt, k)
    {
      network: network,
      address: p.address,
      publicKey: deployer,
      querySigner: p.config.keys.nth(0),
      classHash: k.hash,
      deployment: deploymentOf(p),
      policy: policy,
      config: p.config,
      maxSigners: k.maxSigners,
    }
  }

  // ===================================================================================
  // multisig_change.rs: next_public_config
  // ===================================================================================

  type PublicConfig = { threshold: int, keys: List[int] }
  type Change =
    | ChangeThreshold(int)
    | AddSigners({ keys: List[Text], threshold: int })
    | RemoveSigners({ keys: List[Text], threshold: int })
    | ReplaceSigner({ remove: Text, add: Text })
  type ChangeRecord = { current: PublicConfig, change: Change, next: PublicConfig, cls: Klass }
  type ChangeOpt = NoChange | ChangeOf(ChangeRecord)
  type Candidate = { keys: List[Text], threshold: int }

  /// `normalized`: count and threshold, each key any BigInt spelling of a non-zero felt, unique.
  pure def keysOk(ks: List[Text], threshold: int, k: Klass): bool = {
    val n = ks.length()
    and {
      threshold >= 1,
      n >= 1,
      n <= k.maxSigners,
      threshold <= n,
      ks.foldl(true, (ok, t) => ok and lenientFelt(t) and t.v != 0),
      setOf(textVals(ks)).size() == n,
    }
  }
  pure def normalizedPublic(ks: List[Text], threshold: int): PublicConfig =
    { threshold: threshold, keys: sortByGuid(setOf(textVals(ks))) }
  /// Membership by exact spelling against the canonical current keys.
  pure def configured(cur: PublicConfig, t: Text): bool = t.form == Canon and listHas(cur.keys, t.v)
  pure def textsUnique(l: List[Text]): bool = l.foldl(Set(), (s, t) => s.union(Set(t))).size() == l.length()
  /// The change-specific refusals: no-op threshold, existing or missing members, repeated removals.
  pure def changeAccepted(cur: PublicConfig, ch: Change): bool = match ch {
    | ChangeThreshold(t) => t != cur.threshold
    | AddSigners(a) => a.keys.foldl(true, (ok, t) => ok and not(configured(cur, t)))
    | RemoveSigners(rm) => textsUnique(rm.keys) and rm.keys.foldl(true, (ok, t) => ok and configured(cur, t))
    | ReplaceSigner(rp) => configured(cur, rp.remove) and not(configured(cur, rp.add))
  }
  /// The signer list and threshold handed to `normalized` after the change.
  pure def changeCandidate(cur: PublicConfig, ch: Change): Candidate = match ch {
    | ChangeThreshold(t) => { keys: asTexts(cur.keys), threshold: t }
    | AddSigners(a) => { keys: asTexts(cur.keys).concat(a.keys), threshold: a.threshold }
    | RemoveSigners(rm) => { keys: asTexts(cur.keys.select(k => not(textIn(rm.keys, canon(k))))), threshold: rm.threshold }
    | ReplaceSigner(rp) => {
        keys: asTexts(cur.keys).foldl(List(), (acc, t) => acc.append(if (t == rp.remove) rp.add else t)),
        threshold: cur.threshold,
      }
  }
  /// next_public_config's Ok result.
  pure def nextPublicConfig(current: Config, ch: Change): PublicConfig = {
    val cand = changeCandidate(normalizedPublic(current.keys, current.threshold), ch)
    normalizedPublic(cand.keys, cand.threshold)
  }

  // ===================================================================================
  // multisig_records.rs (caller-owned values)
  // ===================================================================================

  type StoredOpt = NoStored | StoredIs(Config)
  type MultisigRecord = { currentConfig: StoredOpt, deployment: StoredOpt }
  type Authority = { threshold: int, guids: List[int] }
  type AuthorityOpt = NoAuthority | HasAuthority(Authority)

  /// is_authority: canonical non-zero GUIDs, 1..=max of them, threshold in 1..=n, strictly ascending.
  pure def isAuthority(guids: List[int], threshold: int, maxSigners: int): bool = and {
    guids.indices().forall(i => guids.nth(i) != 0),
    guids.length() >= 1,
    guids.length() <= maxSigners,
    threshold >= 1,
    threshold <= guids.length(),
    ascending(guids),
  }
  pure def authorityOfConfig(c: Config, k: Klass): AuthorityOpt =
    if (canNormalize(c, k)) HasAuthority({ threshold: c.threshold, guids: normalizeConfig(c).guids }) else NoAuthority
  /// authority(record, class): current config alone when present, else the deployment's.
  pure def recordAuthority(r: MultisigRecord, k: Klass): AuthorityOpt = match r.currentConfig {
    | StoredIs(c) => authorityOfConfig(c, k)
    | NoStored => match r.deployment {
        | StoredIs(d) => authorityOfConfig(d, k)
        | NoStored => NoAuthority
      }
  }
  /// stored_config(record): no validation.
  pure def storedConfig(r: MultisigRecord): StoredOpt = match r.currentConfig {
    | StoredIs(c) => StoredIs(c)
    | NoStored => r.deployment
  }

  // ===================================================================================
  // ClassDeclaredRead (multisig_declared.rs; bramble class_declared.rs wraps it)
  // ===================================================================================

  type Decl = DeclUnknown | DeclYes | DeclNo
  type CdPhase = CdChainId | CdGetClass | CdGetCasm | CdDone(Decl)
  type CdRead = { network: int, classHash: Text, pin: int, phase: CdPhase, pending: MaybeId, nextId: int }
  type CdSlot = NoCd | CdOf(CdRead)

  /// ARGENT_MULTISIG_COMPILED_CLASS_HASH, the stable pin.
  pure val PINNED_COMPILED_CLASS_HASH: int = 41

  pure def cdNew(network: int, cls: Klass, compiled: int): CdRead =
    { network: network, classHash: classSpelling(cls), pin: compiled, phase: CdChainId, pending: NoId, nextId: 1 }
  pure def cdIsDone(r: CdRead): bool = match r.phase {
    | CdDone(_) => true
    | _ => false
  }
  pure def cdCasmDecl(r: CdRead, body: Body): Decl = match body {
    | Casm(h) => match h {
        | CasmOk(x) => if (x == r.pin) DeclYes else DeclUnknown
        | CasmBad => DeclUnknown
      }
    | _ => DeclUnknown
  }
  pure def cdAdvance(r: CdRead, body: Body): CdPhase = match r.phase {
    | CdChainId => match body {
        | Chain(n) => if (n == r.network) CdGetClass else CdDone(DeclUnknown)
        | _ => CdDone(DeclUnknown)
      }
    | CdGetClass =>
        if (errIs(body, CLASS_NOT_FOUND)) CdDone(DeclNo)
        else match body {
          | Obj => CdGetCasm
          | Casm(_) => CdGetCasm
          | _ => CdDone(DeclUnknown)
        }
    | CdGetCasm =>
        if (errIs(body, CLASS_NOT_FOUND)) CdDone(DeclNo) else CdDone(cdCasmDecl(r, body))
    | CdDone(d) => CdDone(d)
  }
  /// finished()
  pure def cdFinished(r: CdRead): bool = cdIsDone(r)
  /// declared(): DeclUnknown stands for None (pending, unavailable or refused).
  pure def cdDeclared(r: CdRead): Decl = match r.phase {
    | CdDone(d) => d
    | _ => DeclUnknown
  }
  pure def classDeclaredOn(slot: CdSlot, network: int, k: Klass): bool = match slot {
    | CdOf(r) => r.network == network and r.classHash.v == k.hash and cdDeclared(r) == DeclYes
    | NoCd => false
  }

  // ===================================================================================
  // ClassVerifyRead (class_verify.rs)
  // ===================================================================================

  type Verdict =
    | VVerified(Text)
    | VMismatch({ expected: Text, onChain: Text })
    | VUndeployed
    | VUnreachable
  type CvDoneValue = CvRefused | CvJudged(Verdict)
  type CvState = CvReady | CvAwaiting(int) | CvTransport(bool) | CvDone(CvDoneValue)
  type CvRead = { address: int, expected: Text, state: CvState, nextId: int, firstId: int }
  type CvSlot = NoCv | CvOf(CvRead)
  type Reply = { id: int, body: Body }
  type FinishResult = FinishOk(Verdict) | FinishErr

  /// classify then judge: another id, a codeless error or a non-felt result fails over.
  pure def cvJudge(r: CvRead, awaited: int, reply: Reply): CvState =
    if (reply.id != awaited) CvTransport(errIs(reply.body, CONTRACT_NOT_FOUND))
    else match reply.body {
      | RpcErr(e) =>
          if (not(e.coded)) CvTransport(e.meaning == CONTRACT_NOT_FOUND)
          else if (e.meaning == CONTRACT_NOT_FOUND) CvDone(CvJudged(VUndeployed))
          else CvDone(CvRefused)
      | FeltText(t) =>
          if (not(lenientFelt(t))) CvTransport(false)
          else if (t.v == 0) CvDone(CvJudged(VUndeployed))
          else if (t.v == r.expected.v) CvDone(CvJudged(VVerified(t)))
          else CvDone(CvJudged(VMismatch({ expected: r.expected, onChain: t })))
      | _ => CvTransport(false)
    }
  pure def cvStale(r: CvRead, id: int): bool = 1 <= id and id < r.firstId
  /// finish()
  pure def cvFinish(r: CvRead): FinishResult = match r.state {
    | CvDone(d) => match d {
        | CvJudged(v) => FinishOk(v)
        | CvRefused => FinishErr
      }
    | CvTransport(nf) => if (nf) FinishOk(VUndeployed) else FinishOk(VUnreachable)
    | _ => FinishOk(VUnreachable)
  }

  // ===================================================================================
  // MultisigAuthorityRead (multisig_read.rs)
  // ===================================================================================

  type AuthStatus = StAvailable | StUndeployed | StUnsupportedClass | StInvalidConfig | StNetworkUnavailable
  type APin = { attempt: int, block: int }
  type AuthPhase =
    | AChainId
    | ABlock(int)
    | AClassHash(APin)
    | AThreshold(APin)
    | ASigners({ attempt: int, block: int, threshold: int })
    | ADone(AuthStatus)
  type AuthRead = {
    network: int,
    address: int,
    cls: int,
    maxSigners: int,
    phase: AuthPhase,
    nextId: int,
    pending: MaybeId,
    authority: AuthorityOpt,
  }
  type AuthSlot = NoAuth | AuthOf(AuthRead)
  type StatusView = StPending | StSettled(AuthStatus)

  pure def authNew(network: int, address: Text, k: Klass): AuthRead = {
    network: network, address: address.v, cls: k.hash, maxSigners: k.maxSigners,
    phase: AChainId, nextId: 1, pending: NoId, authority: NoAuthority,
  }
  pure def authAttempt(p: AuthPhase): int = match p {
    | ABlock(a) => a
    | AClassHash(x) => x.attempt
    | AThreshold(x) => x.attempt
    | ASigners(x) => x.attempt
    | _ => 0
  }
  pure def authPinned(p: AuthPhase): bool = match p {
    | AClassHash(_) => true
    | AThreshold(_) => true
    | ASigners(_) => true
    | _ => false
  }
  pure def authEarly(p: AuthPhase): bool = match p {
    | AChainId => true
    | ABlock(_) => true
    | _ => false
  }
  pure def authIsDone(p: AuthPhase): bool = match p {
    | ADone(_) => true
    | _ => false
  }
  pure def authRepin(attempt: int): AuthPhase =
    if (attempt + 1 >= PINNED_READ_ATTEMPTS) ADone(StNetworkUnavailable) else ABlock(attempt + 1)
  pure def guidsPart(l: List[int]): List[int] = if (l.length() >= 1) l.slice(1, l.length()) else List()
  /// signer_guids: [n, guid...] with 1 <= n <= max, 1 <= threshold <= n, non-zero distinct GUIDs.
  pure def authSignersOk(r: AuthRead, threshold: int, b: Body): bool = match b {
    | Felts(l) => and {
        l.length() >= 1,
        l.nth(0) >= 1,
        l.nth(0) <= r.maxSigners,
        threshold >= 1,
        threshold <= l.nth(0),
        l.length() == l.nth(0) + 1,
        guidsPart(l).indices().forall(i => guidsPart(l)[i] != 0),
        setOf(guidsPart(l)).size() == l.nth(0),
      }
    | _ => false
  }
  pure def authAdvance(r: AuthRead, body: Body): AuthPhase = match body {
    | RpcErr(e) =>
        if (e.meaning == CONTRACT_NOT_FOUND and not(authEarly(r.phase))) ADone(StUndeployed)
        else if (e.meaning == BLOCK_NOT_FOUND and authPinned(r.phase)) authRepin(authAttempt(r.phase))
        else ADone(StNetworkUnavailable)
    | Unreadable => ADone(StNetworkUnavailable)
    | _ => match r.phase {
        | AChainId => match body {
            | Chain(n) => if (n == r.network) ABlock(0) else ADone(StNetworkUnavailable)
            | _ => ADone(StNetworkUnavailable)
          }
        | ABlock(a) => match body {
            | BlockRes(b) => if (b.number >= 0) AClassHash({ attempt: a, block: b.hash }) else ADone(StInvalidConfig)
            | _ => ADone(StInvalidConfig)
          }
        | AClassHash(p) => if (strictFeltIs(body, r.cls)) AThreshold(p) else ADone(StUnsupportedClass)
        | AThreshold(p) => match body {
            | Felts(l) =>
                if (l.length() == 1 and l.nth(0) >= 0) ASigners({ attempt: p.attempt, block: p.block, threshold: l.nth(0) })
                else ADone(StInvalidConfig)
            | _ => ADone(StInvalidConfig)
          }
        | ASigners(s) => if (authSignersOk(r, s.threshold, body)) ADone(StAvailable) else ADone(StInvalidConfig)
        | ADone(st) => ADone(st)
      }
  }
  pure def authAuthorityAfter(r: AuthRead, body: Body): AuthorityOpt = match r.phase {
    | ASigners(s) =>
        if (not(errIs(body, CONTRACT_NOT_FOUND) or errIs(body, BLOCK_NOT_FOUND)) and authSignersOk(r, s.threshold, body))
          match body {
            | Felts(l) => HasAuthority({ threshold: s.threshold, guids: sortAsc(setOf(guidsPart(l))) })
            | _ => r.authority
          }
        else r.authority
    | _ => r.authority
  }
  /// status()
  pure def authStatus(r: AuthRead): StatusView = match r.phase {
    | ADone(st) => StSettled(st)
    | _ => StPending
  }
  /// authority(): Some only when Available.
  pure def authAuthority(r: AuthRead): AuthorityOpt = r.authority

  // ===================================================================================
  // SignerLinkedRead (multisig_signers.rs)
  // ===================================================================================

  type LPin = { attempt: int, hash: int, number: int }
  type LinkPhase =
    | LChainId
    | LBlock(int)
    | LClassHash(LPin)
    | LBisect({ pin: LPin, low: int, high: int, steps: int })
    | LEvents({ pin: LPin, from: int, token: bool, pages: int })
    | LDone
  type Linked = Stark(int) | Other(int)
  type LinkedSlot = Unlinked | LinkedTo(Linked)
  type Unsupported = { guid: int, kind: int }
  type Discovery = { keys: List[int], unsupported: List[Unsupported] }
  type DiscoveryOpt = NoDiscovery | Discovered(Discovery)
  type DiscoveryView = NotOver | Over(Discovery)
  type LinkRead = {
    network: int,
    address: int,
    cls: int,
    guids: List[int],
    phase: LinkPhase,
    nextId: int,
    pending: MaybeId,
    linked: int -> LinkedSlot,
    discovery: DiscoveryOpt,
  }
  type LinkSlot = NoLink | LinkOf(LinkRead)
  type LinkNext = LGo(LinkPhase) | LRepin | LFail
  type LinkStep = { next: LinkNext, linked: int -> LinkedSlot, discovery: DiscoveryOpt, outsider: bool }
  type Remembered = { linked: int -> LinkedSlot, failed: bool, outsider: bool }

  pure val MAX_EVENT_PAGES: int = 256
  pure val MAX_BISECTION_STEPS: int = 64
  pure val MULTISIG_ADDRESS: int = 11
  /// The chain's current signer GUIDs of each address (what an authority read returns).
  pure def chainGuidsAt(address: int): Set[int] =
    if (address == MULTISIG_ADDRESS) Set(guidOf(1), guidOf(2)) else Set()

  pure def emptyLinked(guids: List[int]): int -> LinkedSlot = setOf(guids).mapBy(_ => Unlinked)
  pure def linkNew(network: int, address: Text, guids: List[int], k: Klass): LinkRead = {
    network: network, address: address.v, cls: k.hash, guids: guids, phase: LChainId,
    nextId: 1, pending: NoId, linked: emptyLinked(guids), discovery: NoDiscovery,
  }
  pure def linkPinned(p: LinkPhase): bool = match p {
    | LClassHash(_) => true
    | LBisect(_) => true
    | LEvents(_) => true
    | _ => false
  }
  pure def linkAttempt(p: LinkPhase): int = match p {
    | LBlock(a) => a
    | LClassHash(pin) => pin.attempt
    | LBisect(b) => b.pin.attempt
    | LEvents(e) => e.pin.attempt
    | _ => 0
  }
  pure def linkIsDone(p: LinkPhase): bool = p == LDone
  pure def linkBisect(pin: LPin, low: int, high: int, steps: int): LinkNext =
    if (low >= high) LGo(LEvents({ pin: pin, from: low, token: false, pages: 0 }))
    else if (steps >= MAX_BISECTION_STEPS) LFail
    else LGo(LBisect({ pin: pin, low: low, high: high, steps: steps + 1 }))
  /// remember: outsiders are dropped unread; a Stark key must hash to its GUID; schemes 1..=4.
  pure def rememberOne(guids: Set[int], acc: Remembered, e: Event): Remembered =
    if (acc.failed) acc
    else if (not(guids.contains(e.guid))) { ...acc, outsider: true }
    else {
      val ok = if (e.disc == 0) e.key != 0 and signerGuid(e.key) == GuidOf(e.guid) else e.disc >= 1 and e.disc <= 4
      val signer = if (e.disc == 0) Stark(e.key) else Other(e.disc)
      if (not(ok)) { ...acc, failed: true }
      else match acc.linked.get(e.guid) {
        | Unlinked => { ...acc, linked: acc.linked.set(e.guid, LinkedTo(signer)) }
        | LinkedTo(existing) => if (existing == signer) acc else { ...acc, failed: true }
      }
    }
  /// found(): Stark keys and other schemes, each in the read GUIDs' order.
  pure def found(guids: List[int], linked: int -> LinkedSlot): Discovery =
    guids.foldl({ keys: List(), unsupported: List() }, (d, g) => match linked.get(g) {
      | Unlinked => d
      | LinkedTo(l) => match l {
          | Stark(k) => { ...d, keys: d.keys.append(k) }
          | Other(kind) => { ...d, unsupported: d.unsupported.append({ guid: g, kind: kind }) }
        }
    })
  pure def linkKeep(r: LinkRead, n: LinkNext): LinkStep =
    { next: n, linked: r.linked, discovery: r.discovery, outsider: false }
  pure def linkPage(r: LinkRead, ev: { pin: LPin, from: int, token: bool, pages: int }, body: Body): LinkStep = {
    val pages = ev.pages + 1
    if (pages > MAX_EVENT_PAGES) linkKeep(r, LFail)
    else match body {
      | Page(p) => {
          val rem = p.events.foldl({ linked: r.linked, failed: false, outsider: false },
                                   (acc, e) => rememberOne(setOf(r.guids), acc, e))
          if (rem.failed) { next: LFail, linked: rem.linked, discovery: r.discovery, outsider: rem.outsider }
          else match p.token {
            | NoToken => { next: LGo(LDone), linked: rem.linked, discovery: Discovered(found(r.guids, rem.linked)), outsider: rem.outsider }
            | StrToken => { next: LGo(LEvents({ ...ev, token: true, pages: pages })), linked: rem.linked, discovery: r.discovery, outsider: rem.outsider }
            | BadToken => { next: LFail, linked: rem.linked, discovery: r.discovery, outsider: rem.outsider }
          }
        }
      | _ => linkKeep(r, LFail)
    }
  }
  pure def linkAdvance(r: LinkRead, body: Body): LinkStep = match body {
    | RpcErr(e) =>
        if (linkPinned(r.phase) and e.meaning == BLOCK_NOT_FOUND) linkKeep(r, LRepin)
        else if (e.meaning == CONTRACT_NOT_FOUND) match r.phase {
          | LBisect(b) => linkKeep(r, linkBisect(b.pin, b.low + (b.high - b.low) / 2 + 1, b.high, b.steps))
          | _ => linkKeep(r, LFail)
        }
        else linkKeep(r, LFail)
    | Unreadable => linkKeep(r, LFail)
    | _ => match r.phase {
        | LChainId => linkKeep(r, match body {
            | Chain(n) => if (n == r.network) LGo(LBlock(0)) else LFail
            | _ => LFail
          })
        | LBlock(a) => linkKeep(r, match body {
            | BlockRes(b) =>
                if (b.hash != 0 and b.number >= 0) LGo(LClassHash({ attempt: a, hash: b.hash, number: b.number }))
                else LFail
            | _ => LFail
          })
        | LClassHash(pin) => linkKeep(r, if (strictFeltIs(body, r.cls)) linkBisect(pin, 0, pin.number, 0) else LFail)
        | LBisect(b) => linkKeep(r, if (isStrictFelt(body)) linkBisect(b.pin, b.low, b.low + (b.high - b.low) / 2, b.steps) else LFail)
        | LEvents(ev) => linkPage(r, ev, body)
        | LDone => linkKeep(r, LGo(LDone))
      }
  }
  pure def linkRepins(r: LinkRead, s: LinkStep): bool =
    s.next == LRepin and linkAttempt(r.phase) + 1 < PINNED_READ_ATTEMPTS
  pure def linkApply(r: LinkRead, s: LinkStep): LinkRead = match s.next {
    | LGo(p) => { ...r, pending: NoId, phase: p, linked: s.linked, discovery: s.discovery }
    | LRepin =>
        if (linkRepins(r, s)) { ...r, pending: NoId, phase: LBlock(linkAttempt(r.phase) + 1), linked: emptyLinked(r.guids) }
        else { ...r, pending: NoId, phase: LDone }
    | LFail => { ...r, pending: NoId, phase: LDone, linked: s.linked, discovery: s.discovery }
  }
  pure def anyLinked(r: LinkRead): bool = r.linked.keys().exists(g => r.linked.get(g) != Unlinked)
  /// discovery(): the findings once over, empty when the read failed.
  pure def linkDiscoveryView(r: LinkRead): DiscoveryView =
    if (r.phase == LDone) match r.discovery {
      | Discovered(d) => Over(d)
      | NoDiscovery => Over({ keys: List(), unsupported: List() })
    }
    else NotOver
  /// completed()
  pure def linkCompleted(r: LinkRead): bool = r.discovery != NoDiscovery

  // ===================================================================================
  // OwnerRead (owner_read.rs)
  // ===================================================================================

  type Family = FamOz | FamArgent | FamBraavos
  type OwnerClass = { hash: int, family: Family, signerArray: bool }
  type Reading =
    | RNotDeployed
    | RBrambleAccount
    | RUnsupportedClass
    | ROwner({ family: Family, classHash: int, owner: int })
    | RArgentNonStark(int)
    | RBraavosNonStark
  type OwnerDone = OUnreadable | OVerdict(Reading)
  type OBC = { block: int, cls: int }
  type OwnerPhase = OChainId | OBlock | OClass(int) | OOwnerType(OBC) | OOwner(OBC) | OSigners(OBC) | ODone(OwnerDone)
  type OwnerRead = {
    network: int,
    address: int,
    classes: List[OwnerClass],
    ownClass: int,
    phase: OwnerPhase,
    attempt: int,
    nextId: int,
    pending: MaybeId,
  }
  type OwnerSlot = NoOwner | OwnerOf(OwnerRead)
  type OwnerOutcome = OPending | OSettled(OwnerDone)
  type BraavosParse = BrBad | BrOwner(int) | BrNone

  pure def ownerNew(network: int, address: int, classes: List[OwnerClass], ownClass: int): OwnerRead = {
    network: network, address: address, classes: classes, ownClass: ownClass,
    phase: OChainId, attempt: 0, nextId: 1, pending: NoId,
  }
  pure def ownerPinned(p: OwnerPhase): bool = match p {
    | OClass(_) => true
    | OOwnerType(_) => true
    | OOwner(_) => true
    | OSigners(_) => true
    | _ => false
  }
  pure def ownerIsDone(p: OwnerPhase): bool = match p {
    | ODone(_) => true
    | _ => false
  }
  /// read_for: the listed class's reader first; an unlisted class is the own class or unsupported.
  pure def readFor(r: OwnerRead, block: int, cls: int): OwnerPhase = {
    val listed = r.classes.select(c => c.hash == cls)
    if (listed.length() == 0)
      (if (cls == r.ownClass) ODone(OVerdict(RBrambleAccount)) else ODone(OVerdict(RUnsupportedClass)))
    else if (listed.nth(0).family == FamBraavos) OSigners({ block: block, cls: cls })
    else if (listed.nth(0).signerArray) OOwnerType({ block: block, cls: cls })
    else OOwner({ block: block, cls: cls })
  }
  /// braavos_signers: three length-prefixed lists; the first's head is the Stark owner.
  pure def braavosParse(l: List[int]): BraavosParse = {
    val o1 = if (l.length() > 0) 1 + l.nth(0) else 0
    val o2 = if (l.length() > o1) o1 + 1 + l.nth(o1) else 0
    val end = if (l.length() > o2) o2 + 1 + l.nth(o2) else 0
    if (l.length() == 0 or l.length() <= o1 or l.length() <= o2 or end > l.length()) BrBad
    else if (l.nth(0) >= 1) BrOwner(l.nth(1)) else BrNone
  }
  pure def ownerAdvance(r: OwnerRead, body: Body): { phase: OwnerPhase, attempt: int } =
    if (ownerPinned(r.phase) and errIs(body, BLOCK_NOT_FOUND))
      { attempt: r.attempt + 1, phase: if (r.attempt + 1 < PINNED_READ_ATTEMPTS) OBlock else ODone(OUnreadable) }
    else { attempt: r.attempt, phase: match r.phase {
      | OChainId => match body {
          | Chain(n) => if (n == r.network) OBlock else ODone(OUnreadable)
          | _ => ODone(OUnreadable)
        }
      | OBlock => match body {
          | BlockRes(b) => if (b.hash != 0 and b.number >= 0) OClass(b.hash) else ODone(OUnreadable)
          | _ => ODone(OUnreadable)
        }
      | OClass(block) =>
          if (errIs(body, CONTRACT_NOT_FOUND)) ODone(OVerdict(RNotDeployed))
          else match body {
            | FeltText(t) => if (strictFelt(t)) readFor(r, block, t.v) else ODone(OUnreadable)
            | _ => ODone(OUnreadable)
          }
      | OOwnerType(bc) =>
          if (not(isOneFelt(body))) ODone(OUnreadable)
          else if (firstFelt(body) == 0) OOwner(bc)
          else ODone(OVerdict(RArgentNonStark(firstFelt(body))))
      | OOwner(bc) =>
          if (oneNonZero(body)) ODone(OVerdict(ROwner({ family: FamArgent, classHash: bc.cls, owner: firstFelt(body) })))
          else ODone(OUnreadable)
      | OSigners(bc) => match body {
          | Felts(l) => match braavosParse(l) {
              | BrOwner(o) => if (o != 0) ODone(OVerdict(ROwner({ family: FamBraavos, classHash: bc.cls, owner: o }))) else ODone(OUnreadable)
              | BrNone => ODone(OVerdict(RBraavosNonStark))
              | BrBad => ODone(OUnreadable)
            }
          | _ => ODone(OUnreadable)
        }
      | ODone(d) => ODone(d)
    } }
  /// outcome(): None while reading, Some(None) unreadable, Some(Some(reading)).
  pure def ownerOutcome(r: OwnerRead): OwnerOutcome = match r.phase {
    | ODone(d) => OSettled(d)
    | _ => OPending
  }
  /// same_reading: structural equality of two independent readings.
  pure def sameReading(left: OwnerOutcome, right: OwnerOutcome): bool = left == right

  // ===================================================================================
  // SignerAccountRead (signer_account.rs; bramble multisig_signer_account.rs wraps it)
  // ===================================================================================

  type SaPin = { attempt: int, block: int }
  type SaPhase =
    | SaChainId
    | SaBlock(int)
    | SaClass(SaPin)
    | SaPublicKey(SaPin)
    | SaOwner(SaPin)
    | SaOwnerType({ attempt: int, block: int, owner: Body })
    | SaDone
  type SignerAccount = { family: Family, address: int, publicKey: int }
  type SignerOpt = NoSigner | HasSigner(SignerAccount)
  type SaClasses = { openZeppelin: int, argent: int }
  type SaRead = {
    network: int,
    address: int,
    classes: SaClasses,
    phase: SaPhase,
    pending: MaybeId,
    nextId: int,
    signer: SignerOpt,
  }
  type SaSlot = NoSa | SaOf(SaRead)
  type Refusal = RefInvalidBlock | RefInvalidClass | RefNotDeployed | RefUnsupportedClass | RefNotStarkOwner | RefInvalidAnswer
  type RefusalOpt = NoRefusal | HasRefusal(Refusal)
  type SaStep = SaOk({ phase: SaPhase, signer: SignerOpt }) | SaErr(Refusal)

  /// Bramble's catalog classes: OpenZeppelin and the default Argent class; Braavos is not passed.
  pure val BRAMBLE_SIGNER_CLASSES: SaClasses = { openZeppelin: OZ_CLASS, argent: ARGENT_CLASS }

  pure def saNew(network: int, address: Text, classes: SaClasses): SaRead = {
    network: network, address: address.v, classes: classes, phase: SaChainId,
    pending: NoId, nextId: 1, signer: NoSigner,
  }
  pure def saAttempt(p: SaPhase): int = match p {
    | SaBlock(a) => a
    | SaClass(x) => x.attempt
    | SaPublicKey(x) => x.attempt
    | SaOwner(x) => x.attempt
    | SaOwnerType(x) => x.attempt
    | _ => 0
  }
  pure def saRepinnable(p: SaPhase): bool = match p {
    | SaClass(_) => true
    | SaPublicKey(_) => true
    | SaOwner(_) => true
    | SaOwnerType(_) => true
    | _ => false
  }
  pure def saSettle(r: SaRead): SaStep = SaOk({ phase: SaDone, signer: r.signer })
  pure def saFound(r: SaRead, family: Family, key: int): SaStep =
    SaOk({ phase: SaDone, signer: HasSigner({ family: family, address: r.address, publicKey: key }) })
  pure def saAdvance(r: SaRead, body: Body): SaStep = match body {
    | RpcErr(e) =>
        if (r.phase == SaChainId) saSettle(r)
        else if (e.meaning == CONTRACT_NOT_FOUND) SaErr(RefNotDeployed)
        else if (e.meaning == BLOCK_NOT_FOUND and saRepinnable(r.phase) and saAttempt(r.phase) + 1 < PINNED_READ_ATTEMPTS)
          SaOk({ phase: SaBlock(saAttempt(r.phase) + 1), signer: r.signer })
        else saSettle(r)
    | Unreadable => saSettle(r)
    | _ => match r.phase {
        | SaChainId => match body {
            | Chain(n) => if (n == r.network) SaOk({ phase: SaBlock(0), signer: r.signer }) else saSettle(r)
            | _ => saSettle(r)
          }
        | SaBlock(a) => match body {
            | BlockRes(b) =>
                if (b.hash != 0 and b.number >= 0) SaOk({ phase: SaClass({ attempt: a, block: b.hash }), signer: r.signer })
                else SaErr(RefInvalidBlock)
            | _ => SaErr(RefInvalidBlock)
          }
        | SaClass(p) => match body {
            | FeltText(t) =>
                if (not(strictFelt(t))) SaErr(RefInvalidClass)
                else if (t.v == r.classes.openZeppelin) SaOk({ phase: SaPublicKey(p), signer: r.signer })
                else if (t.v == r.classes.argent) SaOk({ phase: SaOwner(p), signer: r.signer })
                else SaErr(RefUnsupportedClass)
            | _ => SaErr(RefInvalidClass)
          }
        | SaPublicKey(_) => if (oneNonZero(body)) saFound(r, FamOz, firstFelt(body)) else SaErr(RefInvalidAnswer)
        | SaOwner(p) => SaOk({ phase: SaOwnerType({ attempt: p.attempt, block: p.block, owner: body }), signer: r.signer })
        | SaOwnerType(o) =>
            if (not(isOneFelt(body) and firstFelt(body) == 0)) SaErr(RefNotStarkOwner)
            else if (oneNonZero(o.owner)) saFound(r, FamArgent, firstFelt(o.owner))
            else SaErr(RefInvalidAnswer)
        | SaDone => saSettle(r)
      }
  }
  pure def saApply(r: SaRead, s: SaStep): SaRead = match s {
    | SaOk(x) => { ...r, pending: NoId, phase: x.phase, signer: x.signer }
    | SaErr(_) => { ...r, pending: NoId, phase: SaDone }
  }
  pure def saRefusalOf(s: SaStep, prev: RefusalOpt): RefusalOpt = match s {
    | SaErr(ref) => HasRefusal(ref)
    | SaOk(_) => prev
  }
  /// finished()
  pure def saFinished(r: SaRead): bool = r.phase == SaDone
  /// signer() / signer_account()
  pure def saSigner(r: SaRead): SignerOpt = r.signer

  // ===================================================================================
  // State
  // ===================================================================================

  type World = {
    cls: ClassSlot,
    cd: CdSlot,
    cv: CvSlot,
    auth: AuthSlot,
    link: LinkSlot,
    owner: OwnerSlot,
    sa: SaSlot,
  }
  type Mach = MCd | MAuth | MLink | MOwner | MSa
  type BlockOpt = NoBlock | AtBlock(int)
  type Quirk =
    | StrayTransportIgnored
    | VerifyIdleReplyIgnored
    | VerifyStaleReplyIgnored
    | VerdictDiscarded
    | CasmNotPinned
    | CasmMalformed
    | OutsiderEventIgnored
  type NormRecord = { input: Config, maxSigners: int, out: Normalized }
  type NormOpt = NoNorm | NormOf(NormRecord)
  type Ghost = {
    answered: Mach -> List[int],
    chainSeen: Mach -> Set[int],
    cvJudged: List[int],
    authBlocks: { cls: BlockOpt, thr: BlockOpt, sig: BlockOpt },
    cdNotFoundSeen: bool,
    cdCasmSeen: Set[int],
    saRefusal: RefusalOpt,
    normalized: NormOpt,
    plan: PlanOpt,
    change: ChangeOpt,
    quirks: Set[Quirk],
  }

  /// The live read instances the host holds.
  var w: World
  /// Spec-only history for the properties.
  var ghost: Ghost

  pure val MACHS: Set[Mach] = Set(MCd, MAuth, MLink, MOwner, MSa)
  pure val NO_AUTH_BLOCKS: { cls: BlockOpt, thr: BlockOpt, sig: BlockOpt } = { cls: NoBlock, thr: NoBlock, sig: NoBlock }

  pure def resetIds(g: Ghost, m: Mach): Ghost =
    { ...g, answered: g.answered.put(m, List()), chainSeen: g.chainSeen.put(m, Set()) }
  pure def noteAnswer(g: Ghost, m: Mach, id: int, chainOf: Body, inChain: bool): Ghost = {
    val seen = match chainOf {
      | Chain(n) => if (inChain) g.chainSeen.get(m).union(Set(n)) else g.chainSeen.get(m)
      | _ => g.chainSeen.get(m)
    }
    { ...g, answered: g.answered.put(m, g.answered.get(m).append(id)), chainSeen: g.chainSeen.put(m, seen) }
  }
  pure def addQuirks(g: Ghost, q: Set[Quirk]): Ghost = { ...g, quirks: g.quirks.union(q) }
  pure def cdQuirks(r: CdRead, body: Body): Set[Quirk] =
    if (r.phase == CdGetCasm) match body {
      | Casm(h) => match h {
          | CasmOk(x) => if (x == r.pin) Set() else Set(CasmNotPinned)
          | CasmBad => Set(CasmMalformed)
        }
      | _ => Set()
    }
    else Set()
  pure def casmSeen(body: Body): Set[int] = match body {
    | Casm(h) => match h {
        | CasmOk(x) => Set(x)
        | CasmBad => Set()
      }
    | _ => Set()
  }
  pure def authBlocksAfter(g: Ghost, r: AuthRead, after: AuthPhase): { cls: BlockOpt, thr: BlockOpt, sig: BlockOpt } =
    match r.phase {
      | AClassHash(p) => match after {
          | AThreshold(_) => { ...g.authBlocks, cls: AtBlock(p.block) }
          | _ => g.authBlocks
        }
      | AThreshold(p) => match after {
          | ASigners(_) => { ...g.authBlocks, thr: AtBlock(p.block) }
          | _ => g.authBlocks
        }
      | ASigners(s) => if (after == ADone(StAvailable)) { ...g.authBlocks, sig: AtBlock(s.block) } else g.authBlocks
      | _ => g.authBlocks
    }

  // ===================================================================================
  // Actions
  // ===================================================================================

  /// ArgentMultisigClass::new(class_hash, max_signers)
  action ArgentMultisigClass_new(class_hash: Text, max_signers: int): bool = all {
    strictFelt(class_hash),
    class_hash.v != 0,
    max_signers >= 1,
    w' = { ...w, cls: ClassOf(newClass(class_hash, max_signers)) },
    ghost' = ghost,
  }

  /// wallet::ClassDeclaredRead::new(network, class, compiled_class_hash); the bramble wrapper's
  /// new(network) is this with brambleClassDeclared's arguments.
  action wallet_ClassDeclaredRead_new(network: int, class: Klass, compiled_class_hash: int): bool = all {
    w' = { ...w, cd: CdOf(cdNew(network, class, compiled_class_hash)) },
    ghost' = { ...resetIds(ghost, MCd), cdNotFoundSeen: false, cdCasmSeen: Set() },
  }

  /// next_request(): None once Done; the pending id again while one is pending.
  action wallet_ClassDeclaredRead_next_request: bool = match w.cd {
    | NoCd => all { false, w' = w, ghost' = ghost }
    | CdOf(r) => all {
        not(cdIsDone(r)),
        w' = { ...w, cd: CdOf({ ...r, pending: issue(r.pending, r.nextId).pending, nextId: issue(r.pending, r.nextId).nextId }) },
        ghost' = ghost,
      }
  }

  /// accept_response(id, body): only the pending id is judged.
  action wallet_ClassDeclaredRead_accept_response(id: int, body: Body): bool = match w.cd {
    | NoCd => all { false, w' = w, ghost' = ghost }
    | CdOf(r) => all {
        r.pending == Id(id),
        w' = { ...w, cd: CdOf({ ...r, pending: NoId, phase: cdAdvance(r, body) }) },
        ghost' = addQuirks({
          ...noteAnswer(ghost, MCd, id, body, r.phase == CdChainId),
          cdNotFoundSeen: ghost.cdNotFoundSeen or errIs(body, CLASS_NOT_FOUND),
          cdCasmSeen: ghost.cdCasmSeen.union(casmSeen(body)),
        }, cdQuirks(r, body)),
      }
  }

  /// transport_failed(id): settles unavailable for the pending id, silently ignores any other.
  action wallet_ClassDeclaredRead_transport_failed(id: int): bool = match w.cd {
    | NoCd => all { false, w' = w, ghost' = ghost }
    | CdOf(r) =>
        if (r.pending == Id(id)) all {
          w' = { ...w, cd: CdOf({ ...r, pending: NoId, phase: CdDone(DeclUnknown) }) },
          ghost' = ghost,
        }
        else all {
          w' = w,
          ghost' = addQuirks(ghost, Set(StrayTransportIgnored)),
        }
  }

  /// ClassVerifyRead::new(address, expected_class_hash)
  action ClassVerifyRead_new(address: Text, expected_class_hash: Text): bool = all {
    strictFelt(address),
    address.v != 0,
    strictFelt(expected_class_hash),
    expected_class_hash.v != 0,
    w' = { ...w, cv: CvOf({ address: address.v, expected: expected_class_hash, state: CvReady, nextId: 1, firstId: 1 }) },
    ghost' = { ...ghost, cvJudged: List() },
  }

  /// restart(): no guard; re-arms the read from any state, a finished verdict included.
  action ClassVerifyRead_restart: bool = match w.cv {
    | NoCv => all { false, w' = w, ghost' = ghost }
    | CvOf(r) => all {
        w' = { ...w, cv: CvOf({ ...r, state: CvReady, firstId: r.nextId }) },
        ghost' = addQuirks({ ...ghost, cvJudged: List() },
                           match r.state { | CvDone(_) => Set(VerdictDiscarded) | _ => Set() }),
      }
  }

  /// next_calls(): one getClassHashAt call when Ready, nothing otherwise.
  action ClassVerifyRead_next_calls: bool = match w.cv {
    | NoCv => all { false, w' = w, ghost' = ghost }
    | CvOf(r) => all {
        r.state == CvReady,
        w' = { ...w, cv: CvOf({ ...r, state: CvAwaiting(r.nextId), nextId: r.nextId + 1 }) },
        ghost' = ghost,
      }
  }

  /// accept(reply): ignored unless Awaiting and not stale; otherwise judged.
  action ClassVerifyRead_accept(reply: Reply): bool = match w.cv {
    | NoCv => all { false, w' = w, ghost' = ghost }
    | CvOf(r) => match r.state {
        | CvAwaiting(awaited) =>
            if (cvStale(r, reply.id)) all {
              w' = w,
              ghost' = addQuirks(ghost, Set(VerifyStaleReplyIgnored)),
            }
            else all {
              w' = { ...w, cv: CvOf({ ...r, state: cvJudge(r, awaited, reply) }) },
              ghost' = { ...ghost, cvJudged: ghost.cvJudged.append(reply.id) },
            }
        | _ => all {
            w' = w,
            ghost' = addQuirks(ghost, Set(VerifyIdleReplyIgnored)),
          }
      }
  }

  /// MultisigAuthorityRead::new(network, address, class)
  action MultisigAuthorityRead_new(network: int, address: Text, class: Klass): bool = all {
    strictFelt(address),
    address.v != 0,
    w' = { ...w, auth: AuthOf(authNew(network, address, class)) },
    ghost' = { ...resetIds(ghost, MAuth), authBlocks: NO_AUTH_BLOCKS },
  }

  /// MultisigAuthorityRead::next_request()
  action MultisigAuthorityRead_next_request: bool = match w.auth {
    | NoAuth => all { false, w' = w, ghost' = ghost }
    | AuthOf(r) => all {
        not(authIsDone(r.phase)),
        w' = { ...w, auth: AuthOf({ ...r, pending: issue(r.pending, r.nextId).pending, nextId: issue(r.pending, r.nextId).nextId }) },
        ghost' = ghost,
      }
  }

  /// MultisigAuthorityRead::accept_response(id, body)
  action MultisigAuthorityRead_accept_response(id: int, body: Body): bool = match w.auth {
    | NoAuth => all { false, w' = w, ghost' = ghost }
    | AuthOf(r) => all {
        r.pending == Id(id),
        w' = { ...w, auth: AuthOf({ ...r, pending: NoId, phase: authAdvance(r, body), authority: authAuthorityAfter(r, body) }) },
        ghost' = {
          ...noteAnswer(ghost, MAuth, id, body, r.phase == AChainId),
          authBlocks: authBlocksAfter(ghost, r, authAdvance(r, body)),
        },
      }
  }

  /// MultisigAuthorityRead::transport_failed(id)
  action MultisigAuthorityRead_transport_failed(id: int): bool = match w.auth {
    | NoAuth => all { false, w' = w, ghost' = ghost }
    | AuthOf(r) =>
        if (r.pending == Id(id)) all {
          w' = { ...w, auth: AuthOf({ ...r, pending: NoId, phase: ADone(StNetworkUnavailable) }) },
          ghost' = ghost,
        }
        else all {
          w' = w,
          ghost' = addQuirks(ghost, Set(StrayTransportIgnored)),
        }
  }

  /// SignerLinkedRead::new(network, address, signer_guids, class)
  action SignerLinkedRead_new(network: int, address: Text, signer_guids: List[int], class: Klass): bool = all {
    strictFelt(address),
    address.v != 0,
    signer_guids.length() >= 1,
    signer_guids.length() <= class.maxSigners,
    setOf(signer_guids).size() == signer_guids.length(),
    not(listHas(signer_guids, 0)),
    setOf(signer_guids) == chainGuidsAt(address.v),
    w' = { ...w, link: LinkOf(linkNew(network, address, signer_guids, class)) },
    ghost' = resetIds(ghost, MLink),
  }

  /// SignerLinkedRead::next_request()
  action SignerLinkedRead_next_request: bool = match w.link {
    | NoLink => all { false, w' = w, ghost' = ghost }
    | LinkOf(r) => all {
        not(linkIsDone(r.phase)),
        w' = { ...w, link: LinkOf({ ...r, pending: issue(r.pending, r.nextId).pending, nextId: issue(r.pending, r.nextId).nextId }) },
        ghost' = ghost,
      }
  }

  /// SignerLinkedRead::accept_response(id, body)
  action SignerLinkedRead_accept_response(id: int, body: Body): bool = match w.link {
    | NoLink => all { false, w' = w, ghost' = ghost }
    | LinkOf(r) => all {
        r.pending == Id(id),
        w' = { ...w, link: LinkOf(linkApply(r, linkAdvance(r, body))) },
        ghost' = addQuirks(
          noteAnswer(ghost, MLink, id, body, r.phase == LChainId),
          if (linkAdvance(r, body).outsider) Set(OutsiderEventIgnored) else Set()),
      }
  }

  /// SignerLinkedRead::transport_failed(id)
  action SignerLinkedRead_transport_failed(id: int): bool = match w.link {
    | NoLink => all { false, w' = w, ghost' = ghost }
    | LinkOf(r) =>
        if (r.pending == Id(id)) all {
          w' = { ...w, link: LinkOf({ ...r, pending: NoId, phase: LDone }) },
          ghost' = ghost,
        }
        else all {
          w' = w,
          ghost' = addQuirks(ghost, Set(StrayTransportIgnored)),
        }
  }

  /// OwnerRead::new(network, address, classes, own_class): no checks.
  action OwnerRead_new(network: int, address: int, classes: List[OwnerClass], own_class: int): bool = all {
    w' = { ...w, owner: OwnerOf(ownerNew(network, address, classes, own_class)) },
    ghost' = resetIds(ghost, MOwner),
  }

  /// OwnerRead::next_request()
  action OwnerRead_next_request: bool = match w.owner {
    | NoOwner => all { false, w' = w, ghost' = ghost }
    | OwnerOf(r) => all {
        not(ownerIsDone(r.phase)),
        w' = { ...w, owner: OwnerOf({ ...r, pending: issue(r.pending, r.nextId).pending, nextId: issue(r.pending, r.nextId).nextId }) },
        ghost' = ghost,
      }
  }

  /// OwnerRead::accept_response(id, body)
  action OwnerRead_accept_response(id: int, body: Body): bool = match w.owner {
    | NoOwner => all { false, w' = w, ghost' = ghost }
    | OwnerOf(r) => all {
        r.pending == Id(id),
        w' = { ...w, owner: OwnerOf({ ...r, pending: NoId, phase: ownerAdvance(r, body).phase, attempt: ownerAdvance(r, body).attempt }) },
        ghost' = noteAnswer(ghost, MOwner, id, body, r.phase == OChainId),
      }
  }

  /// SignerAccountRead::new(network, address, classes); the bramble MultisigSignerAccountRead::new
  /// is this with BRAMBLE_SIGNER_CLASSES.
  action SignerAccountRead_new(network: int, address: Text, classes: SaClasses): bool = all {
    lenientFelt(address),
    address.v != 0,
    w' = { ...w, sa: SaOf(saNew(network, address, classes)) },
    ghost' = { ...resetIds(ghost, MSa), saRefusal: NoRefusal },
  }

  /// SignerAccountRead::next_request()
  action SignerAccountRead_next_request: bool = match w.sa {
    | NoSa => all { false, w' = w, ghost' = ghost }
    | SaOf(r) => all {
        r.phase != SaDone,
        w' = { ...w, sa: SaOf({ ...r, pending: issue(r.pending, r.nextId).pending, nextId: issue(r.pending, r.nextId).nextId }) },
        ghost' = ghost,
      }
  }

  /// SignerAccountRead::accept_response(id, body): a refusal settles Done with no signer.
  action SignerAccountRead_accept_response(id: int, body: Body): bool = match w.sa {
    | NoSa => all { false, w' = w, ghost' = ghost }
    | SaOf(r) => all {
        r.pending == Id(id),
        w' = { ...w, sa: SaOf(saApply(r, saAdvance(r, body))) },
        ghost' = {
          ...noteAnswer(ghost, MSa, id, body, r.phase == SaChainId),
          saRefusal: saRefusalOf(saAdvance(r, body), ghost.saRefusal),
        },
      }
  }

  /// SignerAccountRead::transport_failed(id)
  action SignerAccountRead_transport_failed(id: int): bool = match w.sa {
    | NoSa => all { false, w' = w, ghost' = ghost }
    | SaOf(r) =>
        if (r.pending == Id(id)) all {
          w' = { ...w, sa: SaOf({ ...r, pending: NoId, phase: SaDone }) },
          ghost' = ghost,
        }
        else all {
          w' = w,
          ghost' = addQuirks(ghost, Set(StrayTransportIgnored)),
        }
  }

  /// normalize(config, class): a query; the action records its Ok result.
  action normalize(config: Config, class: Klass): bool = all {
    canNormalize(config, class),
    w' = w,
    ghost' = { ...ghost, normalized: NormOf({ input: config, maxSigners: class.maxSigners, out: normalizeConfig(config) }) },
  }

  /// next_public_config(current, change, class): a query; the action records its Ok result.
  action next_public_config(current: Config, change: Change, class: Klass): bool = {
    val cur = normalizedPublic(current.keys, current.threshold)
    val cand = changeCandidate(cur, change)
    all {
      keysOk(current.keys, current.threshold, class),
      changeAccepted(cur, change),
      keysOk(cand.keys, cand.threshold, class),
      w' = w,
      ghost' = { ...ghost, change: ChangeOf({ current: cur, change: change, next: nextPublicConfig(current, change), cls: class }) },
    }
  }

  /// deployment_plan(network, config, salt, class, deployer, policy): a query; the action records
  /// the plan. The declared-class read is the captured host obligation.
  action deployment_plan(network: int, config: Config, salt: Text, class: Klass, deployer: int, policy: int): bool = all {
    classDeclaredOn(w.cd, network, class),
    canPredict(config, salt, class),
    deployment(predict(config, salt, class)) != NoDeployment,
    deployerIsMember(config, deployer),
    w' = w,
    ghost' = { ...ghost, plan: Planned(deploymentPlan(network, config, salt, class, deployer, policy)) },
  }

  // ===================================================================================
  // Domains
  // ===================================================================================

  pure val CLASS_SPELLINGS: Set[Text] =
    Set(canon(0), { v: MULTISIG_CLASS, form: Padded }, { v: MULTISIG_CLASS, form: Upper }, canon(OTHER_CLASS))
  pure val MAX_SIGNER_PICKS: Set[int] = 0.to(3)
  pure val COMPILED_PICKS: Set[int] = Set(PINNED_COMPILED_CLASS_HASH, 1)
  pure val ADDRESS_PICKS: Set[Text] =
    Set(canon(0), canon(MULTISIG_ADDRESS), { v: MULTISIG_ADDRESS, form: Padded }, { v: MULTISIG_ADDRESS, form: Upper }, { v: 12, form: Junk })
  pure val EXPECTED_PICKS: Set[Text] =
    Set(canon(MULTISIG_CLASS), { v: MULTISIG_CLASS, form: Padded }, canon(0), { v: 3, form: Junk })
  pure val GUID_LISTS: Set[List[int]] = Set(
    List(guidOf(1), guidOf(2)), List(guidOf(2), guidOf(1)), List(guidOf(1)), List(),
    List(0), List(guidOf(1), guidOf(1)), List(guidOf(3)))
  pure val OWNER_CLASS_LISTS: Set[List[OwnerClass]] = Set(
    List({ hash: ARGENT_CLASS, family: FamArgent, signerArray: true }, { hash: BRAAVOS_CLASS, family: FamBraavos, signerArray: false }),
    List({ hash: ARGENT_CLASS, family: FamArgent, signerArray: false }),
    List())
  pure val OWN_CLASS_PICKS: Set[int] = Set(BRAMBLE_OWN_CLASS, ARGENT_CLASS)
  pure val SA_CLASS_PICKS: Set[SaClasses] = Set(BRAMBLE_SIGNER_CLASSES, { openZeppelin: OZ_CLASS, argent: OTHER_CLASS })
  pure val KEY_LISTS: Set[List[Text]] = Set(
    List(), List(canon(1)), List(canon(1), canon(2)), List(canon(2), canon(1)), List(canon(3), canon(1), canon(2)),
    List(canon(1), canon(1)), List({ v: 1, form: Padded }, canon(1)), List({ v: 2, form: Upper }), List(canon(0)))
  pure val CONFIGS: Set[Config] = 0.to(3).map(t => KEY_LISTS.map(ks => { threshold: t, keys: ks })).flatten()
  pure val SALT_PICKS: Set[Text] = Set(canon(0), canon(7), { v: 7, form: Junk })
  pure val DEPLOYER_PICKS: Set[int] = 1.to(3)
  pure val CURRENT_CONFIGS: Set[Config] = Set(
    { threshold: 1, keys: List(canon(1), canon(2)) },
    { threshold: 2, keys: List(canon(2), canon(1)) },
    { threshold: 2, keys: List({ v: 2, form: Padded }, { v: 1, form: Upper }) },
    { threshold: 0, keys: List(canon(1)) },
    { threshold: 2, keys: List(canon(1), canon(1)) })
  pure val CHANGES: Set[Change] = Set(
    ChangeThreshold(1), ChangeThreshold(2), ChangeThreshold(3),
    AddSigners({ keys: List(canon(3)), threshold: 2 }),
    AddSigners({ keys: List({ v: 2, form: Padded }), threshold: 2 }),
    AddSigners({ keys: List(canon(1)), threshold: 1 }),
    RemoveSigners({ keys: List(canon(2)), threshold: 1 }),
    RemoveSigners({ keys: List({ v: 2, form: Padded }), threshold: 1 }),
    RemoveSigners({ keys: List(canon(1), canon(1)), threshold: 1 }),
    ReplaceSigner({ remove: canon(1), add: canon(3) }),
    ReplaceSigner({ remove: canon(1), add: canon(0) }),
    ReplaceSigner({ remove: canon(1), add: canon(2) }))

  pure def cdReplies(p: CdPhase): Set[Body] = match p {
    | CdChainId => Set(Chain(MAINNET), Chain(SEPOLIA), Unreadable, coded(CLASS_NOT_FOUND))
    | CdGetClass => Set(Obj, FeltText(canon(1)), coded(CLASS_NOT_FOUND), codeless(CLASS_NOT_FOUND), coded(OTHER_ERROR))
    | _ => Set(Casm(CasmOk(PINNED_COMPILED_CLASS_HASH)), Casm(CasmOk(1)), Casm(CasmBad), coded(CLASS_NOT_FOUND), Unreadable)
  }
  pure val CV_BODIES: Set[Body] = Set(
    Unreadable, FeltText(canon(MULTISIG_CLASS)), FeltText({ v: MULTISIG_CLASS, form: Upper }),
    FeltText(canon(OTHER_CLASS)), FeltText({ v: 0, form: Padded }), NonFelt,
    coded(CONTRACT_NOT_FOUND), coded(OTHER_ERROR), codeless(CONTRACT_NOT_FOUND))
  pure def authReplies(p: AuthPhase): Set[Body] = match p {
    | AChainId => Set(Chain(MAINNET), Chain(SEPOLIA), Unreadable)
    | ABlock(_) => Set(BlockRes({ hash: 1, number: 5 }), BlockRes({ hash: 0, number: 2 }), BlockRes({ hash: 2, number: -1 }), coded(BLOCK_NOT_FOUND))
    | AClassHash(_) => Set(FeltText(canon(MULTISIG_CLASS)), FeltText({ v: MULTISIG_CLASS, form: Upper }), FeltText(canon(OTHER_CLASS)), codeless(CONTRACT_NOT_FOUND), coded(BLOCK_NOT_FOUND))
    | AThreshold(_) => Set(Felts(List(1)), Felts(List(2)), Felts(List(0)), Felts(List(1, 1)), codeless(BLOCK_NOT_FOUND))
    | _ => Set(
        Felts(List(2, guidOf(2), guidOf(1))), Felts(List(2, guidOf(1), guidOf(2))), Felts(List(2, guidOf(1), guidOf(1))),
        Felts(List(1, 0)), Felts(List(3, guidOf(1), guidOf(2), guidOf(3))), coded(BLOCK_NOT_FOUND), coded(CONTRACT_NOT_FOUND))
  }
  pure def linkReplies(p: LinkPhase): Set[Body] = match p {
    | LChainId => Set(Chain(MAINNET), Chain(SEPOLIA))
    | LBlock(_) => Set(BlockRes({ hash: 1, number: 3 }), BlockRes({ hash: 0, number: 3 }), BlockRes({ hash: 2, number: 0 }), coded(BLOCK_NOT_FOUND))
    | LClassHash(_) => Set(FeltText(canon(MULTISIG_CLASS)), FeltText(canon(OTHER_CLASS)), coded(BLOCK_NOT_FOUND), coded(CONTRACT_NOT_FOUND))
    | LBisect(_) => Set(FeltText(canon(OTHER_CLASS)), coded(CONTRACT_NOT_FOUND), codeless(BLOCK_NOT_FOUND), NonFelt)
    | _ => Set(
        Page({ events: List({ guid: guidOf(1), disc: 0, key: 1 }), token: NoToken }),
        Page({ events: List({ guid: guidOf(2), disc: 2, key: 0 }), token: StrToken }),
        Page({ events: List({ guid: 999, disc: 7, key: 0 }, { guid: guidOf(2), disc: 0, key: 2 }), token: NoToken }),
        Page({ events: List({ guid: guidOf(2), disc: 4, key: 0 }), token: NoToken }),
        Page({ events: List({ guid: guidOf(2), disc: 0, key: 2 }), token: NoToken }),
        Page({ events: List({ guid: guidOf(2), disc: 0, key: 1 }), token: NoToken }),
        Page({ events: List({ guid: guidOf(1), disc: 5, key: 0 }), token: NoToken }),
        Page({ events: List(), token: BadToken }),
        coded(BLOCK_NOT_FOUND))
  }
  pure def ownerReplies(p: OwnerPhase): Set[Body] = match p {
    | OChainId => Set(Chain(MAINNET), Chain(SEPOLIA), Unreadable)
    | OBlock => Set(BlockRes({ hash: 1, number: 1 }), BlockRes({ hash: 0, number: 1 }))
    | OClass(_) => Set(FeltText(canon(ARGENT_CLASS)), FeltText(canon(BRAAVOS_CLASS)), FeltText(canon(BRAMBLE_OWN_CLASS)),
                       FeltText(canon(OTHER_CLASS)), coded(CONTRACT_NOT_FOUND), coded(BLOCK_NOT_FOUND))
    | OOwnerType(_) => Set(Felts(List(0)), Felts(List(1)), Felts(List()), coded(BLOCK_NOT_FOUND))
    | OOwner(_) => Set(Felts(List(77)), Felts(List(0)), coded(BLOCK_NOT_FOUND))
    | _ => Set(Felts(List(1, 77, 0, 0)), Felts(List(0, 0, 0)), Felts(List(0)), coded(BLOCK_NOT_FOUND))
  }
  pure def saReplies(p: SaPhase): Set[Body] = match p {
    | SaChainId => Set(Chain(MAINNET), Chain(SEPOLIA), coded(OTHER_ERROR))
    | SaBlock(_) => Set(BlockRes({ hash: 1, number: 1 }), BlockRes({ hash: 0, number: 1 }), coded(CONTRACT_NOT_FOUND))
    | SaClass(_) => Set(FeltText(canon(OZ_CLASS)), FeltText({ v: ARGENT_CLASS, form: Padded }), FeltText({ v: ARGENT_CLASS, form: Upper }),
                        FeltText(canon(BRAAVOS_CLASS)), coded(BLOCK_NOT_FOUND), codeless(CONTRACT_NOT_FOUND))
    | SaPublicKey(_) => Set(Felts(List(4)), Felts(List(0)), Felts(List(4, 5)), coded(BLOCK_NOT_FOUND))
    | SaOwner(_) => Set(Felts(List(4)), Felts(List(0)), coded(BLOCK_NOT_FOUND))
    | _ => Set(Felts(List(0)), Felts(List(1)), Felts(List()))
  }

  // ===================================================================================
  // init / step
  // ===================================================================================

  action init: bool = all {
    w' = { cls: NoClass, cd: NoCd, cv: NoCv, auth: NoAuth, link: NoLink, owner: NoOwner, sa: NoSa },
    ghost' = {
      answered: MACHS.mapBy(_ => List()),
      chainSeen: MACHS.mapBy(_ => Set()),
      cvJudged: List(),
      authBlocks: NO_AUTH_BLOCKS,
      cdNotFoundSeen: false,
      cdCasmSeen: Set(),
      saRefusal: NoRefusal,
      normalized: NoNorm,
      plan: NoPlan,
      change: NoChange,
      quirks: Set(),
    },
  }

  // The host runs one read at a time: it starts a read (or a pure planner) only when no read is in
  // progress, and an abandoned read is the same as a read that never progresses. Reads of different
  // kinds share no state, so this drops no interleaving any property can tell apart, while every
  // interleaving inside one read (re-issue, stale, duplicate or foreign ids, transport races,
  // restart) stays, except re-issuing a pending request, which writes nothing. A reply is drawn from the phase's well-formed answers two times in three and
  // from the phase's whole domain otherwise; the domains are unchanged.

  pure def cdBusy(s: CdSlot): bool = match s { | CdOf(r) => not(cdIsDone(r)) | NoCd => false }
  pure def cvBusy(s: CvSlot): bool = match s {
    | CvOf(r) => match r.state { | CvReady => true | CvAwaiting(_) => true | _ => false }
    | NoCv => false
  }
  pure def authBusy(s: AuthSlot): bool = match s { | AuthOf(r) => not(authIsDone(r.phase)) | NoAuth => false }
  pure def linkBusy(s: LinkSlot): bool = match s { | LinkOf(r) => not(linkIsDone(r.phase)) | NoLink => false }
  pure def ownerBusy(s: OwnerSlot): bool = match s { | OwnerOf(r) => not(ownerIsDone(r.phase)) | NoOwner => false }
  pure def saBusy(s: SaSlot): bool = match s { | SaOf(r) => r.phase != SaDone | NoSa => false }
  pure def anyBusy(x: World): bool =
    cdBusy(x.cd) or cvBusy(x.cv) or authBusy(x.auth) or linkBusy(x.link) or ownerBusy(x.owner) or saBusy(x.sa)

  pure def cdGood(r: CdRead): Set[Body] = match r.phase {
    | CdChainId => Set(Chain(r.network))
    | CdGetClass => Set(Obj)
    | _ => Set(Casm(CasmOk(r.pin)))
  }
  pure def authGood(r: AuthRead): Set[Body] = match r.phase {
    | AChainId => Set(Chain(r.network))
    | ABlock(_) => Set(BlockRes({ hash: 1, number: 5 }), BlockRes({ hash: 0, number: 2 }))
    | AClassHash(_) => Set(FeltText(canon(r.cls)))
    | AThreshold(_) => Set(Felts(List(1)), Felts(List(2)))
    | _ => Set(Felts(List(2, guidOf(2), guidOf(1))), Felts(List(2, guidOf(1), guidOf(2))))
  }
  pure def linkGood(r: LinkRead): Set[Body] = match r.phase {
    | LChainId => Set(Chain(r.network))
    | LBlock(_) => Set(BlockRes({ hash: 1, number: 3 }), BlockRes({ hash: 2, number: 0 }))
    | LClassHash(_) => Set(FeltText(canon(r.cls)))
    | LBisect(_) => Set(FeltText(canon(OTHER_CLASS)), coded(CONTRACT_NOT_FOUND))
    | _ => Set(
        Page({ events: List({ guid: guidOf(1), disc: 0, key: 1 }), token: NoToken }),
        Page({ events: List({ guid: guidOf(2), disc: 2, key: 0 }), token: StrToken }),
        Page({ events: List({ guid: guidOf(2), disc: 4, key: 0 }), token: NoToken }),
        Page({ events: List({ guid: 999, disc: 7, key: 0 }, { guid: guidOf(2), disc: 0, key: 2 }), token: NoToken }),
        coded(BLOCK_NOT_FOUND))
  }
  pure def ownerGood(r: OwnerRead): Set[Body] = match r.phase {
    | OChainId => Set(Chain(r.network))
    | OBlock => Set(BlockRes({ hash: 1, number: 1 }))
    | OClass(_) => Set(FeltText(canon(ARGENT_CLASS)), FeltText(canon(BRAAVOS_CLASS)), FeltText(canon(BRAMBLE_OWN_CLASS)))
    | OOwnerType(_) => Set(Felts(List(0)), Felts(List(1)))
    | OOwner(_) => Set(Felts(List(77)))
    | _ => Set(Felts(List(1, 77, 0, 0)), Felts(List(0, 0, 0)))
  }
  pure def saGood(r: SaRead): Set[Body] = match r.phase {
    | SaChainId => Set(Chain(r.network))
    | SaBlock(_) => Set(BlockRes({ hash: 1, number: 1 }))
    | SaClass(_) => Set(FeltText(canon(r.classes.openZeppelin)), FeltText({ v: r.classes.argent, form: Padded }))
    | SaPublicKey(_) => Set(Felts(List(4)))
    | SaOwner(_) => Set(Felts(List(4)))
    | _ => Set(Felts(List(0)))
  }
  pure val DRAWS: Set[int] = 0.to(2)

  /// Drive the read in progress when there is one; otherwise start a read or run a planner.
  action step: bool = if (anyBusy(w)) any {
    match w.cd {
      | NoCd => all { false, w' = w, ghost' = ghost }
      | CdOf(r) => all {
          cdBusy(w.cd),
          any {
            all { r.pending == NoId, wallet_ClassDeclaredRead_next_request },
            all {
              r.pending != NoId,
              nondet id = idDomain(r.nextId).oneOf()
              nondet g = DRAWS.oneOf()
              nondet body = (if (g >= 1) cdGood(r) else cdReplies(r.phase)).oneOf()
              if (g >= 1) wallet_ClassDeclaredRead_accept_response(id, body)
              else any { wallet_ClassDeclaredRead_accept_response(id, body), wallet_ClassDeclaredRead_transport_failed(id) },
            },
          },
        }
    },
    match w.cv {
      | NoCv => all { false, w' = w, ghost' = ghost }
      | CvOf(r) => all {
          cvBusy(w.cv),
          any {
            ClassVerifyRead_next_calls,
            ClassVerifyRead_restart,
            {
              nondet id = idDomain(r.nextId).oneOf()
              nondet body = CV_BODIES.oneOf()
              ClassVerifyRead_accept({ id: id, body: body })
            },
          },
        }
    },
    match w.auth {
      | NoAuth => all { false, w' = w, ghost' = ghost }
      | AuthOf(r) => all {
          authBusy(w.auth),
          any {
            all { r.pending == NoId, MultisigAuthorityRead_next_request },
            all {
              r.pending != NoId,
              nondet id = idDomain(r.nextId).oneOf()
              nondet g = DRAWS.oneOf()
              nondet body = (if (g >= 1) authGood(r) else authReplies(r.phase)).oneOf()
              if (g >= 1) MultisigAuthorityRead_accept_response(id, body)
              else any { MultisigAuthorityRead_accept_response(id, body), MultisigAuthorityRead_transport_failed(id) },
            },
          },
        }
    },
    match w.link {
      | NoLink => all { false, w' = w, ghost' = ghost }
      | LinkOf(r) => all {
          linkBusy(w.link),
          any {
            all { r.pending == NoId, SignerLinkedRead_next_request },
            all {
              r.pending != NoId,
              nondet id = idDomain(r.nextId).oneOf()
              nondet g = DRAWS.oneOf()
              nondet body = (if (g >= 1) linkGood(r) else linkReplies(r.phase)).oneOf()
              if (g >= 1) SignerLinkedRead_accept_response(id, body)
              else any { SignerLinkedRead_accept_response(id, body), SignerLinkedRead_transport_failed(id) },
            },
          },
        }
    },
    match w.owner {
      | NoOwner => all { false, w' = w, ghost' = ghost }
      | OwnerOf(r) => all {
          ownerBusy(w.owner),
          any {
            all { r.pending == NoId, OwnerRead_next_request },
            all {
              r.pending != NoId,
              nondet id = idDomain(r.nextId).oneOf()
              nondet g = DRAWS.oneOf()
              nondet body = (if (g >= 1) ownerGood(r) else ownerReplies(r.phase)).oneOf()
              OwnerRead_accept_response(id, body),
            },
          },
        }
    },
    match w.sa {
      | NoSa => all { false, w' = w, ghost' = ghost }
      | SaOf(r) => all {
          saBusy(w.sa),
          any {
            all { r.pending == NoId, SignerAccountRead_next_request },
            all {
              r.pending != NoId,
              nondet id = idDomain(r.nextId).oneOf()
              nondet g = DRAWS.oneOf()
              nondet body = (if (g >= 1) saGood(r) else saReplies(r.phase)).oneOf()
              if (g >= 1) SignerAccountRead_accept_response(id, body)
              else any { SignerAccountRead_accept_response(id, body), SignerAccountRead_transport_failed(id) },
            },
          },
        }
    },
  } else any {
    {
      nondet h = CLASS_SPELLINGS.oneOf()
      nondet m = MAX_SIGNER_PICKS.oneOf()
      ArgentMultisigClass_new(h, m)
    },
    {
      nondet net = NETWORKS.oneOf()
      nondet k = classChoices(w.cls).oneOf()
      nondet pin = COMPILED_PICKS.oneOf()
      wallet_ClassDeclaredRead_new(net, k, pin)
    },
    {
      nondet a = ADDRESS_PICKS.oneOf()
      nondet e = EXPECTED_PICKS.oneOf()
      ClassVerifyRead_new(a, e)
    },
    ClassVerifyRead_restart,
    match w.cv {
      | NoCv => all { false, w' = w, ghost' = ghost }
      | CvOf(r) => {
          nondet id = idDomain(r.nextId).oneOf()
          nondet body = CV_BODIES.oneOf()
          ClassVerifyRead_accept({ id: id, body: body })
        }
    },
    {
      nondet net = NETWORKS.oneOf()
      nondet a = ADDRESS_PICKS.oneOf()
      nondet k = classChoices(w.cls).oneOf()
      MultisigAuthorityRead_new(net, a, k)
    },
    {
      nondet net = NETWORKS.oneOf()
      nondet a = ADDRESS_PICKS.oneOf()
      nondet gs = GUID_LISTS.oneOf()
      nondet k = classChoices(w.cls).oneOf()
      SignerLinkedRead_new(net, a, gs, k)
    },
    {
      nondet net = NETWORKS.oneOf()
      nondet a = Set(0, MULTISIG_ADDRESS).oneOf()
      nondet cs = OWNER_CLASS_LISTS.oneOf()
      nondet own = OWN_CLASS_PICKS.oneOf()
      OwnerRead_new(net, a, cs, own)
    },
    {
      nondet net = NETWORKS.oneOf()
      nondet a = ADDRESS_PICKS.oneOf()
      nondet cs = SA_CLASS_PICKS.oneOf()
      SignerAccountRead_new(net, a, cs)
    },
    {
      nondet c = CONFIGS.oneOf()
      nondet k = classChoices(w.cls).oneOf()
      normalize(c, k)
    },
    {
      nondet c = CURRENT_CONFIGS.oneOf()
      nondet ch = CHANGES.oneOf()
      nondet k = classChoices(w.cls).oneOf()
      next_public_config(c, ch, k)
    },
    {
      nondet net = NETWORKS.oneOf()
      nondet k = classChoices(w.cls).oneOf()
      all {
        classDeclaredOn(w.cd, net, k),
        nondet c = CONFIGS.oneOf()
        nondet salt = SALT_PICKS.oneOf()
        nondet deployer = DEPLOYER_PICKS.oneOf()
        deployment_plan(net, c, salt, k, deployer, 1),
      }
    },
  }

  // ===================================================================================
  // Invariants
  // ===================================================================================

  pure def idsOk(answered: List[int], pending: MaybeId, nextId: int): bool = and {
    ascending(answered),
    answered.indices().forall(i => answered.nth(i) >= 1 and answered.nth(i) < nextId),
    match pending {
      | Id(p) => p >= 1 and p < nextId and not(listHas(answered, p))
      | NoId => true
    },
  }

  /// A read that judged a reply for an id it never issued, or twice for one id, would let a late,
  /// duplicated or forged answer decide the user's authority, class or signer.
  invariant replies_answer_issued_requests: bool = and {
    match w.cd { | CdOf(r) => idsOk(ghost.answered.get(MCd), r.pending, r.nextId) | NoCd => true },
    match w.auth { | AuthOf(r) => idsOk(ghost.answered.get(MAuth), r.pending, r.nextId) | NoAuth => true },
    match w.link { | LinkOf(r) => idsOk(ghost.answered.get(MLink), r.pending, r.nextId) | NoLink => true },
    match w.owner { | OwnerOf(r) => idsOk(ghost.answered.get(MOwner), r.pending, r.nextId) | NoOwner => true },
    match w.sa { | SaOf(r) => idsOk(ghost.answered.get(MSa), r.pending, r.nextId) | NoSa => true },
  }

  /// A settled read with a request still outstanding would keep sending requests after its verdict.
  invariant settled_reads_request_nothing: bool = and {
    match w.cd { | CdOf(r) => cdFinished(r) implies r.pending == NoId | NoCd => true },
    match w.auth { | AuthOf(r) => authIsDone(r.phase) implies r.pending == NoId | NoAuth => true },
    match w.link { | LinkOf(r) => linkIsDone(r.phase) implies r.pending == NoId | NoLink => true },
    match w.owner { | OwnerOf(r) => ownerIsDone(r.phase) implies r.pending == NoId | NoOwner => true },
    match w.sa { | SaOf(r) => saFinished(r) implies r.pending == NoId | NoSa => true },
  }

  /// More than three pins would keep a read re-pinning against a node that keeps losing blocks.
  invariant pinned_attempts_bounded: bool = and {
    match w.auth { | AuthOf(r) => authAttempt(r.phase) < PINNED_READ_ATTEMPTS | NoAuth => true },
    match w.link { | LinkOf(r) => linkAttempt(r.phase) < PINNED_READ_ATTEMPTS | NoLink => true },
    match w.sa { | SaOf(r) => saAttempt(r.phase) < PINNED_READ_ATTEMPTS | NoSa => true },
    match w.owner { | OwnerOf(r) => r.attempt <= PINNED_READ_ATTEMPTS and (not(ownerIsDone(r.phase)) implies r.attempt < PINNED_READ_ATTEMPTS) | NoOwner => true },
  }

  /// A read that moved past its chain check without seeing its own network's chain id would report
  /// another network's authority or signer to the user.
  invariant reads_prove_chain_first: bool = and {
    match w.auth {
      | AuthOf(r) => (r.phase != AChainId and r.phase != ADone(StNetworkUnavailable)) implies ghost.chainSeen.get(MAuth).contains(r.network)
      | NoAuth => true
    },
    match w.sa {
      | SaOf(r) => (r.phase != SaChainId and r.signer != NoSigner) implies ghost.chainSeen.get(MSa).contains(r.network)
      | NoSa => true
    },
    match w.link {
      | LinkOf(r) => linkCompleted(r) implies ghost.chainSeen.get(MLink).contains(r.network)
      | NoLink => true
    },
  }

  /// An Available authority that is not a valid ascending GUID set would let the user sign with a
  /// threshold or signer set the account does not have.
  invariant available_authority_is_well_formed: bool = match w.auth {
    | AuthOf(r) => match authAuthority(r) {
        | HasAuthority(a) => r.phase == ADone(StAvailable) and isAuthority(a.guids, a.threshold, r.maxSigners)
        | NoAuthority => r.phase != ADone(StAvailable)
      }
    | NoAuth => true
  }

  /// Threshold and signers read at different blocks would combine two account states into one
  /// authority the chain never had.
  invariant authority_read_at_one_block: bool = match w.auth {
    | AuthOf(r) => r.phase == ADone(StAvailable) implies and {
        ghost.authBlocks.cls != NoBlock,
        ghost.authBlocks.cls == ghost.authBlocks.thr,
        ghost.authBlocks.thr == ghost.authBlocks.sig,
      }
    | NoAuth => true
  }

  /// A Declared verdict without the pinned CASM, or a not-declared verdict without a class-not-found
  /// answer, would let the user deploy against an undeclared or tampered class.
  invariant declared_verdict_has_evidence: bool = match w.cd {
    | CdOf(r) => and {
        r.phase == CdDone(DeclYes) implies ghost.cdCasmSeen.contains(r.pin),
        r.phase == CdDone(DeclNo) implies ghost.cdNotFoundSeen,
      }
    | NoCd => true
  }

  /// Verifying by spelling rather than value, or rewriting the caller's spelling, would report a
  /// mismatch for the user's own class or show them a hash they never gave.
  invariant class_verdict_judges_by_value: bool = match w.cv {
    | CvOf(r) => match r.state {
        | CvDone(d) => match d {
            | CvJudged(v) => match v {
                | VVerified(t) => t.v == r.expected.v
                | VMismatch(m) => m.expected == r.expected and m.onChain.v != r.expected.v and m.onChain.v != 0
                | _ => true
              }
            | CvRefused => true
          }
        | _ => true
      }
    | NoCv => true
  }

  /// A reply from before a restart that decides the new attempt would let a stale endpoint verify
  /// the user's account class.
  invariant verify_judges_no_stale_reply: bool = match w.cv {
    | CvOf(r) => ghost.cvJudged.indices().forall(i => not(1 <= ghost.cvJudged.nth(i) and ghost.cvJudged.nth(i) < r.firstId))
    | NoCv => true
  }

  /// Signers linked under one pin surviving a re-pin would mix keys from a block the node lost into
  /// the user's discovered signers.
  invariant linked_empty_before_events: bool = match w.link {
    | LinkOf(r) => match r.phase {
        | LEvents(_) => true
        | LDone => true
        | _ => not(anyLinked(r))
      }
    | NoLink => true
  }

  /// A discovery listing keys whose GUIDs were not requested, or out of the GUIDs' order, would
  /// attach foreign keys to the user's multisig.
  invariant discovery_matches_requested_guids: bool = match w.link {
    | LinkOf(r) => match r.discovery {
        | Discovered(d) => and {
            r.phase == LDone,
            inOrderOf(guidsOf(d.keys), r.guids),
            inOrderOf(d.unsupported.foldl(List(), (acc, u) => acc.append(u.guid)), r.guids),
            d.unsupported.indices().forall(i => d.unsupported.nth(i).kind >= 1 and d.unsupported.nth(i).kind <= 4),
          }
        | NoDiscovery => true
      }
    | NoLink => true
  }

  /// A failed read exposing its partial findings would present an incomplete signer list as the
  /// account's linked signers.
  invariant failed_signer_read_discovers_nothing: bool = match w.link {
    | LinkOf(r) => (r.phase == LDone and not(linkCompleted(r))) implies linkDiscoveryView(r) == Over({ keys: List(), unsupported: List() })
    | NoLink => true
  }

  /// More than MAX_EVENT_PAGES pages would let a pathological history keep the read going forever.
  invariant event_pages_bounded: bool = match w.link {
    | LinkOf(r) => match r.phase {
        | LEvents(ev) => ev.pages <= MAX_EVENT_PAGES
        | _ => true
      }
    | NoLink => true
  }

  /// An owner verdict naming a class outside the table, or the own class shadowing a listed one,
  /// would tell the user the wrong family owns the account.
  invariant owner_reading_follows_class_table: bool = match w.owner {
    | OwnerOf(r) => match r.phase {
        | ODone(d) => match d {
            | OVerdict(rd) => match rd {
                | ROwner(o) => r.classes.select(c => c.hash == o.classHash).length() > 0 and o.owner != 0
                | RBrambleAccount => r.classes.select(c => c.hash == r.ownClass).length() == 0
                | _ => true
              }
            | OUnreadable => true
          }
        | _ => true
      }
    | NoOwner => true
  }

  /// A refused signer read that still names a signer would hand the user a key for an account the
  /// read rejected.
  invariant refused_signer_read_settles_empty: bool = match w.sa {
    | SaOf(r) => match ghost.saRefusal {
        | HasRefusal(_) => r.phase == SaDone and r.signer == NoSigner
        | NoRefusal => true
      }
    | NoSa => true
  }

  /// A signer for another address or a zero key would make the user sign as the wrong account.
  invariant signer_account_names_its_address: bool = match w.sa {
    | SaOf(r) => match r.signer {
        | HasSigner(s) => s.address == r.address and s.publicKey != 0 and r.phase == SaDone and s.family != FamBraavos
        | NoSigner => true
      }
    | NoSa => true
  }

  /// A normalized config with a bad count, duplicate keys or keys not in GUID order would predict
  /// an address the deployed account does not have.
  invariant normalized_config_is_well_formed: bool = match ghost.normalized {
    | NormOf(n) => and {
        n.out.keys.length() >= 1,
        n.out.keys.length() <= n.maxSigners,
        n.out.threshold >= 1,
        n.out.threshold <= n.out.keys.length(),
        setOf(n.out.keys).size() == n.out.keys.length(),
        setOf(n.out.keys) == setOf(textVals(n.input.keys)),
        not(listHas(n.out.keys, 0)),
        ascending(guidsOf(n.out.keys)),
        n.out.guids == guidsOf(n.out.keys),
      }
    | NoNorm => true
  }

  /// A plan for an invalid config would deploy an account no signer set can operate.
  invariant plan_config_is_valid: bool = match ghost.plan {
    | Planned(p) => and {
        p.config.keys.length() >= 1,
        p.config.keys.length() <= p.maxSigners,
        p.config.threshold >= 1,
        p.config.threshold <= p.config.keys.length(),
        setOf(p.config.keys).size() == p.config.keys.length(),
        not(listHas(p.config.keys, 0)),
        ascending(guidsOf(p.config.keys)),
      }
    | NoPlan => true
  }

  /// A deployer outside the signer set would pay to deploy an account they cannot sign for.
  invariant plan_deployer_is_member: bool = match ghost.plan {
    | Planned(p) => listHas(p.config.keys, p.publicKey) and listHas(p.config.keys, p.querySigner)
    | NoPlan => true
  }

  /// A deployment whose calldata or salt differ from the predicted address's would deploy to an
  /// address other than the one the user funded.
  invariant plan_reproduces_prediction: bool = match ghost.plan {
    | Planned(p) => and {
        p.deployment.calldata == p.address.calldata,
        p.deployment.salt == p.address.salt,
        p.deployment.classHash == p.address.classHash,
        p.address.classHash == p.classHash,
        p.address.calldata.length() == 2 + 2 * p.config.keys.length(),
        p.address.calldata.nth(0) == p.config.threshold,
        p.address.calldata.nth(1) == p.config.keys.length(),
        p.config.keys.indices().forall(i => p.address.calldata.nth(2 + 2 * i) == 0 and p.address.calldata.nth(3 + 2 * i) == p.config.keys.nth(i)),
      }
    | NoPlan => true
  }

  /// A change result that is not exactly the current members plus or minus the change, or that
  /// keeps a no-op, would have the user approve a configuration other than the one shown.
  invariant config_change_applies_exactly: bool = match ghost.change {
    | ChangeOf(c) => {
        val cur = setOf(c.current.keys)
        val nxt = setOf(c.next.keys)
        match c.change {
          | ChangeThreshold(t) => c.next.threshold == t and t != c.current.threshold and nxt == cur
          | AddSigners(a) => and {
              nxt == cur.union(setOf(textVals(a.keys))),
              cur.intersect(setOf(textVals(a.keys))) == Set(),
              c.next.threshold == a.threshold,
            }
          | RemoveSigners(rm) => and {
              setOf(textVals(rm.keys)).subseteq(cur),
              nxt == cur.exclude(setOf(textVals(rm.keys))),
              c.next.threshold == rm.threshold,
            }
          | ReplaceSigner(rp) => and {
              cur.contains(rp.remove.v),
              not(cur.contains(rp.add.v)),
              nxt == cur.exclude(Set(rp.remove.v)).union(Set(rp.add.v)),
              c.next.threshold == c.current.threshold,
            }
        }
      }
    | NoChange => true
  }

  /// A change leaving an invalid threshold or unsorted, duplicate or zero keys would lock the user
  /// out of the account once executed.
  invariant config_change_result_is_valid: bool = match ghost.change {
    | ChangeOf(c) => and {
        c.next.keys.length() >= 1,
        c.next.keys.length() <= c.cls.maxSigners,
        c.next.threshold >= 1,
        c.next.threshold <= c.next.keys.length(),
        setOf(c.next.keys).size() == c.next.keys.length(),
        not(listHas(c.next.keys, 0)),
        ascending(guidsOf(c.next.keys)),
      }
    | NoChange => true
  }

  /// A record whose authority ignored a present current config, or fell back to the deployment, would
  /// show the user the signers the account had at deployment instead of the ones it has now.
  invariant record_authority_follows_current_config: bool = match ghost.change {
    | ChangeOf(c) => {
        val rec = {
          currentConfig: StoredIs({ threshold: c.next.threshold, keys: asTexts(c.next.keys) }),
          deployment: StoredIs({ threshold: c.current.threshold, keys: asTexts(c.current.keys) }),
        }
        and {
          recordAuthority(rec, c.cls) == HasAuthority({ threshold: c.next.threshold, guids: guidsOf(c.next.keys) }),
          storedConfig(rec) == rec.currentConfig,
          recordAuthority({ currentConfig: NoStored, deployment: rec.deployment }, c.cls)
            == HasAuthority({ threshold: c.current.threshold, guids: guidsOf(c.current.keys) }),
        }
      }
    | NoChange => true
  }

  // ===================================================================================
  // Observations
  // ===================================================================================

  /// A multisig class value was constructed.
  observation class_constructed: bool = w.cls != NoClass
  /// The class read confirmed the pinned CASM is declared.
  observation class_declared_confirmed: bool = match w.cd { | CdOf(r) => r.phase == CdDone(DeclYes) | NoCd => false }
  /// The class read reported the class not declared (class-not-found).
  observation class_not_declared: bool = match w.cd { | CdOf(r) => r.phase == CdDone(DeclNo) | NoCd => false }
  /// The class read settled unknown (wrong chain, refusal or transport failure).
  observation class_declared_unknown: bool = match w.cd { | CdOf(r) => r.phase == CdDone(DeclUnknown) | NoCd => false }
  /// A CASM hashing to another compiled class was refused.
  observation casm_not_pinned_refused: bool = ghost.quirks.contains(CasmNotPinned)
  /// A malformed CASM was refused.
  observation casm_malformed_refused: bool = ghost.quirks.contains(CasmMalformed)
  /// A class verified with a non-canonical spelling the node gave.
  observation class_verified_noncanonical: bool = match w.cv {
    | CvOf(r) => match r.state {
        | CvDone(d) => match d { | CvJudged(v) => match v { | VVerified(t) => t.form != Canon | _ => false } | _ => false }
        | _ => false
      }
    | NoCv => false
  }
  /// A class mismatch was reported.
  observation class_mismatch_reported: bool = match w.cv {
    | CvOf(r) => match r.state {
        | CvDone(d) => match d { | CvJudged(v) => match v { | VMismatch(_) => true | _ => false } | _ => false }
        | _ => false
      }
    | NoCv => false
  }
  /// A node's semantic refusal ended verification with an error.
  observation class_verify_refused: bool = match w.cv {
    | CvOf(r) => cvFinish(r) == FinishErr
    | NoCv => false
  }
  /// Verification finished as undeployed after failing over on a not-found transport answer.
  observation class_undeployed_after_failover: bool = match w.cv {
    | CvOf(r) => r.state == CvTransport(true) and cvFinish(r) == FinishOk(VUndeployed)
    | NoCv => false
  }
  /// Verification was cut off with no verdict and reports Unreachable.
  observation class_verify_unreachable: bool = match w.cv {
    | CvOf(r) => r.state == CvTransport(false) and cvFinish(r) == FinishOk(VUnreachable)
    | NoCv => false
  }
  /// A reply from before a restart was ignored.
  observation stale_verify_reply_ignored: bool = ghost.quirks.contains(VerifyStaleReplyIgnored)
  /// A reply arriving when nothing was awaited was ignored.
  observation idle_verify_reply_ignored: bool = ghost.quirks.contains(VerifyIdleReplyIgnored)
  /// A restart discarded a finished verdict.
  observation verdict_discarded_by_restart: bool = ghost.quirks.contains(VerdictDiscarded)
  /// A transport failure for a non-pending id was silently ignored.
  observation stray_transport_ignored: bool = ghost.quirks.contains(StrayTransportIgnored)
  /// The authority read reached Available.
  observation authority_available: bool = match w.auth { | AuthOf(r) => authStatus(r) == StSettled(StAvailable) | NoAuth => false }
  /// The authority read found no contract.
  observation authority_undeployed: bool = match w.auth { | AuthOf(r) => authStatus(r) == StSettled(StUndeployed) | NoAuth => false }
  /// The authority read found another class.
  observation authority_unsupported_class: bool = match w.auth { | AuthOf(r) => authStatus(r) == StSettled(StUnsupportedClass) | NoAuth => false }
  /// The authority read found an invalid configuration.
  observation authority_invalid_config: bool = match w.auth { | AuthOf(r) => authStatus(r) == StSettled(StInvalidConfig) | NoAuth => false }
  /// The authority read gave up as network unavailable.
  observation authority_network_unavailable: bool = match w.auth { | AuthOf(r) => authStatus(r) == StSettled(StNetworkUnavailable) | NoAuth => false }
  /// The authority read re-pinned after a lost block.
  observation authority_repinned: bool = match w.auth { | AuthOf(r) => match r.phase { | ABlock(a) => a > 0 | _ => false } | NoAuth => false }
  /// The authority read accepted a zero block hash as its pin.
  observation authority_pinned_zero_block: bool = ghost.authBlocks.cls == AtBlock(0)
  /// Signer discovery completed with a linked Stark key.
  observation signer_keys_discovered: bool = match w.link {
    | LinkOf(r) => match r.discovery { | Discovered(d) => d.keys.length() > 0 | NoDiscovery => false }
    | NoLink => false
  }
  /// Signer discovery completed with an unsupported scheme.
  observation unsupported_signer_discovered: bool = match w.link {
    | LinkOf(r) => match r.discovery { | Discovered(d) => d.unsupported.length() > 0 | NoDiscovery => false }
    | NoLink => false
  }
  /// Signer discovery ended without reading the history to the end.
  observation signer_discovery_failed: bool = match w.link {
    | LinkOf(r) => r.phase == LDone and not(linkCompleted(r))
    | NoLink => false
  }
  /// Signer discovery is reading events after bisecting to the deployment block.
  observation signer_events_reading: bool = match w.link {
    | LinkOf(r) => match r.phase { | LEvents(_) => true | _ => false }
    | NoLink => false
  }
  /// An event for a GUID outside the requested set was dropped unread.
  observation outsider_event_ignored: bool = ghost.quirks.contains(OutsiderEventIgnored)
  /// The owner read named a Stark owner.
  observation owner_found: bool = match w.owner {
    | OwnerOf(r) => match r.phase { | ODone(d) => match d { | OVerdict(rd) => match rd { | ROwner(_) => true | _ => false } | _ => false } | _ => false }
    | NoOwner => false
  }
  /// The owner read recognised the wallet's own account class.
  observation owner_bramble_account: bool = match w.owner {
    | OwnerOf(r) => sameReading(ownerOutcome(r), OSettled(OVerdict(RBrambleAccount)))
    | NoOwner => false
  }
  /// The owner read found a non-Stark owner.
  observation owner_non_stark: bool = match w.owner {
    | OwnerOf(r) => match r.phase {
        | ODone(d) => match d { | OVerdict(rd) => match rd { | RArgentNonStark(_) => true | RBraavosNonStark => true | _ => false } | _ => false }
        | _ => false
      }
    | NoOwner => false
  }
  /// The owner read found no contract.
  observation owner_not_deployed: bool = match w.owner { | OwnerOf(r) => ownerOutcome(r) == OSettled(OVerdict(RNotDeployed)) | NoOwner => false }
  /// The owner read settled unreadable.
  observation owner_unreadable: bool = match w.owner { | OwnerOf(r) => ownerOutcome(r) == OSettled(OUnreadable) | NoOwner => false }
  /// The signer-account read found an OpenZeppelin signer.
  observation signer_account_oz: bool = match w.sa {
    | SaOf(r) => match saSigner(r) { | HasSigner(s) => s.family == FamOz | NoSigner => false }
    | NoSa => false
  }
  /// The signer-account read found an Argent signer.
  observation signer_account_argent: bool = match w.sa {
    | SaOf(r) => match r.signer { | HasSigner(s) => s.family == FamArgent | NoSigner => false }
    | NoSa => false
  }
  /// The signer-account read refused with a sentence.
  observation signer_account_refused: bool = match w.sa {
    | SaOf(r) => r.phase == SaDone and ghost.saRefusal != NoRefusal
    | NoSa => false
  }
  /// The signer-account read settled with neither signer nor refusal (unavailable).
  observation signer_account_unavailable: bool = match w.sa {
    | SaOf(r) => saFinished(r) and saSigner(r) == NoSigner and ghost.saRefusal == NoRefusal
    | NoSa => false
  }
  /// A configuration was normalized.
  observation config_normalized: bool = ghost.normalized != NoNorm
  /// A deployment plan was produced.
  observation deployment_planned: bool = ghost.plan != NoPlan
  /// A threshold change was reviewed.
  observation threshold_change_reviewed: bool = match ghost.change { | ChangeOf(c) => match c.change { | ChangeThreshold(_) => true | _ => false } | NoChange => false }
  /// Signers were added.
  observation signers_added: bool = match ghost.change { | ChangeOf(c) => match c.change { | AddSigners(_) => true | _ => false } | NoChange => false }
  /// Signers were removed.
  observation signers_removed: bool = match ghost.change { | ChangeOf(c) => match c.change { | RemoveSigners(_) => true | _ => false } | NoChange => false }
  /// A signer was replaced.
  observation signer_replaced: bool = match ghost.change { | ChangeOf(c) => match c.change { | ReplaceSigner(_) => true | _ => false } | NoChange => false }

}
