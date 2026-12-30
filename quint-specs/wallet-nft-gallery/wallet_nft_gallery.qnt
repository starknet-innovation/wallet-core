module wallet_nft_gallery {
  // Watched NFT document nfts.v1.json (crates/wallet-core/src/nft/watched.rs:168, ffi_nft_watched.rs:24-35),
  // the session generation, and the per-handle state of ownership reads, token URI reads,
  // transfers (ffi_nft_read.rs:53, ffi_nft_send.rs:35) and galleries (ffi_nft_gallery.rs:64-70).

  // ---------------------------------------------------------------- types
  type Key = { net: str, contract: int, token: int }
  type LabelV = NoLabel | Lbl(int)          // trimmed UTF-16 length
  type OwnerV = NoOwner | Owner(int)
  type SpamV = SpamUnset | Spam(bool)
  type WRec = { key: Key, label: LabelV, owner: OwnerV, spam: SpamV, valid: bool }
  type UrlV = NoUrl | Url(str)
  type ShownV = ShownUnset | Shown(bool)
  type Doc = { nfts: List[WRec], indexerUrl: UrlV, shown: ShownV }
  type Stored = Missing | Malformed | Present(Doc)
  type IdArg = BadLength | Id(Key)
  type Target = { key: Key, label: LabelV }
  type TargetOpt = NoTarget | SomeTarget(Target)

  // Steps<R> (ffi_nft_read.rs:53-60): outcome None / Some(None) / Some(Some(x))
  type Outcome = Unfinished | NoEntrypoint | Done(int)
  type Steps = { nextId: int, outgoing: bool, rung: int, waiting: bool, outcome: Outcome }
  type RpcReply = RAnswer(int) | RNoEntrypoint | RTransport
  type OwnRead = { accountId: int, address: int, gen: int, target: Key, steps: Steps }
  type OwnSlot = NoRead | Read(OwnRead)
  type UriSlot = NoUri | UriRead(Steps)
  type Xfer = { gen: int, accountId: int, net: str, contract: int, token: int, recipient: int, read: OwnRead }
  type XferSlot = NoXfer | Transfer(Xfer)

  // Gallery run (wallet_core GalleryRun, driven by ffi_nft_gallery.rs)
  type Proof = PQueued | POut | POwned | PNotOwned | PFailed
  type DiscState = DSending | DSent | DOk | DPartial | DUnavailable | DNoSource
  type Coverage = Complete | Incomplete | NoCoverage | Unavailable
  type GalRun = { includeWatched: bool, http: DiscState, proofs: Key -> Proof, endpoint: int }
  type RunSlot = Running(GalRun) | Taken
  type Gal = { gen: int, accountId: int, net: str, owner: int, gr: RunSlot, watchedKeys: Set[Key] }
  type GalSlot = NoGallery | Gallery(Gal)
  type GReply = GOwned | GNotOwned | GTransport
  type GalReply = { key: Key, answer: GReply }

  // Discovery (ffi_nft.rs:253)
  type Source = NoSource | Indexer | Starkscan | RefusedIndexer
  type DiscSlot = NoDiscovery | DiscPending({ net: str, source: Source })
  type HttpOutcome = HOk({ cands: Set[Key], dropped: bool }) | HFailedExchange | HNon2xx | HOversized | HMalformed

  type MetaOutcome = { status2xx: bool, complete: bool, parses: bool, anyField: bool, animation: bool }
  type Meta = NoMeta | MetaShown({ animation: bool })

  type Wallet = { epoch: int, unlocked: bool, explorerAllowed: bool }

  // ghosts
  type WatchEv = NoWatchEv | WatchDone({ readGen: int, sessionGen: int, proven: bool })
  type GalRes = NoGalRes | GalFinished({ items: Set[Key], coverage: Coverage, allAnswered: bool, discoveryOk: bool,
                                          gen: int, sessionGen: int, includeWatched: bool, watchedKeys: Set[Key] })
  type DiscRes = NoDiscRes | Judged({ outcome: HttpOutcome, coverage: Coverage })
  type DiscStart = NoDiscStart | Started({ source: Source, hadUrl: bool, shownOff: bool, net: str, explorer: bool })
  type OwnedWatchEv = NoOwnedWatch | OwnedWatch({ targetNet: str, activeNet: str, owned: bool })
  type PlanEv = NoPlan | Planned({ gen: int, sessionGen: int, proven: bool, feeKnown: bool, knownCollection: bool })
  type UriRes = NoUriRes | UResolved(bool) | UFetch
  type Ghost = {
    lastWatch: WatchEv,
    lastOwnedWatch: OwnedWatchEv,
    rewatched: bool,
    removedKeys: Set[Key],
    externalDirty: bool,
    externalMalformed: bool,
    galleryProven: Set[Key],
    galResult: GalRes,
    discResult: DiscRes,
    discStart: DiscStart,
    lastPlan: PlanEv,
    uriResult: UriRes,
    metaResult: Meta,
    unsolicitedDropped: bool,
    lockedAcceptMutated: bool,
  }

  // ---------------------------------------------------------------- constants
  pure val MAINNET = "SN_MAIN"
  pure val SEPOLIA = "SN_SEPOLIA"
  pure val NETWORKS = Set(MAINNET, SEPOLIA)
  pure val NETWORK_ARGS = Set(MAINNET, SEPOLIA, "SN_BOGUS")
  pure val CONTRACT_ARGS = Set(0, 5, 7)            // 0: zero felt, refused
  pure val TOKENS = Set(0, 1)                       // "0" is a legal token id
  pure val TOKEN_ARGS = Set(-1, 0, 1)               // -1: not canonical decimal within u256
  pure val LABEL_ARGS = Set(NoLabel, Lbl(0), Lbl(1), Lbl(64), Lbl(65))
  pure val ACCOUNT_IDS = Set(1, 2, 3, 9)            // 1,2 vault; 3 saved multisig; 9 unknown
  pure val ADDRESSES = Set(11, 22, 33)
  pure val CHAIN_OWNERS = Set(0, 11, 22, 33)
  pure val RECIPIENT_ARGS = Set(0, 22, 44, 666)     // 0 invalid felt, 666 lookalike refused by review
  pure val LOOKALIKE = 666
  pure val FEE_ARGS = Set(-1, 0, 100)               // -1: malformed decimal, becomes Unknown
  pure val REPLIES = Set(RAnswer(0), RAnswer(1), RAnswer(2), RNoEntrypoint, RTransport)
  pure val OWNERSHIP_LAST_RUNG = 3                  // owner_of, ownerOf, balance_of, balanceOf
  pure val URI_LAST_RUNG = 2                        // token_uri, tokenURI, uri
  pure val GALLERY_ENDPOINTS = 2
  pure val HTTPS_A = "https://indexer.example/api"
  pure val HTTPS_B = "https://indexer.example"
  pure val LEGACY_URL = "ftp://x"
  pure val URL_ARGS = Set("", "   ", " https://indexer.example/api ", HTTPS_B, "http://localhost:8080", "http://indexer.example")
  pure val HTTP_KEYS = Set(0, 1)
  pure val META_OUTCOMES: Set[MetaOutcome] = Set(
    { status2xx: true, complete: true, parses: true, anyField: true, animation: true },
    { status2xx: false, complete: true, parses: true, anyField: true, animation: false },
  )

  pure val CHAIN_KEYS: Set[Key] =
    NETWORKS.map(n => CONTRACT_ARGS.map(c => TOKENS.map(t => { net: n, contract: c, token: t })).flatten()).flatten()

  pure val DEFAULT_DOC: Doc = { nfts: [], indexerUrl: NoUrl, shown: ShownUnset }
  pure val DUMMY_KEY: Key = { net: MAINNET, contract: 0, token: 0 }
  pure val NEW_STEPS: Steps = { nextId: 2, outgoing: true, rung: 0, waiting: false, outcome: Unfinished }
  pure val DUMMY_READ: OwnRead = { accountId: 0, address: 0, gen: 0, target: DUMMY_KEY, steps: NEW_STEPS }
  pure val DUMMY_XFER: Xfer = { gen: 0, accountId: 0, net: MAINNET, contract: 0, token: 0, recipient: 0, read: DUMMY_READ }
  pure val DUMMY_RUN: GalRun = { includeWatched: false, http: DNoSource, proofs: Map(), endpoint: 0 }
  pure val DUMMY_GAL: Gal = { gen: 0, accountId: 0, net: MAINNET, owner: 0, gr: Taken, watchedKeys: Set() }

  pure val EXTERNAL_DOCS: Set[Stored] = Set(
    Malformed,
    Missing,
    Present({
      nfts: [
        { key: { net: MAINNET, contract: 5, token: 1 }, label: Lbl(3), owner: Owner(11), spam: SpamUnset, valid: true },
        { key: { net: MAINNET, contract: 5, token: 1 }, label: Lbl(4), owner: Owner(22), spam: SpamUnset, valid: true },
        { key: { net: MAINNET, contract: 0, token: 1 }, label: NoLabel, owner: NoOwner, spam: SpamUnset, valid: false },
        { key: { net: MAINNET, contract: 7, token: 0 }, label: NoLabel, owner: NoOwner, spam: SpamUnset, valid: true },
      ],
      indexerUrl: Url(LEGACY_URL),
      shown: ShownUnset,
    }),
    Present({ nfts: [], indexerUrl: NoUrl, shown: Shown(false) }),
  )

  // ---------------------------------------------------------------- accounts
  pure def vaultAccount(a: int): bool = a == 1 or a == 2
  pure def activityAccount(a: int): bool = vaultAccount(a) or a == 3
  pure def accountNet(a: int): str = if (a == 2) SEPOLIA else MAINNET
  pure def accountAddr(a: int): int = a * 11

  // ---------------------------------------------------------------- document
  pure def keysOf(l: List[WRec]): Set[Key] = l.foldl(Set(), (s, r) => s.union(Set(r.key)))

  /// Doc::parse drops invalid records and later duplicates (watched.rs:184-188).
  pure def normalize(d: Doc): Doc =
    { ...d, nfts: d.nfts.foldl([], (acc, r) => if (r.valid and not(keysOf(acc).contains(r.key))) acc.append(r) else acc) }

  pure def loaded(s: Stored): Doc = match s {
    | Missing => DEFAULT_DOC
    | Malformed => DEFAULT_DOC
    | Present(d) => normalize(d)
  }

  pure def readable(s: Stored): bool = s != Malformed

  pure def labelOk(l: LabelV): bool = match l {
    | NoLabel => true
    | Lbl(n) => 1 <= n and n <= 64
  }

  /// WatchedNft::with_nft_id re-validation (watched.rs:147-164).
  pure def withNftId(k: Key, l: LabelV): bool = k.contract != 0 and k.token >= 0 and labelOk(l)

  /// NftTarget::read (watched.rs:60-75).
  pure def targetRead(contract: int, network: str, token: int, label: LabelV): TargetOpt =
    if (contract != 0 and NETWORKS.contains(network) and token >= 0 and labelOk(label))
      SomeTarget({ key: { net: network, contract: contract, token: token }, label: label })
    else NoTarget

  /// watch_owned's canonical insertion: drop the same id, append (watched.rs:311-312).
  pure def applyWatch(d: Doc, r: WRec): Doc = { ...d, nfts: d.nfts.select(x => x.key != r.key).append(r) }

  pure def idOk(id: IdArg): bool = id != BadLength
  pure def idKey(id: IdArg): Key = match id { | Id(k) => k | BadLength => DUMMY_KEY }

  pure def applyRemove(d: Doc, id: IdArg): Doc = { ...d, nfts: d.nfts.select(x => x.key != idKey(id)) }

  pure def applySpam(d: Doc, id: IdArg, b: bool): Doc =
    { ...d, nfts: d.nfts.foldl([], (acc, x) => acc.append(if (x.key == idKey(id)) { ...x, spam: Spam(b) } else x)) }

  pure def trimUrl(u: str): str =
    if (u == " https://indexer.example/api ") HTTPS_A else if (u == "   ") "" else u
  pure def isRpcUrl(u: str): bool = u == HTTPS_A or u == HTTPS_B
  pure def isCustomRpcUrl(u: str): bool = isRpcUrl(u) or u == "http://localhost:8080"
  pure def urlValue(t: str): UrlV = if (t == "") NoUrl else Url(t)

  pure def shownOf(d: Doc): bool = d.shown != Shown(false)

  /// WatchedNfts::gallery (watched.rs:266-277): same network, not spam, owned by owner or ownerless.
  pure def galleryKeys(d: Doc, net: str, owner: int): Set[Key] =
    d.nfts.foldl(Set(), (s, r) =>
      if (r.key.net == net and r.spam != Spam(true) and (r.owner == NoOwner or r.owner == Owner(owner)))
        s.union(Set(r.key)) else s)

  /// WatchedNfts::collections (watched.rs:282-289): every contract on the network.
  pure def collections(d: Doc, net: str): Set[int] =
    d.nfts.foldl(Set(), (s, r) => if (r.key.net == net) s.union(Set(r.key.contract)) else s)

  // ---------------------------------------------------------------- read steps
  pure def stepsNextCalls(s: Steps): Steps = { ...s, outgoing: false, waiting: s.waiting or s.outgoing }

  pure def stepsAccept(s: Steps, lastRung: int, reply: RpcReply): Steps =
    if (not(s.waiting)) s
    else {
      val s1 = { ...s, waiting: false, nextId: s.nextId + 1 }
      match reply {
        | RAnswer(b) => { ...s1, outcome: Done(b) }
        | RNoEntrypoint =>
            if (s.rung < lastRung) { ...s1, outgoing: true, rung: s.rung + 1 }
            else { ...s1, outcome: NoEntrypoint }
        | RTransport => s1
      }
    }

  pure def stepsRestart(s: Steps): Steps =
    { nextId: s.nextId + 1, outgoing: true, rung: 0, waiting: false, outcome: Unfinished }

  pure def stepsDrained(s: Steps): bool = not(s.outgoing) and not(s.waiting)

  /// NftOwnershipRead::owned: finished and balance > 0.
  pure def ownedBalance(s: Steps): bool = match s.outcome { | Done(b) => b > 0 | _ => false }

  /// NftTokenUriRead::finish (ffi_nft_read.rs:198-205): Done(1) data URI with shown metadata,
  /// Done(2) https URI to fetch, anything else resolves to no metadata.
  pure def uriFinish(s: Steps): UriRes = match s.outcome {
    | Done(k) => if (k == 1) UResolved(true) else if (k == 2) UFetch else UResolved(false)
    | _ => UResolved(false)
  }

  /// nft_metadata_judge (ffi_nft.rs:205-246): animation is always dropped.
  pure def metadataJudge(o: MetaOutcome): Meta =
    if (o.status2xx and o.complete and o.parses and o.anyField) MetaShown({ animation: false }) else NoMeta

  // ---------------------------------------------------------------- discovery
  pure def discoverySource(d: Doc, net: str, explorer: bool): Source =
    if (not(shownOf(d))) NoSource
    else match d.indexerUrl {
      | Url(u) => if (isCustomRpcUrl(u)) Indexer else RefusedIndexer
      | NoUrl => if (net == MAINNET and explorer) Starkscan else NoSource
    }

  pure def settledCoverage(src: Source): Coverage = if (src == RefusedIndexer) Unavailable else NoCoverage

  pure def judgeDiscovery(o: HttpOutcome): Coverage = match o {
    | HOk(r) => if (r.dropped) Incomplete else Complete
    | _ => Unavailable
  }

  pure def httpOutcomes(net: str): Set[HttpOutcome] = Set(
    HOk({ cands: Set({ net: net, contract: 5, token: 1 }), dropped: false }),
    HOk({ cands: Set({ net: net, contract: 5, token: 1 }, { net: net, contract: 7, token: 0 }), dropped: true }),
    HFailedExchange, HNon2xx, HOversized, HMalformed,
  )

  // ---------------------------------------------------------------- gallery
  pure def galleryStart(d: Doc, net: str, owner: int, includeWatched: bool, explorer: bool): GalRun = {
    val src = discoverySource(d, net, explorer)
    {
      includeWatched: includeWatched,
      http: if (src == Indexer or src == Starkscan) DSending else if (src == RefusedIndexer) DUnavailable else DNoSource,
      proofs: if (includeWatched) galleryKeys(d, net, owner).mapBy(k => PQueued) else Map(),
      endpoint: 0,
    }
  }

  pure def galleryHttpRequests(gr: GalRun): GalRun = if (gr.http == DSending) { ...gr, http: DSent } else gr

  pure def galleryAcceptHttp(gr: GalRun, watchedKeys: Set[Key], o: HttpOutcome): GalRun =
    if (gr.http != DSent) gr
    else match o {
      | HOk(r) => {
          ...gr,
          http: if (r.dropped) DPartial else DOk,
          proofs: r.cands.fold(gr.proofs, (m, k) =>
            if (m.keys().contains(k) or (not(gr.includeWatched) and watchedKeys.contains(k))) m else m.put(k, PQueued)),
        }
      | _ => { ...gr, http: DUnavailable }
    }

  pure def mapProofs(p: Key -> Proof, src: Proof, dst: Proof): Key -> Proof =
    p.keys().mapBy(k => if (p.get(k) == src) dst else p.get(k))

  pure def galleryNextCalls(gr: GalRun): GalRun = { ...gr, proofs: mapProofs(gr.proofs, PQueued, POut) }

  pure def galleryAccept(gr: GalRun, r: GalReply): GalRun =
    if (not(gr.proofs.keys().contains(r.key)) or gr.proofs.get(r.key) != POut) gr
    else match r.answer {
      | GOwned => { ...gr, proofs: gr.proofs.set(r.key, POwned) }
      | GNotOwned => { ...gr, proofs: gr.proofs.set(r.key, PNotOwned) }
      | GTransport =>
          if (gr.endpoint + 1 < GALLERY_ENDPOINTS)
            { ...gr, endpoint: gr.endpoint + 1, proofs: mapProofs(gr.proofs, POut, PQueued) }
          else { ...gr, proofs: mapProofs(gr.proofs, POut, PFailed) }
    }

  pure def galleryRestart(gr: GalRun): GalRun = { ...gr, proofs: mapProofs(gr.proofs, POut, PQueued) }

  pure def galleryDrained(gr: GalRun): bool =
    gr.http != DSending and gr.http != DSent
    and gr.proofs.keys().forall(k => gr.proofs.get(k) != PQueued and gr.proofs.get(k) != POut)

  pure def galleryItems(gr: GalRun): Set[Key] = gr.proofs.keys().filter(k => gr.proofs.get(k) == POwned)

  pure def galleryCoverage(gr: GalRun): Coverage = {
    val unsettled = gr.proofs.keys().exists(k => gr.proofs.get(k) == PQueued or gr.proofs.get(k) == POut or gr.proofs.get(k) == PFailed)
    match gr.http {
      | DOk => if (unsettled) Incomplete else Complete
      | DPartial => Incomplete
      | DSending => Incomplete
      | DSent => Incomplete
      | DUnavailable => Unavailable
      | DNoSource => if (unsettled) Incomplete else NoCoverage
    }
  }

  // ---------------------------------------------------------------- unwrapping
  pure def hasRead(s: OwnSlot): bool = s != NoRead
  pure def readOf(s: OwnSlot): OwnRead = match s { | Read(r) => r | NoRead => DUMMY_READ }
  pure def hasUri(s: UriSlot): bool = s != NoUri
  pure def uriOf(s: UriSlot): Steps = match s { | UriRead(x) => x | NoUri => NEW_STEPS }
  pure def hasXfer(s: XferSlot): bool = s != NoXfer
  pure def xferOf(s: XferSlot): Xfer = match s { | Transfer(x) => x | NoXfer => DUMMY_XFER }
  pure def hasGal(s: GalSlot): bool = s != NoGallery
  pure def galOf(s: GalSlot): Gal = match s { | Gallery(g) => g | NoGallery => DUMMY_GAL }
  pure def running(g: Gal): bool = g.gr != Taken
  pure def runOf(g: Gal): GalRun = match g.gr { | Running(r) => r | Taken => DUMMY_RUN }
  pure def hasDisc(s: DiscSlot): bool = s != NoDiscovery

  // ---------------------------------------------------------------- state
  var wallet: Wallet
  var stored: Stored
  var chain: Key -> int
  var own: OwnSlot
  var uri: UriSlot
  var xfer: XferSlot
  var gal: GalSlot
  var disc: DiscSlot
  var ghost: Ghost

  /// core.session_generation() == Some(gen)
  def sessionOk(gen: int): bool = wallet.unlocked and wallet.epoch == gen

  pure def initialOwner(k: Key): int =
    if (k.contract == 5 and k.token == 1) (if (k.net == MAINNET) 11 else 22)
    else if (k.contract == 7 and k.token == 0 and k.net == MAINNET) 11
    else 0

  action init = all {
    wallet' = { epoch: 1, unlocked: true, explorerAllowed: true },
    stored' = Missing,
    chain' = CHAIN_KEYS.mapBy(k => initialOwner(k)),
    own' = NoRead,
    uri' = NoUri,
    xfer' = NoXfer,
    gal' = NoGallery,
    disc' = NoDiscovery,
    ghost' = {
      lastWatch: NoWatchEv, lastOwnedWatch: NoOwnedWatch, rewatched: false, removedKeys: Set(), externalDirty: false,
      externalMalformed: false, galleryProven: Set(), galResult: NoGalRes, discResult: NoDiscRes,
      discStart: NoDiscStart, lastPlan: NoPlan, uriResult: NoUriRes, metaResult: NoMeta, unsolicitedDropped: false,
      lockedAcceptMutated: false,
    },
  }

  // ---------------------------------------------------------------- environment
  /// The wallet locks: the session generation moves on.
  action lock = all {
    wallet.unlocked,
    wallet' = { ...wallet, unlocked: false, epoch: wallet.epoch + 1 },
    stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// The wallet unlocks into a fresh generation.
  action unlock = all {
    not(wallet.unlocked),
    wallet' = { ...wallet, unlocked: true, epoch: wallet.epoch + 1 },
    stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// The person's explorer choice (owned by another component).
  action set_explorer_allowed(b: bool): bool = all {
    wallet' = { ...wallet, explorerAllowed: b },
    stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// On-chain ownership moves (stale proofs).
  action chain_transfer(k: Key, newOwner: int): bool = all {
    chain' = chain.set(k, newOwner),
    wallet' = wallet, stored' = stored, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// Another process, a direct WatchedNfts user or a partial write replaces the document.
  action storage_external_write(s: Stored): bool = all {
    stored' = s,
    ghost' = { ...ghost, externalDirty: true, externalMalformed: s == Malformed, removedKeys: Set() },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  // ---------------------------------------------------------------- watched document (wallet-core)
  pure def afterWatchGhost(g: Ghost, d: Doc, k: Key): Ghost =
    { ...g, rewatched: g.rewatched or keysOf(d.nfts).contains(k), removedKeys: g.removedKeys.exclude(Set(k)), externalDirty: false }

  pure def afterRemoveGhost(g: Ghost, d: Doc, id: IdArg): Ghost =
    { ...g, externalDirty: false,
      removedKeys: if (keysOf(d.nfts).contains(idKey(id))) g.removedKeys.union(Set(idKey(id))) else g.removedKeys }

  /// models WatchedNfts::watch_owned(target, active_network, account, owned)
  action WatchedNfts_watch_owned(target: Target, active_network: str, account: int, owned: bool): bool = all {
    readable(stored),
    target.key.net == active_network,
    owned,
    chain.get(target.key) == account,
    withNftId(target.key, target.label),
    stored' = Present(applyWatch(loaded(stored), { key: target.key, label: target.label, owner: Owner(account), spam: SpamUnset, valid: true })),
    ghost' = { ...afterWatchGhost(ghost, loaded(stored), target.key),
               lastOwnedWatch: OwnedWatch({ targetNet: target.key.net, activeNet: active_network, owned: owned }) },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WatchedNfts::watch_from_site(target, active_network, account, owned)
  action WatchedNfts_watch_from_site(target: Target, active_network: str, account: int, owned: bool): bool = all {
    readable(stored),
    shownOf(loaded(stored)),
    target.key.net == active_network,
    owned,
    chain.get(target.key) == account,
    withNftId(target.key, target.label),
    stored' = Present(applyWatch(loaded(stored), { key: target.key, label: target.label, owner: Owner(account), spam: SpamUnset, valid: true })),
    ghost' = { ...afterWatchGhost(ghost, loaded(stored), target.key),
               lastOwnedWatch: OwnedWatch({ targetNet: target.key.net, activeNet: active_network, owned: owned }) },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WatchedNfts::remove(id)
  action WatchedNfts_remove(id: IdArg): bool = all {
    idOk(id),
    readable(stored),
    stored' = Present(applyRemove(loaded(stored), id)),
    ghost' = afterRemoveGhost(ghost, loaded(stored), id),
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WatchedNfts::set_spam(id, spam)
  action WatchedNfts_set_spam(id: IdArg, spam: bool): bool = all {
    idOk(id),
    readable(stored),
    stored' = Present(applySpam(loaded(stored), id, spam)),
    ghost' = { ...ghost, externalDirty: false },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WatchedNfts::set_indexer_url(url)
  action WatchedNfts_set_indexer_url(url: str): bool = all {
    readable(stored),
    trimUrl(url) == "" or isCustomRpcUrl(trimUrl(url)),
    stored' = Present({ ...loaded(stored), indexerUrl: urlValue(trimUrl(url)) }),
    ghost' = { ...ghost, externalDirty: false },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WatchedNfts::set_shown(shown)
  action WatchedNfts_set_shown(shown: bool): bool = all {
    readable(stored),
    stored' = Present({ ...loaded(stored), shown: Shown(shown) }),
    ghost' = { ...ghost, externalDirty: false },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  // ---------------------------------------------------------------- FFI watched (bramble-core)
  /// models WalletCore::watch_nft(read, label): the read is the current ownership-read handle.
  action WalletCore_watch_nft(label: LabelV): bool = all {
    hasRead(own),
    wallet.unlocked,
    vaultAccount(readOf(own).accountId),
    wallet.epoch == readOf(own).gen,
    readOf(own).target.net == accountNet(readOf(own).accountId),
    ownedBalance(readOf(own).steps),
    labelOk(label),
    withNftId(readOf(own).target, label),
    readable(stored),
    stored' = Present(applyWatch(loaded(stored),
      { key: readOf(own).target, label: label, owner: Owner(readOf(own).address), spam: SpamUnset, valid: true })),
    ghost' = { ...afterWatchGhost(ghost, loaded(stored), readOf(own).target),
               lastWatch: WatchDone({ readGen: readOf(own).gen, sessionGen: wallet.epoch, proven: ownedBalance(readOf(own).steps) }) },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WalletCore::remove_nft(id)
  action WalletCore_remove_nft(id: IdArg): bool = all {
    wallet.unlocked,
    idOk(id),
    readable(stored),
    stored' = Present(applyRemove(loaded(stored), id)),
    ghost' = afterRemoveGhost(ghost, loaded(stored), id),
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WalletCore::set_nft_spam(id, spam)
  action WalletCore_set_nft_spam(id: IdArg, spam: bool): bool = all {
    wallet.unlocked,
    idOk(id),
    readable(stored),
    stored' = Present(applySpam(loaded(stored), id, spam)),
    ghost' = { ...ghost, externalDirty: false },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WalletCore::set_nft_indexer_url(url): https-only check, then the wallet-core re-check.
  action WalletCore_set_nft_indexer_url(url: str): bool = all {
    wallet.unlocked,
    trimUrl(url) == "" or isRpcUrl(trimUrl(url)),
    trimUrl(url) == "" or isCustomRpcUrl(trimUrl(url)),
    readable(stored),
    stored' = Present({ ...loaded(stored), indexerUrl: urlValue(trimUrl(url)) }),
    ghost' = { ...ghost, externalDirty: false },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models WalletCore::set_nfts_shown(shown)
  action WalletCore_set_nfts_shown(shown: bool): bool = all {
    wallet.unlocked,
    readable(stored),
    stored' = Present({ ...loaded(stored), shown: Shown(shown) }),
    ghost' = { ...ghost, externalDirty: false },
    wallet' = wallet, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// NftTarget::read guarded query: changes nothing.
  action NftTarget_read(contract: int, network: str, token_id: int, label: LabelV): bool = all {
    contract != 0,
    NETWORKS.contains(network),
    token_id >= 0,
    labelOk(label),
    targetRead(contract, network, token_id, label) != NoTarget,
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  // ---------------------------------------------------------------- discovery
  /// models WalletCore::nft_discovery(account_id, tokens): Settled or Send(pending).
  action WalletCore_nft_discovery(account_id: int): bool = all {
    wallet.unlocked,
    vaultAccount(account_id),
    readable(stored),
    disc' = {
      val src = discoverySource(loaded(stored), accountNet(account_id), wallet.explorerAllowed)
      if (src == Indexer or src == Starkscan) DiscPending({ net: accountNet(account_id), source: src }) else disc
    },
    ghost' = {
      val src = discoverySource(loaded(stored), accountNet(account_id), wallet.explorerAllowed)
      { ...ghost,
        discStart: Started({ source: src, hadUrl: loaded(stored).indexerUrl != NoUrl,
                             shownOff: loaded(stored).shown == Shown(false), net: accountNet(account_id),
                             explorer: wallet.explorerAllowed }),
        discResult: if (src == Indexer or src == Starkscan) ghost.discResult
                    else Judged({ outcome: HFailedExchange, coverage: settledCoverage(src) }) }
    },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal,
  }

  /// models NftDiscoveryRequest::judge(outcome): repeatable, consumes nothing.
  action NftDiscoveryRequest_judge(outcome: HttpOutcome): bool = all {
    hasDisc(disc),
    ghost' = { ...ghost, discResult: Judged({ outcome: outcome, coverage: judgeDiscovery(outcome) }) },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  // ---------------------------------------------------------------- gallery
  /// models WalletCore::nft_gallery(account_id, tokens, include_watched)
  action WalletCore_nft_gallery(account_id: int, include_watched: bool): bool = all {
    wallet.unlocked,
    activityAccount(account_id),
    readable(stored),
    gal' = Gallery({
      gen: wallet.epoch,
      accountId: account_id,
      net: accountNet(account_id),
      owner: accountAddr(account_id),
      gr: Running(galleryStart(loaded(stored), accountNet(account_id), accountAddr(account_id), include_watched, wallet.explorerAllowed)),
      watchedKeys: watchedCandidates(account_id),
    }),
    ghost' = { ...ghost, galleryProven: Set() },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, disc' = disc,
  }

  /// models NftGallery::http_requests()
  action NftGallery_http_requests = all {
    hasGal(gal),
    sessionOk(galOf(gal).gen),
    running(galOf(gal)),
    gal' = Gallery({ ...galOf(gal), gr: Running(galleryHttpRequests(runOf(galOf(gal)))) }),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, disc' = disc, ghost' = ghost,
  }

  /// models NftGallery::accept_http(key, outcome): no session check.
  action NftGallery_accept_http(key: int, outcome: HttpOutcome): bool = all {
    hasGal(gal),
    running(galOf(gal)),
    key == 0 and runOf(galOf(gal)).http == DSent,
    gal' = Gallery({ ...galOf(gal), gr: Running(galleryAcceptHttp(runOf(galOf(gal)), galOf(gal).watchedKeys, outcome)) }),
    ghost' = { ...ghost, lockedAcceptMutated: ghost.lockedAcceptMutated or not(sessionOk(galOf(gal).gen)) },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, disc' = disc,
  }

  /// models NftGallery::next_calls()
  action NftGallery_next_calls = all {
    hasGal(gal),
    sessionOk(galOf(gal).gen),
    running(galOf(gal)),
    gal' = Gallery({ ...galOf(gal), gr: Running(galleryNextCalls(runOf(galOf(gal)))) }),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, disc' = disc, ghost' = ghost,
  }

  /// models NftGallery::accept(reply): no session check; unsolicited replies are ignored.
  action NftGallery_accept(reply: GalReply): bool = all {
    hasGal(gal),
    running(galOf(gal)),
    gal' = Gallery({ ...galOf(gal), gr: Running(galleryAccept(runOf(galOf(gal)), reply)) }),
    ghost' = {
      val gr = runOf(galOf(gal))
      val solicited = gr.proofs.keys().contains(reply.key) and gr.proofs.get(reply.key) == POut
      { ...ghost,
        galleryProven: if (solicited and reply.answer == GOwned) ghost.galleryProven.union(Set(reply.key)) else ghost.galleryProven,
        lockedAcceptMutated: ghost.lockedAcceptMutated or (solicited and not(sessionOk(galOf(gal).gen))),
        unsolicitedDropped: ghost.unsolicitedDropped or not(solicited) }
    },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, disc' = disc,
  }

  /// models NftGallery::restart(): no session check.
  action NftGallery_restart = all {
    hasGal(gal),
    running(galOf(gal)),
    gal' = Gallery({ ...galOf(gal), gr: Running(galleryRestart(runOf(galOf(gal)))) }),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, disc' = disc, ghost' = ghost,
  }

  /// models NftGallery::finish(): session check, then one-shot take of the run.
  action NftGallery_finish = all {
    hasGal(gal),
    sessionOk(galOf(gal).gen),
    running(galOf(gal)),
    galleryDrained(runOf(galOf(gal))),
    gal' = Gallery({ ...galOf(gal), gr: Taken }),
    ghost' = {
      val gr = runOf(galOf(gal))
      { ...ghost, galResult: GalFinished({
          items: galleryItems(gr),
          coverage: galleryCoverage(gr),
          allAnswered: gr.proofs.keys().forall(k => gr.proofs.get(k) == POwned or gr.proofs.get(k) == PNotOwned),
          discoveryOk: gr.http == DOk,
          gen: galOf(gal).gen,
          sessionGen: wallet.epoch,
          includeWatched: gr.includeWatched,
          watchedKeys: galOf(gal).watchedKeys,
        }) }
    },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, disc' = disc,
  }

  // ---------------------------------------------------------------- ownership read
  /// models WalletCore::nft_ownership_read(account_id, contract, token_id): a new read handle.
  action WalletCore_nft_ownership_read(account_id: int, contract: int, token_id: int): bool = all {
    wallet.unlocked,
    vaultAccount(account_id),
    contract != 0,
    token_id >= 0,
    own' = Read({ accountId: account_id, address: accountAddr(account_id), gen: wallet.epoch,
                  target: { net: accountNet(account_id), contract: contract, token: token_id }, steps: NEW_STEPS }),
    wallet' = wallet, stored' = stored, chain' = chain, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// models NftOwnershipRead::next_calls()
  action NftOwnershipRead_next_calls = all {
    hasRead(own),
    own' = Read({ ...readOf(own), steps: stepsNextCalls(readOf(own).steps) }),
    wallet' = wallet, stored' = stored, chain' = chain, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// models NftOwnershipRead::accept(reply)
  action NftOwnershipRead_accept(reply: RpcReply): bool = all {
    hasRead(own),
    own' = Read({ ...readOf(own), steps: stepsAccept(readOf(own).steps, OWNERSHIP_LAST_RUNG, reply) }),
    ghost' = { ...ghost, unsolicitedDropped: ghost.unsolicitedDropped or not(readOf(own).steps.waiting) },
    wallet' = wallet, stored' = stored, chain' = chain, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models NftOwnershipRead::restart()
  action NftOwnershipRead_restart = all {
    hasRead(own),
    own' = Read({ ...readOf(own), steps: stepsRestart(readOf(own).steps) }),
    wallet' = wallet, stored' = stored, chain' = chain, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// NftOwnershipRead::finish guarded query: changes nothing.
  action NftOwnershipRead_finish = all {
    hasRead(own),
    stepsDrained(readOf(own).steps),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  // ---------------------------------------------------------------- token URI read
  /// models NftTokenUriRead::new(contract, token_id)
  action NftTokenUriRead_new(contract: int, token_id: int): bool = all {
    contract != 0,
    token_id >= 0,
    uri' = UriRead(NEW_STEPS),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// models NftTokenUriRead::next_calls()
  action NftTokenUriRead_next_calls = all {
    hasUri(uri),
    uri' = UriRead(stepsNextCalls(uriOf(uri))),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// models NftTokenUriRead::accept(reply)
  action NftTokenUriRead_accept(reply: RpcReply): bool = all {
    hasUri(uri),
    uri' = UriRead(stepsAccept(uriOf(uri), URI_LAST_RUNG, reply)),
    ghost' = { ...ghost, unsolicitedDropped: ghost.unsolicitedDropped or not(uriOf(uri).waiting) },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// models NftTokenUriRead::restart()
  action NftTokenUriRead_restart = all {
    hasUri(uri),
    uri' = UriRead(stepsRestart(uriOf(uri))),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, xfer' = xfer, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// NftTokenUriRead::finish guarded query: records its answer in a ghost.
  action NftTokenUriRead_finish = all {
    hasUri(uri),
    stepsDrained(uriOf(uri)),
    ghost' = { ...ghost, uriResult: uriFinish(uriOf(uri)) },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  /// nft_metadata_judge(outcome): a pure judge the host calls on a metadata fetch; recorded in a ghost.
  action nft_metadata_judge(outcome: MetaOutcome): bool = all {
    ghost' = { ...ghost, metaResult: metadataJudge(outcome) },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  // ---------------------------------------------------------------- transfer
  /// models WalletCore::prepare_nft_transfer(account_id, contract, token_id, recipient, tokens)
  action WalletCore_prepare_nft_transfer(account_id: int, contract: int, token_id: int, recipient: int): bool = all {
    wallet.unlocked,
    vaultAccount(account_id),
    recipient != 0,
    contract != 0,
    token_id >= 0,
    xfer' = Transfer({
      gen: wallet.epoch, accountId: account_id, net: accountNet(account_id), contract: contract, token: token_id,
      recipient: recipient,
      read: { accountId: account_id, address: accountAddr(account_id), gen: wallet.epoch,
              target: { net: accountNet(account_id), contract: contract, token: token_id }, steps: NEW_STEPS },
    }),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, gal' = gal, disc' = disc, ghost' = ghost,
  }

  pure def withXferSteps(x: Xfer, s: Steps): XferSlot = Transfer({ ...x, read: { ...x.read, steps: s } })

  /// models NftTransfer::next_calls()
  action NftTransfer_next_calls = all {
    hasXfer(xfer),
    xfer' = withXferSteps(xferOf(xfer), stepsNextCalls(xferOf(xfer).read.steps)),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// models NftTransfer::accept(reply)
  action NftTransfer_accept(reply: RpcReply): bool = all {
    hasXfer(xfer),
    xfer' = withXferSteps(xferOf(xfer), stepsAccept(xferOf(xfer).read.steps, OWNERSHIP_LAST_RUNG, reply)),
    ghost' = { ...ghost, unsolicitedDropped: ghost.unsolicitedDropped or not(xferOf(xfer).read.steps.waiting) },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, gal' = gal, disc' = disc,
  }

  /// models NftTransfer::restart()
  action NftTransfer_restart = all {
    hasXfer(xfer),
    xfer' = withXferSteps(xferOf(xfer), stepsRestart(xferOf(xfer).read.steps)),
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, gal' = gal, disc' = disc, ghost' = ghost,
  }

  /// models NftTransfer::plan(fee_balance): builds a plan; writes no store. Recorded in a ghost.
  action NftTransfer_plan(fee_balance: int): bool = all {
    hasXfer(xfer),
    sessionOk(xferOf(xfer).gen),
    readable(stored),
    stepsDrained(xferOf(xfer).read.steps),
    ownedBalance(xferOf(xfer).read.steps),
    xferOf(xfer).recipient != LOOKALIKE,
    ghost' = { ...ghost, lastPlan: Planned({ gen: xferOf(xfer).gen, sessionGen: wallet.epoch,
                                             proven: ownedBalance(xferOf(xfer).read.steps), feeKnown: fee_balance >= 0,
                                             knownCollection: watchedCollections(xferOf(xfer).net).contains(xferOf(xfer).contract) }) },
    wallet' = wallet, stored' = stored, chain' = chain, own' = own, uri' = uri, xfer' = xfer, gal' = gal, disc' = disc,
  }

  // ---------------------------------------------------------------- queries (defs)
  /// WatchedNfts::list / WalletCore::watched_nfts
  def watchedList: List[WRec] = loaded(stored).nfts
  /// WalletCore::watched_nft_candidates(account_id)
  def watchedCandidates(account_id: int): Set[Key] = galleryKeys(loaded(stored), accountNet(account_id), accountAddr(account_id))
  /// WatchedNfts::collections
  def watchedCollections(net: str): Set[int] = collections(loaded(stored), net)
  /// WatchedNfts::indexer_url / WalletCore::nft_indexer_url
  def indexerUrl: UrlV = loaded(stored).indexerUrl
  /// WatchedNfts::shown / WalletCore::nfts_shown
  def nftsShown: bool = shownOf(loaded(stored))
  /// NftOwnershipRead::finish's view: None unless done; owned = balance > 0
  def ownershipFinish: Outcome = readOf(own).steps.outcome

  // ---------------------------------------------------------------- step
  action step = any {
    // environment
    any {
      lock,
      unlock,
      nondet b = Set(true, false).oneOf()
      set_explorer_allowed(b),
      nondet k = CHAIN_KEYS.oneOf()
      nondet o = CHAIN_OWNERS.oneOf()
      chain_transfer(k, o),
      nondet s = EXTERNAL_DOCS.oneOf()
      storage_external_write(s),
    },
    // the watched document, target validation and discovery
    any {
    all {
      readable(stored),
      nondet k = CHAIN_KEYS.oneOf()
      nondet l = LABEL_ARGS.oneOf()
      nondet an = NETWORKS.oneOf()
      nondet acc = ADDRESSES.oneOf()
      nondet ow = Set(true, false).oneOf()
      any {
        WatchedNfts_watch_owned({ key: k, label: l }, an, acc, ow),
        WatchedNfts_watch_from_site({ key: k, label: l }, an, acc, ow),
      },
    },
    // record edits and preferences
    all {
      readable(stored),
      any {
        nondet id = Set(BadLength).union(CHAIN_KEYS.map(k => Id(k))).oneOf()
        nondet sp = Set(true, false).oneOf()
        any {
          WatchedNfts_remove(id),
          WatchedNfts_set_spam(id, sp),
          WalletCore_remove_nft(id),
          WalletCore_set_nft_spam(id, sp),
        },
        nondet u = URL_ARGS.oneOf()
        any { WatchedNfts_set_indexer_url(u), WalletCore_set_nft_indexer_url(u) },
        nondet sh = Set(true, false).oneOf()
        any { WatchedNfts_set_shown(sh), WalletCore_set_nfts_shown(sh) },
      },
    },
    // target validation
    nondet c = CONTRACT_ARGS.oneOf()
    nondet n = NETWORK_ARGS.oneOf()
    nondet t = TOKEN_ARGS.oneOf()
    nondet l = LABEL_ARGS.oneOf()
    NftTarget_read(c, n, t, l),
    nondet a = ACCOUNT_IDS.oneOf()
    WalletCore_nft_discovery(a),
    all {
      hasDisc(disc),
      nondet o = Set(MAINNET, SEPOLIA).map(net => httpOutcomes(net)).flatten().oneOf()
      NftDiscoveryRequest_judge(o),
    },
    },
    // gallery
    any {
      nondet a = ACCOUNT_IDS.oneOf()
      nondet iw = Set(true, false).oneOf()
      WalletCore_nft_gallery(a, iw),
      NftGallery_http_requests,
      all {
        hasGal(gal),
        nondet key = HTTP_KEYS.oneOf()
        nondet o = httpOutcomes(galOf(gal).net).oneOf()
        NftGallery_accept_http(key, o),
      },
      NftGallery_next_calls,
      all {
        hasGal(gal),
        // issued, answered and never-issued keys
        nondet k = runOf(galOf(gal)).proofs.keys().union(Set(DUMMY_KEY)).oneOf()
        nondet ans = Set(GOwned, GNotOwned, GTransport).oneOf()
        NftGallery_accept({ key: k, answer: ans }),
      },
      NftGallery_restart,
      NftGallery_finish,
    },
    // ownership read and watch
    any {
      nondet a = ACCOUNT_IDS.oneOf()
      nondet c = CONTRACT_ARGS.oneOf()
      nondet t = TOKEN_ARGS.oneOf()
      WalletCore_nft_ownership_read(a, c, t),
      NftOwnershipRead_next_calls,
      nondet r = REPLIES.oneOf()
      NftOwnershipRead_accept(r),
      NftOwnershipRead_restart,
      NftOwnershipRead_finish,
      all {
        hasRead(own),
        nondet l = LABEL_ARGS.oneOf()
        WalletCore_watch_nft(l),
      },
    },
    // token URI read and metadata
    any {
      nondet c = CONTRACT_ARGS.oneOf()
      nondet t = TOKEN_ARGS.oneOf()
      NftTokenUriRead_new(c, t),
      NftTokenUriRead_next_calls,
      nondet r = REPLIES.oneOf()
      NftTokenUriRead_accept(r),
      NftTokenUriRead_restart,
      NftTokenUriRead_finish,
      nondet mo = META_OUTCOMES.oneOf()
      nft_metadata_judge(mo),
    },
    // transfer
    any {
      all {
        wallet.unlocked,
        nondet a = ACCOUNT_IDS.oneOf()
        nondet c = CONTRACT_ARGS.oneOf()
        nondet t = TOKEN_ARGS.oneOf()
        nondet rc = RECIPIENT_ARGS.oneOf()
        WalletCore_prepare_nft_transfer(a, c, t, rc),
      },
      NftTransfer_next_calls,
      nondet r = REPLIES.oneOf()
      NftTransfer_accept(r),
      NftTransfer_restart,
      all {
        hasXfer(xfer),
        nondet f = FEE_ARGS.oneOf()
        NftTransfer_plan(f),
      },
    },
  }

  // ---------------------------------------------------------------- invariants
  /// A malformed document is never overwritten; otherwise the person's watch list and settings are lost.
  invariant malformed_document_never_overwritten: bool =
    ghost.externalMalformed implies stored == Malformed

  /// Every document this component writes holds only valid, unique-id records; otherwise rewatch duplicates an NFT or a bad record survives.
  invariant written_document_is_normalized: bool =
    not(ghost.externalDirty) implies (match stored {
      | Present(d) => d.nfts.indices().forall(i => d.nfts.nth(i).valid and
                        d.nfts.indices().forall(j => i == j or d.nfts.nth(i).key != d.nfts.nth(j).key))
      | _ => true
    })

  /// A lower-level watch is stored only for a target on the active network that the caller reports owned; otherwise a foreign-network or unowned NFT is watched.
  invariant watch_owned_requires_active_network_and_owned: bool = match ghost.lastOwnedWatch {
    | NoOwnedWatch => true
    | OwnedWatch(w) => w.targetNet == w.activeNet and w.owned
  }

  /// A removed NFT stays removed across later reads and writes; otherwise a hidden NFT reappears to the user.
  invariant removal_persists: bool =
    ghost.removedKeys.forall(k => not(keysOf(loaded(stored).nfts).contains(k)))

  /// A watch is stored only from a finished, owning read of the current session; otherwise a stale or unproven NFT is shown as owned.
  invariant watch_backed_by_same_session_proof: bool = match ghost.lastWatch {
    | NoWatchEv => true
    | WatchDone(w) => w.readGen == w.sessionGen and w.proven
  }

  /// A Complete gallery answer had a full discovery reply and every candidate re-proved; otherwise an empty list masquerades as "no NFTs".
  invariant gallery_complete_means_every_candidate_proved: bool = match ghost.galResult {
    | NoGalRes => true
    | GalFinished(r) => r.coverage == Complete implies (r.allAnswered and r.discoveryOk)
  }

  /// Every gallery item was re-proved owned by a solicited reply; otherwise an untrusted candidate is shown as owned.
  invariant gallery_items_were_reproved: bool = match ghost.galResult {
    | NoGalRes => true
    | GalFinished(r) => r.items.subseteq(ghost.galleryProven)
  }

  /// A gallery answers only within the session it started in; otherwise a lock does not void its answer.
  invariant gallery_answer_bound_to_session: bool = match ghost.galResult {
    | NoGalRes => true
    | GalFinished(r) => r.gen == r.sessionGen
  }

  /// With include_watched off the gallery lists no NFT the account watches; otherwise watched NFTs are listed twice.
  invariant gallery_indexed_lane_excludes_watched: bool = match ghost.galResult {
    | NoGalRes => true
    | GalFinished(r) => not(r.includeWatched) implies r.items.intersect(r.watchedKeys) == Set()
  }

  /// The gallery re-proves against the identified account's own address; otherwise another account's NFTs are shown.
  invariant gallery_owner_is_account_address: bool = match gal {
    | NoGallery => true
    | Gallery(g) => activityAccount(g.accountId) and g.owner == accountAddr(g.accountId) and g.net == accountNet(g.accountId)
  }

  /// A failed, non-2xx, oversized or malformed discovery reply is never Complete; otherwise the user is told they own no NFTs.
  invariant discovery_failure_never_complete: bool = match ghost.discResult {
    | NoDiscRes => true
    | Judged(j) => (match j.outcome { | HOk(_) => true | _ => j.coverage == Unavailable })
  }

  /// Discovery prefers the saved indexer, uses Starkscan only on Mainnet when allowed, and sends nothing when NFTs are off; otherwise the address leaks.
  invariant discovery_source_follows_preferences: bool = match ghost.discStart {
    | NoDiscStart => true
    | Started(s) =>
        (s.source == Starkscan implies (not(s.hadUrl) and s.net == MAINNET and s.explorer and not(s.shownOff)))
        and (s.source == Indexer implies (s.hadUrl and not(s.shownOff)))
        and (s.shownOff implies s.source == NoSource)
  }

  /// Exported metadata never carries animation; otherwise untrusted animation is rendered as trusted art.
  invariant exported_metadata_has_no_animation: bool = match ghost.metaResult {
    | MetaShown(m) => not(m.animation)
    | NoMeta => true
  }

  /// A transfer plan comes only from the preparing session and a finished owning read; otherwise a lock does not void the send.
  invariant transfer_plan_bound_to_preparing_session: bool = match ghost.lastPlan {
    | NoPlan => true
    | Planned(p) => p.gen == p.sessionGen and p.proven
  }

  // ---------------------------------------------------------------- observations
  /// An NFT was watched with its owner recorded.
  observation nft_watched: bool = watchedList.indices().exists(i => watchedList.nth(i).owner != NoOwner and not(ghost.externalDirty))

  /// A rewatch replaced an existing record.
  observation rewatch_replaced: bool = ghost.rewatched


  /// A watched NFT was removed and stays removed.
  observation nft_removed: bool = ghost.removedKeys != Set()

  /// An https indexer URL was saved.
  observation indexer_url_saved: bool = match indexerUrl { | Url(u) => isRpcUrl(u) | NoUrl => false }

  /// An invalid legacy indexer URL survived a component write.
  observation legacy_indexer_retained: bool = not(ghost.externalDirty) and loaded(stored).indexerUrl == Url(LEGACY_URL) and stored != Missing

  /// NFTs were turned off by a preference write.
  observation nfts_turned_off: bool = not(ghost.externalDirty) and not(nftsShown)

  /// The stored document is malformed.
  observation document_malformed: bool = stored == Malformed

  /// An ownership read finished owning the token.
  observation ownership_read_owned: bool = hasRead(own) and (match ownershipFinish { | Done(b) => b > 0 | _ => false })


  /// An ownership read stalled after a transport failure, waiting for restart.
  observation ownership_read_stalled: bool = hasRead(own) and readOf(own).steps.outcome == Unfinished
    and stepsDrained(readOf(own).steps) and readOf(own).steps.nextId > 2

  /// A reply nobody asked for was silently dropped.
  observation unsolicited_reply_dropped: bool = ghost.unsolicitedDropped



  /// A gallery finished with discovery Unavailable.
  observation gallery_finished_unavailable: bool = match ghost.galResult { | GalFinished(r) => r.coverage == Unavailable | _ => false }

  /// A gallery is stuck after a lock: its run can no longer finish.
  observation gallery_stuck_after_lock: bool = hasGal(gal) and running(galOf(gal)) and not(sessionOk(galOf(gal).gen))

  /// A gallery answer was accepted into a run after a lock.
  observation gallery_answer_after_lock: bool = ghost.lockedAcceptMutated

  /// Discovery was judged Unavailable.
  observation discovery_unavailable: bool = match ghost.discResult { | Judged(j) => j.coverage == Unavailable and j.outcome != HFailedExchange | _ => false }

  /// Discovery was judged Complete.
  observation discovery_complete: bool = match ghost.discResult { | Judged(j) => j.coverage == Complete | _ => false }

  /// Discovery settled without sending because NFTs are off.
  observation discovery_settled_off: bool = match ghost.discStart { | Started(s) => s.shownOff | _ => false }

  /// Discovery was sent to Starkscan.
  observation discovery_via_starkscan: bool = match ghost.discStart { | Started(s) => s.source == Starkscan | _ => false }

  /// Discovery was sent to the saved indexer.
  observation discovery_via_indexer: bool = match ghost.discStart { | Started(s) => s.source == Indexer | _ => false }




  /// Metadata was judged shown.
  observation metadata_shown: bool = ghost.metaResult != NoMeta




  /// A watched record's owner no longer holds the token on chain.
  observation watched_ownership_moved: bool = loaded(stored).nfts.indices().exists(i =>
    match loaded(stored).nfts.nth(i).owner { | Owner(a) => chain.keys().contains(loaded(stored).nfts.nth(i).key) and chain.get(loaded(stored).nfts.nth(i).key) != a | NoOwner => false })
}
