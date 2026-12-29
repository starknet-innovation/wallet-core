module strk20_multisig_viewing_keys {
  // Scoped multisig viewing-key custody (multisig_key.rs, multisig_key/record.rs).
  // One wallet ("this wallet") is modeled. A scope is the multisig id under its network's
  // configured route (chain, CONF_POOL). Scope::identity (compute_identity_key over the
  // scope's fixed address and pool) is injective in the key, so a plan's `identity` field
  // carries the key it was built from and identity comparison is key comparison.

  // ---------------------------------------------------------------- constants
  pure val MS: Set[str] = Set("A", "B")
  /// Co-signer wallets this wallet may hear from.
  pure val PEERS: Set[str] = Set("bob", "carol", "eve")
  /// Saved contacts (wallet cards). carol is never saved; eve is saved but not a signer at start.
  pure val SAVED: Set[str] = Set("bob", "eve")
  pure val KEYS: Set[int] = Set(1, 2)
  /// The route's configured pool, and a foreign one ("0x1" in the tests).
  pure val CONF_POOL: str = "pool"
  pure val POOLS: Set[str] = Set("pool", "0x1")
  /// vault_rules.rs:40
  pure val MAX_MULTISIG_KEYS: int = 32
  /// multisig_key.rs:63
  pure val AUTHORITY_MAX_AGE_MS: int = 120000
  pure val TICKS: Set[int] = Set(1000, 59000, 60000)

  // ---------------------------------------------------------------- types
  type KeyRow = NoKey | Key(int)
  type Status = Absent | Held | Conflict
  type Wallet = Mine | Other
  type Read = { ms: str, wallet: Wallet, generation: int, takenAt: int, signers: Set[str] }
  type Plan = {
    ms: str, generation: int, identity: int, recipients: Set[str],
    read: Read, sharedAt: int, eventTime: int
  }
  type Offer = { ms: str, pool: str, key: int }
  type Package = Malformed | Pkg(Offer)
  type Event = { sender: str, identOk: bool, opens: bool, pkg: Package }
  type Opening = { event: Event, epoch: int }
  type CommitEvidence = NoCommit | Committed({ opened: int, committed: int })
  type UseEvidence = NoUse | Used({ read: Read, ms: str, epoch: int, at: int })
  type StoreOutcome = Matched | AlreadyConflict | NewConflict | Inserted | Full
  type ImportStage = NotOpened | Foreign | Invalid | WrongScope | Store(StoreOutcome)
  type RemoveFault = RemoveDone | CallsetsFails | RecordFails

  /// vault.kept.multisig_strk20_viewing_keys / _key_conflicts; otherRows counts the key rows of
  /// multisigs outside MS, which share the MAX_MULTISIG_KEYS budget.
  type Vault = { keys: str -> KeyRow, conflicts: Set[str], otherRows: int }

  type State = {
    unlocked: bool,
    epoch: int,
    clock: int,
    canRegister: bool,
    records: Set[str],
    vault: Vault,
    shared: Set[str],
    chainSigners: str -> Set[str],
    reads: Set[Read],
    plans: Set[Plan],
    delivered: Set[Plan],
    inbox: Set[Event],
    openings: Set[Opening],
    peerHolds: str -> Set[int],
  }

  type Ghost = {
    retryable: Set[Event],
    conflictOriginal: str -> KeyRow,
    malformedConsumed: bool,
    foreignRetried: bool,
    wrongScopeRetried: bool,
    keptDuringConflict: bool,
    importMarked: bool,
    importMarkFailed: bool,
    createClearedWithoutKey: bool,
    createReportedExisting: bool,
    storeFullRefused: bool,
    forgetCommitFailed: bool,
    removalPartial: bool,
    markRecorded: bool,
    readded: bool,
    lastCommit: CommitEvidence,
    lastUse: UseEvidence,
    keptButNotPresent: bool,
  }

  var st: State
  var g: Ghost

  // ---------------------------------------------------------------- pure helpers (record.rs)
  /// Scope::status (record.rs:68): Conflict beats Held beats Absent.
  pure def keyStatus(v: Vault, ms: str): Status =
    if (v.conflicts.contains(ms)) Conflict
    else if (v.keys.get(ms) != NoKey) Held
    else Absent

  /// Scope::usable_key (record.rs:41): a key only when Held.
  pure def usableKey(v: Vault, ms: str): KeyRow =
    if (keyStatus(v, ms) == Held) v.keys.get(ms) else NoKey

  /// callset_key (multisig_key.rs): Scope::new(record, route).usable_key(vault).
  pure def callsetKey(v: Vault, ms: str): KeyRow = usableKey(v, ms)

  /// KeyBinding::matches_route / Scope::names over the pool coordinate.
  pure def matchesRoute(pool: str): bool = pool == CONF_POOL

  pure def heldCount(v: Vault): int =
    MS.filter(m => v.keys.get(m) != NoKey).size()

  /// Scope::store's decision (record.rs:95-127).
  pure def storeOutcome(v: Vault, ms: str, k: int): StoreOutcome =
    match v.keys.get(ms) {
      | Key(e) =>
        if (e == k) Matched
        else if (keyStatus(v, ms) == Conflict) AlreadyConflict
        else NewConflict
      | NoKey =>
        if (v.otherRows + heldCount(v) >= MAX_MULTISIG_KEYS) Full else Inserted
    }

  /// Scope::store's result: Ok(true) for a kept or matching key.
  pure def storeKept(o: StoreOutcome): bool = o == Matched or o == Inserted

  /// Scope::store's writes (Full is an Err and the commit rolls back).
  pure def applyStore(v: Vault, ms: str, k: int): Vault =
    match storeOutcome(v, ms, k) {
      | NewConflict => { ...v, conflicts: v.conflicts.union(Set(ms)) }
      | Inserted => { ...v, keys: v.keys.set(ms, Key(k)) }
      | _ => v
    }

  /// Scope::forget (record.rs:83): drops this scope's key and conflict rows.
  pure def applyForget(v: Vault, ms: str): Vault =
    { ...v, keys: v.keys.set(ms, NoKey), conflicts: v.conflicts.exclude(Set(ms)) }

  /// The retain in remove_multisig_and_keys (multisig_key.rs:189-196): every row for the id.
  pure def applyRemoveRows(v: Vault, ms: str): Vault =
    { ...v, keys: v.keys.set(ms, NoKey), conflicts: v.conflicts.exclude(Set(ms)) }

  /// read_offer (record.rs:141) for a given record: None (Malformed) or the package.
  pure def readOffer(ms: str, pkg: Package): Package =
    match pkg {
      | Malformed => Malformed
      | Pkg(o) => if (o.ms == ms) Pkg(o) else Malformed
    }

  /// is_key_offer
  pure def isKeyOffer(ms: str, pkg: Package): bool = readOffer(ms, pkg) != Malformed

  /// signer_guids freshness + same account (multisig_key.rs:71-94, multisig_rpc.rs:76).
  pure def authorityValid(s: State, read: Read, ms: str): bool = and {
    read.wallet == Mine,
    read.generation == s.epoch,
    s.clock - read.takenAt < AUTHORITY_MAX_AGE_MS,
    read.ms == ms,
  }

  /// coordination::cosigner_recipients: saved contacts among the read's signers.
  pure def recipients(read: Read): Set[str] = read.signers.intersect(SAVED)

  /// The stage import_multisig_strk20_key reaches after its Err guards (multisig_key.rs:132-152).
  pure def importStage(v: Vault, ms: str, e: Event, guids: Set[str]): ImportStage =
    if (not(e.opens)) NotOpened
    else if (not(e.identOk) or not(SAVED.contains(e.sender)) or not(guids.contains(e.sender))) Foreign
    else if (not(isKeyOffer(ms, e.pkg))) Invalid
    else match readOffer(ms, e.pkg) {
      | Malformed => Invalid
      | Pkg(o) => if (not(matchesRoute(o.pool))) WrongScope else Store(storeOutcome(v, ms, o.key))
    }

  pure def offerKey(pkg: Package): int =
    match pkg { | Pkg(o) => o.key | Malformed => 0 }

  // ---------------------------------------------------------------- queries
  /// multisig_viewing_key (multisig_key.rs:161): every error becomes None (NoKey).
  pure def multisigViewingKey(s: State, generation: int, ms: str, ident: int): KeyRow =
    if (not(s.unlocked) or s.epoch != generation or not(s.records.contains(ms))) NoKey
    else match usableKey(s.vault, ms) {
      | Key(k) => if (k == ident) Key(k) else NoKey
      | NoKey => NoKey
    }

  /// multisig_key_binding (multisig_key.rs:364): the usable key under live authority, or NoKey.
  pure def keyBinding(s: State, ms: str, read: Read): KeyRow =
    if (s.unlocked and s.records.contains(ms) and authorityValid(s, read, ms)) callsetKey(s.vault, ms)
    else NoKey

  /// multisig_strk20_key_for_tests: usable key or zero.
  pure def keyForTests(s: State, ms: str): int =
    match usableKey(s.vault, ms) { | Key(k) => k | NoKey => 0 }

  // ---------------------------------------------------------------- init
  pure val emptyGhost: Ghost = {
    retryable: Set(),
    conflictOriginal: MS.mapBy(_ => NoKey),
    malformedConsumed: false,
    foreignRetried: false,
    wrongScopeRetried: false,
    keptDuringConflict: false,
    importMarked: false,
    importMarkFailed: false,
    createClearedWithoutKey: false,
    createReportedExisting: false,
    storeFullRefused: false,
    forgetCommitFailed: false,
    removalPartial: false,
    markRecorded: false,
    readded: false,
    lastCommit: NoCommit,
    lastUse: NoUse,
    keptButNotPresent: false,
  }

  action init = all {
    st' = {
      unlocked: true,
      epoch: 1,
      clock: 0,
      canRegister: true,
      records: MS,
      vault: { keys: MS.mapBy(_ => NoKey), conflicts: Set(), otherRows: 0 },
      shared: Set(),
      chainSigners: Map("A" -> Set("bob"), "B" -> Set()),
      reads: Set(),
      plans: Set(),
      delivered: Set(),
      inbox: Set(),
      openings: Set(),
      peerHolds: MS.mapBy(_ => Set()),
    },
    g' = emptyGhost,
  }

  // ---------------------------------------------------------------- component actions

  /// coordination_sync_open captures the session generation before the authority read.
  /// A later sync can reopen a pending event under a new generation.
  action open_import(e: Event): bool = all {
    st.unlocked,
    st.inbox.contains(e),
    st' = { ...st, openings: st.openings.union(Set({ event: e, epoch: st.epoch })) },
    g' = g,
  }

  /// import_multisig_strk20_key(generation, record, event, guids) (multisig_key.rs:114).
  /// Err paths are disabled; the caller drops the event from its inbox on Ok(true).
  action import_multisig_strk20_key(generation: int, multisig_id: str, event: Event,
                                    guids: Set[str], commitOk: bool, markOk: bool): bool = all {
    st.epoch == generation,
    apply_import(generation, multisig_id, event, guids, commitOk, markOk),
  }

  action apply_import(generation: int, multisig_id: str, event: Event,
                      guids: Set[str], commitOk: bool, markOk: bool): bool = {
    val remaining = st.openings.filter(o => o.event != event or o.epoch != generation)
    val stage = importStage(st.vault, multisig_id, event, guids)
    val k = offerKey(event.pkg)
    all {
      st.inbox.contains(event),
      st.openings.contains({ event: event, epoch: generation }),
      st.unlocked,
      st.records.contains(multisig_id),
      match stage {
        | NotOpened => all {
            st' = { ...st, openings: remaining },
            g' = { ...g, retryable: g.retryable.union(Set(event)), foreignRetried: true },
          }
        | Foreign => all {
            st' = { ...st, openings: remaining },
            g' = { ...g, retryable: g.retryable.union(Set(event)), foreignRetried: true },
          }
        | WrongScope => all {
            st' = { ...st, openings: remaining },
            g' = { ...g, retryable: g.retryable.union(Set(event)), wrongScopeRetried: true },
          }
        | Invalid => all {
            st' = { ...st, openings: remaining, inbox: st.inbox.exclude(Set(event)) },
            g' = { ...g, retryable: g.retryable.exclude(Set(event)), malformedConsumed: true },
          }
        | Store(o) => {
            val v2 = applyStore(st.vault, multisig_id, k)
            val kept = storeKept(o)
            all {
              commitOk,
              o != Full,
              st' = {
                ...st,
                vault: v2,
                shared: if (kept and markOk) st.shared.union(Set(multisig_id)) else st.shared,
                openings: remaining,
                inbox: if (kept and markOk) st.inbox.exclude(Set(event)) else st.inbox,
              },
              g' = {
                ...g,
                retryable:
                  if (kept and markOk) g.retryable.exclude(Set(event))
                  else if (not(kept)) g.retryable.union(Set(event))
                  else g.retryable,
                conflictOriginal:
                  if (o == NewConflict) g.conflictOriginal.set(multisig_id, st.vault.keys.get(multisig_id))
                  else g.conflictOriginal,
                keptDuringConflict: g.keptDuringConflict or (kept and keyStatus(st.vault, multisig_id) == Conflict),
                importMarked: g.importMarked or (kept and markOk),
                importMarkFailed: g.importMarkFailed or (kept and not(markOk)),
                lastCommit: Committed({ opened: generation, committed: st.epoch }),
                keptButNotPresent: g.keptButNotPresent or (kept and v2.keys.get(multisig_id) != Key(k)),
              },
            }
          }
      },
    }
  }

  /// remove_multisig_and_keys(id) (multisig_key.rs:185): rows, then callsets, then record.
  /// A vault commit failure changes nothing and is the disabled case.
  action remove_multisig_and_keys(id: str, holdsMaturityLock: bool, fault: RemoveFault): bool = all {
    st.unlocked,
    holdsMaturityLock,
    st' = {
      ...st,
      vault: applyRemoveRows(st.vault, id),
      shared: if (fault == CallsetsFails) st.shared else st.shared.exclude(Set(id)),
      records: if (fault == RemoveDone) st.records.exclude(Set(id)) else st.records,
    },
    g' = {
      ...g,
      conflictOriginal: g.conflictOriginal.set(id, NoKey),
      removalPartial: g.removalPartial or fault != RemoveDone,
    },
  }

  /// create_multisig_strk20_key(multisig_id, read) (multisig_key.rs:237).
  action create_multisig_strk20_key(multisig_id: str, read: Read, freshKey: int, commitOk: bool): bool = {
    val status = keyStatus(st.vault, multisig_id)
    val o = storeOutcome(st.vault, multisig_id, freshKey)
    val stored = status == Absent and commitOk and o != Full
    all {
      st.canRegister,
      st.unlocked,
      st.records.contains(multisig_id),
      authorityValid(st, read, multisig_id),
      st' = {
        ...st,
        shared: if (status == Absent) st.shared.exclude(Set(multisig_id)) else st.shared,
        vault: if (stored) applyStore(st.vault, multisig_id, freshKey) else st.vault,
      },
      g' = {
        ...g,
        createReportedExisting: g.createReportedExisting or status != Absent,
        createClearedWithoutKey: g.createClearedWithoutKey or (status == Absent and not(stored)),
        storeFullRefused: g.storeFullRefused or (status == Absent and o == Full),
        lastUse: if (stored) Used({ read: read, ms: multisig_id, epoch: st.epoch, at: st.clock }) else g.lastUse,
      },
    }
  }

  /// share_multisig_strk20_key(multisig_id, read, now) (multisig_key.rs:266): writes no
  /// component state; the returned plan (with its SharedKeyMark) is held by the host.
  action share_multisig_strk20_key(multisig_id: str, read: Read, now: int): bool = all {
    st.canRegister,
    st.unlocked,
    st.records.contains(multisig_id),
    authorityValid(st, read, multisig_id),
    keyStatus(st.vault, multisig_id) == Held,
    usableKey(st.vault, multisig_id) != NoKey,
    recipients(read) != Set(),
    st' = { ...st, plans: st.plans.union(Set({
      ms: multisig_id, generation: st.epoch, identity: keyForTests(st, multisig_id),
      recipients: recipients(read), read: read, sharedAt: st.clock, eventTime: now,
    })) },
    g' = { ...g, lastUse: Used({ read: read, ms: multisig_id, epoch: st.epoch, at: st.clock }) },
  }

  /// SharedKeyMark::record() (multisig_key.rs:37), run by a publish outcome with recipients > 0.
  action SharedKeyMark_record(plan: Plan): bool = all {
    st.delivered.contains(plan),
    st.epoch == plan.generation,
    multisigViewingKey(st, plan.generation, plan.ms, plan.identity) != NoKey,
    st' = { ...st, shared: st.shared.union(Set(plan.ms)), delivered: st.delivered.exclude(Set(plan)) },
    g' = { ...g, markRecorded: true },
  }

  /// forget_multisig_strk20_key(multisig_id) (multisig_key.rs:320): mark cleared, then commit.
  action forget_multisig_strk20_key(multisig_id: str, commitOk: bool): bool = all {
    st.unlocked,
    st.records.contains(multisig_id),
    st' = {
      ...st,
      shared: st.shared.exclude(Set(multisig_id)),
      vault: if (commitOk) applyForget(st.vault, multisig_id) else st.vault,
    },
    g' = {
      ...g,
      conflictOriginal: if (commitOk) g.conflictOriginal.set(multisig_id, NoKey) else g.conflictOriginal,
      forgetCommitFailed: g.forgetCommitFailed or (not(commitOk) and st.vault.keys.get(multisig_id) != NoKey),
    },
  }

  /// multisig_strk20_authority_read(multisig_id): a read pinned to this wallet and epoch.
  action multisig_strk20_authority_read(multisig_id: str): bool = all {
    st.unlocked,
    st.records.contains(multisig_id),
    st' = { ...st, reads: st.reads.union(Set({
      ms: multisig_id, wallet: Mine, generation: st.epoch, takenAt: st.clock,
      signers: st.chainSigners.get(multisig_id),
    })) },
    g' = g,
  }

  /// multisig_strk20_key_status(multisig_id): guarded query, changes nothing.
  action multisig_strk20_key_status(multisig_id: str): bool = all {
    st.unlocked,
    st.records.contains(multisig_id),
    st' = st,
    g' = g,
  }

  /// prepare_multisig_privacy_read(multisig_id, read, preferences) through multisig_key_binding.
  action prepare_multisig_privacy_read(multisig_id: str, read: Read): bool = all {
    st.unlocked,
    st.records.contains(multisig_id),
    authorityValid(st, read, multisig_id),
    keyBinding(st, multisig_id, read) != NoKey,
    st' = st,
    g' = g,
  }

  // ---------------------------------------------------------------- environment
  action lock = all { st' = { ...st, unlocked: false, epoch: st.epoch + 1 }, g' = g }
  action unlock = all { st' = { ...st, unlocked: true, epoch: st.epoch + 1 }, g' = g }
  action tick(d: int): bool = all { st' = { ...st, clock: st.clock + d }, g' = g }
  action set_capability(b: bool): bool = all { st' = { ...st, canRegister: b }, g' = g }

  /// The on-chain signer set changes (a signer added or removed).
  action signers_change(ms: str, s: Set[str]): bool = all {
    st' = { ...st, chainSigners: st.chainSigners.set(ms, s) }, g' = g,
  }

  /// A read from another wallet (or not for_wallet) reaches this wallet's calls.
  action foreign_read(ms: str): bool = all {
    st' = { ...st, reads: st.reads.union(Set({
      ms: ms, wallet: Other, generation: st.epoch, takenAt: st.clock,
      signers: st.chainSigners.get(ms),
    })) },
    g' = g,
  }

  /// Another component adds the multisig record (multisig-account-management).
  action add_multisig(ms: str): bool = all {
    not(st.records.contains(ms)),
    st' = { ...st, records: st.records.union(Set(ms)) },
    g' = { ...g, readded: true },
  }

  /// Other multisigs' rows fill the shared key budget (always within the cap).
  action fill_other_scopes(n: int): bool = all {
    st' = { ...st, vault: { ...st.vault, otherRows: n } }, g' = g,
  }

  /// A relay delivers a key-offer event; its sender holds the offered key.
  action relay_deliver(e: Event): bool = all {
    st' = {
      ...st,
      inbox: st.inbox.union(Set(e)),
      peerHolds: match e.pkg {
        | Pkg(o) => st.peerHolds.setBy(o.ms, h => h.union(Set(o.key)))
        | Malformed => st.peerHolds
      },
    },
    g' = g,
  }

  /// The host publishes a share plan; accepted means a relay took a wrap to a co-owner.
  action publish_outcome(plan: Plan, accepted: bool): bool = all {
    st.plans.contains(plan),
    st' = {
      ...st,
      plans: st.plans.exclude(Set(plan)),
      delivered: if (accepted) st.delivered.union(Set(plan)) else st.delivered,
      peerHolds: if (accepted) st.peerHolds.setBy(plan.ms, h => h.union(Set(plan.identity))) else st.peerHolds,
    },
    g' = g,
  }

  // ---------------------------------------------------------------- step
  pure val PACKAGES: Set[Package] =
    Set(Malformed).union(tuples(MS, POOLS, KEYS).map(t => Pkg({ ms: t._1, pool: t._2, key: t._3 })))

  // Exercise an ordinary saved signer's offer as well as arbitrary relay input.
  // Keep the delayed callback selectable after a relock, even if a retry opened.
  action sync_offer = {
    nondet offer = Set({pool: CONF_POOL, key: 1}, {pool: CONF_POOL, key: 2}, {pool: "0x1", key: 1}).oneOf()
    val e = { sender: "bob", identOk: true, opens: true,
              pkg: Pkg({ ms: "A", pool: offer.pool, key: offer.key }) }
    val pending = st.openings.filter(o => o.event == e)
    if (not(st.unlocked)) unlock
    else if (not(st.inbox.contains(e))) relay_deliver(e)
    else if (pending == Set()) open_import(e)
    else any {
      nondet o = pending.oneOf()
      import_multisig_strk20_key(o.epoch, "A", e, Set("bob"), true, true),
      lock,
      open_import(e),
    }
  }

  action general_step = any {
    // import
    all {
      st.unlocked,
      st.inbox != Set(),
      nondet e = st.inbox.oneOf()
      open_import(e),
    },
    all {
      st.openings != Set(),
      nondet opened = st.openings.oneOf()
      nondet ms = MS.oneOf()
      nondet guids = Set(st.chainSigners.get(ms), Set("bob"), PEERS).oneOf()
      nondet commitOk = Set(true, false).oneOf()
      nondet markOk = Set(true, false).oneOf()
      import_multisig_strk20_key(opened.epoch, ms, opened.event, guids, commitOk, markOk),
    },
    // remove or forget
    any {
      all {
        st.unlocked,
        nondet id = MS.oneOf()
        nondet holds = Set(true, false).oneOf()
        nondet fault = Set(RemoveDone, CallsetsFails, RecordFails).oneOf()
        remove_multisig_and_keys(id, holds, fault),
      },
      all {
        st.unlocked,
        nondet ms = MS.oneOf()
        nondet commitOk = Set(true, false).oneOf()
        forget_multisig_strk20_key(ms, commitOk),
      },
    },
    // create
    all {
      st.canRegister,
      st.unlocked,
      st.reads != Set(),
      nondet ms = MS.oneOf()
      all {
        st.records.contains(ms),
        nondet read = st.reads.oneOf()
        all {
          nondet k = KEYS.oneOf()
          nondet commitOk = Set(true, true, false).oneOf()
          create_multisig_strk20_key(ms, read, k, commitOk),
        },
      },
    },
    // share
    all {
      st.canRegister,
      st.unlocked,
      st.reads != Set(),
      nondet ms = MS.oneOf()
      all {
        st.records.contains(ms),
        keyStatus(st.vault, ms) == Held,
        nondet read = st.reads.oneOf()
        all {
          nondet now = Set(0, st.clock, st.clock + 1000).oneOf()
          share_multisig_strk20_key(ms, read, now),
        },
      },
    },
    // SharedKeyMark::record
    all {
      st.delivered != Set(),
      nondet p = st.delivered.oneOf()
      SharedKeyMark_record(p),
    },
    // authority read
    all {
      st.unlocked,
      nondet ms = MS.oneOf()
      multisig_strk20_authority_read(ms),
    },
    // guarded queries that change nothing
    any {
      all {
        st.unlocked,
        nondet ms = MS.oneOf()
        multisig_strk20_key_status(ms),
      },
      all {
        st.unlocked,
        st.reads != Set(),
        nondet ms = MS.oneOf()
        nondet read = st.reads.oneOf()
        prepare_multisig_privacy_read(ms, read),
      },
    },
    // environment
    any {
    lock,
    unlock,
    nondet d = TICKS.oneOf()
    tick(d),
    nondet b = Set(true, false).oneOf()
    set_capability(b),
    all {
      nondet ms = MS.oneOf()
      nondet s = PEERS.powerset().oneOf()
      signers_change(ms, s),
    },
    all {
      nondet ms = MS.oneOf()
      foreign_read(ms),
    },
    all {
      nondet ms = MS.oneOf()
      add_multisig(ms),
    },
    all {
      nondet n = Set(0, MAX_MULTISIG_KEYS - 2 - heldCount(st.vault), MAX_MULTISIG_KEYS - heldCount(st.vault)).oneOf()
      fill_other_scopes(n),
    },
    },
    // relay events, one arm per class the import tells apart; together they cover every event
    any {
      all {
        nondet sender = PEERS.oneOf()
        nondet identOk = Set(true, false).oneOf()
        nondet pkg = PACKAGES.oneOf()
        relay_deliver({ sender: sender, identOk: identOk, opens: false, pkg: pkg }),
      },
      all {
        nondet sender = PEERS.oneOf()
        nondet pkg = PACKAGES.oneOf()
        relay_deliver({ sender: sender, identOk: false, opens: true, pkg: pkg }),
      },
      all {
        nondet sender = PEERS.oneOf()
        relay_deliver({ sender: sender, identOk: true, opens: true, pkg: Malformed }),
      },
      all {
        nondet sender = PEERS.oneOf()
        nondet pkg = PACKAGES.exclude(Set(Malformed)).oneOf()
        relay_deliver({ sender: sender, identOk: true, opens: true, pkg: pkg }),
      },
    },
    all {
      st.plans != Set(),
      nondet p = st.plans.oneOf()
      nondet accepted = Set(true, false).oneOf()
      publish_outcome(p, accepted),
    },
  }

  action step = any { sync_offer, general_step }

  // ---------------------------------------------------------------- invariants

  /// Key rows never exceed MAX_MULTISIG_KEYS; otherwise the vault fails validation on next load
  /// and the wallet cannot be opened.
  invariant key_rows_capped: bool =
    st.vault.otherRows + heldCount(st.vault) <= MAX_MULTISIG_KEYS

  /// A conflict row always sits beside the held key row; otherwise the scope reports Conflict
  /// with no original key left for the user to keep.
  invariant conflict_implies_key_row: bool =
    st.vault.conflicts.forall(m => st.vault.keys.get(m) != NoKey)

  /// A conflicting offer never replaces the held key; otherwise a co-signer could swap the
  /// shared viewing key and the user would lose sight of the multisig's private balance.
  invariant conflict_keeps_original_key: bool =
    st.vault.conflicts.forall(m => st.vault.keys.get(m) == g.conflictOriginal.get(m))

  /// The shared mark only vouches for a key some co-owner holds; otherwise registration is
  /// allowed for a key only this wallet has, and the co-owners cannot see the balance.
  invariant shared_mark_vouches_for_held_key: bool =
    MS.forall(m => st.shared.contains(m) implies
      match st.vault.keys.get(m) {
        | Key(k) => st.peerHolds.get(m).contains(k)
        | NoKey => true
      })

  /// A removed multisig leaves no keys, conflicts or shared mark; otherwise re-adding it finds
  /// the old key again.
  invariant no_keys_for_removed_multisig: bool =
    MS.forall(m => not(st.records.contains(m)) implies
      (st.vault.keys.get(m) == NoKey and not(st.vault.conflicts.contains(m)) and not(st.shared.contains(m))))

  /// Every share plan was built from a fresh read of this wallet, this unlock generation and
  /// this multisig; otherwise a stale or foreign signer set receives the key.
  invariant shares_carry_live_authority: bool =
    st.plans.union(st.delivered).forall(p => and {
      p.read.wallet == Mine,
      p.read.generation == p.generation,
      p.sharedAt - p.read.takenAt < AUTHORITY_MAX_AGE_MS,
      p.read.ms == p.ms,
    })

  /// A key is wrapped only for saved contacts in the read's signer set; otherwise a non-signer
  /// learns the multisig's private balance.
  invariant shares_only_to_saved_signers: bool =
    st.plans.union(st.delivered).forall(p =>
      p.recipients != Set() and p.recipients.subseteq(p.read.signers) and p.recipients.subseteq(SAVED))

  /// No key is created or shared without live authority; otherwise a stale read discloses a key.
  invariant key_use_needs_authority: bool = match g.lastUse {
    | NoUse => true
    | Used(u) => and {
        u.read.wallet == Mine,
        u.read.ms == u.ms,
        u.read.generation == u.epoch,
        u.read.takenAt <= u.at,
        u.at < u.read.takenAt + AUTHORITY_MAX_AGE_MS,
      }
  }

  /// An import never commits under a generation other than the one that opened the event;
  /// otherwise a relocked wallet stores a key the old session decrypted.
  invariant import_commits_in_opening_generation: bool = match g.lastCommit {
    | NoCommit => true
    | Committed(c) => c.opened == c.committed
  }

  /// An event import answered false for stays in the inbox; otherwise a valid offer is lost.
  invariant false_import_keeps_event: bool = g.retryable.subseteq(st.inbox)

  /// Store reports kept only when the offered key is the stored one; otherwise the mark records
  /// a key the vault does not hold.
  invariant store_kept_means_key_present: bool = not(g.keptButNotPresent)

  // ---------------------------------------------------------------- observations

  /// A scope holds a usable key.
  observation key_held: bool = MS.exists(m => keyStatus(st.vault, m) == Held)

  /// A scope is in Conflict.
  observation scope_in_conflict: bool = st.vault.conflicts != Set()

  /// A malformed offer was consumed without storing anything.
  observation malformed_offer_consumed: bool = g.malformedConsumed

  /// An unopenable, wrong-identifier or non-signer offer was left for a later sync.
  observation foreign_offer_left_for_retry: bool = g.foreignRetried

  /// An offer for another pool was left for a later sync.
  observation wrong_scope_offer_left_for_retry: bool = g.wrongScopeRetried

  /// An imported key set the shared mark.
  observation imported_key_marked_shared: bool = g.importMarked

  /// An import stored the key but failed to set the mark.
  observation import_mark_failed_after_commit: bool = g.importMarkFailed

  /// A share's publish outcome recorded the shared mark.
  observation share_mark_recorded: bool = g.markRecorded

  /// A delivered share's key was forgotten or replaced in the same session.
  observation delivered_share_key_replaced: bool =
    st.delivered.exists(p => p.generation == st.epoch and st.vault.keys.get(p.ms) != Key(p.identity))

  /// A delivered share outlived its unlock generation.
  observation delivered_share_relocked: bool =
    st.delivered.exists(p => p.generation != st.epoch)

  /// Create cleared the mark but stored no key (commit failed or store full).
  observation create_cleared_mark_without_key: bool = g.createClearedWithoutKey

  /// Create reported an existing Held or Conflict status.
  observation create_reported_existing: bool = g.createReportedExisting

  /// Create met a full key store.
  observation store_full_refused: bool = g.storeFullRefused

  /// Forget cleared the mark but its commit failed, keeping the key.
  observation forget_commit_failed_kept_key: bool = g.forgetCommitFailed

  /// A removal failed after clearing the keys, leaving the record for a retry.
  observation removal_left_retryable_record: bool = g.removalPartial

  /// A multisig record was removed.
  observation multisig_removed: bool = MS.exists(m => not(st.records.contains(m)))

  /// A removed multisig was added again.
  observation multisig_readded: bool = g.readded
}
