module encrypted_wallet_vault_container {
  // Encrypted wallet vault container: crates/wallet-core/src/{container,envelope,side_file}.rs.
  // Authenticated encryption is abstract: a ciphertext records the key, AAD, IV and plaintext it
  // was sealed with, and opens only under exactly that key, AAD and IV.

  // ---- constants (container.rs:27-37, envelope.rs:21-23)
  pure val FORMAT: str = "bramble.mobile.vault"
  pure val V1_SCOPE: str = "bramble.mobile.vault.v1"
  pure val DEK_SCOPE: str = "bramble.mobile.dek.v1"
  pure val PAYLOAD_SCOPE: str = "bramble.mobile.payload.v2"
  pure val BIOMETRIC_SCOPE: str = "bramble.mobile.biometric.v1"
  pure val RESERVED_SCOPES: Set[str] = Set(V1_SCOPE, DEK_SCOPE, PAYLOAD_SCOPE, BIOMETRIC_SCOPE)
  pure val FIRST_CONTAINER_VERSION: int = 2
  pure val KDF_ITERATIONS: int = 600000
  pure val LEGACY_KDF_ITERATIONS: int = 310000
  pure val ENVELOPE_VERSION: int = 3
  pure val MAX_CURRENT_VERSION: int = 5

  // ---- domains (values from the tests)
  pure val ACTORS: Set[str] = Set("alice", "bob")
  pure val VAULT_KEY: str = "vault.json"
  pure val LEGACY_KEY: str = "legacy.json"
  pure val STORAGE_KEYS: Set[str] = Set(VAULT_KEY, LEGACY_KEY)
  pure val PASSWORDS: Set[str] = Set("fixture passphrase", "passphrase", "wrong horse!", "pw")
  pure val WEAK_PASSWORDS: Set[str] = Set("pw")
  pure val SALTS: Set[int] = Set(1, 2, 3)
  pure val LIN_EF: str = "efefefefefefefefefefefefefefefef"
  pure val LIN_AB: str = "abababababababababababababababab"
  pure val LIN_00: str = "00000000000000000000000000000000"
  pure val LIN_BAD: str = "not-a-lineage"
  pure val HEX_LINEAGES: Set[str] = Set(LIN_EF, LIN_AB, LIN_00)
  pure val LINEAGES: Set[str] = HEX_LINEAGES.union(Set(LIN_BAD))
  pure val DEKS: Set[int] = Set(3, 4, 5)
  pure val WRAP_SECRETS: Set[int] = Set(7, 8)
  pure val VERSIONS: Set[int] = 1.to(6)
  pure val CURRENT_VERSIONS: Set[int] = Set(4, 5)
  pure val DOC_VERSIONS: Set[int] = Set(2, 3, 4, 5)
  pure val DOMAIN_HASH_HEX: str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  pure val VALID_DOMAINS: Set[str] = Set("", DOMAIN_HASH_HEX)
  pure val DOMAINS: Set[str] = VALID_DOMAINS.union(Set("not-a-hash"))
  pure val NUL_SCOPES: Set[str] = Set("test<NUL>side")
  pure val SIDE_SCOPES: Set[str] =
    Set("test.side.v1", "test.other.v1", "", "test<NUL>side", PAYLOAD_SCOPE, DEK_SCOPE)
  pure val ENVELOPE_SCOPES: Set[str] = Set("scope.a", "scope.b", DEK_SCOPE, V1_SCOPE)
  pure val FIXED_IVS: Set[int] = Set(0, 1)
  pure val RNG_START: int = 100

  // ---- types
  type Key = PwKey({ pw: str, salt: int, iters: int }) | DekKey(int) | WrapKey(int)
  type Aad =
    | EnvAad({ scope: str, lineage: str, commit: int })
    | BioAad({ lineage: str, id: int, domain: str })
  type Pt = PDek(int) | PDoc({ version: int, body: int }) | PBytes(int)
  type Ct = { key: Key, aad: Aad, iv: int, pt: Pt }
  type OptPt = NoPt | SomePt(Pt)
  // labelsOk: cipher == AES-256-GCM and kdf == PBKDF2-SHA-256; iv/salt/commit < 0: undecodable
  type Envelope = {
    version: int, labelsOk: bool, iterations: int, scope: str, lineage: str,
    salt: int, commit: int, iv: int, ct: Ct
  }
  type BiometricSlot = { id: int, iv: int, domain: str, ct: Ct }
  type BioOpt = NoSlot | Slot(BiometricSlot)
  type SealedPayload = { scope: str, iv: int, commit: int, ct: Ct }
  type VaultFile = {
    format: str, version: int, lineage: str, password_slot: Envelope,
    biometric_slot: BioOpt, payload: SealedPayload
  }
  type SealingKey = { pw: str, salt: int, lineage: str }
  type Randomness = { dek_iv: int, dek_commit: int, payload_iv: int, payload_commit: int }
  type Text = Missing | TContainer(VaultFile) | TBare(Envelope) | TGarbage | TNonUtf8
  type Parsed = PContainer(VaultFile) | PBare(Envelope) | PInvalid
  type ReadResult = ReadNone | ReadContainer(VaultFile) | ReadBare(Envelope) | ReadInvalid
  type OpenResult = Opened({ plaintext: Pt, key: SealingKey }) | OpenWrongPassword | OpenInvalid
  type OptDek = NoDek | SomeDek(int)
  type DekResult = DekOk({ dek: int, key: SealingKey }) | DekWrongPassword | DekInvalid
  type BioResult = BioOk(int) | BioUnavailable | BioInvalidated
  type FileOpt = NoFile | HeldFile(VaultFile)
  type KeyOpt = NoKey | HeldKey(SealingKey)
  type Base = NotRead | ReadAt({ skey: str, text: Text })
  type LastRead = NeverRead | DidRead({ skey: str, cv: int, text: Text, result: ReadResult })
  type Unlock =
    | NoUnlock
    | UnlockedByPassword({ dek: int, file: VaultFile })
    | UnlockedByKey({ dek: int, file: VaultFile })
    | UnlockedByBiometric({ dek: int, file: VaultFile })
    | EnvelopeOpened({ envelope: Envelope, key: SealingKey })
    | WrongPassword
    | InvalidFile
    | BiometricUnavailable
    | BiometricInvalidated
  type PayloadOutcome = PayloadNotOpened | PayloadOpened(Pt) | PayloadTampered
  type SideOutcome = SideNotOpened | SideOpened(Pt) | SideRejected
  type Reseal = NoReseal | Resealed({ before: VaultFile, after: VaultFile })
  type Edit =
    | EditVersion(int)
    | EditLineage(str)
    | EditPayloadCommit(int)
    | EditIterations(int)
    | EditBioDomain(str)
  // What one caller holds between calls: values the component returned to it.
  type Caller = {
    held: FileOpt, key: KeyOpt, deks: Set[int], proven: Set[int], slot: BioOpt, base: Base,
    lastRead: LastRead, lastUnlock: Unlock, lastPayload: PayloadOutcome,
    lastSide: SideOutcome, lastReseal: Reseal
  }

  // ---- state
  var storage: str -> Text          // host Storage, written only by container::write
  var callers: str -> Caller        // values callers hold (files, keys, DEKs, slots, results)
  var envelopes: Set[Envelope]      // envelopes returned by SealingKey::seal / seal_with
  var sideFiles: Set[SealedPayload] // side files returned by side_file::seal
  var rng: int                      // OS randomness: next fresh value
  var nonceLog: Set[Ct]             // ghost: every ciphertext ever sealed
  var lostUpdate: bool              // ghost latch: a write replaced a file its writer never read

  // ---- pure helpers (envelope.rs)
  pure def isHex32(l: str): bool = HEX_LINEAGES.contains(l)
  pure def domainValid(d: str): bool = VALID_DOMAINS.contains(d)
  pure def passwordMeetsPolicy(pw: str): bool = not(WEAK_PASSWORDS.contains(pw))
  pure def keyOf(k: SealingKey): Key = PwKey({ pw: k.pw, salt: k.salt, iters: KDF_ITERATIONS })
  pure def aadOf(scope: str, lineage: str, commit: int): Aad =
    EnvAad({ scope: scope, lineage: lineage, commit: commit })
  pure def bioAad(lineage: str, id: int, domain: str): Aad =
    BioAad({ lineage: lineage, id: id, domain: domain })
  pure def aadScope(a: Aad): str = match a { | EnvAad(e) => e.scope | BioAad(_b) => BIOMETRIC_SCOPE }
  pure def aadLineage(a: Aad): str = match a { | EnvAad(e) => e.lineage | BioAad(b) => b.lineage }
  pure def aeadOpen(ct: Ct, key: Key, aad: Aad, iv: int): OptPt =
    if (ct.key == key and ct.aad == aad and ct.iv == iv) SomePt(ct.pt) else NoPt

  /// envelope::random / container::Randomness::draw: four fresh values from the OS RNG.
  pure def drawRandomness(r: int): Randomness =
    { dek_iv: r, dek_commit: r + 1, payload_iv: r + 2, payload_commit: r + 3 }
  pure val FIXED_RANDOMNESS: Randomness = { dek_iv: 0, dek_commit: 0, payload_iv: 0, payload_commit: 0 }

  /// SealingKey::from_parts (envelope.rs:133-138); create draws salt and lineage first.
  pure def fromParts(password: str, salt: int, lineage: str): SealingKey =
    { pw: password, salt: salt, lineage: lineage }

  /// SealingKey::seal_with (envelope.rs:147-169).
  pure def sealWith(k: SealingKey, plaintext: Pt, scope: str, iv: int, commit: int): Envelope = {
    version: ENVELOPE_VERSION, labelsOk: true, iterations: KDF_ITERATIONS, scope: scope,
    lineage: k.lineage, salt: k.salt, commit: commit, iv: iv,
    ct: { key: keyOf(k), aad: aadOf(scope, k.lineage, commit), iv: iv, pt: plaintext },
  }

  /// valid_shape (envelope.rs:196-205).
  pure def envelopeShapeOk(e: Envelope, scope: str): bool = and {
    e.version == ENVELOPE_VERSION,
    e.labelsOk,
    Set(KDF_ITERATIONS, LEGACY_KDF_ITERATIONS).contains(e.iterations),
    e.scope == scope,
    isHex32(e.lineage),
    e.commit >= 0,
  }

  /// envelope::open (envelope.rs:209-237): shape errors are invalid, failed auth is WrongPassword.
  pure def envelopeOpen(e: Envelope, password: str, scope: str): OpenResult =
    if (not(envelopeShapeOk(e, scope)) or e.salt < 0 or e.iv < 0) OpenInvalid
    else match aeadOpen(e.ct, PwKey({ pw: password, salt: e.salt, iters: e.iterations }),
                        aadOf(e.scope, e.lineage, e.commit), e.iv) {
      | NoPt => OpenWrongPassword
      | SomePt(p) => Opened({ plaintext: p, key: fromParts(password, e.salt, e.lineage) })
    }

  /// SealingKey::open_sealed (envelope.rs:177-193): current iterations, same lineage and salt.
  pure def openSealed(k: SealingKey, e: Envelope, scope: str): OptPt =
    if (envelopeShapeOk(e, scope) and e.iterations == KDF_ITERATIONS and e.lineage == k.lineage
        and e.salt == k.salt and e.iv >= 0)
      aeadOpen(e.ct, keyOf(k), aadOf(e.scope, e.lineage, e.commit), e.iv)
    else NoPt

  // ---- pure helpers (container.rs)
  /// decode_dek (container.rs:166-175).
  pure def decodeDek(p: Pt): OptDek = match p { | PDek(d) => SomeDek(d) | _ => NoDek }

  /// seal_payload (container.rs:150-164).
  pure def sealPayload(dek: int, lineage: str, payload: Pt, iv: int, commit: int): SealedPayload = {
    scope: PAYLOAD_SCOPE, iv: iv, commit: commit,
    ct: { key: DekKey(dek), aad: aadOf(PAYLOAD_SCOPE, lineage, commit), iv: iv, pt: payload },
  }

  /// seal_new (container.rs:179-213): no version or payload check.
  pure def sealNew(key: SealingKey, dek: int, version: int, payload: Pt, r: Randomness): VaultFile = {
    format: FORMAT, version: version, lineage: key.lineage,
    password_slot: sealWith(key, PDek(dek), DEK_SCOPE, r.dek_iv, r.dek_commit),
    biometric_slot: NoSlot,
    payload: sealPayload(dek, key.lineage, payload, r.payload_iv, r.payload_commit),
  }

  /// The caller-kept rule that a container's version is its payload's schema version.
  pure def payloadDeclaresVersion(p: Pt, version: int): bool =
    match p { | PDoc(d) => d.version == version | _ => false }

  /// VaultFile::validate (container.rs:236-257).
  pure def bioShapeOk(b: BioOpt): bool = match b {
    | NoSlot => true
    | Slot(s) => s.id >= 0 and s.iv >= 0 and domainValid(s.domain)
  }
  pure def validate(f: VaultFile, current_version: int): bool = and {
    f.format == FORMAT,
    FIRST_CONTAINER_VERSION <= f.version,
    f.version <= current_version,
    isHex32(f.lineage),
    f.password_slot.lineage == f.lineage,
    f.password_slot.scope == DEK_SCOPE,
    f.payload.scope == PAYLOAD_SCOPE,
    f.payload.iv >= 0,
    f.payload.commit >= 0,
    bioShapeOk(f.biometric_slot),
  }

  /// container::parse (container.rs:94-108).
  pure def parse(text: Text, current_version: int): Parsed = match text {
    | TContainer(f) => if (validate(f, current_version)) PContainer(f) else PInvalid
    | TBare(e) => PBare(e)
    | _ => PInvalid
  }

  /// container::read (container.rs:216-227).
  pure def read(st: str -> Text, key: str, current_version: int): ReadResult = {
    val t = st.get(key)
    if (t == Missing) ReadNone
    else if (t == TNonUtf8) ReadInvalid
    else match parse(t, current_version) {
      | PContainer(f) => ReadContainer(f)
      | PBare(e) => ReadBare(e)
      | PInvalid => ReadInvalid
    }
  }

  /// VaultFile::open_dek (container.rs:259-263).
  pure def openDek(f: VaultFile, password: str): DekResult =
    match envelopeOpen(f.password_slot, password, DEK_SCOPE) {
      | OpenInvalid => DekInvalid
      | OpenWrongPassword => DekWrongPassword
      | Opened(o) => match decodeDek(o.plaintext) {
          | NoDek => DekInvalid
          | SomeDek(d) => DekOk({ dek: d, key: o.key })
        }
    }

  /// VaultFile::open_dek_with (container.rs:265-269): no KDF; errors are invalid file.
  pure def openDekWith(f: VaultFile, k: SealingKey): DekResult =
    match openSealed(k, f.password_slot, DEK_SCOPE) {
      | NoPt => DekInvalid
      | SomePt(p) => match decodeDek(p) {
          | NoDek => DekInvalid
          | SomeDek(d) => DekOk({ dek: d, key: k })
        }
    }

  /// VaultFile::open_payload (container.rs:272-281).
  pure def openPayload(f: VaultFile, dek: int): OptPt =
    if (f.payload.iv < 0) NoPt
    else aeadOpen(f.payload.ct, DekKey(dek), aadOf(PAYLOAD_SCOPE, f.lineage, f.payload.commit), f.payload.iv)

  /// require_dek (container.rs:304-309).
  pure def requireDek(f: VaultFile, dek: int): bool = openPayload(f, dek) != NoPt

  /// with_payload (container.rs:289-301): same file, new version and payload.
  pure def withPayload(f: VaultFile, dek: int, version: int, payload: Pt, iv: int, commit: int): VaultFile =
    { ...f, version: version, payload: sealPayload(dek, f.lineage, payload, iv, commit) }

  /// seal_biometric (container.rs:312-329): a slot, not installed.
  pure def sealBiometric(f: VaultFile, dek: int, wrap_secret: int, domain: str, id: int, iv: int): BiometricSlot =
    { id: id, iv: iv, domain: domain,
      ct: { key: WrapKey(wrap_secret), aad: bioAad(f.lineage, id, domain), iv: iv, pt: PDek(dek) } }

  /// open_biometric (container.rs:332-349).
  pure def openBiometric(f: VaultFile, wrap_secret: int): BioResult = match f.biometric_slot {
    | NoSlot => BioUnavailable
    | Slot(s) =>
        if (s.iv < 0) BioInvalidated
        else match aeadOpen(s.ct, WrapKey(wrap_secret), bioAad(f.lineage, s.id, s.domain), s.iv) {
          | SomePt(p) => match decodeDek(p) { | SomeDek(d) => BioOk(d) | NoDek => BioInvalidated }
          | NoPt => BioInvalidated
        }
  }

  // ---- pure helpers (side_file.rs)
  /// side_file.rs:26-29.
  pure def sideScopeAllowed(scope: str): bool =
    scope != "" and not(NUL_SCOPES.contains(scope)) and not(RESERVED_SCOPES.contains(scope))

  /// side_file::seal (side_file.rs:34-52).
  pure def sideSeal(dek: int, lineage: str, scope: str, plaintext: Pt, iv: int, commit: int): SealedPayload =
    { scope: scope, iv: iv, commit: commit,
      ct: { key: DekKey(dek), aad: aadOf(scope, lineage, commit), iv: iv, pt: plaintext } }

  /// side_file::open (side_file.rs:56-70).
  pure def sideOpen(dek: int, lineage: str, scope: str, sealed: SealedPayload): OptPt =
    if (sideScopeAllowed(scope) and sealed.scope == scope and sealed.commit >= 0 and sealed.iv >= 0)
      aeadOpen(sealed.ct, DekKey(dek), aadOf(scope, lineage, sealed.commit), sealed.iv)
    else NoPt

  // ---- caller-result helpers
  pure def afterOpenDek(c: Caller, f: VaultFile, r: DekResult): Caller = match r {
    | DekOk(o) => { ...c, key: HeldKey(o.key), deks: c.deks.union(Set(o.dek)),
                    proven: c.proven.union(Set(o.dek)),
                    lastUnlock: UnlockedByPassword({ dek: o.dek, file: f }) }
    | DekWrongPassword => { ...c, lastUnlock: WrongPassword }
    | DekInvalid => { ...c, lastUnlock: InvalidFile }
  }
  pure def afterOpenDekWith(c: Caller, f: VaultFile, r: DekResult): Caller = match r {
    | DekOk(o) => { ...c, deks: c.deks.union(Set(o.dek)), proven: c.proven.union(Set(o.dek)),
                    lastUnlock: UnlockedByKey({ dek: o.dek, file: f }) }
    | DekWrongPassword => { ...c, lastUnlock: WrongPassword }
    | DekInvalid => { ...c, lastUnlock: InvalidFile }
  }
  pure def afterOpenBiometric(c: Caller, f: VaultFile, r: BioResult): Caller = match r {
    | BioOk(d) => { ...c, deks: c.deks.union(Set(d)), proven: c.proven.union(Set(d)),
                    lastUnlock: UnlockedByBiometric({ dek: d, file: f }) }
    | BioUnavailable => { ...c, lastUnlock: BiometricUnavailable }
    | BioInvalidated => { ...c, lastUnlock: BiometricInvalidated }
  }
  pure def afterEnvelopeOpen(c: Caller, e: Envelope, r: OpenResult): Caller = match r {
    | Opened(o) => { ...c, key: HeldKey(o.key), lastUnlock: EnvelopeOpened({ envelope: e, key: o.key }) }
    | OpenWrongPassword => { ...c, lastUnlock: WrongPassword }
    | OpenInvalid => { ...c, lastUnlock: InvalidFile }
  }
  pure def heldAfterRead(h: FileOpt, r: ReadResult): FileOpt =
    match r { | ReadContainer(f) => HeldFile(f) | _ => h }

  /// Public-field edits a caller or attacker can make (threats 3 and 7).
  pure def editApplies(f: VaultFile, e: Edit): bool =
    match e { | EditBioDomain(_d) => f.biometric_slot != NoSlot | _ => true }
  pure def applyEdit(f: VaultFile, e: Edit): VaultFile = match e {
    | EditVersion(v) => { ...f, version: v }
    | EditLineage(l) => { ...f, lineage: l }
    | EditPayloadCommit(x) => { ...f, payload: { ...f.payload, commit: x } }
    | EditIterations(n) => { ...f, password_slot: { ...f.password_slot, iterations: n } }
    | EditBioDomain(d) => match f.biometric_slot {
        | NoSlot => f
        | Slot(s) => { ...f, biometric_slot: Slot({ ...s, domain: d }) }
      }
  }
  pure val EDITS: Set[Edit] = Set(
    EditVersion(1), EditVersion(6), EditLineage(LIN_00), EditLineage(LIN_BAD),
    EditPayloadCommit(-1), EditPayloadCommit(7), EditIterations(LEGACY_KDF_ITERATIONS),
    EditIterations(1), EditBioDomain("not-a-hash")
  )

  // ---- initial values
  pure val LEGACY_ENVELOPE: Envelope = {
    version: ENVELOPE_VERSION, labelsOk: true, iterations: LEGACY_KDF_ITERATIONS, scope: V1_SCOPE,
    lineage: LIN_EF, salt: 1, commit: 0, iv: 0,
    ct: { key: PwKey({ pw: "fixture passphrase", salt: 1, iters: LEGACY_KDF_ITERATIONS }),
          aad: aadOf(V1_SCOPE, LIN_EF, 0), iv: 0, pt: PBytes(9) },
  }
  pure val INIT_CALLER: Caller = {
    held: NoFile, key: NoKey, deks: Set(), proven: Set(), slot: NoSlot, base: NotRead,
    lastRead: NeverRead, lastUnlock: NoUnlock, lastPayload: PayloadNotOpened,
    lastSide: SideNotOpened, lastReseal: NoReseal,
  }

  action init = all {
    storage' = Map(VAULT_KEY -> Missing, LEGACY_KEY -> TBare(LEGACY_ENVELOPE)),
    callers' = ACTORS.mapBy(_a => INIT_CALLER),
    envelopes' = Set(),
    sideFiles' = Set(),
    rng' = RNG_START,
    nonceLog' = Set(LEGACY_ENVELOPE.ct),
    lostUpdate' = false,
  }

  // ---- actions

  /// container::new_dek (container.rs:130-132): a fresh random DEK handed to the caller.
  action container_new_dek(actor: str): bool = all {
    val c = callers.get(actor)
    callers' = callers.set(actor, { ...c, deks: c.deks.union(Set(rng)) }),
    rng' = rng + 1,
    storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// SealingKey::create (envelope.rs:127-129): fresh salt and lineage, then from_parts.
  action SealingKey_create(actor: str, password: str, salt: int, lineage: str): bool = all {
    passwordMeetsPolicy(password),
    val c = callers.get(actor)
    callers' = callers.set(actor, { ...c, key: HeldKey(fromParts(password, salt, lineage)) }),
    rng' = rng + 1,
    storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// SealingKey::from_parts (envelope.rs:133-138): caller-supplied salt and lineage, unchecked.
  action SealingKey_from_parts(actor: str, password: str, salt: int, lineage: str): bool = all {
    val c = callers.get(actor)
    callers' = callers.set(actor, { ...c, key: HeldKey(fromParts(password, salt, lineage)) }),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// SealingKey::seal_with (envelope.rs:147-169); SealingKey::seal passes fresh iv and commit.
  action SealingKey_seal_with(key: SealingKey, plaintext: Pt, scope: str, iv: int, commit: int): bool = all {
    val e = sealWith(key, plaintext, scope, iv, commit)
    all {
      envelopes' = envelopes.union(Set(e)),
      nonceLog' = nonceLog.union(Set(e.ct)),
    },
    rng' = rng + 2,
    storage' = storage, callers' = callers, sideFiles' = sideFiles, lostUpdate' = lostUpdate,
  }

  /// envelope::open (envelope.rs:209-237): the caller gets the plaintext and a current-strength key.
  action envelope_open(actor: str, envelope: Envelope, password: str, scope: str): bool = all {
    val c = callers.get(actor)
    callers' = callers.set(actor, afterEnvelopeOpen(c, envelope, envelopeOpen(envelope, password, scope))),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// container::seal_new (container.rs:179-213).
  action container_seal_new(actor: str, key: SealingKey, dek: int, version: int, payload: Pt,
                            randomness: Randomness): bool = all {
    payloadDeclaresVersion(payload, version),
    val c = callers.get(actor)
    val f = sealNew(key, dek, version, payload, randomness)
    all {
      callers' = callers.set(actor, { ...c, held: HeldFile(f) }),
      nonceLog' = nonceLog.union(Set(f.password_slot.ct, f.payload.ct)),
    },
    rng' = rng + 4,
    storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles, lostUpdate' = lostUpdate,
  }

  /// container::write (container.rs:230-233): serializes without validation, host write is atomic.
  pure def overwritesUnread(b: Base, key: str, current: Text): bool = match b {
    | NotRead => false
    | ReadAt(r) => r.skey == key and r.text != current
  }
  action container_write(actor: str, key: str, file: VaultFile): bool = all {
    storage' = storage.set(key, TContainer(file)),
    lostUpdate' = (lostUpdate or overwritesUnread(callers.get(actor).base, key, storage.get(key))),
    callers' = callers.set(actor, { ...callers.get(actor), base: ReadAt({ skey: key, text: TContainer(file) }) }),
    rng' = rng, envelopes' = envelopes, sideFiles' = sideFiles, nonceLog' = nonceLog,
  }

  /// container::read (container.rs:216-227): the caller keeps the classified result.
  action container_read(actor: str, key: str, current_version: int): bool = all {
    val c = callers.get(actor)
    val text = storage.get(key)
    val result = read(storage, key, current_version)
    callers' = callers.set(actor, { ...c,
      held: heldAfterRead(c.held, result),
      base: ReadAt({ skey: key, text: text }),
      lastRead: DidRead({ skey: key, cv: current_version, text: text, result: result }) }),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// VaultFile::open_dek (container.rs:259-263).
  action VaultFile_open_dek(actor: str, file: VaultFile, password: str): bool = all {
    val c = callers.get(actor)
    callers' = callers.set(actor, afterOpenDek(c, file, openDek(file, password))),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// VaultFile::open_dek_with (container.rs:265-269).
  action VaultFile_open_dek_with(actor: str, file: VaultFile, key: SealingKey): bool = all {
    val c = callers.get(actor)
    callers' = callers.set(actor, afterOpenDekWith(c, file, openDekWith(file, key))),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// VaultFile::open_biometric (container.rs:332-349).
  action VaultFile_open_biometric(actor: str, file: VaultFile, wrap_secret: int): bool = all {
    val c = callers.get(actor)
    callers' = callers.set(actor, afterOpenBiometric(c, file, openBiometric(file, wrap_secret))),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// VaultFile::open_payload (container.rs:272-281); the DEK must already be proven.
  action VaultFile_open_payload(actor: str, file: VaultFile, dek: int): bool = all {
    callers.get(actor).proven.contains(dek),
    val outcome = match openPayload(file, dek) { | NoPt => PayloadTampered | SomePt(p) => PayloadOpened(p) }
    callers' = callers.set(actor, { ...callers.get(actor), lastPayload: outcome }),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// VaultFile::with_payload (container.rs:289-301).
  action VaultFile_with_payload(actor: str, file: VaultFile, dek: int, version: int, payload: Pt): bool = all {
    requireDek(file, dek),
    payloadDeclaresVersion(payload, version),
    val c = callers.get(actor)
    val after = withPayload(file, dek, version, payload, rng, rng + 1)
    all {
      callers' = callers.set(actor, { ...c, held: HeldFile(after),
                                      lastReseal: Resealed({ before: file, after: after }) }),
      nonceLog' = nonceLog.union(Set(after.payload.ct)),
    },
    rng' = rng + 2,
    storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles, lostUpdate' = lostUpdate,
  }

  /// VaultFile::seal_biometric (container.rs:312-329): returns a slot, does not install it.
  action VaultFile_seal_biometric(actor: str, file: VaultFile, dek: int, wrap_secret: int, domain: str): bool = all {
    requireDek(file, dek),
    val c = callers.get(actor)
    val s = sealBiometric(file, dek, wrap_secret, domain, rng, rng + 1)
    all {
      callers' = callers.set(actor, { ...c, slot: Slot(s) }),
      nonceLog' = nonceLog.union(Set(s.ct)),
    },
    rng' = rng + 2,
    storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles, lostUpdate' = lostUpdate,
  }

  /// Caller assigns a slot it holds to the public biometric_slot field (tests: explicit assignment).
  action install_biometric_slot(actor: str, file: VaultFile, slot: BiometricSlot): bool = all {
    val c = callers.get(actor)
    callers' = callers.set(actor, { ...c, held: HeldFile({ ...file, biometric_slot: Slot(slot) }) }),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// Environment: a caller or attacker edits a public field of a file (threats 3, 7).
  action tamper_vault_file(actor: str, file: VaultFile, edit: Edit): bool = all {
    editApplies(file, edit),
    val c = callers.get(actor)
    callers' = callers.set(actor, { ...c, held: HeldFile(applyEdit(file, edit)) }),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// Environment: host storage holds bytes that are not a vault (threats 1, 5).
  action corrupt_storage(key: str, text: Text): bool = all {
    storage' = storage.set(key, text),
    rng' = rng, callers' = callers, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  /// side_file::seal (side_file.rs:34-52).
  action side_file_seal(dek: int, lineage: str, scope: str, plaintext: Pt): bool = all {
    sideScopeAllowed(scope),
    val s = sideSeal(dek, lineage, scope, plaintext, rng, rng + 1)
    all {
      sideFiles' = sideFiles.union(Set(s)),
      nonceLog' = nonceLog.union(Set(s.ct)),
    },
    rng' = rng + 2,
    storage' = storage, callers' = callers, envelopes' = envelopes, lostUpdate' = lostUpdate,
  }

  /// side_file::open (side_file.rs:56-70): the caller keeps the plaintext or the error.
  action side_file_open(actor: str, dek: int, lineage: str, scope: str, sealed: SealedPayload): bool = all {
    val c = callers.get(actor)
    val outcome = match sideOpen(dek, lineage, scope, sealed) { | NoPt => SideRejected | SomePt(p) => SideOpened(p) }
    callers' = callers.set(actor, { ...c, lastSide: outcome }),
    rng' = rng, storage' = storage, envelopes' = envelopes, sideFiles' = sideFiles,
    nonceLog' = nonceLog, lostUpdate' = lostUpdate,
  }

  pure val DOCS: Set[Pt] =
    DOC_VERSIONS.map(v => PDoc({ version: v, body: 1 })).union(DOC_VERSIONS.map(v => PDoc({ version: v, body: 2 })))
  pure val PLAINTEXTS: Set[Pt] = Set(PBytes(1), PBytes(2), PDek(3))
  pure val SIDE_PLAINTEXTS: Set[Pt] = Set(PBytes(1), PBytes(2))
  pure val BAD_TEXTS: Set[Text] = Set(TGarbage, TNonUtf8)

  pure def keysOf(c: Caller): Set[SealingKey] = match c.key { | HeldKey(k) => Set(k) | NoKey => Set() }
  pure def filesOf(c: Caller): Set[VaultFile] = match c.held { | HeldFile(f) => Set(f) | NoFile => Set() }
  pure def slotsOf(c: Caller): Set[BiometricSlot] = match c.slot { | Slot(s) => Set(s) | NoSlot => Set() }

  def storedBareEnvelopes: Set[Envelope] =
    STORAGE_KEYS.fold(Set(), (acc, k) => match storage.get(k) { | TBare(e) => acc.union(Set(e)) | _ => acc })

  action step = {
    nondet actor = ACTORS.oneOf()
    val c = callers.get(actor)
    val dekChoices = DEKS.union(c.deks)
    any {
      any {
      container_new_dek(actor),
      {
        nondet password = PASSWORDS.oneOf()
        nondet lineage = HEX_LINEAGES.oneOf()
        SealingKey_create(actor, password, rng, lineage)
      },
      {
        nondet password = PASSWORDS.oneOf()
        nondet salt = SALTS.oneOf()
        nondet lineage = LINEAGES.oneOf()
        SealingKey_from_parts(actor, password, salt, lineage)
      },
      all {
        keysOf(c).size() > 0,
        nondet k = keysOf(c).oneOf()
        nondet plaintext = PLAINTEXTS.oneOf()
        nondet scope = ENVELOPE_SCOPES.oneOf()
        nondet iv = FIXED_IVS.union(Set(rng)).oneOf()
        nondet commit = Set(0, rng + 1).oneOf()
        SealingKey_seal_with(k, plaintext, scope, iv, commit)
      },
      all {
        envelopes.union(storedBareEnvelopes).size() > 0,
        nondet envelope = envelopes.union(storedBareEnvelopes).oneOf()
        nondet password = PASSWORDS.oneOf()
        nondet scope = ENVELOPE_SCOPES.oneOf()
        envelope_open(actor, envelope, password, scope)
      },
      all {
        keysOf(c).size() > 0,
        nondet k = keysOf(c).oneOf()
        nondet payload = DOCS.oneOf()
        nondet version = VERSIONS.oneOf()
        all {
          payloadDeclaresVersion(payload, version),
          nondet dek = dekChoices.oneOf()
          nondet randomness = Set(drawRandomness(rng), FIXED_RANDOMNESS).oneOf()
          container_seal_new(actor, k, dek, version, payload, randomness)
        }
      },
      {
        nondet key = STORAGE_KEYS.oneOf()
        nondet current_version = CURRENT_VERSIONS.oneOf()
        container_read(actor, key, current_version)
      },
      },
      all {
        filesOf(c).size() > 0,
        nondet f = filesOf(c).oneOf()
        any {
            {
              nondet key = STORAGE_KEYS.oneOf()
              container_write(actor, key, f)
            },
            any {
            {
              nondet password = PASSWORDS.oneOf()
              VaultFile_open_dek(actor, f, password)
            },
            all {
              keysOf(c).size() > 0,
              nondet k = keysOf(c).oneOf()
              VaultFile_open_dek_with(actor, f, k)
            },
            {
              nondet dek = dekChoices.oneOf()
              VaultFile_open_payload(actor, f, dek)
            },
            },
            any {
            {
              nondet dek = dekChoices.oneOf()
              all {
                requireDek(f, dek),
                nondet version = VERSIONS.oneOf()
                nondet payload = DOCS.oneOf()
                VaultFile_with_payload(actor, f, dek, version, payload)
              }
            },
            },
          }
      },
      all {
        filesOf(c).size() > 0,
        nondet f = filesOf(c).oneOf()
            any {
            {
              nondet dek = dekChoices.oneOf()
              all {
                requireDek(f, dek),
                nondet wrap_secret = WRAP_SECRETS.oneOf()
                nondet domain = DOMAINS.oneOf()
                VaultFile_seal_biometric(actor, f, dek, wrap_secret, domain)
              }
            },
            all {
              slotsOf(c).size() > 0,
              nondet s = slotsOf(c).oneOf()
              install_biometric_slot(actor, f, s)
            },
            {
              nondet wrap_secret = WRAP_SECRETS.oneOf()
              VaultFile_open_biometric(actor, f, wrap_secret)
            },
            }
      },
      any {
      all {
        filesOf(c).size() > 0,
        nondet f = filesOf(c).oneOf()
        nondet edit = EDITS.oneOf()
        tamper_vault_file(actor, f, edit)
      },
      {
        nondet key = STORAGE_KEYS.oneOf()
        nondet text = BAD_TEXTS.oneOf()
        corrupt_storage(key, text)
      },
      {
        nondet dek = dekChoices.oneOf()
        nondet lineage = LINEAGES.oneOf()
        nondet scope = SIDE_SCOPES.oneOf()
        nondet plaintext = SIDE_PLAINTEXTS.oneOf()
        side_file_seal(dek, lineage, scope, plaintext)
      },
      all {
        sideFiles.size() > 0,
        nondet sealed = sideFiles.oneOf()
        nondet dek = dekChoices.oneOf()
        nondet lineage = LINEAGES.oneOf()
        nondet scope = SIDE_SCOPES.oneOf()
        side_file_open(actor, dek, lineage, scope, sealed)
      },
      },
    }
  }

  // ---- views used by the properties
  def storedFiles: Set[VaultFile] =
    STORAGE_KEYS.fold(Set(), (acc, k) => match storage.get(k) { | TContainer(f) => acc.union(Set(f)) | _ => acc })
  def heldFiles: Set[VaultFile] =
    ACTORS.fold(Set(), (acc, a) => match callers.get(a).held { | HeldFile(f) => acc.union(Set(f)) | NoFile => acc })
  def filesInPlay: Set[VaultFile] = storedFiles.union(heldFiles)

  pure def bioSlotAuthentic(f: VaultFile, s: BiometricSlot): bool =
    s.ct.aad == bioAad(f.lineage, s.id, s.domain) and s.ct.iv == s.iv
  pure def payloadIntact(f: VaultFile): bool =
    f.payload.ct.aad == aadOf(PAYLOAD_SCOPE, f.lineage, f.payload.commit) and f.payload.ct.iv == f.payload.iv
  pure def unlockedDekOpensPayload(dek: int, f: VaultFile): bool =
    not(payloadIntact(f)) or f.payload.ct.key == DekKey(dek)

  // ---- invariants

  /// The payload is sealed under the DEK the password slot wraps; otherwise the user unlocks
  /// with the right password and still cannot read the wallet.
  invariant payload_sealed_under_wrapped_dek: bool =
    filesInPlay.forall(f => match f.password_slot.ct.pt {
      | PDek(d) => f.payload.ct.key == DekKey(d)
      | _ => true
    })

  /// Each part is sealed under its stable purpose scope; otherwise a payload could be replayed
  /// as a key slot or a side file as the payload.
  invariant parts_bound_to_scopes: bool =
    filesInPlay.forall(f =>
      aadScope(f.password_slot.ct.aad) == DEK_SCOPE
      and aadScope(f.payload.ct.aad) == PAYLOAD_SCOPE
      and match f.biometric_slot { | NoSlot => true | Slot(s) => aadScope(s.ct.aad) == BIOMETRIC_SCOPE })

  /// Resealing keeps both slots, lineage and DEK and uses a fresh IV; otherwise an upgrade
  /// locks the user out of password or biometric unlock.
  invariant reseal_preserves_slots_and_lineage: bool =
    ACTORS.forall(a => match callers.get(a).lastReseal {
      | NoReseal => true
      | Resealed(r) => and {
          r.after.password_slot == r.before.password_slot,
          r.after.biometric_slot == r.before.biometric_slot,
          r.after.lineage == r.before.lineage,
          r.after.format == r.before.format,
          r.after.payload.ct.key == r.before.payload.ct.key,
          r.after.payload.iv != r.before.payload.iv,
        }
    })

  /// The key returned by opening an envelope re-seals under its salt and lineage, and opens a
  /// current-strength envelope again; otherwise a reseal produces a file the user cannot open.
  invariant opened_key_matches_envelope: bool =
    ACTORS.forall(a => match callers.get(a).lastUnlock {
      | EnvelopeOpened(r) =>
          r.key.salt == r.envelope.salt and r.key.lineage == r.envelope.lineage
          and (r.envelope.iterations == KDF_ITERATIONS implies openSealed(r.key, r.envelope, r.envelope.scope) != NoPt)
      | _ => true
    })

  /// Read reports no vault exactly when nothing is stored, and only hands back containers of a
  /// supported version and shape; otherwise a malformed file reaches key derivation.
  invariant read_classifies_stored_text: bool =
    ACTORS.forall(a => match callers.get(a).lastRead {
      | NeverRead => true
      | DidRead(r) =>
          ((r.result == ReadNone) == (r.text == Missing))
          and match r.result {
            | ReadContainer(f) => and {
                r.text == TContainer(f),
                f.format == FORMAT,
                FIRST_CONTAINER_VERSION <= f.version,
                f.version <= r.cv,
                isHex32(f.lineage),
                f.password_slot.lineage == f.lineage,
              }
            | ReadBare(e) => r.text == TBare(e)
            | _ => true
          }
    })

  /// Side files never use a reserved, empty or NUL scope; otherwise a side file could be
  /// substituted for the vault payload or a key slot.
  invariant side_files_use_unreserved_scopes: bool =
    sideFiles.forall(s => sideScopeAllowed(s.scope))

  // ---- observations
  pure def isReadResult(l: LastRead, want: ReadResult): bool =
    match l { | NeverRead => false | DidRead(r) => r.result == want }

  /// A container was written to storage.
  observation vault_written: bool = storedFiles.size() > 0

  /// Storage holds a container that read would reject.
  observation invalid_container_written: bool =
    storedFiles.exists(f => not(validate(f, MAX_CURRENT_VERSION)))

  /// A read found no vault under the key.
  observation read_found_no_vault: bool =
    ACTORS.exists(a => isReadResult(callers.get(a).lastRead, ReadNone))

  /// A read classified the stored text as a container.
  observation read_classified_container: bool =
    ACTORS.exists(a => match callers.get(a).lastRead {
      | DidRead(r) => match r.result { | ReadContainer(_f) => true | _ => false }
      | NeverRead => false })

  /// A read classified the stored text as a pre-container bare envelope.
  observation read_classified_legacy_envelope: bool =
    ACTORS.exists(a => match callers.get(a).lastRead {
      | DidRead(r) => match r.result { | ReadBare(_e) => true | _ => false }
      | NeverRead => false })

  /// A read rejected the stored text as invalid.
  observation read_rejected_invalid: bool =
    ACTORS.exists(a => isReadResult(callers.get(a).lastRead, ReadInvalid))

  /// A password unlock recovered a DEK.
  observation unlocked_by_password: bool =
    ACTORS.exists(a => match callers.get(a).lastUnlock { | UnlockedByPassword(_r) => true | _ => false })

  /// An already-derived key unlocked a DEK without a KDF.
  observation unlocked_with_derived_key: bool =
    ACTORS.exists(a => match callers.get(a).lastUnlock { | UnlockedByKey(_r) => true | _ => false })

  /// A biometric unlock recovered a DEK.
  observation unlocked_by_biometric: bool =
    ACTORS.exists(a => match callers.get(a).lastUnlock { | UnlockedByBiometric(_r) => true | _ => false })

  /// An open reported WrongPassword.
  observation wrong_password_reported: bool =
    ACTORS.exists(a => callers.get(a).lastUnlock == WrongPassword)

  /// An open reported an invalid file or envelope.
  observation invalid_file_reported: bool =
    ACTORS.exists(a => callers.get(a).lastUnlock == InvalidFile)

  /// A biometric open found no slot.
  observation biometric_unavailable: bool =
    ACTORS.exists(a => callers.get(a).lastUnlock == BiometricUnavailable)

  /// A biometric open found a slot it could not open.
  observation biometric_invalidated: bool =
    ACTORS.exists(a => callers.get(a).lastUnlock == BiometricInvalidated)

  /// A proven DEK opened a payload.
  observation payload_opened: bool =
    ACTORS.exists(a => match callers.get(a).lastPayload { | PayloadOpened(_p) => true | _ => false })

  /// A proven DEK failed to open a payload: tampering detected.
  observation payload_tamper_detected: bool =
    ACTORS.exists(a => callers.get(a).lastPayload == PayloadTampered)

  /// A file was resealed at a higher version in place.
  observation upgraded_in_place: bool =
    ACTORS.exists(a => match callers.get(a).lastReseal {
      | Resealed(r) => r.after.version > r.before.version
      | NoReseal => false })

  /// A file in storage carries a biometric slot.
  observation biometric_slot_stored: bool =
    storedFiles.exists(f => f.biometric_slot != NoSlot)

  /// A write replaced a stored file its writer had not read (no CAS, no lock).
  observation concurrent_write_lost_update: bool = lostUpdate

  /// A key from opening a legacy envelope cannot reopen that envelope.
  observation legacy_key_cannot_reopen_legacy: bool =
    ACTORS.exists(a => match callers.get(a).lastUnlock {
      | EnvelopeOpened(r) => r.envelope.iterations == LEGACY_KDF_ITERATIONS
          and openSealed(r.key, r.envelope, r.envelope.scope) == NoPt
      | _ => false })

  /// A side file opened under its scope, lineage and DEK.
  observation side_file_opened: bool =
    ACTORS.exists(a => match callers.get(a).lastSide { | SideOpened(_p) => true | _ => false })

  /// A side-file open was rejected.
  observation side_file_rejected: bool =
    ACTORS.exists(a => callers.get(a).lastSide == SideRejected)


  /// Storage accepts caller edits. Reading must return the exact supported file or reject it.
  invariant stored_vaults_pass_validation: bool =
    STORAGE_KEYS.forall(k => match storage.get(k) {
      | TContainer(f) => {
          val supported = and {
            f.format == FORMAT, FIRST_CONTAINER_VERSION <= f.version, f.version <= MAX_CURRENT_VERSION,
            isHex32(f.lineage), f.password_slot.lineage == f.lineage,
            f.password_slot.scope == DEK_SCOPE, f.payload.scope == PAYLOAD_SCOPE,
            f.payload.iv >= 0, f.payload.commit >= 0, bioShapeOk(f.biometric_slot)
          }
          read(storage, k, MAX_CURRENT_VERSION) == (if (supported) ReadContainer(f) else ReadInvalid)
        }
      | _ => true
    })

  /// A slot made for this file must wrap its password DEK. A caller can also install another file's slot.
  invariant slots_wrap_same_dek: bool =
    filesInPlay.forall(f => match f.password_slot.ct.pt {
      | PDek(d) => requireDek(f, d) implies and {
          WRAP_SECRETS.forall(w => VALID_DOMAINS.forall(domain => {
            val slot = sealBiometric(f, d, w, domain, rng, rng + 1)
            slot.ct.pt == PDek(d) and openBiometric({ ...f, biometric_slot: Slot(slot) }, w) == BioOk(d)
          })),
          match f.biometric_slot {
            | NoSlot => true
            | Slot(s) => not(bioSlotAuthentic(f, s)) or s.ct.pt == PDek(d)
                or (match s.ct.pt {
                  | PDek(other) => nonceLog.exists(ct => aadScope(ct.aad) == PAYLOAD_SCOPE and aadLineage(ct.aad) == f.lineage and ct.key == DekKey(other))
                  | _ => false
                })
          }
        }
      | _ => false
    })

  /// The sealed password and payload agree. A slot copied across lineages must fail biometric opening.
  invariant parts_share_lineage: bool =
    filesInPlay.forall(f => and {
      aadLineage(f.password_slot.ct.aad) == aadLineage(f.payload.ct.aad),
      match f.biometric_slot {
        | NoSlot => true
        | Slot(s) => (aadLineage(s.ct.aad) != f.lineage) implies
            WRAP_SECRETS.forall(w => openBiometric(f, w) == BioInvalidated)
      }
    })

  /// Fresh draws occupy a separate range from caller-supplied migration IVs and the legacy fixture.
  /// Every generated IV must be unique for its key, including across component operations.
  invariant no_nonce_reuse: bool = and {
    drawRandomness(rng).dek_iv == rng, drawRandomness(rng).payload_iv == rng + 2,
    nonceLog.forall(x => (match x.key {
      | PwKey(_) => FIXED_IVS.contains(x.iv)
      | DekKey(_) => x.iv == FIXED_RANDOMNESS.payload_iv and aadScope(x.aad) == PAYLOAD_SCOPE
      | WrapKey(_) => false
    }) or and {
      x.iv >= RNG_START, x.iv < rng,
      nonceLog.forall(y => (x.key == y.key and x.iv == y.iv) implies x == y)
    })
  }

  /// A biometric result must match its slot. If a caller reused a lineage and transplanted another
  /// vault's slot, the other key must fail to open this payload. Ordinary unlocks must still work.
  invariant unlocked_dek_opens_payload: bool =
    ACTORS.forall(a => match callers.get(a).lastUnlock {
      | UnlockedByPassword(r) => unlockedDekOpensPayload(r.dek, r.file)
      | UnlockedByKey(r) => unlockedDekOpensPayload(r.dek, r.file)
      | UnlockedByBiometric(r) => match r.file.biometric_slot {
          | NoSlot => false
          | Slot(s) => and {
              bioSlotAuthentic(r.file, s), s.ct.pt == PDek(r.dek),
              if (r.file.password_slot.ct.pt == PDek(r.dek)) unlockedDekOpensPayload(r.dek, r.file)
              else and {
                nonceLog.exists(ct => aadScope(ct.aad) == PAYLOAD_SCOPE and aadLineage(ct.aad) == r.file.lineage and ct.key == DekKey(r.dek)),
                openPayload(r.file, r.dek) == NoPt
              }
            }
        }
      | _ => true
    })
}
