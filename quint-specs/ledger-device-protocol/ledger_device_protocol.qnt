module ledger_device_protocol {
  // Ledger Starknet device protocol: BLE framing (Reassembler / LedgerBleExchange), the OS gate
  // (OsGate / LedgerOsGate), key enumeration (KeyEnumeration / LedgerKeyReader), and hash
  // signing (DeviceSigning / HashSigning). Replies are abstracted to the classes the parsers
  // tell apart; versions are encoded as major*10^10 + minor*10^5 + patch, which preserves the
  // derived lexicographic order of `Version` for u16 components.

  // ---------------------------------------------------------------- constants

  pure val HARDENED: int = 2147483648
  pure val U32_MAX: int = 4294967295
  pure val U16_MAX: int = 65535
  pure val MAX_PAGE: int = 5
  pure val MAX_APDU: int = 65535
  pure val FIRST_HEADER: int = 5
  pure val NEXT_HEADER: int = 3
  pure val BLE_TAG: int = 5
  pure val MTU_TAG: int = 8
  pure val PURPOSE: int = 2645

  pure val SW_LOCKED: int = 21781             // 0x5515
  pure val SW_USER_REFUSED_ON_DEVICE: int = 21761 // 0x5501
  pure val SW_6982: int = 27010
  pure val SW_9840: int = 38976
  pure val SW_NO_APP: int = 27904             // 0x6d00
  pure val SW_BAD_CLA: int = 28160            // 0x6e00
  pure val SW_BAD_INS: int = 28161            // 0x6e01
  pure val SW_INVALID_P1P2: int = 28162       // 0x6e02
  pure val SW_USER_REJECTED: int = 28164      // 0x6e04
  pure val SW_EXECUTION_ERROR: int = 28416    // 0x6f00
  pure val SW_6985: int = 27013
  pure val SW_6986: int = 27014

  pure def ver(major: int, minor: int, patch: int): int =
    major * 10000000000 + minor * 100000 + patch

  pure val APP_MIN: int = ver(2, 4, 0)   // LEDGER_APP_MIN (bramble-core/src/ledger.rs:22)

  /// Keys the stark curve admits as x-coordinates in this abstraction; 0 and 5 are refused.
  pure val VALID_KEYS: Set[int] = Set(17, 18, 19, 20, 21)
  pure val DEVICE_KEY: int = 17
  pure val OTHER_KEY: int = 18

  /// The device the host connected to when the OS gate was created.
  pure val GATE_DEVICE: int = 1

  // ---------------------------------------------------------------- types

  type Failure = FLocked | FDisconnected | FBusy | FOther
  type AppName = AppStarknet | AppDashboard | AppOther
  type Model = NanoX | NanoSPlus | Stax | Flex | NanoGen5 | UnknownModel
  type Sig = { key: int, hash: int }
  type OsData = { model: Model, versionOk: bool, version: int }

  /// A device answer: a transport failure, a reply shorter than a status word, a failing status
  /// word, or a 0x9000 reply whose data has one of the shapes the parsers recognise.
  type Reply =
    | RFail(Failure)
    | RShort
    | RStatus(int)
    | RApp(AppName)
    | ROs(OsData)
    | RVersion(int)
    | RKey(int)
    | RSig(Sig)
    | REmpty
    | RGarbage

  type Code =
    | UnexpectedDeviceError
    | DeviceLocked
    | DisconnectedMidSign
    | DeviceBusy
    | NoAppOpen
    | RejectedOnDevice
    | RejectedOrBlindSigningOff
    | AppBelowMinimum
    | WrongDevice
    | SignatureVerifyFailed
    | ManagementUnreadable
    | ManagementRefused
    | DashboardRestoreFailed
    | StarknetReopenFailed
    | FirmwareBelowMinimum
    | UnsupportedLedgerDevice

  type StatusWord = NoSw | Sw(int)
  type Rejection = { code: Code, sw: StatusWord }

  type VerResult = VerOk(int) | VerErr(Rejection)
  type KeyResult = KeyOk(int) | KeyErr(Rejection)
  type UnitResult = UnitOk | UnitErr(Rejection)
  type SigResult = SigOk(Sig) | SigErr(Rejection)
  type AppResult = AppOk(AppName) | AppErr(Rejection)
  type OsResult = OsOk(OsData) | OsErr(Rejection)
  type Firmware = { model: Model, version: int }
  type FwResult = FwOk(Firmware) | FwErr(Rejection)
  type MinEntry = { model: Model, version: int }
  type MinSlot = NoMin | Min(int)

  // BLE
  type FrameShape = TooShort | NoLength | Full
  type Frame = { shape: FrameShape, tag: int, seq: int, announced: int, payload: int }
  type Reasm = { next: int, total: int, received: int, closed: bool }
  type BleOut = BleOpen | BleReply(int) | BleFailed
  type Frames = { apduLen: int, frameSize: int, count: int }
  type Ble = { frames: Frames, reasm: Reasm, out: BleOut }

  // OS gate
  type GState =
    | GInitial | GClosing | GReconnDash | GConfirmDash | GReadingOs
    | GOpening | GReconnStark | GConfirmStark | GEnded
  type OsSlot = OsNone | OsSaved(OsResult)
  type Gate = { minimums: List[MinEntry], state: GState, os: OsSlot }
  type GStep = GNoStep | GSend | GReconnect | GSupported(Firmware) | GRefused(Rejection)
  type GateOut = { gate: Gate, step: GStep }
  type GInput = InReply | InReconnect | InEnd
  type GEnd = NotEnded | EndedWith({ input: GInput, step: GStep })
  type RejSlot = NoRej | Rej(Rejection)
  type GateGhost = { last: GStep, end: GEnd, osFailure: RejSlot, starknetConfirmed: bool }
  type GCall = GCReply(Reply) | GCReconnect | GCEnd
  type OsWrapper = { first: bool, pending: Set[GCall] }

  // Key enumeration
  type Scheme = Bramble | Ready
  type KeyAt = { index: int, x: int }
  type Enum = { page: List[int], minimum: int, keys: List[KeyAt], ready: bool, ended: bool }
  type EStep = ENoStep | ESend | EKeys(List[KeyAt]) | ERefused(Rejection)
  type EnumOut = { e: Enum, step: EStep }
  type VerSlot = NoVer | Ver(int)
  type RCall = RCReply(Reply) | RCEnd
  type Reader = { scheme: Scheme, first: bool, pending: Set[RCall] }
  type SchemeKey = { scheme: Scheme, index: int, x: int }
  type EnumGhost = { last: EStep, version: VerSlot, endedByStart: bool, keysOut: List[SchemeKey] }

  // Signing
  type Stage = DAppVersion | DPublicKey | DSignPath | DSignHash | DEnded
  type DSign = { hash: int, key: int, minimum: int, stage: Stage }
  type DStep = DNoStep | DSend | DSigned(Sig) | DRefused(Rejection)
  type DOut = { ds: DSign, step: DStep }
  type DGhost = { last: DStep, passed: Set[Stage], endedLatch: bool }

  type HState = HExchange(DSign) | HParked | HEnded
  type HSign = { hash: int, key: int, minimum: int, state: HState }
  type HStep = HNoStep | HSend | HSigned(Sig) | HRetry(Rejection) | HLocked | HFailed(Rejection)
  type SessionCheck = NoCheck | Checked(bool)
  type HOut = { hs: HSign, step: HStep, check: SessionCheck }
  type HGhost = { last: HStep, lastSession: bool, retried: bool, endedLatch: bool }
  type HashOrigin = CallerComputed | HostSupplied
  type DeviceKey = { app_minimum: int }

  // Paths and candidates
  type PathComponent = { index: int, hardened: bool }
  type Family = OpenZeppelin | Braavos | Argent

  // ---------------------------------------------------------------- state

  var ble: Ble
  var gate: Gate
  var osw: OsWrapper
  var gg: GateGhost
  var enumr: Enum
  var rdr: Reader
  var eg: EnumGhost
  var dsign: DSign
  var dg: DGhost
  var hs: HSign
  var hg: HGhost

  // ---------------------------------------------------------------- status classification (rejection.rs)

  pure def rej(c: Code): Rejection = { code: c, sw: NoSw }
  pure val unexpected: Rejection = rej(UnexpectedDeviceError)
  pure val unreadable: Rejection = rej(ManagementUnreadable)

  pure def isNamedStatus(s: int): bool =
    Set(SW_NO_APP, SW_BAD_CLA, SW_BAD_INS, SW_LOCKED, SW_6982, SW_9840).contains(s)

  pure def namedCode(s: int): Code =
    if (Set(SW_NO_APP, SW_BAD_CLA, SW_BAD_INS).contains(s)) NoAppOpen else DeviceLocked

  /// `outcome`: these status words pass through as a status; every other one is thrown.
  pure def isPassThrough(s: int): bool =
    Set(SW_BAD_CLA, SW_BAD_INS, SW_INVALID_P1P2, SW_USER_REJECTED).contains(s)

  pure def thrownStatus(s: int): Rejection =
    rej(if (isNamedStatus(s)) namedCode(s) else UnexpectedDeviceError)

  pure def thrownTransport(f: Failure): Rejection =
    match f {
      | FLocked => rej(DeviceLocked)
      | FDisconnected => rej(DisconnectedMidSign)
      | FBusy => rej(DeviceBusy)
      | FOther => rej(UnexpectedDeviceError)
    }

  pure def deviceStatus(s: int): Rejection = {
    code: if (s == SW_USER_REJECTED) RejectedOnDevice
          else if (s == SW_BAD_CLA or s == SW_BAD_INS) NoAppOpen
          else UnexpectedDeviceError,
    sw: Sw(s),
  }

  pure def signStatus(s: int): Rejection = {
    code: if (s == SW_USER_REJECTED) RejectedOnDevice
          else if (s == SW_EXECUTION_ERROR) RejectedOrBlindSigningOff
          else UnexpectedDeviceError,
    sw: Sw(s),
  }

  // ---------------------------------------------------------------- Starknet app parsers (starknet.rs)

  pure def parseAppVersion(r: Reply): VerResult =
    match r {
      | RFail(f) => VerErr(thrownTransport(f))
      | RShort => VerErr(unexpected)
      | RStatus(s) => VerErr(if (isPassThrough(s)) deviceStatus(s) else thrownStatus(s))
      | RVersion(v) => VerOk(v)
      | _ => VerErr(unexpected)
    }

  pure def checkAppVersion(version: int, minimum: int): UnitResult =
    if (version >= minimum) UnitOk else UnitErr(rej(AppBelowMinimum))

  /// Every throw is swallowed into 0x6f00; only X is validated.
  pure def parsePublicKey(r: Reply): KeyResult =
    match r {
      | RFail(f) => KeyErr(deviceStatus(SW_EXECUTION_ERROR))
      | RShort => KeyErr(deviceStatus(SW_EXECUTION_ERROR))
      | RStatus(s) =>
          KeyErr(if (isPassThrough(s)) deviceStatus(s) else deviceStatus(SW_EXECUTION_ERROR))
      | RKey(x) => if (VALID_KEYS.contains(x)) KeyOk(x) else KeyErr(unexpected)
      | _ => KeyErr(unexpected)
    }

  /// Data ignored on success: any 0x9000 reply passes.
  pure def parseSignPath(r: Reply): UnitResult =
    match r {
      | RFail(f) => UnitErr(signStatus(SW_EXECUTION_ERROR))
      | RShort => UnitErr(signStatus(SW_EXECUTION_ERROR))
      | RStatus(s) =>
          UnitErr(if (isPassThrough(s)) signStatus(s) else signStatus(SW_EXECUTION_ERROR))
      | _ => UnitOk
    }

  /// Decodes r and s; it does not verify them.
  pure def parseSignature(r: Reply): SigResult =
    match r {
      | RFail(f) => SigErr(signStatus(SW_EXECUTION_ERROR))
      | RShort => SigErr(signStatus(SW_EXECUTION_ERROR))
      | RStatus(s) =>
          SigErr(if (isPassThrough(s)) signStatus(s) else signStatus(SW_EXECUTION_ERROR))
      | RSig(sig) => SigOk(sig)
      | _ => SigErr(unexpected)
    }

  /// kms::stark_signature_is_valid(public_key, hash, r, s), structurally.
  pure def verifies(key: int, hash: int, sig: Sig): bool = sig.key == key and sig.hash == hash

  // ---------------------------------------------------------------- management parsers (management.rs)

  pure def refusal(s: int): Code =
    if (s == SW_USER_REFUSED_ON_DEVICE) RejectedOnDevice
    else if (isNamedStatus(s)) namedCode(s)
    else ManagementRefused

  pure def dataOf(r: Reply): UnitResult =
    match r {
      | RFail(f) => UnitErr(thrownTransport(f))
      | RShort => UnitErr(unreadable)
      | RStatus(s) => UnitErr({ code: refusal(s), sw: Sw(s) })
      | _ => UnitOk
    }

  pure def parseAppState(r: Reply): AppResult =
    match dataOf(r) {
      | UnitErr(e) => AppErr(e)
      | UnitOk =>
          match r {
            | RApp(n) => AppOk(n)
            | _ => AppErr(unreadable)
          }
    }

  pure def isDashboard(n: AppName): bool = n == AppDashboard

  pure def parseOsVersion(r: Reply): OsResult =
    match dataOf(r) {
      | UnitErr(e) => OsErr(e)
      | UnitOk =>
          match r {
            | ROs(d) => OsOk(d)
            | _ => OsErr(unreadable)
          }
    }

  /// The model comes first; an unknown model never takes another model's floor.
  pure def firmwareOf(d: OsData): FwResult =
    if (d.model == UnknownModel) FwErr(rej(UnsupportedLedgerDevice))
    else if (not(d.versionOk)) FwErr(unexpected)
    else FwOk({ model: d.model, version: d.version })

  pure def firstMinimum(mins: List[MinEntry], m: Model): MinSlot =
    mins.foldl(NoMin, (acc, e) => if (acc == NoMin and e.model == m) Min(e.version) else acc)

  pure def checkFirmware(fw: Firmware, mins: List[MinEntry]): UnitResult =
    match firstMinimum(mins, fw.model) {
      | NoMin => UnitErr(rej(UnsupportedLedgerDevice))
      | Min(v) => if (fw.version < v) UnitErr(rej(FirmwareBelowMinimum)) else UnitOk
    }

  // ---------------------------------------------------------------- paths (path.rs) and candidates

  pure def pathComponent(index: int, hardened: bool): PathComponent =
    { index: index, hardened: hardened }

  pure def ledgerPathOk(cs: List[PathComponent]): bool =
    cs.length() == 6
    and cs.nth(0) == pathComponent(PURPOSE, true)
    and cs.indices().forall(i => cs.nth(i).index < HARDENED)

  /// scheme.device(index).path: LedgerW `m/2645'/1195502025'/734980059'/0'/<index>'/0`, argentx
  /// `m/2645'/1195502025'/1148870696'/0'/0'/<index>` (bramble-core/src/ledger.rs:40-60).
  pure def schemePath(scheme: Scheme, index: int): List[PathComponent] =
    if (scheme == Bramble)
      List(pathComponent(PURPOSE, true), pathComponent(1195502025, true), pathComponent(734980059, true),
           pathComponent(0, true), pathComponent(index, true), pathComponent(0, false))
    else
      List(pathComponent(PURPOSE, true), pathComponent(1195502025, true), pathComponent(1148870696, true),
           pathComponent(0, true), pathComponent(0, true), pathComponent(index, false))

  /// ledger_account_candidates: at most five keys of one scheme, each a valid account record.
  pure def candidatesAccepted(family: Family, cands: List[SchemeKey]): bool =
    cands.length() <= MAX_PAGE
    and cands.indices().forall(i => i == 0 or cands.nth(i).scheme == cands.nth(i - 1).scheme)
    and cands.indices().forall(i =>
      cands.nth(i).index < HARDENED
      and VALID_KEYS.contains(cands.nth(i).x)
      and (family != Braavos or cands.nth(i).scheme == Ready))

  // ---------------------------------------------------------------- BLE (ble.rs)

  pure def canFrameApdu(apduLen: int, frameSize: int): bool =
    apduLen >= 1 and apduLen <= MAX_APDU and frameSize > FIRST_HEADER

  pure def frameCount(apduLen: int, frameSize: int): int =
    if (apduLen <= frameSize - FIRST_HEADER) 1
    else 1 + (apduLen - (frameSize - FIRST_HEADER) + (frameSize - NEXT_HEADER) - 1)
             / (frameSize - NEXT_HEADER)

  pure def frameApdu(apduLen: int, frameSize: int): Frames =
    { apduLen: apduLen, frameSize: frameSize, count: frameCount(apduLen, frameSize) }

  pure val freshReasm: Reasm = { next: 0, total: 0, received: 0, closed: false }

  pure def reasmFail(rs: Reasm): { r: Reasm, out: BleOut } = { r: { ...rs, closed: true }, out: BleFailed }

  /// Reassembler::take; every outcome other than "more" closes the reassembler.
  pure def reasmTake(rs: Reasm, f: Frame): { r: Reasm, out: BleOut } =
    if (f.shape == TooShort) reasmFail(rs)
    else if (f.tag != BLE_TAG) reasmFail(rs)
    else if (f.seq != rs.next) reasmFail(rs)
    else if (f.seq == 0 and f.shape == NoLength) reasmFail(rs)
    else {
      val total = if (f.seq == 0) f.announced else rs.total
      val rs1 = { ...rs, total: total }
      val got = rs.received + f.payload
      if (f.seq == 0 and total < 2) reasmFail(rs1)
      else if (got > total) reasmFail(rs1)
      else if (got == total) { r: { ...rs1, received: 0, closed: true }, out: BleReply(got) }
      else if (rs.next == U16_MAX) reasmFail(rs1)
      else { r: { ...rs1, received: got, next: rs.next + 1 }, out: BleOpen }
    }

  // ---------------------------------------------------------------- OS gate (transition.rs)

  pure val LEDGER_OS_MIN: List[MinEntry] = List(
    { model: Flex, version: ver(1, 5, 1) },
    { model: NanoGen5, version: ver(1, 0, 5) },
    { model: NanoSPlus, version: ver(1, 5, 1) },
    { model: NanoX, version: ver(2, 6, 1) },
    { model: Stax, version: ver(1, 9, 1) },
  )
  pure val TEST_MINIMUMS: List[MinEntry] = List(
    { model: NanoX, version: ver(2, 6, 1) },
    { model: Stax, version: ver(1, 9, 1) },
  )
  pure val PERMISSIVE_MINIMUMS: List[MinEntry] = List({ model: NanoX, version: 0 })

  pure def gateStart(mins: List[MinEntry]): Gate = { minimums: mins, state: GInitial, os: OsNone }

  pure def gSend(g: Gate, s: GState): GateOut = { gate: { ...g, state: s }, step: GSend }
  pure def gWait(g: Gate, s: GState): GateOut = { gate: { ...g, state: s }, step: GReconnect }
  pure def gRefuse(g: Gate, r: Rejection): GateOut = { gate: { ...g, state: GEnded }, step: GRefused(r) }

  /// reopen_failed: a saved OS-read failure comes first; the saved read is taken.
  pure def gReopenFailed(g: Gate, r: Rejection): GateOut = {
    val g2 = { ...g, os: OsNone, state: GEnded }
    match g.os {
      | OsNone => { gate: g2, step: GRefused(r) }
      | OsSaved(res) =>
          match res {
            | OsErr(e) => { gate: g2, step: GRefused(e) }
            | OsOk(d) => { gate: g2, step: GRefused(r) }
          }
    }
  }

  pure def finishStep(res: OsResult, mins: List[MinEntry]): GStep =
    match res {
      | OsErr(e) => GRefused(e)
      | OsOk(d) =>
          match firmwareOf(d) {
            | FwErr(e) => GRefused(e)
            | FwOk(fw) =>
                match checkFirmware(fw, mins) {
                  | UnitOk => GSupported(fw)
                  | UnitErr(e) => GRefused(e)
                }
          }
    }

  pure def gFinish(g: Gate): GateOut = {
    val g2 = { ...g, os: OsNone, state: GEnded }
    match g.os {
      | OsNone => { gate: g2, step: GRefused(unexpected) }
      | OsSaved(res) => { gate: g2, step: finishStep(res, g.minimums) }
    }
  }

  /// dropped: a close or open is acknowledged, or the link dropped as the app changed.
  pure def dropped(r: Reply): UnitResult =
    match r {
      | RFail(f) => if (f == FDisconnected) UnitOk else dataOf(r)
      | _ => dataOf(r)
    }

  pure def failureOf(r: Reply): Rejection =
    match r {
      | RFail(f) => thrownTransport(f)
      | _ => unexpected
    }

  pure def gateOnReply(g: Gate, r: Reply): GateOut =
    match g.state {
      | GInitial =>
          match parseAppState(r) {
            | AppOk(n) => if (isDashboard(n)) gSend(g, GReadingOs) else gSend(g, GClosing)
            | AppErr(e) => gRefuse(g, e)
          }
      | GClosing =>
          match dropped(r) {
            | UnitOk => gWait(g, GReconnDash)
            | UnitErr(e) => gRefuse(g, e)
          }
      | GConfirmDash =>
          match parseAppState(r) {
            | AppOk(n) =>
                if (isDashboard(n)) gSend(g, GReadingOs) else gRefuse(g, rej(DashboardRestoreFailed))
            | AppErr(e) => gRefuse(g, e)
          }
      | GReadingOs => { gate: { ...g, os: OsSaved(parseOsVersion(r)), state: GOpening }, step: GSend }
      | GOpening =>
          match dropped(r) {
            | UnitOk => gWait(g, GReconnStark)
            | UnitErr(e) => gReopenFailed(g, e)
          }
      | GConfirmStark =>
          match parseAppState(r) {
            | AppOk(n) =>
                if (n == AppStarknet) gFinish(g) else gReopenFailed(g, rej(StarknetReopenFailed))
            | AppErr(e) => gReopenFailed(g, e)
          }
      | GReconnDash => gRefuse(g, failureOf(r))
      | GReconnStark => gReopenFailed(g, failureOf(r))
      | GEnded => gRefuse(g, unexpected)
    }

  pure def gateReconnected(g: Gate): GateOut =
    match g.state {
      | GReconnDash => gSend(g, GConfirmDash)
      | GReconnStark => gSend(g, GConfirmStark)
      | _ => gRefuse(g, unexpected)
    }

  pure def gateEnd(g: Gate): GateOut = gRefuse(g, unexpected)

  pure val freshGateGhost: GateGhost =
    { last: GNoStep, end: NotEnded, osFailure: NoRej, starknetConfirmed: false }

  /// Ghost bookkeeping after one gate transition taken from `g` on `input` (`r` for a reply).
  pure def gateGhostAfter(gh: GateGhost, g: Gate, out: GateOut, input: GInput, r: Reply): GateGhost = {
    val osFailure =
      if (input == InReply and g.state == GReadingOs)
        match parseOsVersion(r) {
          | OsErr(e) => Rej(e)
          | OsOk(d) => gh.osFailure
        }
      else gh.osFailure
    val starknet =
      gh.starknetConfirmed
      or (input == InReply and g.state == GConfirmStark and parseAppState(r) == AppOk(AppStarknet))
    val end =
      if (g.state != GEnded and out.gate.state == GEnded) EndedWith({ input: input, step: out.step })
      else gh.end
    { last: out.step, end: end, osFailure: osFailure, starknetConfirmed: starknet }
  }

  // ---------------------------------------------------------------- key enumeration (enumerate.rs)

  pure def canStartEnumeration(page: List[int]): bool =
    page.length() >= 1 and page.length() <= MAX_PAGE

  pure def enumStart(page: List[int], minimum: int): Enum =
    { page: page, minimum: minimum, keys: List(), ready: false, ended: false }

  pure def eRefuse(e: Enum, r: Rejection): EnumOut =
    { e: { ...e, ended: true, keys: List() }, step: ERefused(r) }

  /// After a write: the next key is asked for, or the whole page is returned at once.
  pure def eNext(e: Enum): EnumOut =
    if (e.keys.length() < e.page.length()) { e: e, step: ESend }
    else { e: { ...e, ended: true, keys: List() }, step: EKeys(e.keys) }

  pure def enumOnReply(e: Enum, r: Reply): EnumOut =
    if (e.ended) eRefuse(e, unexpected)
    else if (not(e.ready))
      match parseAppVersion(r) {
        | VerErr(x) => eRefuse(e, x)
        | VerOk(v) =>
            match checkAppVersion(v, e.minimum) {
              | UnitErr(x) => eRefuse(e, x)
              | UnitOk => eNext({ ...e, ready: true })
            }
      }
    else if (e.keys.length() >= e.page.length()) eRefuse(e, unexpected)
    else
      match parsePublicKey(r) {
        | KeyErr(x) => eRefuse(e, x)
        | KeyOk(x) =>
            if (e.keys.indices().exists(i => e.keys.nth(i).x == x)) eRefuse(e, unexpected)
            else eNext({ ...e, keys: e.keys.append({ index: e.page.nth(e.keys.length()), x: x }) })
      }

  pure def enumEnd(e: Enum): EnumOut = eRefuse(e, unexpected)

  pure def readerPage(start: int, count: int): List[int] =
    range(0, count).foldl(List(), (acc, o) => acc.append(start + o))

  pure def enumVersionAfter(prev: VerSlot, e: Enum, r: Reply): VerSlot =
    if (e.ended or e.ready) prev
    else
      match parseAppVersion(r) {
        | VerOk(v) => Ver(v)
        | VerErr(x) => prev
      }

  pure def keysTagged(scheme: Scheme, step: EStep, prev: List[SchemeKey]): List[SchemeKey] =
    match step {
      | EKeys(ks) => ks.foldl(List(), (acc, k) => acc.append({ scheme: scheme, index: k.index, x: k.x }))
      | _ => prev
    }

  pure val freshEnumGhost: EnumGhost =
    { last: ENoStep, version: NoVer, endedByStart: false, keysOut: List() }

  // ---------------------------------------------------------------- device signing (sign.rs)

  pure def deviceStart(hash: int, key: int, minimum: int): DOut =
    if (hash == 0)
      { ds: { hash: hash, key: key, minimum: minimum, stage: DEnded },
        step: DRefused(rej(SignatureVerifyFailed)) }
    else
      { ds: { hash: hash, key: key, minimum: minimum, stage: DAppVersion }, step: DSend }

  pure def dRefuse(ds: DSign, r: Rejection): DOut = { ds: { ...ds, stage: DEnded }, step: DRefused(r) }
  pure def dAdvance(ds: DSign, s: Stage): DOut = { ds: { ...ds, stage: s }, step: DSend }

  pure def deviceOnReply(ds: DSign, r: Reply): DOut =
    match ds.stage {
      | DAppVersion =>
          match parseAppVersion(r) {
            | VerErr(e) => dRefuse(ds, e)
            | VerOk(v) =>
                match checkAppVersion(v, ds.minimum) {
                  | UnitOk => dAdvance(ds, DPublicKey)
                  | UnitErr(e) => dRefuse(ds, e)
                }
          }
      | DPublicKey =>
          match parsePublicKey(r) {
            | KeyErr(e) => dRefuse(ds, e)
            | KeyOk(x) => if (x == ds.key) dAdvance(ds, DSignPath) else dRefuse(ds, rej(WrongDevice))
          }
      | DSignPath =>
          match parseSignPath(r) {
            | UnitOk => dAdvance(ds, DSignHash)
            | UnitErr(e) => dRefuse(ds, e)
          }
      | DSignHash =>
          match parseSignature(r) {
            | SigErr(e) => dRefuse(ds, e)
            | SigOk(sig) =>
                if (verifies(ds.key, ds.hash, sig)) { ds: { ...ds, stage: DEnded }, step: DSigned(sig) }
                else dRefuse(ds, rej(SignatureVerifyFailed))
          }
      | DEnded => dRefuse(ds, unexpected)
    }

  pure def stepPassed(step: DStep): bool =
    match step {
      | DSend => true
      | DSigned(sig) => true
      | _ => false
    }

  // ---------------------------------------------------------------- hash signing (hash_signing.rs)

  pure def hEnd(h: HSign, step: HStep, check: SessionCheck): HOut =
    { hs: { ...h, state: HEnded }, step: step, check: check }

  /// judge: Send keeps the exchange, verification failure ends, other refusals park, and a
  /// signed step is released only if the session is still current.
  pure def hJudge(h: HSign, d: DOut, sessionAfter: bool, before: SessionCheck): HOut =
    match d.step {
      | DSigned(sig) =>
          if (sessionAfter) hEnd(h, HSigned(sig), Checked(true)) else hEnd(h, HLocked, Checked(false))
      | DRefused(e) =>
          if (e.code == SignatureVerifyFailed) hEnd(h, HFailed(e), before)
          else { hs: { ...h, state: HParked }, step: HRetry(e), check: before }
      | _ => { hs: { ...h, state: HExchange(d.ds) }, step: HSend, check: before }
    }

  pure def hBegin(h: HSign, session: bool): HOut =
    if (not(session)) hEnd(h, HLocked, Checked(false))
    else hJudge(h, deviceStart(h.hash, h.key, h.minimum), session, Checked(true))

  pure def hashStart(minimum: int, hash: int, key: int, session: bool): HOut =
    hBegin({ hash: hash, key: key, minimum: minimum, state: HEnded }, session)

  pure def hashOnReply(h: HSign, r: Reply, sessionBefore: bool, sessionAfter: bool): HOut =
    match h.state {
      | HExchange(ds) =>
          if (not(sessionBefore)) hEnd(h, HLocked, Checked(false))
          else hJudge(h, deviceOnReply(ds, r), sessionAfter, Checked(true))
      | _ => hEnd(h, HFailed(unexpected), NoCheck)
    }

  pure def hashRetry(h: HSign, session: bool): HOut =
    match h.state {
      | HParked => hBegin(h, session)
      | _ => hEnd(h, HFailed(unexpected), NoCheck)
    }

  pure def sessionAfter(prev: bool, c: SessionCheck): bool =
    match c {
      | NoCheck => prev
      | Checked(b) => b
    }

  // ---------------------------------------------------------------- domains

  pure val FAILURES: Set[Failure] = Set(FLocked, FDisconnected, FBusy, FOther)

  pure val GATE_OS_DATA: Set[OsData] = Set(
    { model: NanoX, versionOk: true, version: ver(2, 6, 1) },
    { model: NanoX, versionOk: true, version: ver(2, 2, 3) },
    { model: NanoSPlus, versionOk: true, version: ver(1, 5, 1) },
    { model: UnknownModel, versionOk: true, version: ver(2, 6, 1) },
    { model: NanoX, versionOk: false, version: 0 },
  )

  pure val GATE_REPLIES: Set[Reply] =
    FAILURES.map(f => RFail(f))
      .union(Set(RShort, RStatus(SW_LOCKED), RStatus(SW_USER_REFUSED_ON_DEVICE), RStatus(SW_6985),
                 RApp(AppStarknet), RApp(AppDashboard), RApp(AppOther), REmpty, RGarbage))
      .union(GATE_OS_DATA.map(d => ROs(d)))

  pure val KEY_REPLIES: Set[Reply] = Set(
    RVersion(ver(2, 4, 0)), RVersion(ver(2, 3, 9)),
    RKey(17), RKey(18), RKey(0), RKey(5),
    RStatus(SW_6985), RStatus(SW_USER_REJECTED),
    RFail(FLocked), RFail(FDisconnected), RShort, RGarbage,
  )

  pure val SIGN_REPLIES: Set[Reply] = Set(
    RVersion(ver(2, 4, 0)), RVersion(ver(2, 3, 9)),
    RKey(DEVICE_KEY), RKey(OTHER_KEY),
    REmpty, RStatus(SW_6986), RStatus(SW_USER_REJECTED), RStatus(SW_BAD_CLA),
    RSig({ key: DEVICE_KEY, hash: 1 }), RSig({ key: DEVICE_KEY, hash: 2 }), RSig({ key: OTHER_KEY, hash: 1 }),
    RFail(FLocked), RFail(FDisconnected), RShort, RGarbage,
  )

  pure val FRAMES: Set[Frame] =
    tuples(Set(TooShort, NoLength, Full), Set(BLE_TAG, MTU_TAG), Set(0, 1, 2), Set(1, 2, 4), Set(0, 1, 2, 3))
      .map(t => { shape: t._1, tag: t._2, seq: t._3, announced: t._4, payload: t._5 })

  pure val PAGES: Set[List[int]] = Set(
    List(), List(0), List(0, 1), List(0, 1, 2, 3, 4), List(0, 1, 2, 3, 4, 5), List(7, 7),
  )

  pure val HASHES: Set[int] = Set(0, 1, 2)
  pure val KEYS: Set[int] = Set(DEVICE_KEY, OTHER_KEY)
  pure val APP_MINIMUMS: Set[int] = Set(APP_MIN, ver(1, 0, 0))
  pure val INDICES: Set[int] = Set(0, 2645, HARDENED - 1, HARDENED, U32_MAX)

  // ---------------------------------------------------------------- unchanged helpers

  action keepBle = ble' = ble
  action keepGate = all { gate' = gate, osw' = osw, gg' = gg }
  action keepEnum = all { enumr' = enumr, rdr' = rdr, eg' = eg }
  action keepDevice = all { dsign' = dsign, dg' = dg }
  action keepHash = all { hs' = hs, hg' = hg }

  // ---------------------------------------------------------------- BLE actions

  /// LedgerBleExchange::new(apdu, frame_size): frames computed once, a fresh reassembler.
  action LedgerBleExchange_new(apduLen: int, frameSize: int): bool = all {
    canFrameApdu(apduLen, frameSize),
    ble' = { frames: frameApdu(apduLen, frameSize), reasm: freshReasm, out: BleOpen },
    keepGate, keepEnum, keepDevice, keepHash,
  }

  /// Reassembler::new() / Reassembler::default().
  action Reassembler_new: bool = all {
    ble' = { ...ble, reasm: freshReasm, out: BleOpen },
    keepGate, keepEnum, keepDevice, keepHash,
  }

  /// Reassembler::push(frame), also LedgerBleExchange::push (every error becomes Failed(Other)).
  action Reassembler_push(frame: Frame): bool = all {
    not(ble.reasm.closed),
    val res = reasmTake(ble.reasm, frame)
    ble' = { ...ble, reasm: res.r, out: res.out },
    keepGate, keepEnum, keepDevice, keepHash,
  }

  // ---------------------------------------------------------------- OS gate actions

  action applyGate(out: GateOut, input: GInput, r: Reply, w: OsWrapper): bool = all {
    gate' = out.gate,
    gg' = gateGhostAfter(gg, gate, out, input, r),
    osw' = w,
    keepBle, keepEnum, keepDevice, keepHash,
  }

  /// OsGate::start(minimums).
  action OsGate_start(minimums: List[MinEntry]): bool = all {
    gate' = gateStart(minimums),
    gg' = freshGateGhost,
    osw' = osw,
    keepBle, keepEnum, keepDevice, keepHash,
  }

  /// OsGate::on_reply(reply).
  action OsGate_on_reply(reply: Reply): bool =
    applyGate(gateOnReply(gate, reply), InReply, reply, osw)

  /// OsGate::reconnected().
  action OsGate_reconnected: bool =
    applyGate(gateReconnected(gate), InReconnect, REmpty, osw)

  /// OsGate::end().
  action OsGate_end: bool =
    applyGate(gateEnd(gate), InEnd, REmpty, osw)

  /// LedgerOsGate::new(): OsGate::start(&LEDGER_OS_MIN) with the first step saved.
  action LedgerOsGate_new: bool = all {
    gate' = gateStart(LEDGER_OS_MIN),
    gg' = freshGateGhost,
    osw' = { first: true, pending: Set() },
    keepBle, keepEnum, keepDevice, keepHash,
  }

  /// LedgerOsGate::start(): hands out the saved first step once; afterwards it queues an end
  /// for the gate lock.
  action LedgerOsGate_start: bool = all {
    gate' = gate,
    gg' = gg,
    osw' = if (osw.first) { first: false, pending: osw.pending }
           else { first: false, pending: osw.pending.union(Set(GCEnd)) },
    keepBle, keepEnum, keepDevice, keepHash,
  }

  /// LedgerOsGate::reply(reply) and ::transport_failure(failure): the first step is taken under
  /// its own lock, and the answer waits for the gate lock.
  action LedgerOsGate_reply(reply: Reply): bool = all {
    gate' = gate,
    gg' = gg,
    osw' = { first: false, pending: osw.pending.union(Set(GCReply(reply))) },
    keepBle, keepEnum, keepDevice, keepHash,
  }

  /// LedgerOsGate::reconnected(): the host must have reconnected to the same device.
  action LedgerOsGate_reconnected(device: int): bool = all {
    device == GATE_DEVICE,
    gate' = gate,
    gg' = gg,
    osw' = { first: false, pending: osw.pending.union(Set(GCReconnect)) },
    keepBle, keepEnum, keepDevice, keepHash,
  }

  /// The second half of a LedgerOsGate call: the gate lock is taken and the call applied.
  action LedgerOsGate_advance(call: GCall): bool = all {
    osw.pending.contains(call),
    val w = { first: osw.first, pending: osw.pending.exclude(Set(call)) }
    match call {
      | GCReply(r) => applyGate(gateOnReply(gate, r), InReply, r, w)
      | GCReconnect => applyGate(gateReconnected(gate), InReconnect, REmpty, w)
      | GCEnd => applyGate(gateEnd(gate), InEnd, REmpty, w)
    },
  }

  // ---------------------------------------------------------------- key enumeration actions

  /// KeyEnumeration::start(page, app_minimum).
  action KeyEnumeration_start(page: List[int], app_minimum: int): bool = all {
    canStartEnumeration(page),
    enumr' = enumStart(page, app_minimum),
    eg' = freshEnumGhost,
    rdr' = rdr,
    keepBle, keepGate, keepDevice, keepHash,
  }

  action applyEnum(out: EnumOut, r: Reply, isReply: bool, rd: Reader, byStart: bool): bool = all {
    enumr' = out.e,
    eg' = {
      last: out.step,
      version: if (isReply) enumVersionAfter(eg.version, enumr, r) else eg.version,
      endedByStart: eg.endedByStart or byStart,
      keysOut: keysTagged(rd.scheme, out.step, eg.keysOut),
    },
    rdr' = rd,
    keepBle, keepGate, keepDevice, keepHash,
  }

  /// KeyEnumeration::on_reply(reply).
  action KeyEnumeration_on_reply(reply: Reply): bool =
    applyEnum(enumOnReply(enumr, reply), reply, true, rdr, false)

  /// KeyEnumeration::end().
  action KeyEnumeration_end: bool =
    applyEnum(enumEnd(enumr), REmpty, false, rdr, false)

  /// LedgerKeyReader::new(scheme, start_index, count).
  action LedgerKeyReader_new(scheme: Scheme, start_index: int, count: int): bool = all {
    count >= 1 and count <= MAX_PAGE,
    start_index + count - 1 < HARDENED,
    start_index + count - 1 <= U32_MAX,
    readerPage(start_index, count).foldl(true, (ok, i) => ok and ledgerPathOk(schemePath(scheme, i))),
    enumr' = enumStart(readerPage(start_index, count), APP_MIN),
    eg' = freshEnumGhost,
    rdr' = { scheme: scheme, first: true, pending: Set() },
    keepBle, keepGate, keepDevice, keepHash,
  }

  /// LedgerKeyReader::start(): the saved first step once; afterwards an end is queued.
  action LedgerKeyReader_start: bool = all {
    enumr' = enumr,
    eg' = eg,
    rdr' = if (rdr.first) { ...rdr, first: false }
           else { ...rdr, first: false, pending: rdr.pending.union(Set(RCEnd)) },
    keepBle, keepGate, keepDevice, keepHash,
  }

  /// LedgerKeyReader::reply(reply) and ::transport_failure(failure).
  action LedgerKeyReader_reply(reply: Reply): bool = all {
    enumr' = enumr,
    eg' = eg,
    rdr' = { ...rdr, first: false, pending: rdr.pending.union(Set(RCReply(reply))) },
    keepBle, keepGate, keepDevice, keepHash,
  }

  /// The second half of a LedgerKeyReader call, under the enumeration lock.
  action LedgerKeyReader_advance(call: RCall): bool = all {
    rdr.pending.contains(call),
    val rd = { ...rdr, pending: rdr.pending.exclude(Set(call)) }
    match call {
      | RCReply(r) => applyEnum(enumOnReply(enumr, r), r, true, rd, false)
      | RCEnd => applyEnum(enumEnd(enumr), REmpty, false, rd, true)
    },
  }

  // ---------------------------------------------------------------- signing actions

  /// DeviceSigning::start(path, hash, public_key, app_minimum); the path is carried to the
  /// requests only and is not modeled.
  action DeviceSigning_start(hash: int, public_key: int, app_minimum: int): bool = all {
    val out = deviceStart(hash, public_key, app_minimum)
    all {
      dsign' = out.ds,
      dg' = { last: out.step, passed: Set(), endedLatch: out.ds.stage == DEnded },
    },
    keepBle, keepGate, keepEnum, keepHash,
  }

  /// DeviceSigning::on_reply(reply).
  action DeviceSigning_on_reply(reply: Reply): bool = all {
    val out = deviceOnReply(dsign, reply)
    all {
      dsign' = out.ds,
      dg' = {
        last: out.step,
        passed: if (stepPassed(out.step)) dg.passed.union(Set(dsign.stage)) else dg.passed,
        endedLatch: dg.endedLatch or out.ds.stage == DEnded,
      },
    },
    keepBle, keepGate, keepEnum, keepHash,
  }

  /// HashSigning::start(device, hash, public_key, session_current).
  action HashSigning_start(device: DeviceKey, hash: int, public_key: int, session_current: bool,
                           hash_origin: HashOrigin): bool = all {
    hash_origin == CallerComputed,
    val out = hashStart(device.app_minimum, hash, public_key, session_current)
    all {
      hs' = out.hs,
      hg' = {
        last: out.step,
        lastSession: sessionAfter(true, out.check),
        retried: false,
        endedLatch: out.hs.state == HEnded,
      },
    },
    keepBle, keepGate, keepEnum, keepDevice,
  }

  /// HashSigning::on_reply(reply, session_current): the callback is sampled before the reply
  /// (sessionBefore) and again on a signed result (sessionAfterSigned).
  action HashSigning_on_reply(reply: Reply, sessionBefore: bool, sessionAfterSigned: bool): bool = all {
    val out = hashOnReply(hs, reply, sessionBefore, sessionAfterSigned)
    all {
      hs' = out.hs,
      hg' = {
        last: out.step,
        lastSession: sessionAfter(hg.lastSession, out.check),
        retried: hg.retried,
        endedLatch: hg.endedLatch or out.hs.state == HEnded,
      },
    },
    keepBle, keepGate, keepEnum, keepDevice,
  }

  /// HashSigning::retry(session_current).
  action HashSigning_retry(session_current: bool): bool = all {
    val out = hashRetry(hs, session_current)
    all {
      hs' = out.hs,
      hg' = {
        last: out.step,
        lastSession: sessionAfter(hg.lastSession, out.check),
        retried: hg.retried or (hs.state == HParked and out.step == HSend),
        endedLatch: hg.endedLatch or out.hs.state == HEnded,
      },
    },
    keepBle, keepGate, keepEnum, keepDevice,
  }

  // ---------------------------------------------------------------- path component queries

  action keepAll = all { keepBle, keepGate, keepEnum, keepDevice, keepHash }

  /// PathComponent::hardened stores any u32 unchanged. Only LedgerPath::new checks the child range.
  action PathComponent_hardened(index: int): bool = {
    val _component = pathComponent(index, true)
    keepAll
  }

  /// PathComponent::plain stores any u32 unchanged. Only LedgerPath::new checks the child range.
  action PathComponent_plain(index: int): bool = {
    val _component = pathComponent(index, false)
    keepAll
  }

  // ---------------------------------------------------------------- init / step

  // The machines are independent instances that share no state, so interleaving them changes
  // nothing. Each trace drives one of them (`focus`, chosen at init). Within a focus, `step`
  // offers every operation of that machine with full argument domains (the faulty-environment
  // arm), next to an honest-environment arm whose device answers what the protocol expects.

  type Focus = OnBle | OnOsGate | OnOsWrapper | OnEnumeration | OnReader | OnDevice | OnHash | OnPaths
  var focus: Focus

  pure def honestFrames(rs: Reasm): Set[Frame] =
    FRAMES.filter(f =>
      f.shape == Full and f.tag == BLE_TAG and f.seq == rs.next and f.payload >= 1
      and (if (f.seq == 0) f.announced >= 2 and f.payload <= f.announced
           else f.payload <= rs.total - rs.received))

  pure def isReconnecting(s: GState): bool = s == GReconnDash or s == GReconnStark

  pure def honestGateReplies(s: GState): Set[Reply] =
    match s {
      | GInitial => Set(RApp(AppDashboard), RApp(AppOther))
      | GConfirmDash => Set(RApp(AppDashboard))
      | GConfirmStark => Set(RApp(AppStarknet))
      | GClosing => Set(REmpty, RFail(FDisconnected))
      | GOpening => Set(REmpty, RFail(FDisconnected))
      | GReadingOs => GATE_OS_DATA.map(d => ROs(d))
      | _ => GATE_REPLIES
    }

  pure def honestKeyReplies(e: Enum): Set[Reply] =
    if (not(e.ready)) Set(RVersion(ver(2, 4, 0)))
    else VALID_KEYS.filter(x => not(e.keys.indices().exists(i => e.keys.nth(i).x == x))).map(x => RKey(x))

  pure def honestSignReplies(ds: DSign): Set[Reply] =
    match ds.stage {
      | DAppVersion => Set(RVersion(ver(2, 4, 0)))
      | DPublicKey => Set(RKey(DEVICE_KEY))
      | DSignPath => Set(REmpty)
      | DSignHash => Set(RSig({ key: DEVICE_KEY, hash: ds.hash }))
      | DEnded => SIGN_REPLIES
    }

  pure def innerOf(h: HSign): DSign =
    match h.state {
      | HExchange(ds) => ds
      | _ => { hash: h.hash, key: h.key, minimum: h.minimum, stage: DEnded }
    }

  pure def isExchange(h: HSign): bool =
    match h.state {
      | HExchange(ds) => true
      | _ => false
    }

  pure val MINIMUM_LISTS: Set[List[MinEntry]] = Set(LEDGER_OS_MIN, TEST_MINIMUMS, PERMISSIVE_MINIMUMS)
  pure val START_INDICES: Set[int] = Set(0, 4, HARDENED - 5, HARDENED - 1, U32_MAX)
  pure val COUNTS: Set[int] = Set(0, 1, 2, 5, 6)

  action initAll(f: Focus): bool = all {
    focus' = f,
    ble' = { frames: frameApdu(5, 20), reasm: freshReasm, out: BleOpen },
    gate' = gateStart(LEDGER_OS_MIN),
    osw' = { first: true, pending: Set() },
    gg' = freshGateGhost,
    enumr' = enumStart(List(0, 1), APP_MIN),
    rdr' = { scheme: Bramble, first: true, pending: Set() },
    eg' = freshEnumGhost,
    dsign' = { hash: 1, key: DEVICE_KEY, minimum: APP_MIN, stage: DAppVersion },
    dg' = { last: DNoStep, passed: Set(), endedLatch: false },
    hs' = { hash: 1, key: DEVICE_KEY, minimum: APP_MIN,
            state: HExchange({ hash: 1, key: DEVICE_KEY, minimum: APP_MIN, stage: DAppVersion }) },
    hg' = { last: HNoStep, lastSession: true, retried: false, endedLatch: false },
  }

  action init = {
    nondet f = Set(OnBle, OnOsGate, OnOsWrapper, OnEnumeration, OnReader, OnDevice, OnHash, OnPaths).oneOf()
    initAll(f)
  }

  action step = all {
    focus' = focus,
    any {
      // ---------------- BLE framing
      all {
        focus == OnBle,
        any {
          all {
            not(ble.reasm.closed),
            honestFrames(ble.reasm).size() > 0,
            nondet hFrame = honestFrames(ble.reasm).oneOf()
            Reassembler_push(hFrame),
          },
          any {
            nondet apduLen = Set(0, 1, 5, 17, 1000, 65536).oneOf()
            nondet frameSize = Set(5, 6, 20, 153).oneOf()
            LedgerBleExchange_new(apduLen, frameSize),
            Reassembler_new,
            all {
              not(ble.reasm.closed),
              nondet frame = FRAMES.oneOf()
              Reassembler_push(frame),
            },
          },
        },
      },
      // ---------------- OsGate, driven directly
      all {
        focus == OnOsGate,
        any {
          any {
            all {
              gate.state == GEnded,
              nondet hMins = MINIMUM_LISTS.oneOf()
              OsGate_start(hMins),
            },
            all { isReconnecting(gate.state), OsGate_reconnected },
            all {
              gate.state != GEnded,
              not(isReconnecting(gate.state)),
              nondet hgReply = honestGateReplies(gate.state).oneOf()
              OsGate_on_reply(hgReply),
            },
          },
          any {
            nondet minimums = MINIMUM_LISTS.oneOf()
            OsGate_start(minimums),
            nondet gReply = GATE_REPLIES.oneOf()
            OsGate_on_reply(gReply),
            OsGate_reconnected,
            OsGate_end,
          },
        },
      },
      // ---------------- LedgerOsGate wrapper (two locks)
      all {
        focus == OnOsWrapper,
        any {
          any {
            all { gate.state == GEnded, LedgerOsGate_new },
            all { osw.first, LedgerOsGate_start },
            all {
              osw.pending.size() > 0,
              nondet hCall = osw.pending.oneOf()
              LedgerOsGate_advance(hCall),
            },
            all {
              not(osw.first), osw.pending.size() == 0, isReconnecting(gate.state),
              LedgerOsGate_reconnected(GATE_DEVICE),
            },
            all {
              not(osw.first), osw.pending.size() == 0, gate.state != GEnded, not(isReconnecting(gate.state)),
              nondet hwReply = honestGateReplies(gate.state).oneOf()
              LedgerOsGate_reply(hwReply),
            },
          },
          any {
            LedgerOsGate_new,
            LedgerOsGate_start,
            nondet wReply = GATE_REPLIES.oneOf()
            LedgerOsGate_reply(wReply),
            nondet device = Set(GATE_DEVICE, 2).oneOf()
            LedgerOsGate_reconnected(device),
            all {
              osw.pending.size() > 0,
              nondet call = osw.pending.oneOf()
              LedgerOsGate_advance(call),
            },
          },
        },
      },
      // ---------------- KeyEnumeration, driven directly
      all {
        focus == OnEnumeration,
        any {
          any {
            all {
              enumr.ended,
              nondet hPage = PAGES.oneOf()
              nondet hMin = APP_MINIMUMS.oneOf()
              KeyEnumeration_start(hPage, hMin),
            },
            all {
              not(enumr.ended),
              nondet hkReply = honestKeyReplies(enumr).oneOf()
              KeyEnumeration_on_reply(hkReply),
            },
          },
          any {
            all {
              nondet page = PAGES.oneOf()
              nondet minimum = APP_MINIMUMS.oneOf()
              KeyEnumeration_start(page, minimum),
            },
            nondet kReply = KEY_REPLIES.oneOf()
            KeyEnumeration_on_reply(kReply),
            KeyEnumeration_end,
          },
        },
      },
      // ---------------- LedgerKeyReader wrapper (two locks)
      all {
        focus == OnReader,
        any {
          any {
            all {
              enumr.ended,
              nondet hScheme = Set(Bramble, Ready).oneOf()
              nondet hStart = START_INDICES.oneOf()
              nondet hCount = COUNTS.oneOf()
              LedgerKeyReader_new(hScheme, hStart, hCount),
            },
            all { rdr.first, LedgerKeyReader_start },
            all {
              rdr.pending.size() > 0,
              nondet hrCall = rdr.pending.oneOf()
              LedgerKeyReader_advance(hrCall),
            },
            all {
              not(rdr.first), rdr.pending.size() == 0, not(enumr.ended),
              nondet hrReply = honestKeyReplies(enumr).oneOf()
              LedgerKeyReader_reply(hrReply),
            },
          },
          any {
            all {
              nondet scheme = Set(Bramble, Ready).oneOf()
              nondet startIndex = START_INDICES.oneOf()
              nondet count = COUNTS.oneOf()
              LedgerKeyReader_new(scheme, startIndex, count),
            },
            LedgerKeyReader_start,
            nondet rReply = KEY_REPLIES.oneOf()
            LedgerKeyReader_reply(rReply),
            all {
              rdr.pending.size() > 0,
              nondet rcall = rdr.pending.oneOf()
              LedgerKeyReader_advance(rcall),
            },
          },
        },
      },
      // ---------------- DeviceSigning
      all {
        focus == OnDevice,
        any {
          any {
            all {
              dsign.stage == DEnded,
              nondet hdHash = HASHES.oneOf()
              nondet hdKey = KEYS.oneOf()
              nondet hdMin = APP_MINIMUMS.oneOf()
              DeviceSigning_start(hdHash, hdKey, hdMin),
            },
            all {
              dsign.stage != DEnded,
              nondet hdReply = honestSignReplies(dsign).oneOf()
              DeviceSigning_on_reply(hdReply),
            },
          },
          any {
            all {
              nondet dHash = HASHES.oneOf()
              nondet dKey = KEYS.oneOf()
              nondet dMin = APP_MINIMUMS.oneOf()
              DeviceSigning_start(dHash, dKey, dMin),
            },
            nondet sReply = SIGN_REPLIES.oneOf()
            DeviceSigning_on_reply(sReply),
          },
        },
      },
      // ---------------- HashSigning
      all {
        focus == OnHash,
        any {
          any {
            all {
              hs.state == HEnded,
              nondet hhHash = HASHES.oneOf()
              nondet hhKey = KEYS.oneOf()
              nondet hhMin = APP_MINIMUMS.oneOf()
              HashSigning_start({ app_minimum: hhMin }, hhHash, hhKey, true, CallerComputed),
            },
            all { hs.state == HParked, HashSigning_retry(true) },
            all {
              isExchange(hs),
              nondet hhReply = honestSignReplies(innerOf(hs)).oneOf()
              HashSigning_on_reply(hhReply, true, true),
            },
          },
          any {
            all {
              nondet origin = Set(CallerComputed, HostSupplied).oneOf()
              nondet hHash = HASHES.oneOf()
              nondet hKey = KEYS.oneOf()
              nondet hMin = APP_MINIMUMS.oneOf()
              nondet hSession = Bool.oneOf()
              HashSigning_start({ app_minimum: hMin }, hHash, hKey, hSession, origin),
            },
            all {
              nondet hReply = SIGN_REPLIES.oneOf()
              nondet before = Bool.oneOf()
              nondet after = Bool.oneOf()
              HashSigning_on_reply(hReply, before, after),
            },
            nondet rSession = Bool.oneOf()
            HashSigning_retry(rSession),
          },
        },
      },
      // ---------------- path components
      all {
        focus == OnPaths,
        any {
          nondet hIndex = INDICES.oneOf()
          PathComponent_hardened(hIndex),
          nondet pIndex = INDICES.oneOf()
          PathComponent_plain(pIndex),
        },
      },
    },
  }


  // ---------------------------------------------------------------- invariants

  /// A released BLE reply whose length differs from the announced total, or that is shorter
  /// than a status word, hands the parsers a truncated or padded APDU answer.
  invariant ble_reply_matches_announced_length: bool =
    match ble.out {
      | BleReply(n) => n == ble.reasm.total and n >= 2 and ble.reasm.closed
      | _ => true
    }

  /// A reassembler that reopens after a reply or a framing error, or buffers past the
  /// announced total, would splice a stale or duplicated frame into the next reply.
  invariant ble_closure_is_permanent_and_bounded: bool =
    (ble.out != BleOpen implies ble.reasm.closed)
    and (not(ble.reasm.closed) implies ble.reasm.received <= ble.reasm.total)

  /// Outgoing frames that do not carry the whole APDU (or carry a wasted frame) send the
  /// device a truncated command.
  invariant ble_frames_cover_apdu: bool = {
    val f = ble.frames
    val first = f.frameSize - FIRST_HEADER
    val later = f.frameSize - NEXT_HEADER
    f.count >= 1
    and first + (f.count - 1) * later >= f.apduLen
    and (f.count == 1 or first + (f.count - 2) * later < f.apduLen)
  }

  /// A Supported result without a confirmed Starknet reopen, or for a model with no floor or
  /// below its floor, lets the user sign on unsupported or outdated firmware.
  invariant os_supported_requires_reopen_and_model_floor: bool =
    match gg.end {
      | NotEnded => true
      | EndedWith(e) =>
          match e.step {
            | GSupported(fw) =>
                gg.starknetConfirmed
                and fw.model != UnknownModel
                and gate.minimums.indices().exists(i => gate.minimums.nth(i).model == fw.model)
                and gate.minimums.indices().forall(i =>
                  gate.minimums.nth(i).model != fw.model or gate.minimums.nth(i).version <= fw.version)
            | _ => true
          }
    }

  /// If a failed OS read were hidden behind the reopen outcome, the user would be told the
  /// wrong reason (or none) for an unchecked OS.
  invariant os_read_failure_takes_precedence: bool =
    match gg.osFailure {
      | NoRej => true
      | Rej(osErr) =>
          match gg.end {
            | NotEnded => true
            | EndedWith(e) =>
                e.input != InReply or e.step == GRefused(osErr)
          }
    }

  /// A gate that leaves Ended after its terminal result could report Supported after a refusal.
  invariant os_gate_end_is_absorbing: bool =
    gg.end != NotEnded implies gate.state == GEnded

  /// A returned page that is incomplete, out of index order, has duplicate or invalid keys, or
  /// came without a passing app-version check would bind wrong keys to accounts.
  invariant enumeration_returns_complete_ordered_page: bool =
    match eg.last {
      | EKeys(ks) =>
          ks.length() == enumr.page.length()
          and ks.indices().forall(i => ks.nth(i).index == enumr.page.nth(i) and VALID_KEYS.contains(ks.nth(i).x))
          and ks.indices().forall(i => ks.indices().forall(j => i == j or ks.nth(i).x != ks.nth(j).x))
          and (match eg.version {
                | Ver(v) => v >= enumr.minimum
                | NoVer => false
              })
      | _ => true
    }

  /// Reader output the account-candidate derivation would refuse (more than five keys, mixed
  /// schemes, an index at or above 2^31, an invalid curve key) leaves the user unable to add
  /// the accounts the device just listed.
  invariant reader_keys_are_valid_candidates: bool =
    Set(OpenZeppelin, Argent).forall(f => candidatesAccepted(f, eg.keysOut))
    and (rdr.scheme == Bramble or candidatesAccepted(Braavos, eg.keysOut))

  /// Keys left behind after an enumeration ends could be revealed by a later call.
  invariant ended_enumeration_holds_no_keys: bool =
    enumr.ended implies enumr.keys.length() == 0

  /// Keys collected before the version gate, past the page, or not bound to their page index
  /// would be attributed to the wrong account.
  invariant collected_keys_follow_page_order: bool =
    (enumr.keys.length() > 0 implies enumr.ready)
    and enumr.keys.length() <= enumr.page.length()
    and enumr.keys.indices().forall(i => enumr.keys.nth(i).index == enumr.page.nth(i))

  /// A signature released without the app floor, key match and path exchange, or that does not
  /// verify over a nonzero hash under the stored key, would let a wrong device or a forged
  /// answer sign for the user.
  invariant device_signature_released_only_after_checks: bool =
    match dg.last {
      | DSigned(sig) =>
          verifies(dsign.key, dsign.hash, sig)
          and dsign.hash != 0
          and Set(DAppVersion, DPublicKey, DSignPath, DSignHash).subseteq(dg.passed)
          and dsign.stage == DEnded
      | _ => true
    }

  /// A DeviceSigning exchange that restarts after its end could produce a second signature.
  invariant device_end_is_absorbing: bool =
    dg.endedLatch implies dsign.stage == DEnded

  /// A hash-signing result released after the session locked, or not verifying over the
  /// stored key and nonzero hash, would submit a signature the user no longer authorises.
  invariant hash_signature_released_only_to_live_session: bool =
    match hg.last {
      | HSigned(sig) =>
          verifies(hs.key, hs.hash, sig) and hs.hash != 0 and hg.lastSession and hs.state == HEnded
      | _ => true
    }

  /// A HashSigning request that leaves Ended could sign after a failure or lock.
  invariant hash_end_is_absorbing: bool =
    hg.endedLatch implies hs.state == HEnded

  // ---------------------------------------------------------------- observations

  /// A BLE reply was reassembled and released.
  observation ble_reply_released: bool =
    match ble.out {
      | BleReply(n) => true
      | _ => false
    }

  /// A BLE reply spanning more than one frame was released.
  observation ble_multi_frame_reply: bool =
    match ble.out {
      | BleReply(n) => ble.reasm.next >= 1
      | _ => false
    }

  /// A framing error closed the reassembler.
  observation ble_framing_failed: bool = ble.out == BleFailed

  /// An APDU was split across several outgoing frames.
  observation ble_apdu_split_across_frames: bool = ble.frames.count > 1

  /// The OS gate reported a supported device after reopening Starknet.
  observation os_supported: bool =
    match gg.end {
      | EndedWith(e) =>
          match e.step {
            | GSupported(fw) => true
            | _ => false
          }
      | _ => false
    }

  /// The OS gate refused a firmware below its model floor after reopening Starknet.
  observation os_firmware_below_minimum: bool =
    match gg.end {
      | EndedWith(e) => e.step == GRefused(rej(FirmwareBelowMinimum))
      | _ => false
    }

  /// The OS gate refused an unknown or floorless model.
  observation os_unsupported_model: bool =
    match gg.end {
      | EndedWith(e) => e.step == GRefused(rej(UnsupportedLedgerDevice))
      | _ => false
    }

  /// A failed OS read was reported as the gate's refusal after the reopen step.
  observation os_read_failure_reported: bool =
    match gg.osFailure {
      | NoRej => false
      | Rej(osErr) =>
          match gg.end {
            | EndedWith(e) => e.step == GRefused(osErr)
            | _ => false
          }
    }

  /// The gate closed the open app and is waiting for the host to reconnect to the dashboard.
  observation os_waiting_dashboard_reconnect: bool = gate.state == GReconnDash

  /// The gate is waiting for the host to reconnect after reopening Starknet.
  observation os_waiting_starknet_reconnect: bool = gate.state == GReconnStark

  /// The gate was ended by an explicit end or a repeated wrapper start.
  observation os_gate_ended_by_end: bool =
    match gg.end {
      | EndedWith(e) => e.input == InEnd
      | _ => false
    }

  /// A reconnect reported outside a reconnect step ended the gate.
  observation os_reconnect_refused_out_of_state: bool =
    match gg.end {
      | EndedWith(e) => e.input == InReconnect
      | _ => false
    }

  /// A complete page of keys was returned.
  observation keys_enumerated: bool =
    match eg.last {
      | EKeys(ks) => true
      | _ => false
    }

  /// The reader returned Ready-scheme keys.
  observation ready_scheme_keys_returned: bool =
    eg.keysOut.length() > 0 and eg.keysOut.nth(0).scheme == Ready

  /// Enumeration was refused because the app is below the minimum.
  observation enumeration_app_below_minimum: bool = eg.last == ERefused(rej(AppBelowMinimum))

  /// Enumeration failed after the version gate, clearing collected keys.
  observation enumeration_failed_mid_page: bool =
    enumr.ready and enumr.ended and (match eg.last {
      | ERefused(r) => true
      | _ => false
    })

  /// A repeated LedgerKeyReader::start (or an answer before start) ended the exchange.
  observation reader_ended_by_repeated_start: bool = eg.endedByStart

  /// DeviceSigning released a verified signature.
  observation device_signed: bool =
    match dg.last {
      | DSigned(sig) => true
      | _ => false
    }

  /// DeviceSigning refused a device whose key differs from the stored key.
  observation device_wrong_device: bool = dg.last == DRefused(rej(WrongDevice))

  /// DeviceSigning refused before any APDU (zero hash).
  observation device_zero_hash_refused: bool =
    dg.last == DRefused(rej(SignatureVerifyFailed)) and dg.passed.size() == 0 and dsign.hash == 0

  /// DeviceSigning refused a signature that did not verify.
  observation device_signature_verify_failed: bool =
    dg.last == DRefused(rej(SignatureVerifyFailed)) and dg.passed.contains(DSignPath)

  /// HashSigning released a signature.
  observation hash_signed: bool =
    match hg.last {
      | HSigned(sig) => true
      | _ => false
    }

  /// HashSigning parked after a device refusal.
  observation hash_parked: bool = hs.state == HParked

  /// HashSigning ended because the session locked.
  observation hash_locked: bool = hg.last == HLocked

  /// A retry restarted a parked request from the beginning.
  observation hash_retry_restarted: bool = hg.retried
}
