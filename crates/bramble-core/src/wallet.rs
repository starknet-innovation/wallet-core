//! `WalletCore`: the one object the native apps hold. It owns the recovery phrase and the vault's
//! data-encryption key for the length of an unlocked session and never hands key material across
//! the FFI boundary. The phrase leaves the core in exactly two places, both for the user to write
//! down: once at creation, and on an explicit reveal that re-checks the password.
//!
//! Lock order: `attempts` (across the KDF), the STRK20 journal, `session`, `file` (vault writes);
//! the host clock is read before any. `lock()` takes only `session`, so no KDF holds it up, and
//! bumps `lock_epoch` so an unlock in flight cannot reinstall a session after it.
//!
//! `lock_epoch` is also the session generation a transfer plan binds to (the extension's
//! `captureSessionAuthorization`): it advances on every lock and wallet deletion and whenever a
//! new session is installed, always under the `session` mutex, so a plan prepared in one session
//! can never sign in another, however the first one ended (lock, idle lock, re-unlock).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use crate::account_catalog::AccountFamily;
use crate::account_store::{self, PayloadSnapshot, VaultPayload};
use crate::clock::{ClockReading, HostClock};
use crate::container::{self, Dek, Randomness, StoredVault, VaultFile};
use crate::files::{storage, Directory};
use crate::networks::NetworkId;
pub use crate::records::{AccountInfo, RecoveryPhrase, SecurityStatus, WalletStatus};
use crate::recovery_scan::ScanState;
use crate::security;
use crate::vault::{self, Envelope, SealingKey};
use crate::vault_v13::{self, open_stored, Opened, NEW_VAULT_SCHEMA, PQ_SCHEMA, PROVENANCE_SCHEMA};
use crate::{kms, public_store, CoreError};

pub(crate) const VAULT_FILE: &str = "vault.json";
/// The extension's rolling unlock window (`DEFAULT_TTL_MS`, `core/generated/policy.json`).
pub const IDLE_LOCK_MS: u64 = 1_800_000;

pub(crate) struct Session {
    pub payload: VaultPayload,
    pub dek: Dek,
    /// The passphrase slot the DEK came from; a payload write refuses a file with another one.
    pub password_slot: Envelope,
    pub last_activity: ClockReading,
    /// The discovery scan, never persisted; dropped with the session on lock.
    pub scan: Option<ScanState>,
}

/// Key custody and vault lifecycle. Thread-safe; every method takes `&self`.
#[derive(uniffi::Object)]
pub struct WalletCore {
    pub(crate) data_dir: PathBuf,
    pub(crate) clock: Arc<dyn HostClock>,
    session: Mutex<Option<Session>>,
    attempts: Mutex<()>,
    file: Mutex<()>,
    pub(crate) lock_epoch: AtomicU64,
    pub(crate) privacy_capabilities: Mutex<wallet_core::privacy::types::PrivacyCapabilities>,
}

pub(crate) fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Drops the session when it has been idle for `IDLE_LOCK_MS`, when the boot changed, or when the
/// clock went backwards. Returns the time left on a live session.
pub(crate) fn expire(slot: &mut Option<Session>, now: &ClockReading) -> Option<u64> {
    let session = slot.as_ref()?;
    let last = &session.last_activity;
    match now.elapsed_since(&last.boot_id, last.monotonic_ms) {
        Some(elapsed) if elapsed < IDLE_LOCK_MS => Some(IDLE_LOCK_MS - elapsed),
        _ => {
            *slot = None;
            None
        }
    }
}

impl WalletCore {
    fn vault_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_FILE)
    }

    pub(crate) fn now(&self) -> ClockReading {
        ClockReading::read(&self.clock.as_ref())
    }

    /// A poisoned session lock means a panic mid-operation; clearing the session fails closed.
    pub(crate) fn lock_session(&self) -> MutexGuard<'_, Option<Session>> {
        self.session.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            *guard = None;
            guard
        })
    }

    pub(crate) fn lock_file(&self) -> MutexGuard<'_, ()> {
        guard(&self.file)
    }

    pub(crate) fn read_vault(&self) -> Result<StoredVault, CoreError> {
        container::read(&Directory(&self.data_dir), VAULT_FILE, PQ_SCHEMA)?
            .ok_or(CoreError::NoWallet)
    }

    /// Call with the file lock held.
    pub(crate) fn write_vault(&self, file: &VaultFile) -> Result<(), CoreError> {
        Ok(container::write(
            &Directory(&self.data_dir),
            VAULT_FILE,
            file,
        )?)
    }

    /// One throttled, counted passphrase attempt that opens the vault, with `then` run under the
    /// same attempt mutex.
    pub(crate) fn passphrase_attempt<T>(
        &self,
        password: &str,
        then: impl FnOnce(Opened) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.attempt(password, open_stored, then)
    }

    /// One throttled, counted passphrase attempt: `open` proves the password against the vault
    /// on disk. A missing or unreadable vault is reported before the counter moves (no guess was
    /// possible). Any failure but a wrong password resets it: no guess was refuted (the password
    /// was proven, or the file was malformed past what a guess can test).
    fn attempt<O, T>(
        &self,
        password: &str,
        open: impl FnOnce(StoredVault, &str) -> Result<O, CoreError>,
        then: impl FnOnce(O) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let now = self.now();
        let _attempt = guard(&self.attempts);
        let state = security::check(&self.data_dir, &now)?;
        let stored = self.read_vault()?;
        security::begin_attempt(&self.data_dir, &state, &now)?;
        let opened = open(stored, password);
        if !matches!(opened, Err(CoreError::WrongPassword)) {
            // A reset that cannot be written leaves the owner throttled longer, never less.
            let _ = security::reset(&self.data_dir, &now);
        }
        then(opened?)
    }

    /// Installs a session, with its preferences, unless `lock()` ran since `epoch` was read. A live
    /// one is kept, as `opened` may predate a write made during the KDF; else it must be on disk.
    ///
    /// A v13 vault is first raised to 14 and written back, as the extension's unlock does
    /// (`schema/migrations.ts`, the `fromVersion: 13` step: the version alone, no provenance
    /// inferred; `schema/store-migration.ts`'s `readMigratedVault` writes it back before the
    /// vault is used). The write is `persist_payload`'s single atomic file, so a failure leaves
    /// the v13 vault on disk and the unlock fails, as the extension's does.
    pub(crate) fn install(&self, epoch: u64, mut opened: Opened) -> Result<(), CoreError> {
        let now = self.now();
        let mut session = self.lock_session();
        if self.lock_epoch.load(Ordering::SeqCst) != epoch {
            return Err(CoreError::Locked);
        }
        if expire(&mut session, &now).is_some() {
            return Ok(());
        }
        let file_lock = self.lock_file(); // None is live; idle expiry moves no epoch.
        let on_disk = self.read_vault()?;
        drop(file_lock); // `reseal` takes it again.
        if !matches!(on_disk, StoredVault::Container(file) if *file == opened.container) {
            return Err(storage("vault changed on disk"));
        }
        if opened.payload.schema_version < PROVENANCE_SCHEMA {
            opened.payload.schema_version = PROVENANCE_SCHEMA;
            let slot = &opened.container.password_slot;
            self.reseal(&opened.dek, slot, &opened.payload)?;
        }
        public_store::load_preferences(&self.data_dir, &mut opened.payload)?;
        *session = Some(Session {
            payload: opened.payload,
            dek: opened.dek,
            password_slot: opened.container.password_slot.clone(),
            last_activity: now,
            scan: None,
        });
        // A new session is a new generation: a plan from an idle-expired session stays void.
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Runs `f` on a live session. `renew` marks a user-initiated operation (the extension's
    /// `getPassphrase` paths); reads pass `false` and never extend the idle window.
    pub(crate) fn with_session<T>(
        &self,
        renew: bool,
        f: impl FnOnce(&mut Session) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let now = self.now();
        let mut slot = self.lock_session();
        expire(&mut slot, &now);
        match slot.as_mut() {
            Some(session) => {
                let result = f(session)?;
                if renew {
                    session.last_activity = now;
                }
                Ok(result)
            }
            None if self.vault_path().exists() => Err(CoreError::Locked),
            None => Err(CoreError::NoWallet),
        }
    }

    /// Writes what moved since `before`: the preferences file, and the vault, re-sealed under
    /// its DEK (no KDF) with the file's slots kept. Every mutation today moves one or the other,
    /// so each write is one atomic file and a failed write leaves the disk as `before`. Were both
    /// to move, the preferences go first: their failure changes nothing on disk, and a vault
    /// failure after them leaves names for accounts the vault lacks, which loading drops. Checks
    /// every structural invariant first, so a write can never store a payload `open` would refuse.
    pub(crate) fn persist_payload(
        &self,
        session: &mut Session,
        before: &PayloadSnapshot,
    ) -> Result<(), CoreError> {
        account_store::check_consistent(&session.payload)?;
        if session.payload.preferences_changed(before) {
            public_store::save_preferences(&self.data_dir, &session.payload)?;
        }
        if !session.payload.vault_changed(before) {
            return Ok(());
        }
        self.reseal(&session.dek, &session.password_slot, &session.payload)
    }

    /// Re-seals `payload` at its schema under `dek` (no KDF) into the file on disk, one atomic
    /// write with the file's slots kept; refuses a file whose passphrase slot is not `slot`.
    fn reseal(&self, dek: &Dek, slot: &Envelope, payload: &VaultPayload) -> Result<(), CoreError> {
        let json = vault_v13::encode(payload)?;
        let _file = self.lock_file();
        let base = match self.read_vault()? {
            StoredVault::Container(file) if file.password_slot == *slot => *file,
            _ => return Err(storage("vault changed on disk")),
        };
        self.write_vault(&base.with_payload(dek, payload.schema_version, &json)?)
    }

    /// The app-private directory the vault and the public metadata files live in.
    pub(crate) fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    /// Runs `f` with the unlocked phrase under the session lock, without renewing the idle
    /// window. For modules that derive non-account keys (Nostr); nothing escapes `f`.
    pub(crate) fn with_phrase<T>(
        &self,
        f: impl FnOnce(&str) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.with_session(false, |session| f(session.payload.phrase()?))
    }

    /// Seals `payload` as a new wallet under `password` and unlocks it.
    pub(crate) fn create_vault(
        &self,
        password: &str,
        payload: VaultPayload,
    ) -> Result<(), CoreError> {
        let epoch = self.lock_epoch.load(Ordering::SeqCst);
        account_store::check_consistent(&payload)?;
        let sealed = vault_v13::encode(&payload)?;
        // The shared core's `SealingKey::create` takes any passphrase, so the rule is held here,
        // on the one path that makes a vault, where no caller can skip it.
        vault::check_password(password)?;
        let key = SealingKey::create(password)?;
        let dek = container::new_dek()?;
        let file =
            container::seal_new(&key, &dek, NEW_VAULT_SCHEMA, &sealed, &Randomness::draw()?)?;
        {
            let _file = self.lock_file();
            if self.vault_path().exists() {
                return Err(CoreError::WalletExists);
            }
            // Metadata and an interrupted vault write belong to no wallet; a new one inherits none.
            // Its own preferences go before the vault, so it never lacks its backup flag.
            public_store::remove(&self.data_dir, VAULT_FILE)?;
            public_store::remove_all(&self.data_dir)?;
            public_store::save_preferences(&self.data_dir, &payload)?;
            self.write_vault(&file)?;
        }
        // A new wallet starts with a clean counter; a leftover one belonged to a deleted vault.
        security::remove(&self.data_dir)?;
        let opened = Opened {
            payload,
            dek,
            container: file,
        };
        self.install(epoch, opened)
    }
}

#[uniffi::export]
impl WalletCore {
    /// Opens the core over an app-private directory. The host chooses a directory excluded from
    /// backups and protected at rest (iOS complete file protection; Android `noBackupFilesDir`),
    /// and supplies the monotonic clock every time rule is measured on.
    #[uniffi::constructor]
    pub fn new(data_dir: String, clock: Arc<dyn HostClock>) -> Result<Arc<Self>, CoreError> {
        let data_dir = PathBuf::from(data_dir);
        fs::create_dir_all(&data_dir).map_err(|_| storage("data directory is not writable"))?;
        Ok(Arc::new(Self {
            data_dir,
            clock,
            session: Mutex::new(None),
            attempts: Mutex::new(()),
            file: Mutex::new(()),
            lock_epoch: AtomicU64::new(0),
            privacy_capabilities: Mutex::new(wallet_core::privacy::CAPABILITIES),
        }))
    }

    /// Current lifecycle state. Passive: applies the idle lock, never renews.
    pub fn status(&self) -> WalletStatus {
        let live = self.session_remaining_ms().is_some();
        match (live, self.vault_path().exists()) {
            (true, _) => WalletStatus::Unlocked,
            (false, true) => WalletStatus::Locked,
            (false, false) => WalletStatus::NoWallet,
        }
    }

    /// Creates a wallet from fresh entropy with its first account (OZ index 0) on `network` and
    /// leaves it unlocked. The returned phrase is the only copy the UI ever receives unprompted;
    /// it must be shown once for backup and dropped. The vault records the backup as pending
    /// (`backup_pending`) until `confirm_backup`.
    pub fn create_wallet_on_network(
        &self,
        password: String,
        word_count: u8,
        network: NetworkId,
    ) -> Result<RecoveryPhrase, CoreError> {
        let password = Zeroizing::new(password);
        vault::check_password(&password)?;
        let mnemonic = kms::generate_mnemonic(word_count)?;
        let words = mnemonic.split(' ').map(str::to_string).collect();
        self.create_vault(
            &password,
            VaultPayload::new(mnemonic.to_string(), Some(network))?,
        )?;
        Ok(RecoveryPhrase { words })
    }

    /// `create_wallet_on_network` on Mainnet, the extension's default network.
    pub fn create_wallet(
        &self,
        password: String,
        word_count: u8,
    ) -> Result<RecoveryPhrase, CoreError> {
        self.create_wallet_on_network(password, word_count, NetworkId::Mainnet)
    }

    /// Imports an existing phrase and leaves the wallet unlocked with no accounts yet:
    /// `recovery_pending` holds until discovery restores the user's selection
    /// (`restore_recovered_accounts`). There is no BIP-39 passphrase: the extension's vault has no
    /// field for one and its recovery refuses one.
    pub fn import_wallet(&self, password: String, phrase: String) -> Result<(), CoreError> {
        let password = Zeroizing::new(password);
        vault::check_password(&password)?;
        let mnemonic = kms::normalise_phrase(&Zeroizing::new(phrase));
        if !kms::validate_mnemonic(&mnemonic) {
            return Err(CoreError::InvalidInput {
                reason: "invalid recovery phrase".into(),
            });
        }
        self.create_vault(&password, VaultPayload::new(mnemonic.to_string(), None)?)
    }

    /// Decrypts the vault into memory: throttled and counted. A vault an earlier test build wrote
    /// is refused (`vault_v13`); the user deletes the wallet and imports the phrase again.
    pub fn unlock(&self, password: String) -> Result<(), CoreError> {
        let password = Zeroizing::new(password);
        let epoch = self.lock_epoch.load(Ordering::SeqCst);
        let opened = self.passphrase_attempt(&password, Ok)?;
        self.install(epoch, opened)
    }

    /// Wipes the session; the phrase and the vault key are zeroized as they drop.
    pub fn lock(&self) {
        let mut session = self.lock_session();
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        *session = None;
    }

    /// Deprecated shim (`docs/accounts.md` §3.1): the phrase-derived **OpenZeppelin** records on
    /// `network`, as `AccountInfo` with `index = account_index`. Argent and Braavos records are
    /// never returned here, so no caller can mistake one for OZ, nor imported ones, whose index
    /// means nothing. Use `account_records`. Empty while recovery is pending. Passive: never
    /// renews the idle window.
    pub fn accounts(&self, network: NetworkId) -> Result<Vec<AccountInfo>, CoreError> {
        self.with_session(false, |session| {
            Ok(session
                .payload
                .accounts
                .iter()
                .filter(|record| {
                    record.network() == network
                        && record.family() == AccountFamily::OpenZeppelin
                        && record.phrase_path().is_some()
                })
                .map(|record| AccountInfo {
                    index: record.account_index,
                    address: record.address.clone(),
                    public_key: record.public_key.clone(),
                    class_hash: record.class_hash.clone(),
                    network,
                })
                .collect())
        })
    }

    /// Deprecated alias of `add_regular_account`, returning `AccountInfo`. Renews.
    pub fn add_account(&self, network: NetworkId) -> Result<AccountInfo, CoreError> {
        let record = self.add_regular_account(network)?;
        Ok(AccountInfo {
            index: record.account_index,
            address: record.address,
            public_key: record.public_key,
            class_hash: record.class_hash,
            network,
        })
    }

    /// Re-checks the password against the vault on disk (throttled and counted; biometrics never
    /// reveal), then returns the phrase for display. Renews a live session.
    pub fn reveal_recovery_phrase(&self, password: String) -> Result<RecoveryPhrase, CoreError> {
        let password = Zeroizing::new(password);
        let words = self.passphrase_attempt(&password, |opened| {
            Ok(opened
                .payload
                .phrase()?
                .split(' ')
                .map(str::to_string)
                .collect())
        })?;
        let now = self.now();
        let mut slot = self.lock_session();
        if expire(&mut slot, &now).is_some() {
            if let Some(session) = slot.as_mut() {
                session.last_activity = now;
            }
        }
        Ok(RecoveryPhrase { words })
    }

    /// Deletes the vault and its backoff state after re-checking the password (throttled and
    /// counted). Irreversible without the phrase. Proves the password without reading the
    /// payload, so a vault an earlier test build wrote can still be deleted.
    pub fn delete_wallet(&self, password: String) -> Result<(), CoreError> {
        let password = Zeroizing::new(password);
        let prove =
            |stored: StoredVault, password: &str| vault_v13::prove_password(&stored, password);
        self.attempt(&password, prove, |()| {
            let _maturity = crate::privacy::maturity::lock_file();
            let mut session = self.lock_session();
            self.lock_epoch.fetch_add(1, Ordering::SeqCst);
            *session = None;
            let _file = self.lock_file();
            // Public metadata goes first so a failure leaves the wallet intact and retryable.
            // Preferences go after the vault so a wallet left behind still owes its backup.
            public_store::remove_all(&self.data_dir)?;
            public_store::remove(&self.data_dir, VAULT_FILE)?;
            let _ = public_store::remove(&self.data_dir, public_store::PREFERENCES);
            crate::activity::remove(&self.data_dir);
            crate::privacy::maturity::remove(&self.data_dir);
            let _ = public_store::remove(&self.data_dir, crate::sponsored_deploy::PENDING_FILE);
            let _ = public_store::remove(&self.data_dir, crate::allowances::ALLOWANCE_FILE);
            security::remove(&self.data_dir)
        })
    }

    /// Lock and backoff state for the UI. Passive: never renews and never writes.
    pub fn security_status(&self) -> SecurityStatus {
        let now = self.now();
        let session_remaining_ms = expire(&mut self.lock_session(), &now);
        let (failed_attempts, retry_after_ms) = security::status(&self.data_dir, &now);
        let biometric_enabled = matches!(
            self.read_vault(),
            Ok(StoredVault::Container(file)) if file.biometric_slot.is_some()
        );
        SecurityStatus {
            biometric_enabled,
            retry_after_ms,
            failed_attempts,
            idle_lock_ms: IDLE_LOCK_MS,
            session_remaining_ms,
        }
    }

    /// Time left before the idle lock, for the host's UI timer; `None` while locked. Passive.
    pub fn session_remaining_ms(&self) -> Option<u64> {
        let now = self.now();
        expire(&mut self.lock_session(), &now)
    }
}
