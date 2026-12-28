//! A save whose rename landed but whose directory could not be synced (`src/commit.rs`): it is
//! reported failed, and the open session keeps what the file now holds, so a restart changes
//! nothing. A save that never reached the disk still changes nothing at all.
#![cfg(all(unix, feature = "testing"))] // Mobile's suite: `--features mobile,testing`.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use crate::common;

use bramble_core::{CoreError, NetworkId, WalletCore};
use common::{core, open, FakeClock, PASSWORD};

const KEY: &str = "0x1234567890abcdef";
const URL: &str = "https://rpc.example.com";

/// Takes the temporary file and the rename, but cannot be opened to sync.
const UNSYNCABLE: u32 = 0o300;
/// Takes no new file at all.
const READ_ONLY: u32 = 0o500;

struct Wallet {
    dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    core: Arc<WalletCore>,
}

fn wallet() -> Wallet {
    let (dir, clock, core) = core();
    core.create_wallet_on_network(PASSWORD.into(), 12, NetworkId::Sepolia)
        .unwrap();
    Wallet { dir, clock, core }
}

impl Wallet {
    /// Runs `save` with the directory at `mode`; `None` when the mode does not bind (root).
    fn failing<T>(
        &self,
        mode: u32,
        save: impl FnOnce(&WalletCore) -> Result<T, CoreError>,
    ) -> Option<Result<T, CoreError>> {
        let path = self.dir.path();
        let set = |mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set(mode);
        let binds = match mode {
            UNSYNCABLE => std::fs::File::open(path).is_err(),
            _ => std::fs::File::create(path.join("probe")).is_err(),
        };
        let outcome = binds.then(|| save(&self.core));
        set(0o700);
        outcome
    }

    fn state(core: &WalletCore) -> (Vec<String>, Option<String>, bool, Option<String>) {
        let accounts = core.all_account_records().unwrap();
        (
            accounts.into_iter().map(|record| record.id).collect(),
            core.active_account().unwrap().map(|record| record.id),
            core.backup_pending().unwrap(),
            core.rpc_override(NetworkId::Mainnet).unwrap(),
        )
    }

    /// The session as it is, checked to be what a restart shows.
    fn settled(&self) -> (Vec<String>, Option<String>, bool, Option<String>) {
        let live = Self::state(&self.core);
        let restarted = open(self.dir.path(), &self.clock);
        restarted.unlock(PASSWORD.into()).unwrap();
        assert_eq!(live, Self::state(&restarted), "a restart changes nothing");
        live
    }
}

#[test]
fn an_unsynced_vault_save_is_kept_and_its_error_reported() {
    let wallet = wallet();
    let Some(outcome) = wallet.failing(UNSYNCABLE, |core| {
        core.import_private_key(NetworkId::Sepolia, KEY.into())
    }) else {
        return;
    };
    assert!(matches!(outcome, Err(CoreError::Storage { .. })));
    let (accounts, active, ..) = wallet.settled();
    assert_eq!(accounts.len(), 2);
    assert_eq!(active.as_ref(), accounts.last(), "the import is active");
    // The key was sealed with its record: a later save carries both.
    wallet.core.add_regular_account(NetworkId::Sepolia).unwrap();
    assert_eq!(wallet.settled().0.len(), 3);
}

#[test]
fn an_unsynced_preferences_save_is_kept_and_its_error_reported() {
    let wallet = wallet();
    let Some(outcome) = wallet.failing(UNSYNCABLE, |core| {
        core.set_rpc_override(NetworkId::Mainnet, URL.into())
    }) else {
        return;
    };
    assert!(matches!(outcome, Err(CoreError::Storage { .. })));
    assert_eq!(wallet.settled().3.as_deref(), Some(URL));

    let outcome = wallet.failing(UNSYNCABLE, |core| core.confirm_backup());
    assert!(matches!(outcome, Some(Err(CoreError::Storage { .. }))));
    assert!(!wallet.settled().2);
    wallet.core.confirm_backup().unwrap(); // A retry is safe.
}

#[test]
fn a_save_that_never_landed_changes_nothing() {
    let wallet = wallet();
    let before = wallet.settled();
    let Some(outcome) = wallet.failing(READ_ONLY, |core| {
        core.import_private_key(NetworkId::Sepolia, KEY.into())
    }) else {
        return;
    };
    assert!(matches!(outcome, Err(CoreError::Storage { .. })));
    let outcome = wallet.failing(READ_ONLY, |core| core.confirm_backup());
    assert!(matches!(outcome, Some(Err(CoreError::Storage { .. }))));
    assert_eq!(wallet.settled(), before);
}
