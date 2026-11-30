//! The preparation and send plan share one durable STRK20 journal and live-claim registry.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

use wallet_core::host::{Clock, Storage};
use wallet_core::send::maturity::{LiveSends, MaturityHost};
use wallet_core::send::maturity_store::{MATURITY_FILE, UNREADABLE_FILE};

use crate::clock::HostClock;
use crate::files::Directory;
use crate::wallet::{guard, WalletCore};

static FILE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn lock_file() -> MutexGuard<'static, ()> {
    guard(&FILE_LOCK)
}

fn live_sends(dir: &Path) -> Arc<LiveSends> {
    static LIVE: OnceLock<Mutex<BTreeMap<PathBuf, Weak<LiveSends>>>> = OnceLock::new();
    let mut registries = guard(LIVE.get_or_init(Mutex::default));
    registries.retain(|_, live| live.strong_count() > 0);
    if let Some(live) = registries.get(dir).and_then(Weak::upgrade) {
        return live;
    }
    let live = Arc::new(LiveSends::default());
    registries.insert(dir.to_owned(), Arc::downgrade(&live));
    live
}

pub(crate) struct MaturityAccess {
    dir: PathBuf,
    clock: Arc<dyn HostClock>,
    live: Arc<LiveSends>,
}

impl MaturityAccess {
    pub(crate) fn new(wallet: &WalletCore) -> Self {
        let dir =
            std::fs::canonicalize(&wallet.data_dir).unwrap_or_else(|_| wallet.data_dir.clone());
        Self {
            live: live_sends(&dir),
            dir,
            clock: wallet.clock.clone(),
        }
    }

    /// The caller holds the maturity file lock for the complete plan step.
    pub(crate) fn host(&self) -> MaturityHost<'_> {
        MaturityHost {
            storage: self,
            live: &self.live,
            clock: self,
        }
    }
}

impl Storage for MaturityAccess {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, wallet_core::Error> {
        if key != MATURITY_FILE {
            return Err(wallet_core::Error::storage("invalid STRK20 journal key"));
        }
        Directory(&self.dir).read(key)
    }

    fn write(&self, key: &str, value: &[u8]) -> Result<(), wallet_core::Error> {
        if key != MATURITY_FILE {
            return Err(wallet_core::Error::storage("invalid STRK20 journal key"));
        }
        Directory(&self.dir).write(key, value)
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), wallet_core::Error> {
        if (from, to) != (MATURITY_FILE, UNREADABLE_FILE) {
            return Err(wallet_core::Error::storage("invalid STRK20 journal key"));
        }
        Directory(&self.dir).rename(from, to)
    }
}

impl Clock for MaturityAccess {
    fn monotonic_ms(&self) -> u64 {
        self.clock.monotonic_ms()
    }

    fn boot_id(&self) -> String {
        self.clock.boot_id()
    }
}

/// Wallet deletion holds the maturity file lock before the session lock, as proof steps do.
pub(crate) fn remove(dir: &Path) {
    for name in [
        MATURITY_FILE,
        UNREADABLE_FILE,
        "strk20-maturity.v1.json.tmp",
    ] {
        let _ = std::fs::remove_file(dir.join(name));
    }
}
