//! `FeatureFlags`: Bramble's flag client for the apps (`wallet-core`'s `flags::FlagClient` over
//! the app's data directory). The app calls `refresh` on foreground and every 30 minutes while in
//! the foreground (forced), performs the request exactly as described, hands the outcome to
//! `answer`, and reads `snapshot` to show or hide a journey's entry.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::flags::FlagClient;
pub use wallet_core::flags::FlagSource;

use crate::files::Directory;
use crate::flags::FLAG_POLICY;
use crate::portfolio::wire::{HttpOutcome, HttpRequest};

/// Where a snapshot's values came from.
#[uniffi::remote(Enum)]
pub enum FlagSource {
    /// No current document applies (an expired one's kills still show in `flags`).
    Bundled,
    /// A verified, unexpired document applies.
    Remote,
}

/// Every flag Bramble knows, and where the values came from. Carries no identifier.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FeatureFlagSnapshot {
    pub flags: HashMap<String, bool>,
    /// Overridable flags a remote kill pins off (none today: no flag allows an override).
    pub killed: Vec<String>,
    /// The applied document's sequence, while one applies.
    pub sequence: Option<u64>,
    pub source: FlagSource,
}

/// The flag client; its state is `feature-flags.json` and `feature-flag-bucket.json` in the data
/// directory.
#[derive(uniffi::Object)]
pub struct FeatureFlags {
    dir: PathBuf,
    client: Mutex<FlagClient>,
}

impl FeatureFlags {
    fn client(&self) -> MutexGuard<'_, FlagClient> {
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl FeatureFlags {
    #[uniffi::constructor]
    pub fn new(data_dir: String) -> Arc<Self> {
        Arc::new(Self {
            dir: PathBuf::from(data_dir),
            client: Mutex::new(FlagClient::new(FLAG_POLICY)),
        })
    }

    /// The one GET to make, or `None` when the last check is under 30 minutes old (unless
    /// `force`), a request is outstanding, or the stored state cannot be read. No cookies, no
    /// referrer, no redirects.
    pub fn refresh(&self, now_ms: f64, force: bool) -> Option<HttpRequest> {
        self.client().refresh(&Directory(&self.dir), now_ms, force)
    }

    /// Takes the reply: `accepted`, `unreachable`, or the extension's refusal reason
    /// (`bad-signature`, `rollback`, ...), for diagnostics only.
    pub fn answer(&self, outcome: HttpOutcome, now_ms: f64) -> String {
        self.client()
            .answer(&Directory(&self.dir), &outcome, now_ms)
            .to_owned()
    }

    /// Every flag for the active chain (`SN_MAIN`, `SN_SEPOLIA`, or `None`); mobile passes no
    /// `version`.
    pub fn snapshot(
        &self,
        chain: Option<String>,
        version: Option<String>,
        now_ms: f64,
    ) -> FeatureFlagSnapshot {
        let snapshot = self.client().snapshot(
            &Directory(&self.dir),
            chain.as_deref(),
            version.as_deref(),
            now_ms,
        );
        FeatureFlagSnapshot {
            flags: snapshot.flags.into_iter().collect(),
            killed: snapshot.killed,
            sequence: snapshot.sequence,
            source: snapshot.source,
        }
    }
}
