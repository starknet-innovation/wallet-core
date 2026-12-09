//! Home's read-only flag for one vault account (`wallet.accountSignability`), behind a mutex for
//! UniFFI: `wallet_core::accounts::signability` builds the bodies and judges the replies, and the
//! host drives it as every chain read (`next_request`, `accept_response`, `transport_failed`).
//! Passive: starting one never renews the idle window, and nothing it reads is secret.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::accounts::signability::SignabilityRead;

pub use wallet_core::accounts::signability::{
    ReadOnlyReason, RecoveryStage, RecoveryState, Signability,
};

use crate::rpc_request::RpcRequest;
use crate::send::types::SendError;
use crate::send::wallet_ext::Use;
use crate::wallet::WalletCore;
use crate::CoreError;

/// Why an account is read-only.
#[uniffi::remote(Enum)]
pub enum ReadOnlyReason {
    Undeployed,
    Braavos,
    Guardian,
    StrongSigner,
    OwnerChanged,
    OwnerType,
    Release,
}

/// A Ready guardian removal's stage, or why it is unavailable.
#[uniffi::remote(Enum)]
pub enum RecoveryStage {
    BackupGuardian,
    BackupUnknown,
    Pending,
    Ready,
    Expired,
    OwnerEscape,
    GuardianChange,
}

/// Where a recoverable restriction's removal stands (`AccountRecoveryState`).
#[uniffi::remote(Record)]
pub struct RecoveryState {
    pub delay_seconds: u64,
    pub expires_at: Option<u64>,
    pub pending_until: Option<u64>,
    pub stage: Option<RecoveryStage>,
}

/// The Home flag's verdict.
#[uniffi::remote(Record)]
pub struct Signability {
    pub read_only: bool,
    pub reason: Option<ReadOnlyReason>,
    pub recovery: Option<RecoveryState>,
}

/// One account's signability read.
#[derive(uniffi::Object)]
pub struct AccountSignabilityRead {
    read: Mutex<SignabilityRead>,
}

impl AccountSignabilityRead {
    fn read(&self) -> MutexGuard<'_, SignabilityRead> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl AccountSignabilityRead {
    /// The next request to send, or `None` once the read is over.
    pub fn next_request(&self) -> Option<RpcRequest> {
        self.read().next_request()
    }

    /// Judges the response to the pending request. A body for any other id is refused and
    /// changes nothing.
    pub fn accept_response(&self, id: u64, body: String) -> Result<(), CoreError> {
        Ok(self.read().accept_response(id, &body)?)
    }

    /// The host could not complete the pending request.
    pub fn transport_failed(&self, id: u64) {
        self.read().transport_failed(id);
    }

    /// The verdict, once the read is over.
    pub fn verdict(&self) -> Option<Signability> {
        self.read().verdict()
    }
}

#[uniffi::export]
impl WalletCore {
    /// Starts Home's signability read for the vault account `account_id`. Passive.
    pub fn account_signability(
        &self,
        account_id: String,
    ) -> Result<Arc<AccountSignabilityRead>, SendError> {
        let planned = self.plan_account_for(&account_id, Use::Read)?;
        // `isDeployableBraavos`: the record's class is the one this wallet deploys.
        let deployable = planned.account.deployment.is_some();
        Ok(Arc::new(AccountSignabilityRead {
            read: Mutex::new(SignabilityRead::new(&planned.account, deployable)),
        }))
    }
}
