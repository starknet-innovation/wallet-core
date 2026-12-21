//! The receive screen's class check for one vault account (`wallet.verifyClassHash`): whether the
//! contract at the record's address runs the record's class. The read is
//! `wallet_core::accounts::class_verify`; this module holds one behind a mutex for UniFFI, driven
//! by the host as every chain read (`next_calls`, `accept`, `restart` on the next endpoint).
//! Passive: starting one never renews the idle window, and nothing it reads is secret.
//!
//! As the extension, the expected class is the record's own `classHash`, so an account upgraded
//! in place reads as `Mismatch`. Any vault record mobile operates is checked; a kept one and a
//! saved multisig are not vault accounts here ("unknown account").

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::accounts::class_verify::ClassVerifyRead;

pub use wallet_core::accounts::class_verify::ClassVerification;

use crate::history::events::ScanStep;
use crate::portfolio::wire::{RpcReply, RpcRequest};
use crate::wallet::WalletCore;
use crate::CoreError;

/// The extension's `ClassHashVerification`.
#[uniffi::remote(Enum)]
pub enum ClassVerification {
    Verified {
        on_chain_class_hash: String,
    },
    Mismatch {
        expected_class_hash: String,
        on_chain_class_hash: String,
    },
    Undeployed,
    Unreachable,
}

/// One account's class check.
#[derive(uniffi::Object)]
pub struct AccountClassVerify {
    read: Mutex<ClassVerifyRead>,
}

impl AccountClassVerify {
    fn read(&self) -> MutexGuard<'_, ClassVerifyRead> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl AccountClassVerify {
    /// The call to send now to an endpoint of the account's network; empty while waiting for
    /// its reply or when done.
    pub fn next_calls(&self) -> Vec<RpcRequest> {
        self.read().next_calls()
    }

    /// Judges one reply. `Transport`: `restart` on the next endpoint; with none left, `finish`.
    pub fn accept(&self, reply: RpcReply) -> ScanStep {
        self.read().accept(reply)
    }

    /// Discards the read so it replays on another endpoint.
    pub fn restart(&self) {
        self.read().restart();
    }

    /// The verdict: `Unreachable` while unfinished or once every endpoint failed, never
    /// `Verified`. A node's refusal is `Rpc`, a failed check the screen must not show as benign.
    pub fn finish(&self) -> Result<ClassVerification, CoreError> {
        Ok(self.read().finish()?)
    }
}

#[uniffi::export]
impl WalletCore {
    /// Starts the class check for the vault account `account_id` on its network. Passive.
    pub fn verify_account_class(
        &self,
        account_id: String,
    ) -> Result<Arc<AccountClassVerify>, CoreError> {
        let read = self.with_session(false, |session| {
            let record =
                session
                    .payload
                    .record(&account_id)
                    .ok_or_else(|| CoreError::InvalidInput {
                        reason: "unknown account".into(),
                    })?;
            Ok(ClassVerifyRead::new(&record.address, &record.class_hash)?)
        })?;
        Ok(Arc::new(AccountClassVerify {
            read: Mutex::new(read),
        }))
    }
}
