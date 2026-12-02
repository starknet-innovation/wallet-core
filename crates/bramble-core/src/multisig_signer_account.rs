//! Adding a co-signer by account address (the extension's `getMultisigSignerAccount`, behind
//! `wallet.resolveMultisigSigner`): the read is `wallet_core::accounts::signer_account`; this
//! module holds one behind a mutex for UniFFI and passes Bramble's OpenZeppelin and Argent
//! classes (`OPENZEPPELIN_ACCOUNT_CLASS_HASH`, `ARGENT_ACCOUNT_CONTRACT.classHash`).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::accounts::signer_account::{self, SignerClasses};

use crate::account_catalog::{self, AccountFamily};
use crate::networks::NetworkId;
use crate::rpc_request::RpcRequest;
use crate::CoreError;

/// A participant's account and the Stark key it signs with, read from the chain. Public data.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MultisigSignerAccount {
    /// OpenZeppelin or Argent (Ready).
    pub family: AccountFamily,
    /// Canonical account address.
    pub address: String,
    /// Canonical Stark public key, the multisig signer key to add.
    pub public_key: String,
}

/// Reads the signer key of the account at an address, at one pinned block. A refusal
/// (undeployed, another account type, an Argent owner that is not a Stark key, a malformed
/// answer) comes back from `accept_response` as `InvalidInput` with the extension's sentence and
/// finishes the read; a failed or unreadable reply finishes it with no signer.
#[derive(uniffi::Object)]
pub struct MultisigSignerAccountRead {
    read: Mutex<signer_account::SignerAccountRead>,
}

impl MultisigSignerAccountRead {
    fn read(&self) -> MutexGuard<'_, signer_account::SignerAccountRead> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl MultisigSignerAccountRead {
    /// Starts a read of `address` on `network`. Any `BigInt` spelling of a non-zero felt is
    /// accepted; anything else is refused ("Invalid signer account address").
    #[uniffi::constructor]
    pub fn new(network: NetworkId, address: String) -> Result<Arc<Self>, CoreError> {
        let catalog = account_catalog::catalog();
        let classes = SignerClasses {
            open_zeppelin: catalog.open_zeppelin_class,
            argent: catalog.argent_default,
        };
        let read = signer_account::SignerAccountRead::new(network, &address, classes)?;
        Ok(Arc::new(Self {
            read: Mutex::new(read),
        }))
    }

    /// The next request, or `None` once decided.
    pub fn next_request(&self) -> Option<RpcRequest> {
        self.read().next_request()
    }

    /// Judges the pending response; any other id is refused and leaves the read pending. A
    /// refusal carries the extension's sentence and finishes the read.
    pub fn accept_response(&self, id: u64, body: String) -> Result<(), CoreError> {
        Ok(self.read().accept_response(id, &body)?)
    }

    /// The host could not complete the pending request.
    pub fn transport_failed(&self, id: u64) {
        self.read().transport_failed(id);
    }

    /// Whether the read has settled.
    pub fn finished(&self) -> bool {
        self.read().finished()
    }

    /// The account and its signer key, once found; `None` while pending, refused or unavailable.
    pub fn signer_account(&self) -> Option<MultisigSignerAccount> {
        self.read().signer().map(|found| MultisigSignerAccount {
            family: found.family,
            address: found.address,
            public_key: found.public_key,
        })
    }
}
