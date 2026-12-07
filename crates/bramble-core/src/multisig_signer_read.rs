//! The `SignerLinked` read for shared accounts (`getArgentMultisigSignerPublicKeys`), behind a
//! mutex for UniFFI: `wallet_core::accounts::multisig_signers` builds the bodies and judges the
//! replies. Started from a finished `Available` authority read, it reads the chain's GUIDs only.
//! The keys it recovers never cross: `add_multisig` and `refresh_multisig` take them in, and the
//! host sees only the non-Stark signers, to report the extension's `unsupported-signers`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::accounts::multisig_signers::{self, SignerDiscovery};

pub use wallet_core::accounts::multisig_signers::{UnsupportedSigner, UnsupportedSignerKind};

use crate::multisig_rpc::{MultisigAuthorityRead, MultisigAuthorityStatus};
use crate::networks::NetworkId;
use crate::rpc_request::RpcRequest;
use crate::{multisig_constants, CoreError};

/// `ArgentUnsupportedSigner["type"]`.
#[uniffi::remote(Enum)]
pub enum UnsupportedSignerKind {
    Secp256k1,
    Secp256r1,
    Eip191,
    Webauthn,
}

/// `ArgentUnsupportedSigner`: a signer of the account this wallet never signs for.
#[uniffi::remote(Record)]
pub struct UnsupportedSigner {
    pub guid: String,
    pub kind: UnsupportedSignerKind,
}

/// Reads which Stark keys and other schemes an account linked for its current signers.
#[derive(uniffi::Object)]
pub struct MultisigSignerRead {
    read: Mutex<multisig_signers::SignerLinkedRead>,
}

impl MultisigSignerRead {
    fn read(&self) -> MutexGuard<'_, multisig_signers::SignerLinkedRead> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the finished read discovered for `authority`'s account and GUIDs; `None` while it is
    /// running, or when it was started for another account or signer set.
    pub(crate) fn discovery_for(
        &self,
        authority: &MultisigAuthorityRead,
    ) -> Option<SignerDiscovery> {
        let read = self.read();
        let (_, guids) = authority.authority()?;
        let same = read.network() == authority.network()
            && read.address() == authority.address()
            && read.signer_guids()
                == guids
                    .iter()
                    .map(crate::felt::canonical)
                    .collect::<Vec<_>>()
                    .as_slice();
        if same {
            read.discovery()
        } else {
            None
        }
    }
}

#[uniffi::export]
impl MultisigSignerRead {
    /// Starts a read of the account and signer GUIDs a finished `Available` authority read
    /// returned.
    #[uniffi::constructor]
    pub fn new(authority: Arc<MultisigAuthorityRead>) -> Result<Arc<Self>, CoreError> {
        let (Some(MultisigAuthorityStatus::Available), Some((_, guids))) =
            (authority.status(), authority.authority())
        else {
            return Err(CoreError::InvalidInput {
                reason: "multisig authority is unavailable".into(),
            });
        };
        let read = multisig_signers::SignerLinkedRead::new(
            authority.network(),
            &authority.address(),
            &guids,
            multisig_constants::argent_multisig_class(),
        )?;
        Ok(Arc::new(Self {
            read: Mutex::new(read),
        }))
    }

    /// The network this read targets.
    pub fn network(&self) -> NetworkId {
        self.read().network()
    }

    /// The next request to send, or `None` once the read is over.
    pub fn next_request(&self) -> Option<RpcRequest> {
        self.read().next_request()
    }

    /// Judges the response to the pending request. A body for any other id is refused and changes
    /// nothing; any refusal or malformed answer ends the read with nothing found.
    pub fn accept_response(&self, id: u64, body: String) -> Result<(), CoreError> {
        Ok(self.read().accept_response(id, &body)?)
    }

    /// The host could not complete the pending request: the read ends with nothing found.
    pub fn transport_failed(&self, id: u64) {
        self.read().transport_failed(id);
    }

    /// The account's signers this wallet never signs for, once the read is over (empty when it
    /// failed). Non-empty is the extension's `unsupported-signers` status.
    pub fn unsupported_signers(&self) -> Option<Vec<UnsupportedSigner>> {
        self.read()
            .discovery()
            .map(|found| found.unsupported_signers)
    }
}
