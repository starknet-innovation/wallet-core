//! Whether the pinned Argent Multisig 0.2 class is declared on a network, as a sans-IO read (the
//! extension's `isArgentMultisigClassDeclared`): the read is
//! `wallet_core::accounts::multisig_declared`; this module holds one behind a mutex for UniFFI and
//! passes Bramble's pinned class and its compiled class hash.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wallet_core::accounts::multisig_declared;
use wallet_core::Felt;

use crate::networks::NetworkId;
use crate::rpc_request::RpcRequest;
use crate::{multisig_constants, CoreError};

/// Bramble's `ARGENT_MULTISIG_CONTRACT.compiledClassHash` (`account-contracts.ts`), restated
/// until `generated/multisig.json` carries it (`argentMultisig.compiledClassHash`, which wins
/// once present). `tests/class_declared.rs` holds whichever is used to the pinned CASM.
const ARGENT_MULTISIG_COMPILED_CLASS_HASH: &str =
    "0x010972dc21f31635a6e90d524295e4e356a565e21dd1dbe986c476dbe9d0f8c9";

/// Whether the pinned Argent Multisig 0.2 class is declared on a network, with the pinned CASM.
/// Only a class-not-found answer (JSON-RPC 28, or "class hash not found") means `false`. As the
/// extension, the declared CASM is re-hashed: `accept_response` refuses one that does not hash
/// ("Declared Argent multisig class is malformed") or hashes to another compiled class hash
/// ("Declared Argent multisig class does not match the stable pin"), and the read settles unknown.
#[derive(uniffi::Object)]
pub struct ClassDeclaredRead {
    read: Mutex<multisig_declared::ClassDeclaredRead>,
}

impl ClassDeclaredRead {
    fn read(&self) -> MutexGuard<'_, multisig_declared::ClassDeclaredRead> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[expect(
    clippy::expect_used,
    reason = "a literal felt, or the bundled catalog's, checked when it loads"
)]
fn compiled_class_hash() -> Felt {
    let generated = multisig_constants::get()
        .argent_multisig
        .compiled_class_hash
        .as_deref();
    wallet_core::felt::parse(generated.unwrap_or(ARGENT_MULTISIG_COMPILED_CLASS_HASH))
        .expect("pinned compiled class hash")
}

#[uniffi::export]
impl ClassDeclaredRead {
    /// Starts a class-declared read on `network`.
    #[uniffi::constructor]
    pub fn new(network: NetworkId) -> Arc<Self> {
        Arc::new(Self {
            read: Mutex::new(multisig_declared::ClassDeclaredRead::new(
                network,
                multisig_constants::argent_multisig_class(),
                compiled_class_hash(),
            )),
        })
    }

    /// The next request, or `None` once decided.
    pub fn next_request(&self) -> Option<RpcRequest> {
        self.read().next_request()
    }

    /// Judges the pending response; any other id is refused. A declared CASM that is malformed or
    /// not the pinned one is refused with the extension's text, and the read is finished.
    pub fn accept_response(&self, id: u64, body: String) -> Result<(), CoreError> {
        Ok(self.read().accept_response(id, &body)?)
    }

    /// The host could not complete the pending request.
    pub fn transport_failed(&self, id: u64) {
        self.read().transport_failed(id);
    }

    /// Whether the read has settled (including as unavailable).
    pub fn finished(&self) -> bool {
        self.read().finished()
    }

    /// `Some(declared)` once known; `None` while pending or when the network was unavailable.
    pub fn declared(&self) -> Option<bool> {
        self.read().declared()
    }
}
