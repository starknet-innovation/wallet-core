//! `refreshMultisigStrk20` for a relay: a proof still in its window is kept; an expired one that
//! can never have gone out is forgotten, and the app reviews the same action again through
//! `prepare_multisig_strk20_private_send` or `_unshield`, which quotes afresh as `proveRelay`.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::send::maturity::MaturityScope;
use wallet_core::Felt;

use super::super::proof_steps::{Strk20ProofError, Strk20ProofStep};
use super::super::types::{PrivacyError, PrivacyReply};
use super::window::{Ids, Read, Window};
use super::{live_authority, maturity, refused, route_for, CoreError, Store};
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::{felt, WalletCore};

#[derive(uniffi::Object)]
pub struct Strk20ProofRefresh {
    core: Weak<WalletCore>,
    generation: u64,
    id: String,
    scope: MaturityScope,
    proving_block: u64,
    state: Mutex<Option<(Window, Ids)>>,
}

#[uniffi::export]
impl WalletCore {
    /// Checks this wallet's relay proof (a card with `refresh`). Refused once the relay
    /// accepted it: expiry alone never repeats a private action.
    pub fn refresh_multisig_strk20(
        self: Arc<Self>,
        id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<Strk20ProofRefresh>, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        let generation = self.lock_epoch.load(Ordering::SeqCst);
        self.with_session(false, |session| {
            let store = Store::load(self.data_dir())?;
            let row = store.get(&id)?;
            let auth = &row.authorization;
            let held = row
                .held
                .as_ref()
                .filter(|held| held.proved && auth.request.is_relayed())
                .ok_or_else(|| refused("STRK20 CallSet has no relay proof"))?;
            if held.submitted {
                return Err(refused("The relay already accepted this proof"));
            }
            let record = self.multisig_record(&auth.account_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(&self, &read, &record, &now_reading)?;
            let key = super::super::multisig_key::callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            auth.review(&record, &route, &authority, &key)?;
            let scope = felt::parse_canonical_non_zero(&record.address)
                .and_then(|address| MaturityScope::of(route.network, &address, route.pool))
                .ok_or_else(|| refused("invalid STRK20 scope"))?;
            Ok(Arc::new(Strk20ProofRefresh {
                core: Arc::downgrade(&self),
                generation,
                id: id.clone(),
                scope,
                proving_block: held.proving_block,
                state: Mutex::new(Some((Window::Start, Ids(1 << 40)))),
            }))
        })
    }
}

#[uniffi::export]
impl Strk20ProofRefresh {
    /// Start with `PrivacyReply::Start`, then return the reply to each requested read. `None`:
    /// the proof can still be sent. `HeldProofExpired`: it expired and was forgotten; review the
    /// action again to prove it afresh.
    pub fn advance(
        &self,
        reply: PrivacyReply,
    ) -> Result<Option<Strk20ProofStep>, Strk20ProofError> {
        let _file = maturity::lock_file();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (window, mut ids) = state.take().ok_or(PrivacyError::PlanClosed)?;
        let core = self
            .core
            .upgrade()
            .filter(|core| core.session_generation() == Some(self.generation))
            .ok_or(PrivacyError::Locked)?;
        let now = core.now().monotonic_ms;
        let pool: Felt = self.scope.pool;
        match window.advance(&reply, (now, &mut ids), &pool, self.proving_block)? {
            Read::Ask(window, step) => {
                *state = Some((window, ids));
                Ok(Some(*step))
            }
            Read::Fresh => Ok(None),
            Read::Expired => {
                // A relay in flight holds the scope; its proof is not this check's to drop.
                let access = maturity::MaturityAccess::new(&core);
                if access.host().live.is_live(&self.scope) {
                    return Err(Strk20ProofError::Refused);
                }
                Store::load(core.data_dir())
                    .and_then(|mut store| store.forget_proved(core.data_dir(), &self.id))
                    .map_err(|_| Strk20ProofError::Refused)?;
                Err(Strk20ProofError::HeldProofExpired)
            }
        }
    }
}
