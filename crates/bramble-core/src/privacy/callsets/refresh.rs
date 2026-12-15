//! `refreshMultisigStrk20`: a proof still in its window is kept; an expired one that can never
//! have gone out is forgotten, and the app prepares the same action again (`prepare_multisig_
//! strk20_private_send`, `_unshield`, `_registration` or `_shield`), which proves afresh. An
//! account action's frozen intent is first marked stale for the proof (`retireIntent`), so the
//! signatures collected on its hash no longer apply.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::send::maturity::MaturityScope;
use wallet_core::send::multisig_intent::{IntentState, StaleReason};
use wallet_core::send::multisig_stale::ALREADY_SENT;
use wallet_core::Felt;

use super::super::proof_steps::{Strk20ProofError, Strk20ProofStep};
use super::super::types::{PrivacyError, PrivacyReply};
use super::window::{Ids, Read, Window};
use super::{live_authority, maturity, refused, route_for, CoreError, Store};
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::{felt, WalletCore};

/// The extension's `REFRESHABLE`: states in which the transaction cannot have been broadcast.
fn refreshable(intent: &wallet_core::send::multisig_intent::SigningIntent) -> bool {
    matches!(
        intent.state,
        IntentState::Collecting | IntentState::Ready | IntentState::Stale
    )
}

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
    /// Checks this wallet's proof (a card with `refresh`), named by its CallSet id or by the id of
    /// the account intent it was proposed as. Refused once the relay accepted it or the intent was
    /// sent: expiry alone never repeats a private action.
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
            let row = match store.rows.iter().find(|row| {
                row.held
                    .as_ref()
                    .is_some_and(|held| held.intent.as_deref() == Some(id.as_str()))
            }) {
                Some(row) => row,
                None => store.get(&id)?,
            };
            let auth = &row.authorization;
            let held = row
                .held
                .as_ref()
                .filter(|held| held.proved)
                .ok_or_else(|| refused("STRK20 CallSet has no proof"))?;
            if held.submitted {
                return Err(refused("The relay already accepted this proof"));
            }
            if super::proposed_intent(self.data_dir(), row)?.is_some_and(|i| !refreshable(&i)) {
                return Err(refused(ALREADY_SENT));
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
                id: auth.id.clone(),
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
                // `retireIntent`: the intent the proof names now (a proposal since this check
                // opened may have moved it) is marked stale before the proof is dropped; a
                // refused mark stops.
                let dir = core.data_dir();
                let refused = |_| Strk20ProofError::Refused;
                let mut store = Store::load(dir).map_err(refused)?;
                let intent = match store.get(&self.id) {
                    Ok(row) => super::proposed_intent(dir, row).map_err(refused)?,
                    Err(_) => None,
                };
                match intent {
                    Some(intent) if refreshable(&intent) => {
                        crate::multisig_intents::upsert(
                            dir,
                            &intent.marked_stale(StaleReason::Proof),
                        )
                        .map_err(refused)?;
                    }
                    Some(_) => return Err(Strk20ProofError::Refused),
                    None => {}
                }
                store.forget_proved(dir, &self.id).map_err(refused)?;
                Err(Strk20ProofError::HeldProofExpired)
            }
        }
    }
}
