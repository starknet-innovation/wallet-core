//! Resolve a stored account and route before opening a proof session.

use std::sync::Arc;

use wallet_core::privacy::{self, config::Route};
use wallet_core::send::maturity::MaturityScope;
use wallet_core::send::maturity_store::release_pending_write;

use super::config;
use super::maturity::{self, MaturityAccess};
use super::proof_session::Strk20ProofSession;
use super::proof_steps::Strk20ProofError;
use super::shield::Shield;
use super::types::PrivacyError;
use super::Strk20Write;
use crate::send::types::SendError;
use crate::send::wallet_ext::{PlanAccount, Use};
use crate::{CoreError, WalletCore};

pub(super) fn account_scope(
    core: &WalletCore,
    account_id: &str,
) -> Result<(PlanAccount, Route, MaturityScope), PrivacyError> {
    let acting = core
        .plan_account_for(account_id, Use::Sign)
        .map_err(|error| match error {
            SendError::Locked => PrivacyError::Locked,
            _ => PrivacyError::UnknownAccount,
        })?;
    if acting.device.is_some() {
        return Err(PrivacyError::LedgerAccount);
    }
    // Use the bundled route for proofs. The discovery override belongs to the read plan.
    let route = privacy::config::route_for(&config::routing().routes, acting.network)
        .cloned()
        .ok_or(PrivacyError::NotConfigured)?;
    let scope = MaturityScope::of(acting.network, &acting.account.address, route.pool)
        .ok_or(PrivacyError::UnknownAccount)?;
    Ok((acting, route, scope))
}

#[uniffi::export]
impl WalletCore {
    /// Prepares a registration of this account's scoped viewing public key. Run it after the
    /// person starts activation, then show and confirm the resulting transfer review.
    pub fn prepare_strk20_registration(
        self: Arc<Self>,
        account_id: String,
    ) -> Result<Arc<Strk20ProofSession>, Strk20ProofError> {
        if !self.strk20_allows(Strk20Write::Register) {
            return Err(Strk20ProofError::Refused);
        }
        let (acting, route, scope) = account_scope(&self, &account_id)?;
        Strk20ProofSession::open(&self, acting, route, &scope, None)
    }

    /// Prepare a shield. A missing recipient credits this account. A self-shield can ask the
    /// sponsor before review. Answer its quote through the proof session's `answer_sponsor_quote`.
    pub fn prepare_strk20_shield(
        self: Arc<Self>,
        account_id: String,
        token_address: String,
        amount: String,
        recipient: Option<String>,
    ) -> Result<Arc<Strk20ProofSession>, Strk20ProofError> {
        // Before `Shield::new`, which derives the viewing key.
        if !self.strk20_allows(Strk20Write::Shield) {
            return Err(Strk20ProofError::Refused);
        }
        let (acting, route, scope) = account_scope(&self, &account_id)?;
        let shield = Shield::new(
            &self,
            &acting,
            &route,
            &token_address,
            &amount,
            recipient.as_deref(),
        )?;
        Strk20ProofSession::open(&self, acting, route, &scope, Some(shield))
    }

    /// Call only after the person confirms that an earlier private transaction may still land.
    /// Returns whether a journal entry was cleared. A live preparation or send refuses this.
    pub fn unlock_strk20_pending_write(
        &self,
        account_id: String,
    ) -> Result<bool, Strk20ProofError> {
        let _file = maturity::lock_file();
        let (acting, _, scope) = account_scope(self, &account_id)?;
        let access = MaturityAccess::new(self);
        let host = access.host();
        self.with_session(false, |_| {
            if self.lock_epoch.load(std::sync::atomic::Ordering::SeqCst) != acting.generation {
                return Err(CoreError::Locked);
            }
            Ok(release_pending_write(host.storage, host.live, &scope))
        })
        .map_err(|_| PrivacyError::Locked)?
        .map_err(Into::into)
    }
}
