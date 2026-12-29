//! Refreshing a saved shared account (`refreshMultisig`): the reconcile, the enrich, the stale
//! signed intents a refresh's read settles (audit A20), `settle` and the config staleness.

use std::sync::Arc;

use wallet_core::send::multisig_intent::ConfigSnapshot;
use wallet_core::send::multisig_reconcile::matches_chain;

use crate::ffi_nostr_multisig::{not_found, MultisigRecord};
use crate::multisig_rpc::{MultisigAuthorityRead, MultisigAuthorityStatus, MultisigStateRead};
use crate::multisig_signer_read::MultisigSignerRead;
use crate::multisig_store::{self, Record};
use crate::{multisig_constants, multisig_guard, CoreError, WalletCore};

#[uniffi::export]
impl WalletCore {
    /// The extension's `refreshMultisig` for a saved account, after a finished authority read of
    /// it. Only an `Available` read changes anything: this wallet's own accepted signer changes
    /// that lead to the chain's authority are taken up (`reconcileArgentCurrentConfig`); a
    /// deployment the chain matches becomes `currentConfig`, and an account with no keys is
    /// resolved as `add_multisig` resolves one; submitted intents settle from their activity rows;
    /// and open intents frozen on another authority are stored stale (`Config`), so no card
    /// offers Sign on them. A signer change nobody here proposed keeps the stored keys.
    /// `signers` (a finished `MultisigSignerRead` of the same read) helps only an account with no
    /// keys yet, as `enrichArgentAddressOnlyWatch` uses discovery; its `unsupported_signers` is
    /// the extension's `unsupported-signers` report whatever the account holds. `stale`, a
    /// finished `multisig_refresh_read` of the same multisig, settles after the reconcile the
    /// open intents whose nonce the account spent (`resolveConsumedNonceIntents`: one a
    /// co-signer sent leaves the waiting list as submitted), then its stale signed intents
    /// (`recoverStaleIntentsFor`); without it, they wait for the next action.
    #[uniffi::method(default(stale = None))]
    pub fn refresh_multisig(
        &self,
        read: Arc<MultisigAuthorityRead>,
        signers: Option<Arc<MultisigSignerRead>>,
        stale: Option<Arc<MultisigStateRead>>,
    ) -> Result<MultisigRecord, CoreError> {
        self.require_unlocked()?;
        let dir = self.data_dir();
        let id = multisig_store::record_id(read.network(), &read.address())?;
        let record = multisig_store::load(dir)?
            .records
            .into_iter()
            .find(|record| record.id == id)
            .ok_or_else(not_found)?;
        let (Some(MultisigAuthorityStatus::Available), Some((threshold, guids))) =
            (read.status(), read.authority())
        else {
            return self.view_by_id(&id);
        };
        let class = multisig_constants::argent_multisig_class();
        let chain = ConfigSnapshot::new(class, threshold, &guids);
        // Resolved before the hold, which it takes itself; only a record with no configuration
        // needs it, and the reconcile cannot give one a configuration.
        let joined = match multisig_store::stored_config(&record) {
            None => Some(self.resolve_joined(&read, &id, signers.as_deref())?),
            Some(_) => None,
        };
        let found = crate::multisig_tx_recover::refresh_lookups(&id, stale.as_deref())?;
        // Under the session, as every write to the file: the hold orders them; the maturity
        // file lock first, as every proof step takes it, for a recovered proof write.
        let _file = found.is_some().then(crate::privacy::maturity::lock_file);
        self.with_session(false, |_| {
            let record = multisig_guard::reconcile(dir, &record, &chain)?;
            match (multisig_store::stored_config(&record), joined) {
                (Some(stored), _) if record.current_config.is_none() => {
                    if matches_chain(&stored, &chain) {
                        // A lost compare-and-set race is fine: the extension ignores it too.
                        let _ = multisig_store::advance_config(dir, &id, &stored, stored.clone())?;
                    }
                }
                (None, Some((current_config, observed))) => {
                    let joined = Record {
                        current_config,
                        ..record.clone()
                    };
                    multisig_store::upsert_joined(dir, joined, observed)?;
                }
                _ => {}
            }
            if let Some(found) = &found {
                crate::multisig_tx_recover::settle_consumed_on_refresh(self, &record, found)?;
                crate::multisig_tx_recover::recover_on_refresh(self, &record, found)?;
            }
            multisig_guard::settle(dir, &id)?;
            multisig_guard::mark_config_stale(dir, &id, &chain)
        })?;
        self.view_by_id(&id)
    }
}
