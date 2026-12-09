//! Adding more of the wallet's own accounts after onboarding (`docs/PLAN.md` A15): the
//! extension's "Find my other accounts", `wallet.importOwnAccounts` (`handleImportOwnAccounts` in
//! `background/routing/account-creation-handlers.ts`) over the founding-phrase path of
//! `importSeedVaultAccounts` (`vault/src/service/recovery.ts`). The host runs the same scan as at
//! first run (`recovery_scan_next`, whose rows already here are `already_added`) and passes back
//! coordinates, and a pick found by address also its address (`AddressLookup`, re-run just
//! before this write); every record's key, class and salt are re-derived here from the vault's
//! own phrase.

use crate::account_store::push_active;
use crate::networks::NetworkId;
use crate::recovery::{derive_selections, RecoverySelection};
use crate::recovery_scan::proofs;
use crate::vault_provenance::Origin;
use crate::wallet::WalletCore;
use crate::wallet_accounts::{render, AccountRecord};
use crate::CoreError;

fn invalid(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

#[uniffi::export]
impl WalletCore {
    /// Adds the chosen coordinates of the wallet's own phrase to an unlocked wallet that already
    /// has accounts, in one vault write. Each is re-derived here, recorded `imported` (as the
    /// extension's seed import stamps every account it adds, its own phrase's included), and the
    /// first becomes active. Returns the added accounts in selection order.
    ///
    /// Refuses (`InvalidInput`, nothing written) a wallet with no phrase ("this wallet has no
    /// recovery phrase to scan"), a wallet still finding its accounts ("finish finding your
    /// accounts first": that is `restore_recovered_accounts`), 0 or more than 40 selections or a
    /// malformed one ("invalid recovery account selection"), a repeated coordinate ("duplicate
    /// recovery account selection"), two that place one address ("recovery accounts resolve to a
    /// duplicate address"), any account the vault already holds, kept records included ("account
    /// already exists"), and the record limit ("account limit reached"). Ends the scan. Renews.
    pub fn import_own_accounts(
        &self,
        network: NetworkId,
        selections: Vec<RecoverySelection>,
    ) -> Result<Vec<AccountRecord>, CoreError> {
        // Read before the session hold: a host clock may call back into the core (audit M3).
        let now = self.now();
        self.with_session(true, |session| {
            if session.payload.mnemonic.is_none() {
                return Err(invalid("this wallet has no recovery phrase to scan"));
            }
            if session.payload.recovery_pending() {
                return Err(invalid("finish finding your accounts first"));
            }
            let records = derive_selections(
                &session.payload,
                network,
                &selections,
                proofs(&session.scan),
                &now,
            )?;
            let ids: Vec<String> = records.iter().map(|record| record.id.clone()).collect();
            self.commit(session, |payload| {
                for record in records {
                    push_active(payload, record, None, Some(Origin::Imported))?;
                }
                // `activeAccountId = derived[0]`: `push_active` leaves the last one active.
                payload.active_account_id = ids.first().cloned();
                Ok(())
            })?;
            session.scan = None;
            let payload = &session.payload;
            ids.iter()
                .map(|id| {
                    payload
                        .record(id)
                        .map(|record| render(payload, record))
                        .ok_or_else(|| invalid("unknown account"))
                })
                .collect()
        })
    }
}
