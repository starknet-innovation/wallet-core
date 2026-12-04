//! Connected sites: the wallet's own permissions screen (`wallet.connectedSites`,
//! `wallet.revokeOrigin` in the extension's `background/settings/origins-ops.ts`). A site's grant
//! lives in two stores, the vault's `originGrants` for vault accounts and the sealed side file for
//! multisigs (`dapp_multisig.rs`); the list merges them (`mergeConnectedSites`) and a revoke
//! removes the id, or the whole site, from both.
//!
//! The shape differs from the extension's `ConnectedSite` (`accountIds`, `multisigIds`,
//! `accountCount`): each site carries the entries its screen shows (`siteEntries`), so the apps
//! never split an id.

use starknet_wallet_core::dapp::grants::{without_origin_access, OriginGrant};
use starknet_wallet_core::history::explorer::account_id_address;
use starknet_wallet_core::js::num::utf16_cmp;

use crate::dapp_multisig;
use crate::dapp_session::DappSession;
use crate::vault_rules::{is_account_id, is_wallet_origin};
use crate::CoreError;

/// One account a connected site was given: a vault account or an Argent multisig.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConnectedAccount {
    pub id: String,
    /// The id's address half (`accountIdAddress`); show it through `account_label`.
    pub address: String,
    /// A multisig from the sealed side file, not a vault account.
    pub multisig: bool,
}

/// A site with a stored grant: its vault accounts in grant order, then its multisigs. For the
/// wallet's own screen only; a site never sees this list.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConnectedSite {
    pub origin: String,
    pub accounts: Vec<ConnectedAccount>,
}

/// `mergeConnectedSites` over `connectedSitesFromVault` and the ledger's `sites`: one row per
/// origin, vault ids first, in JavaScript string order of origin.
fn sites(vault: &[OriginGrant], multisig: &[OriginGrant]) -> Vec<ConnectedSite> {
    let mut merged: Vec<ConnectedSite> = Vec::new();
    // One sort at the end (`connected_sites` sorts each list too); stable, so ids keep their
    // grant order within a site.
    for (grants, is_multisig) in [(vault, false), (multisig, true)] {
        for grant in grants {
            let accounts = grant.account_ids.iter().map(|id| ConnectedAccount {
                id: id.clone(),
                address: account_id_address(id).to_owned(),
                multisig: is_multisig,
            });
            match merged.iter_mut().find(|site| site.origin == grant.origin) {
                Some(site) => site.accounts.extend(accounts),
                None => merged.push(ConnectedSite {
                    origin: grant.origin.clone(),
                    accounts: accounts.collect(),
                }),
            }
        }
    }
    merged.sort_by(|left, right| utf16_cmp(&left.origin, &right.origin));
    merged
}

fn invalid(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

#[uniffi::export]
impl DappSession {
    /// Every site the person has connected, whichever account is active. Passive: never renews.
    pub fn connected_sites(&self) -> Result<Vec<ConnectedSite>, CoreError> {
        let dir = self.wallet.data_dir();
        self.wallet.with_session(false, |session| {
            let multisig = dapp_multisig::site_grants(dir, session);
            Ok(sites(&session.payload.kept.origin_grants, &multisig))
        })
    }

    /// Disconnects `origin`, or only `account_id` (a vault account or a multisig) from it, and
    /// returns the list after it. An origin or id the site was not given changes nothing.
    /// Renews. The host then re-reads the open pages of `origin` (`docs/dapp-host.md`).
    pub fn revoke_origin(
        &self,
        origin: String,
        account_id: Option<String>,
    ) -> Result<Vec<ConnectedSite>, CoreError> {
        if !is_wallet_origin(&origin) {
            return Err(invalid("Invalid origin"));
        }
        let id = account_id.as_deref();
        if id.is_some_and(|id| !is_account_id(id)) {
            return Err(invalid("Invalid account id"));
        }
        let dir = self.wallet.data_dir();
        self.wallet.with_session(true, |session| {
            // Read before the vault write, so a side file that cannot be opened refuses with
            // nothing changed (the extension writes the vault first).
            let multisig = dapp_multisig::revoked(dir, session, &origin, id)?;
            if let Some(next) =
                without_origin_access(&session.payload.kept.origin_grants, &origin, id)
            {
                self.wallet.commit(session, |payload| {
                    payload.kept.origin_grants = next;
                    Ok(())
                })?;
            }
            // Ceiling: a side-file write that fails after the vault commit leaves the vault half
            // revoked, as the extension's two stores do; a retry finishes it.
            let multisig = match multisig {
                Some(revoked) => dapp_multisig::write_revoked(dir, session, revoked)?,
                None => dapp_multisig::site_grants(dir, session),
            };
            Ok(sites(&session.payload.kept.origin_grants, &multisig))
        })
    }
}
