//! Which Argent multisig the person presents to sites, and which sites it was connected to: the
//! extension's `selectedMultisigId` preference (`preferences-accounts.ts`) and its encrypted
//! multisig-origin ledger (`provider/multisig-grants.ts`, `dapp-account.ts`).
//!
//! A multisig id is not a vault account, so its grants never enter the vault (whose `originGrants`
//! name vault accounts only, and which the extension must still open). They live in one side file,
//! `multisig-dapp.json`, sealed under the vault's data key (`side_file`), with the selection beside
//! them: nothing here is readable while locked, which is the only time it matters. Its plaintext is
//! the extension's ledger document plus the selection:
//! `{"grants":[{"multisigIds":[..],"origin":..}],"schemaVersion":1,"selectedMultisigId":..}`.
//!
//! Reads fail closed. A missing file grants and selects nothing. A file that exists but cannot be
//! opened, or whose document does not validate, presents an unknown multisig with nothing granted:
//! the person may have moved sites to a multisig, so the vault account is never served again in
//! its place (the extension keeps the selection outside its ledger for the same effect). A writer
//! is refused on a file it cannot open (`GRANTS_UNREADABLE`), so a grant built from it never drops
//! every other site's; removing a multisig and clearing the selection overwrite it instead, so
//! the person is never stuck (nothing in it is readable to lose).
//!
//! Like the vault and the extension's ledger, the file has no anti-rollback: someone who can write
//! the app's storage can restore an older sealed copy of the same vault, bringing back grants
//! removed since. An accepted property, written down in `docs/dapp-host.md`.
//!
//! A selected multisig is presented only while the active account is on its network (its id is
//! `<network>:<address>`). It then replaces the active account for every site: requests see it,
//! and the vault account behind it is never served in its place.

use std::path::Path;

use serde::{Deserialize, Serialize};
use wallet_core::container::SealedPayload;
use wallet_core::dapp::grants::{with_origin_grant, without_origin_access, OriginGrant};
use wallet_core::dapp::DappAccount;
use wallet_core::side_file;

use crate::multisig_store::{self, Record};
use crate::multisig_tx_ops::refused;
use crate::vault_rules::{is_account_id, is_wallet_origin};
use crate::wallet::{Session, WalletCore};
use crate::{public_store, CoreError};

/// A presented multisig asked for something it has no lane for (`MULTISIG_REQUEST_UNAVAILABLE`).
pub(crate) const REQUEST_UNAVAILABLE: &str = "This multisig can't make this request.";

/// The sealed side file, beside `vault.json`.
pub const MULTISIG_DAPP_FILE: &str = "multisig-dapp.json";
const SCOPE: &str = "bramble.mobile.multisig-dapp.v1";
/// What a write reports when the file can't be opened (the extension's `GRANTS_UNREADABLE`).
const GRANTS_UNREADABLE: &str = "Couldn't read your connected sites. Try again.";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Grant {
    multisig_ids: Vec<String>,
    origin: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    grants: Vec<Grant>,
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected_multisig_id: Option<String>,
}

/// The decrypted state: each site's multisig grant, as vault-shaped grants so the vault's grant
/// rules (`granted_account`, `with_origin_grant`) apply unchanged, and the selection.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct MultisigDapp {
    pub(crate) grants: Vec<OriginGrant>,
    pub(crate) selected: Option<String>,
}

/// `parseDocument`: every origin a wallet origin and listed once, every grant naming at least one
/// account id; a selection that is an account id.
fn parse(document: Document) -> Option<MultisigDapp> {
    let grants = &document.grants;
    let ok = document.schema_version == 1
        && grants.iter().enumerate().all(|(index, grant)| {
            is_wallet_origin(&grant.origin)
                && !grant.multisig_ids.is_empty()
                && grant.multisig_ids.iter().all(|id| is_account_id(id))
                && grants[..index]
                    .iter()
                    .all(|other| other.origin != grant.origin)
        })
        && document
            .selected_multisig_id
            .as_deref()
            .is_none_or(is_account_id);
    ok.then(|| MultisigDapp {
        grants: document
            .grants
            .into_iter()
            .map(|grant| OriginGrant {
                account_ids: grant.multisig_ids,
                origin: grant.origin,
            })
            .collect(),
        selected: document.selected_multisig_id,
    })
}

fn unreadable() -> CoreError {
    CoreError::Storage {
        reason: GRANTS_UNREADABLE.into(),
    }
}

/// The file's state: empty when there is none, `Ok(None)` for a document that does not validate,
/// and an error for a file that cannot be read or opened.
fn load(dir: &Path, session: &Session) -> Result<Option<MultisigDapp>, CoreError> {
    let sealed =
        public_store::read::<SealedPayload>(dir, MULTISIG_DAPP_FILE).map_err(|_| unreadable())?;
    let Some(sealed) = sealed else {
        return Ok(Some(MultisigDapp::default()));
    };
    let lineage = &session.password_slot.lineage;
    let plain = side_file::open(&session.dek, lineage, SCOPE, &sealed).map_err(|_| unreadable())?;
    Ok(serde_json::from_slice::<Document>(&plain)
        .ok()
        .and_then(parse))
}

/// The state for a write: a document that does not validate is empty; a file that cannot be
/// opened is an error.
fn read(dir: &Path, session: &Session) -> Result<MultisigDapp, CoreError> {
    Ok(load(dir, session)?.unwrap_or_default())
}

/// Whether a write may replace a file it cannot use, or must refuse it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unreadable {
    Refuse,
    Overwrite,
}

/// Applies `change` to the state read for a write and seals the result, if it moved. With
/// `Overwrite`, a file that cannot be opened or does not validate is replaced from empty.
fn update(
    dir: &Path,
    session: &Session,
    unreadable: Unreadable,
    change: impl FnOnce(&mut MultisigDapp),
) -> Result<(), CoreError> {
    let (before, broken) = match load(dir, session) {
        Ok(Some(state)) => (state, false),
        Ok(None) => (MultisigDapp::default(), true),
        Err(_) if unreadable == Unreadable::Overwrite => (MultisigDapp::default(), true),
        Err(error) => return Err(error),
    };
    let mut next = before.clone();
    change(&mut next);
    if next == before && !broken {
        return Ok(());
    }
    seal(dir, session, &next)
}

/// Seals `state` as the side file.
fn seal(dir: &Path, session: &Session, state: &MultisigDapp) -> Result<(), CoreError> {
    let document = Document {
        grants: state
            .grants
            .iter()
            .map(|grant| Grant {
                multisig_ids: grant.account_ids.clone(),
                origin: grant.origin.clone(),
            })
            .collect(),
        schema_version: 1,
        selected_multisig_id: state.selected.clone(),
    };
    let failed = || CoreError::Storage {
        reason: format!("{MULTISIG_DAPP_FILE} not written"),
    };
    let plain = wallet_core::Zeroizing::new(serde_json::to_vec(&document).map_err(|_| failed())?);
    let lineage = &session.password_slot.lineage;
    let sealed = side_file::seal(&session.dek, lineage, SCOPE, &plain).map_err(|_| failed())?;
    public_store::write(dir, MULTISIG_DAPP_FILE, &sealed)
}

/// `multisigGrants.grant`: `origin` may see `multisig_id` (added once, the site moved last).
pub(crate) fn grant(
    dir: &Path,
    session: &Session,
    origin: &str,
    multisig_id: &str,
) -> Result<(), CoreError> {
    if !is_wallet_origin(origin) || !is_account_id(multisig_id) {
        return Err(refused("Invalid multisig grant"));
    }
    update(dir, session, Unreadable::Refuse, |state| {
        state.grants = with_origin_grant(&state.grants, origin, multisig_id);
    })
}

/// `removeAccount` and `clearRemovedSelection`: a removed multisig leaves every site and the
/// selection, so adding it again later reconnects nothing.
pub(crate) fn forget(dir: &Path, session: &Session, multisig_id: &str) -> Result<(), CoreError> {
    update(dir, session, Unreadable::Overwrite, |state| {
        for grant in &mut state.grants {
            grant.account_ids.retain(|id| id != multisig_id);
        }
        state.grants.retain(|grant| !grant.account_ids.is_empty());
        if state.selected.as_deref() == Some(multisig_id) {
            state.selected = None;
        }
    })
}

/// `multisigGrants.sites`: every site's multisig grant; nothing when the file cannot be used
/// (`readEncrypted` fails closed).
pub(crate) fn site_grants(dir: &Path, session: &Session) -> Vec<OriginGrant> {
    load(dir, session)
        .ok()
        .flatten()
        .map(|state| state.grants)
        .unwrap_or_default()
}

/// `multisigGrants.revoke`'s next state: `origin`'s grant without `multisig_id`, or without the
/// site, the selection kept; `None` when nothing changes. A document that does not validate
/// grants nothing and is left as it is, since rewriting it would drop the unknown selection that
/// keeps the vault account hidden. A file that cannot be opened is refused (`GRANTS_UNREADABLE`).
/// Write the state with `write_revoked`, under the same session hold.
pub(crate) fn revoked(
    dir: &Path,
    session: &Session,
    origin: &str,
    multisig_id: Option<&str>,
) -> Result<Option<MultisigDapp>, CoreError> {
    Ok(load(dir, session)?.and_then(|state| {
        let grants = without_origin_access(&state.grants, origin, multisig_id)?;
        Some(MultisigDapp { grants, ..state })
    }))
}

/// Seals a state `revoked` returned; returns its grants.
pub(crate) fn write_revoked(
    dir: &Path,
    session: &Session,
    state: MultisigDapp,
) -> Result<Vec<OriginGrant>, CoreError> {
    seal(dir, session, &state)?;
    Ok(state.grants)
}

/// A multisig presented on the active network: its record (`None` when the registry no longer
/// holds it, which grants nothing) and every site's multisig grant.
pub(crate) struct Presented {
    pub(crate) record: Option<Record>,
    pub(crate) grants: Vec<OriginGrant>,
}

impl Presented {
    /// What a site may be told about it (`toDappMultisigAccount`); `None` when it is gone.
    pub(crate) fn account(&self) -> Option<DappAccount> {
        self.record.as_ref().map(|record| DappAccount {
            id: record.id.clone(),
            address: record.address.clone(),
            network_id: record.network_id.clone(),
        })
    }
}

/// The multisig presented to sites now (`grantedDappAccounts`'s `selectedId` branch), or `None`
/// when the active account is the one presented. A file that exists but cannot be used presents
/// an unknown multisig with no record and nothing granted, never the active account.
pub(crate) fn presented(dir: &Path, session: &Session) -> Option<Presented> {
    let payload = &session.payload;
    let network = payload
        .active_account_id
        .as_deref()
        .and_then(|id| payload.record(id))?
        .network();
    let Some(state) = load(dir, session).ok().flatten() else {
        return Some(Presented {
            record: None,
            grants: Vec::new(),
        });
    };
    let selected = state.selected?;
    if !selected.starts_with(&format!("{}:", network.catalog_id())) {
        return None;
    }
    let record = multisig_store::load(dir).ok().and_then(|file| {
        file.records
            .into_iter()
            .find(|record| record.id == selected)
    });
    Some(Presented {
        record,
        grants: state.grants,
    })
}

/// Whether `origin` may still be served `account_id`. With a multisig presented, only that
/// multisig, and only while its grant still names the site; a vault account then never is
/// (`presentedMultisigBlocksSingleSigner`): a site the person now shows a multisig is never
/// served the vault account behind it. Otherwise the vault account's grant
/// (`origin_still_granted`). The wallet's own operations (`origin` `None`) pass.
pub(crate) fn still_granted(
    dir: &Path,
    session: &Session,
    account_id: &str,
    origin: Option<&str>,
) -> bool {
    let Some(site) = origin else {
        return true;
    };
    match presented(dir, session) {
        Some(multisig) => {
            multisig
                .account()
                .is_some_and(|account| account.id == account_id)
                && multisig.grants.iter().any(|grant| {
                    grant.origin == site && grant.account_ids.iter().any(|id| id == account_id)
                })
        }
        None => crate::dapp_strk20::origin_still_granted(&session.payload, account_id, origin),
    }
}

impl crate::dapp_session::DappSession {
    /// Whether a multisig is presented now; `false` while locked.
    pub(crate) fn presents_multisig(&self) -> bool {
        let dir = self.wallet.data_dir();
        self.wallet
            .with_session(false, |session| Ok(presented(dir, session).is_some()))
            .unwrap_or(false)
    }
}

#[uniffi::export]
impl WalletCore {
    /// Presents the saved multisig `multisig_id` to sites in place of the active account
    /// (`setSelectedMultisig`), or the active account again when `None`. It is presented while the
    /// active account is on its network; a site sees it only once it approves a connect card for
    /// it. Refused while locked, or for an id the registry does not hold.
    pub fn set_selected_multisig(&self, multisig_id: Option<String>) -> Result<(), CoreError> {
        if let Some(id) = &multisig_id {
            let held = multisig_store::load(self.data_dir())?
                .records
                .iter()
                .any(|record| record.id == *id);
            if !held {
                return Err(refused("Argent multisig not found"));
            }
        }
        // Clearing the selection may replace a file that cannot be used, so the person can
        // always get back to the active account.
        let unreadable = match multisig_id {
            None => Unreadable::Overwrite,
            Some(_) => Unreadable::Refuse,
        };
        self.with_session(true, |session| {
            update(self.data_dir(), session, unreadable, |state| {
                state.selected = multisig_id
            })
        })
    }

    /// The multisig selected for sites, whichever network is active; `None` presents the active
    /// account. Refused while locked.
    pub fn selected_multisig(&self) -> Result<Option<String>, CoreError> {
        self.with_session(
            false,
            |session| Ok(read(self.data_dir(), session)?.selected),
        )
    }
}
