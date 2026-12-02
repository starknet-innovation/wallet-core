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
//! Reads fail closed: a missing file, or one whose document does not validate, grants nothing and
//! selects nothing; one that cannot be opened grants nothing to a reader and refuses a writer
//! (`GRANTS_UNREADABLE`), so a write built from it can never drop every other site's grant.
//!
//! A selected multisig is presented only while the active account is on its network (its id is
//! `<network>:<address>`). It then replaces the active account for every site: requests see it,
//! and the vault account behind it is never served in its place.

use std::path::Path;

use serde::{Deserialize, Serialize};
use wallet_core::container::SealedPayload;
use wallet_core::dapp::grants::{with_origin_grant, OriginGrant};
use wallet_core::dapp::DappAccount;
use wallet_core::dapp::WalletRpcError;
use wallet_core::send::calls::Call;
use wallet_core::send::multisig_invoke::{
    MAX_CALLS, MAX_CALL_CALLDATA_FELTS, MAX_TOTAL_CALLDATA_FELTS,
};
use wallet_core::side_file;

use crate::dapp_session::{error, DappReply};
use crate::multisig_store::{self, Record};
use crate::multisig_tx_ops::refused;
use crate::networks::NetworkId;
use crate::vault_rules::{is_account_id, is_wallet_origin};
use crate::wallet::{Session, WalletCore};
use crate::{felt, public_store, CoreError};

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

/// The state for a write: none on disk, or a document that does not validate, is empty; a file
/// that cannot be opened is an error.
fn read(dir: &Path, session: &Session) -> Result<MultisigDapp, CoreError> {
    let sealed =
        public_store::read::<SealedPayload>(dir, MULTISIG_DAPP_FILE).map_err(|_| unreadable())?;
    let Some(sealed) = sealed else {
        return Ok(MultisigDapp::default());
    };
    let lineage = &session.password_slot.lineage;
    let plain = side_file::open(&session.dek, lineage, SCOPE, &sealed).map_err(|_| unreadable())?;
    Ok(serde_json::from_slice::<Document>(&plain)
        .ok()
        .and_then(parse)
        .unwrap_or_default())
}

/// The state for a reader: anything unreadable grants and selects nothing.
pub(crate) fn current(dir: &Path, session: &Session) -> MultisigDapp {
    read(dir, session).unwrap_or_default()
}

/// Applies `change` to the state read for a write and seals the result, if it moved.
fn update(
    dir: &Path,
    session: &Session,
    change: impl FnOnce(&mut MultisigDapp),
) -> Result<(), CoreError> {
    let before = read(dir, session)?;
    let mut next = before.clone();
    change(&mut next);
    if next == before {
        return Ok(());
    }
    let document = Document {
        grants: next
            .grants
            .into_iter()
            .map(|grant| Grant {
                multisig_ids: grant.account_ids,
                origin: grant.origin,
            })
            .collect(),
        schema_version: 1,
        selected_multisig_id: next.selected,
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
    update(dir, session, |state| {
        state.grants = with_origin_grant(&state.grants, origin, multisig_id);
    })
}

/// `removeAccount` and `clearRemovedSelection`: a removed multisig leaves every site and the
/// selection, so adding it again later reconnects nothing.
pub(crate) fn forget(dir: &Path, session: &Session, multisig_id: &str) -> Result<(), CoreError> {
    update(dir, session, |state| {
        for grant in &mut state.grants {
            grant.account_ids.retain(|id| id != multisig_id);
        }
        state.grants.retain(|grant| !grant.account_ids.is_empty());
        if state.selected.as_deref() == Some(multisig_id) {
            state.selected = None;
        }
    })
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
/// when the active account is the one presented.
pub(crate) fn presented(dir: &Path, session: &Session) -> Option<Presented> {
    let payload = &session.payload;
    let network = payload
        .active_account_id
        .as_deref()
        .and_then(|id| payload.record(id))?
        .network();
    let state = current(dir, session);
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

/// `origin_still_granted` for a vault account signing for `origin`, and no multisig presented in
/// its place (`presentedMultisigBlocksSingleSigner`): a site the person now shows a multisig is
/// never served the vault account behind it. The wallet's own operations (`origin` `None`) pass.
pub(crate) fn vault_still_granted(
    dir: &Path,
    session: &Session,
    account_id: &str,
    origin: Option<&str>,
) -> bool {
    origin.is_none()
        || (presented(dir, session).is_none()
            && crate::dapp_strk20::origin_still_granted(&session.payload, account_id, origin))
}

/// `MULTISIG_PROPOSAL_CALL_LIMIT`.
const PROPOSAL_CALL_LIMIT: &str =
    "This multisig can't propose more than 16 calls in one transaction.";
/// `MULTISIG_PROPOSAL_CALLDATA_LIMIT`.
const PROPOSAL_CALLDATA_LIMIT: &str =
    "This multisig can't propose that much calldata in one transaction.";

/// `frozenMultisigProposalRefusal`: a higher threshold freezes the calls into an intent, which
/// cannot hold more than `ARGENT_MULTISIG_INVOKE_LIMITS`. Counts calls and calldata only.
fn proposal_refusal(calls: &[Call]) -> Option<&'static str> {
    if calls.len() > MAX_CALLS {
        return Some(PROPOSAL_CALL_LIMIT);
    }
    let mut total = 0;
    for call in calls {
        total += call.calldata.len();
        if call.calldata.len() > MAX_CALL_CALLDATA_FELTS || total > MAX_TOTAL_CALLDATA_FELTS {
            return Some(PROPOSAL_CALLDATA_LIMIT);
        }
    }
    None
}

impl crate::dapp_session::DappSession {
    /// A presented multisig's answer to `wallet_addInvokeTransaction`, refused before any card;
    /// `None` when no multisig is presented, leaving the single-signer lane to run. In the
    /// extension's order (`maybeQueueMultisigInvoke`): the grant (its loss, or a lock, is
    /// UNKNOWN_ERROR, and the vault account behind it is never served instead), a higher
    /// threshold's intent budget, then the self-call refusal. The core has no multisig submission
    /// lane yet, so every batch that passes is refused with `REQUEST_UNAVAILABLE`.
    pub(crate) fn multisig_invoke(&self, origin: &str, calls: &[Call]) -> Option<DappReply> {
        let dir = self.wallet.data_dir();
        let gated = self.with_site(origin, NetworkId::Mainnet, false, |site, session| {
            let Some(multisig) = session.and_then(|session| presented(dir, session)) else {
                return Ok(None);
            };
            let account = site.granted().zip(multisig.record);
            Ok(Some(account.map(|(_, record)| record)))
        });
        let record = match gated {
            Ok(None) => return None,
            Ok(Some(Some(record))) => record,
            Ok(Some(None)) | Err(_) => return Some(error(WalletRpcError::unknown_error())),
        };
        let threshold = record
            .current_config
            .as_ref()
            .map_or(0, |config| config.threshold);
        let budget = (threshold > 1).then(|| proposal_refusal(calls)).flatten();
        let refusal = match (budget, felt::parse(&record.address)) {
            (Some(message), _) => WalletRpcError::unknown_saying(message),
            (None, Some(address)) if calls.iter().any(|call| call.contract_address == address) => {
                WalletRpcError::unknown_error()
            }
            (None, Some(_)) => WalletRpcError::unknown_saying(REQUEST_UNAVAILABLE),
            (None, None) => WalletRpcError::unknown_error(),
        };
        Some(error(refusal))
    }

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
        self.with_session(true, |session| {
            update(self.data_dir(), session, |state| {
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
