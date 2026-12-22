//! A presented Argent multisig in `DappSession` (`src/dapp_multisig.rs`,
//! `src/dapp_multisig_sign.rs`) over a real vault: the selection and the sealed grants, connect,
//! typed data at each threshold, and the methods it refuses. Invokes are
//! `dapp_multisig_invoke.rs`. Names after the extension's
//! `tests/background/provider/multisig-dapp*.test.ts` where they fit.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use std::path::Path;

use crate::common;
use crate::multisig_support::class;

use bramble_core::{
    CoreError, DappCard, DappReply, DappSession, NetworkId, TokenPreferences, WalletCore,
};
use common::dapp::*;
use common::{account_id, imported};
use serde_json::json;
use starknet_wallet_core::accounts::multisig::signer_guid;
use starknet_wallet_core::kms;

pub(crate) const MULTISIG: &str =
    "0x4d0c4c2d0a1fd2bbb47aeea0d4a2d5e8a3ab0f4fbb5a3b2f6f4e9b7c3a2d1e0";
/// A Stark public key the published phrase does not hold.
pub(crate) const STRANGER: &str =
    "0x33f45f07e1bd1a51b45fc24ec8c8c9908db9e42191be9e169bfcac0c0d99745";
const GET_THRESHOLD: &str = "0x1753cadb342b30cb76742fe738135a182b5c30e6e9eed2d3ee796b2accd34fd";
const GET_SIGNER_GUIDS: &str = "0x3a9ed885a5e9d921d3c00451660d2f71142bd45d166d07b1414837e911096dd";

pub(crate) fn multisig_id() -> String {
    format!("SN_SEPOLIA:{MULTISIG}")
}

/// Saves a Sepolia multisig with `keys` at `threshold`, as its watched record.
pub(crate) fn save(dir: &Path, keys: &[&str], threshold: u32) {
    assert_eq!(
        save_multisig(dir, "SN_SEPOLIA", MULTISIG, keys, threshold),
        multisig_id()
    );
}

pub(crate) fn own_key(core: &WalletCore) -> String {
    core.active_account().unwrap().unwrap().public_key
}

/// A session presenting a one-signer multisig of the wallet's own key.
pub(crate) fn presenting(
    threshold: u32,
) -> (tempfile::TempDir, std::sync::Arc<WalletCore>, DappSession) {
    let (dir, _clock, core) = imported();
    let own = own_key(&core);
    let keys: Vec<&str> = if threshold == 1 {
        vec![&own]
    } else {
        vec![&own, STRANGER]
    };
    save(dir.path(), &keys, threshold);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    let dapp =
        std::sync::Arc::try_unwrap(DappSession::new(core.clone(), TokenPreferences::new(None)))
            .ok()
            .unwrap();
    (dir, core, dapp)
}

pub(crate) fn ask(dapp: &DappSession, method: &str, params: Option<String>, id: u64) -> DappReply {
    dapp.request(SITE.into(), method.into(), params, NetworkId::Sepolia, id)
        .unwrap()
}

pub(crate) fn connect(dapp: &DappSession) -> Vec<String> {
    let card = pending_id(ask(dapp, "wallet_requestAccounts", None, 1));
    let settled = dapp.approve_connect(card, multisig_id(), NOW);
    signature(&settled[0].reply)
}

pub(crate) fn refusal(reply: &DappReply) -> (i64, String) {
    match reply {
        DappReply::Error { code, message, .. } => (*code, message.clone()),
        other => panic!("not an error: {other:?}"),
    }
}

/// The multisig's live reads: the pinned class, `threshold`, and `keys`' GUIDs.
pub(crate) fn multisig_chain(class_hash: &str, threshold: u32, keys: &[String]) -> Chain {
    let mut guids: Vec<_> = keys
        .iter()
        .map(|key| signer_guid(&felt(key)).unwrap())
        .collect();
    guids.sort();
    let mut result = vec![format!("{:#x}", guids.len())];
    result.extend(guids.iter().map(|guid| format!("{guid:#x}")));
    Chain {
        class: Some(class_hash.into()),
        views: vec![
            (GET_THRESHOLD, vec![format!("{threshold:#x}")]),
            (GET_SIGNER_GUIDS, result),
        ],
    }
}

// "a single-signer grant is unchanged when no multisig is selected"
#[test]
fn a_single_signer_grant_is_unchanged_when_no_multisig_is_selected() {
    let (dir, _clock, core) = imported();
    save(dir.path(), &[&own_key(&core)], 1);
    let dapp = connected(&core);
    let address = core.active_account().unwrap().unwrap().address;
    let silent = Some(r#"{"silent_mode":true}"#.to_string());
    let reply = ask(&dapp, "wallet_requestAccounts", silent, 2);
    assert_eq!(signature(&reply), vec![address]);
    assert_eq!(core.selected_multisig().unwrap(), None);
}

// "connecting a selected multisig gives the site that address"
#[test]
fn connecting_a_selected_multisig_gives_the_site_that_address() {
    let (dir, core, dapp) = presenting(1);
    assert_eq!(connect(&dapp), vec![MULTISIG.to_string()]);
    let permissions = ask(&dapp, "wallet_getPermissions", None, 2);
    assert_eq!(signature(&permissions), vec!["accounts".to_string()]);
    // The grant is sealed beside the vault, never in it, and names no site in the clear.
    let sealed = std::fs::read_to_string(dir.path().join("multisig-dapp.json")).unwrap();
    assert!(!sealed.contains("app.example") && !sealed.contains(MULTISIG));
    // Presenting the vault account again: the site was never granted it.
    core.set_selected_multisig(None).unwrap();
    let silent = Some(r#"{"silent_mode":true}"#.to_string());
    let reply = ask(&dapp, "wallet_requestAccounts", silent.clone(), 3);
    assert_eq!(signature(&reply), Vec::<String>::new());
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    let reply = ask(&dapp, "wallet_requestAccounts", silent, 4);
    assert_eq!(signature(&reply), vec![MULTISIG.to_string()]);
}

#[test]
fn a_connect_card_reviewed_for_another_account_grants_nothing() {
    let (_dir, core, dapp) = presenting(1);
    let card = pending_id(ask(&dapp, "wallet_requestAccounts", None, 1));
    let settled = dapp.approve_connect(card, account_id(&core), NOW);
    assert_eq!(code(&settled[0].reply), 163);
    let permissions = ask(&dapp, "wallet_getPermissions", None, 2);
    assert_eq!(signature(&permissions), Vec::<String>::new());
}

// "a removed multisig is not reconnected when it is added again"
#[test]
fn a_removed_multisig_is_not_reconnected_when_it_is_added_again() {
    let (dir, core, dapp) = presenting(1);
    connect(&dapp);
    core.remove_multisig(multisig_id(), true).unwrap();
    assert_eq!(core.selected_multisig().unwrap(), None);
    save(dir.path(), &[&own_key(&core)], 1);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    let permissions = ask(&dapp, "wallet_getPermissions", None, 2);
    assert_eq!(signature(&permissions), Vec::<String>::new());
}

#[test]
fn only_a_saved_multisig_can_be_selected_and_only_while_unlocked() {
    let (_dir, _clock, core) = imported();
    assert!(core.set_selected_multisig(Some(multisig_id())).is_err());
    core.lock();
    assert!(core.selected_multisig().is_err());
    assert!(core.set_selected_multisig(None).is_err());
}

// "a one-signer multisig returns the aggregate a login check accepts"
#[test]
fn a_one_signer_multisig_returns_the_aggregate_a_login_check_accepts() {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let document = sepolia_mail();
    let card = pending_id(sign_request(&dapp, SITE, &document, 5));
    let listed = dapp.pending_approvals(NOW);
    let DappCard::SignTypedData {
        account_id,
        address,
        ..
    } = &listed[0].card
    else {
        panic!("not a sign card");
    };
    assert_eq!((account_id, address.as_str()), (&multisig_id(), MULTISIG));
    let own = own_key(&core);
    let chain = multisig_chain(class().class_hash(), 1, std::slice::from_ref(&own));
    let reply = approved_on(&dapp, card, multisig_id(), &chain);
    let signature = signature(&reply);
    assert_eq!(&signature[..3], &["1".to_string(), "0".into(), own.clone()]);
    let hash = kms::typed_data_message_hash(&document, &felt(MULTISIG)).unwrap();
    let (r, s) = (felt(&signature[3]), felt(&signature[4]));
    assert!(kms::stark_signature_is_valid(&felt(&own), &hash, &r, &s));
}

// A presented multisig's outside execution is listed for relay under the multisig, never read
// on chain: Argent multisig's nonce view is not verified (`CHECKABLE_FAMILIES`).
#[test]
fn a_multisigs_outside_execution_is_listed_but_not_tracked() {
    let (dir, core, dapp) = presenting(1);
    connect(&dapp);
    let document = outside_execution(&[]);
    let card = pending_id(sign_request(&dapp, SITE, &document, 5));
    let own = own_key(&core);
    let chain = multisig_chain(class().class_hash(), 1, std::slice::from_ref(&own));
    assert_eq!(
        signature(&approved_on(&dapp, card, multisig_id(), &chain)).len(),
        5
    );
    let rows = relay_rows(dir.path());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["accountId"], multisig_id());
    assert_eq!(rows[0]["messageHash"], message_hash(&document, MULTISIG));
    assert_eq!(rows[0]["checkable"], false);
}

// "a changed on-chain signer set is not signed"
#[test]
fn a_changed_on_chain_signer_set_is_not_signed() {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = pending_id(sign_request(&dapp, SITE, &sepolia_mail(), 5));
    let keys = [own_key(&core), STRANGER.to_string()];
    let chain = multisig_chain(class().class_hash(), 1, &keys);
    let reply = approved_on(&dapp, card, multisig_id(), &chain);
    assert_eq!(
        refusal(&reply),
        (
            163,
            "This multisig changed since this request was reviewed.".into()
        )
    );
}

// "a saved proposal is refused when the live class is no longer the pinned account"
#[test]
fn a_signature_is_refused_when_the_live_class_is_not_the_pinned_multisig() {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = pending_id(sign_request(&dapp, SITE, &sepolia_mail(), 5));
    let chain = multisig_chain("0x1234", 1, &[own_key(&core)]);
    let reply = approved_on(&dapp, card, multisig_id(), &chain);
    assert_eq!(
        refusal(&reply),
        (163, "This multisig isn't the pinned account.".into())
    );
}

#[test]
fn a_signature_is_refused_once_the_multisig_is_no_longer_presented() {
    let (_dir, core, dapp) = presenting(1);
    connect(&dapp);
    let card = pending_id(sign_request(&dapp, SITE, &sepolia_mail(), 5));
    core.set_selected_multisig(None).unwrap();
    let chain = multisig_chain(class().class_hash(), 1, &[own_key(&core)]);
    let reply = approved_on(&dapp, card, multisig_id(), &chain);
    assert_eq!(code(&reply), 163);
}

// "a multisig that needs more than one signer refuses a login"
#[test]
fn a_multisig_that_needs_more_than_one_signer_refuses_a_login() {
    let (_dir, _core, dapp) = presenting(2);
    connect(&dapp);
    let reply = sign_request(&dapp, SITE, &sepolia_mail(), 5);
    assert_eq!(
        refusal(&reply),
        (163, "This multisig needs more than one signer.".into())
    );
    assert!(dapp.pending_approvals(NOW).is_empty());
}

#[test]
fn a_multisig_without_a_local_signer_refuses_a_login() {
    let (dir, _clock, core) = imported();
    save(dir.path(), &[STRANGER], 1);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    connect(&dapp);
    let reply = sign_request(&dapp, SITE, &sepolia_mail(), 5);
    assert_eq!(
        refusal(&reply),
        (
            163,
            "This wallet doesn't hold a signer for this multisig.".into()
        )
    );
}

pub(crate) fn invoke(calls: usize) -> Option<String> {
    let call = json!({
        "contract_address": "0x49d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7",
        "entry_point": "transfer",
        "calldata": ["0x1", "0x1", "0x0"],
    });
    Some(json!({ "calls": vec![call; calls] }).to_string())
}

// "a higher threshold refuses more than 16 calls before a card is shown"
#[test]
fn a_higher_threshold_refuses_more_than_16_calls_before_a_card_is_shown() {
    let (_dir, _core, dapp) = presenting(2);
    connect(&dapp);
    let reply = ask(&dapp, "wallet_addInvokeTransaction", invoke(17), 5);
    assert_eq!(
        refusal(&reply),
        (
            163,
            "This multisig can't propose more than 16 calls in one transaction.".into()
        )
    );
    assert!(dapp.pending_approvals(NOW).is_empty());
}

#[test]
fn deployment_data_and_strk20_have_no_multisig_lane() {
    let (_dir, _core, dapp) = presenting(1);
    connect(&dapp);
    let unavailable = (163, "This multisig can't make this request.".to_string());
    let reply = ask(&dapp, "wallet_deploymentData", None, 6);
    assert_eq!(refusal(&reply), unavailable);
    // STRK20 requests are refused too, never served by the vault account behind it.
    let reply = ask(
        &dapp,
        "wallet_strk20Balances",
        Some(r#"{"tokens":[]}"#.into()),
        7,
    );
    assert_eq!(code(&reply), 163);
    assert!(dapp.pending_approvals(NOW).is_empty());
}

// "keeps the approval on the network it is already on": the switch may reselect the vault
// account behind the multisig, so the person still approves it.
#[test]
fn a_presented_multisig_keeps_the_switch_card_on_its_own_network() {
    let (_dir, _core, dapp) = presenting(1);
    connect(&dapp);
    let params = Some(r#"{"chainId":"0x534e5f5345504f4c4941"}"#.to_string());
    let card = pending_id(ask(&dapp, "wallet_switchStarknetChain", params, 2));
    assert_eq!(
        dapp.approve_switch_chain(card, NOW)[0].reply,
        DappReply::Result {
            json: "true".into()
        }
    );
}

#[test]
fn a_presented_multisig_is_not_shown_to_a_site_it_was_never_granted_to() {
    let (_dir, core, dapp) = presenting(1);
    // The vault account was granted earlier; the multisig hides it.
    core.set_selected_multisig(None).unwrap();
    let card = pending_id(ask(&dapp, "wallet_requestAccounts", None, 1));
    dapp.approve_connect(card, account_id(&core), NOW);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    let permissions = ask(&dapp, "wallet_getPermissions", None, 2);
    assert_eq!(signature(&permissions), Vec::<String>::new());
    let reply = sign_request(&dapp, SITE, &sepolia_mail(), 3);
    assert_eq!(code(&reply), 163);
    assert!(dapp.pending_approvals(NOW).is_empty());
}

/// A site granted the vault account, then moved to the presented multisig; then `side` replaces
/// the sealed side file.
fn moved_then_broken(
    side: &Unusable,
) -> (tempfile::TempDir, std::sync::Arc<WalletCore>, DappSession) {
    let (dir, core, dapp) = presenting(1);
    core.set_selected_multisig(None).unwrap();
    let card = pending_id(ask(&dapp, "wallet_requestAccounts", None, 1));
    dapp.approve_connect(card, account_id(&core), NOW);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    connect(&dapp);
    side.write(dir.path(), &core);
    (dir, core, dapp)
}

/// A side file that exists but cannot be used: bytes that do not open, or a sealed document that
/// opens and does not validate.
#[derive(Debug)]
pub(crate) enum Unusable {
    Raw(&'static str),
    Sealed(&'static str),
}

impl Unusable {
    pub(crate) fn write(&self, dir: &Path, core: &WalletCore) {
        match self {
            Unusable::Raw(bytes) => std::fs::write(dir.join("multisig-dapp.json"), bytes).unwrap(),
            Unusable::Sealed(plain) => {
                bramble_core::testing::seal_multisig_dapp(core, plain).unwrap()
            }
        }
    }
}

/// Not a sealed payload; sealed for something else; a newer schema (as after a downgrade); a
/// grant naming no multisig.
pub(crate) const UNUSABLE: [Unusable; 4] = [
    Unusable::Raw("not json"),
    Unusable::Raw(
        r#"{"scope":"bramble.mobile.multisig-dapp.v1","iv":"AAAAAAAAAAAAAAAA","commit":"AAAAAAAAAAAAAAAAAAAAAA==","data":"AAAA"}"#,
    ),
    Unusable::Sealed(
        r#"{"grants":[],"schemaVersion":2,"selectedMultisigId":"SN_SEPOLIA:0x4d0c4c2d0a1fd2bbb47aeea0d4a2d5e8a3ab0f4fbb5a3b2f6f4e9b7c3a2d1e0"}"#,
    ),
    Unusable::Sealed(
        r#"{"grants":[{"multisigIds":[],"origin":"https://app.example"}],"schemaVersion":1}"#,
    ),
];

fn is_storage<T>(result: Result<T, CoreError>) -> bool {
    matches!(result, Err(CoreError::Storage { .. }))
}

#[test]
fn the_selection_reads_none_without_a_file_and_the_id_from_a_valid_one() {
    let (dir, _clock, core) = imported();
    save(dir.path(), &[&own_key(&core)], 1);
    assert!(!dir.path().join("multisig-dapp.json").exists());
    assert_eq!(core.selected_multisig().unwrap(), None);
    core.set_selected_multisig(Some(multisig_id())).unwrap();
    assert_eq!(core.selected_multisig().unwrap(), Some(multisig_id()));
}

#[test]
fn a_side_file_that_cannot_be_used_never_serves_the_vault_account() {
    for side in &UNUSABLE {
        let (_dir, core, dapp) = moved_then_broken(side);
        // The host sees the same thing sites do: no account, and a selection it cannot read.
        assert!(is_storage(core.selected_multisig()), "{side:?}");
        let permissions = ask(&dapp, "wallet_getPermissions", None, 2);
        assert_eq!(signature(&permissions), Vec::<String>::new(), "{side:?}");
        let accounts = ask(
            &dapp,
            "wallet_requestAccounts",
            Some(r#"{"silent_mode":true}"#.into()),
            3,
        );
        let vault = core.active_account().unwrap().unwrap().address;
        assert!(!format!("{accounts:?}").contains(&vault[2..]), "{side:?}");
        assert_eq!(code(&sign_request(&dapp, SITE, &sepolia_mail(), 4)), 163);
        assert_eq!(
            code(&ask(&dapp, "wallet_addInvokeTransaction", invoke(1), 5)),
            163
        );
        assert!(dapp.pending_approvals(NOW).is_empty(), "{side:?}");
    }
}

#[test]
fn clearing_the_selection_or_removing_the_multisig_replaces_an_unusable_side_file() {
    for side in &UNUSABLE {
        // A grant or a new selection still refuses rather than build on what it cannot read.
        let (dir, core, dapp) = moved_then_broken(side);
        let file = dir.path().join("multisig-dapp.json");
        let before = std::fs::read(&file).unwrap();
        assert!(
            is_storage(core.set_selected_multisig(Some(multisig_id()))),
            "{side:?}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), before, "{side:?}");
        assert!(is_storage(core.selected_multisig()), "{side:?}");
        core.set_selected_multisig(None).unwrap();
        assert_eq!(core.selected_multisig().unwrap(), None);
        // The active account is served again under its own vault grant.
        let permissions = ask(&dapp, "wallet_getPermissions", None, 2);
        assert_eq!(signature(&permissions).len(), 1, "{side:?}");

        let (_dir, core, _dapp) = moved_then_broken(side);
        core.remove_multisig(multisig_id(), true).unwrap();
        assert_eq!(core.selected_multisig().unwrap(), None);
    }
}
