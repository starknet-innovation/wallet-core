//! Connected sites (`src/dapp_grants.rs`): the permissions screen's list and its revoke, over a
//! real vault and the sealed multisig side file. After the extension's
//! `tests/background/settings/background-origins-revoke-account.test.ts` (both stores) and
//! `packages/platform/vault/tests/service/vault-service-origins.test.ts` (the vault's grant).
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use std::path::Path;
use std::sync::Arc;

use crate::common;
use crate::dapp_multisig::{own_key, MULTISIG, UNUSABLE};

use bramble_core::{
    ConnectedAccount, ConnectedSite, CoreError, DappReply, DappSession, NetworkId,
    TokenPreferences, WalletCore,
};
use common::dapp::{pending_id, save_multisig, NOW};
use common::{oz, pending};
use serde_json::Value;

const ALPHA: &str = "https://alpha.example";
const BETA: &str = "https://beta.example";
const TWO_ADDRESS: &str = "0x456";

struct Wallet {
    dir: tempfile::TempDir,
    core: Arc<WalletCore>,
    dapp: Arc<DappSession>,
    first: String,
    second: String,
    one: String,
    two: String,
}

fn connect(dapp: &DappSession, origin: &str, reviewed: &str, request_id: u64) {
    let reply = dapp
        .request(
            origin.into(),
            "wallet_requestAccounts".into(),
            None,
            NetworkId::Sepolia,
            request_id,
        )
        .unwrap();
    let settled = dapp.approve_connect(pending_id(reply), reviewed.into(), NOW);
    assert!(matches!(settled[0].reply, DappReply::Result { .. }));
}

/// Both multisigs in the registry, so either can be selected and removed.
fn save_both(dir: &Path, key: &str) -> (String, String) {
    let read = |dir: &Path| -> Value {
        serde_json::from_slice(&std::fs::read(dir.join("multisigs.json")).unwrap()).unwrap()
    };
    let one = save_multisig(dir, "SN_SEPOLIA", MULTISIG, &[key], 1);
    let first = read(dir)["records"][0].clone();
    let two = save_multisig(dir, "SN_SEPOLIA", TWO_ADDRESS, &[key], 1);
    let mut file = read(dir);
    file["records"].as_array_mut().unwrap().insert(0, first);
    std::fs::write(dir.join("multisigs.json"), file.to_string()).unwrap();
    (one, two)
}

/// The extension's fixture: `first` and `second` granted to ALPHA, `first` to BETA; multisig ONE
/// and TWO to ALPHA, ONE to BETA.
fn wallet() -> Wallet {
    let (dir, _clock, core) = pending();
    let restored = core
        .restore_recovered_accounts(NetworkId::Sepolia, vec![oz(0), oz(1)])
        .unwrap();
    let (first, second) = (restored[0].id.clone(), restored[1].id.clone());
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    core.select_account(first.clone()).unwrap();
    connect(&dapp, ALPHA, &first, 1);
    connect(&dapp, BETA, &first, 2);
    core.select_account(second.clone()).unwrap();
    connect(&dapp, ALPHA, &second, 3);
    core.select_account(first.clone()).unwrap();
    let (one, two) = save_both(dir.path(), &own_key(&core));
    core.set_selected_multisig(Some(one.clone())).unwrap();
    connect(&dapp, ALPHA, &one, 4);
    connect(&dapp, BETA, &one, 5);
    core.set_selected_multisig(Some(two.clone())).unwrap();
    connect(&dapp, ALPHA, &two, 6);
    core.set_selected_multisig(None).unwrap();
    Wallet {
        dir,
        core,
        dapp,
        first,
        second,
        one,
        two,
    }
}

fn vault(id: &str) -> ConnectedAccount {
    account(id, false)
}

fn multisig(id: &str) -> ConnectedAccount {
    account(id, true)
}

fn account(id: &str, multisig: bool) -> ConnectedAccount {
    ConnectedAccount {
        id: id.into(),
        address: id.split_once(':').unwrap().1.into(),
        multisig,
    }
}

fn site(origin: &str, accounts: Vec<ConnectedAccount>) -> ConnectedSite {
    ConnectedSite {
        origin: origin.into(),
        accounts,
    }
}

fn files(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(dir.join("vault.json")).unwrap(),
        std::fs::read(dir.join("multisig-dapp.json")).unwrap(),
    )
}

fn reason(error: CoreError) -> String {
    match error {
        CoreError::InvalidInput { reason } | CoreError::Storage { reason } => reason,
        other => panic!("unexpected: {other:?}"),
    }
}

fn revoke(w: &Wallet, origin: &str, id: Option<&str>) -> Vec<ConnectedSite> {
    w.dapp
        .revoke_origin(origin.into(), id.map(str::to_owned))
        .unwrap()
}

fn silent_accounts(w: &Wallet, origin: &str) -> DappReply {
    w.dapp
        .request(
            origin.into(),
            "wallet_requestAccounts".into(),
            Some(r#"{"silent_mode":true}"#.into()),
            NetworkId::Sepolia,
            99,
        )
        .unwrap()
}

// "lists every vault and multisig id a site was given"
#[test]
fn lists_every_vault_and_multisig_id_a_site_was_given() {
    let w = wallet();
    assert_eq!(
        w.dapp.connected_sites().unwrap(),
        [
            site(
                ALPHA,
                vec![
                    vault(&w.first),
                    vault(&w.second),
                    multisig(&w.one),
                    multisig(&w.two)
                ]
            ),
            site(BETA, vec![vault(&w.first), multisig(&w.one)]),
        ]
    );
}

// "removes only that vault account from only that site"
#[test]
fn removes_only_that_vault_account_from_only_that_site() {
    let w = wallet();
    assert_eq!(
        revoke(&w, ALPHA, Some(&w.first)),
        [
            site(
                ALPHA,
                vec![vault(&w.second), multisig(&w.one), multisig(&w.two)]
            ),
            site(BETA, vec![vault(&w.first), multisig(&w.one)]),
        ]
    );
}

// "removes only that multisig from only that site"
#[test]
fn removes_only_that_multisig_from_only_that_site() {
    let w = wallet();
    assert_eq!(
        revoke(&w, ALPHA, Some(&w.one)),
        [
            site(
                ALPHA,
                vec![vault(&w.first), vault(&w.second), multisig(&w.two)]
            ),
            site(BETA, vec![vault(&w.first), multisig(&w.one)]),
        ]
    );
}

// "drops the site once its last account goes"
#[test]
fn drops_the_site_once_its_last_account_goes() {
    let w = wallet();
    revoke(&w, BETA, Some(&w.first));
    let sites = revoke(&w, BETA, Some(&w.one));
    assert_eq!(
        sites.iter().map(|s| s.origin.as_str()).collect::<Vec<_>>(),
        [ALPHA]
    );
}

// "changes nothing for an id the site was not given"
#[test]
fn changes_nothing_for_an_id_the_site_was_not_given() {
    let w = wallet();
    let before = w.dapp.connected_sites().unwrap();
    let bytes = files(w.dir.path());
    revoke(&w, BETA, Some(&w.second));
    revoke(&w, BETA, Some(&w.two));
    revoke(&w, ALPHA, Some("SN_SEPOLIA:0x789"));
    revoke(&w, "https://absent.example", None);
    assert_eq!(w.dapp.connected_sites().unwrap(), before);
    // Nothing was written: the skip is by identity, as the extension's.
    assert_eq!(files(w.dir.path()), bytes);
}

// "refuses an id that is not a canonical account id"
#[test]
fn refuses_an_id_that_is_not_canonical() {
    let w = wallet();
    let before = w.dapp.connected_sites().unwrap();
    for id in [
        "SN_SEPOLIA:0x0123",
        "SN_SEPOLIA:0x0",
        "SN_NOPE:0x123",
        "0x123",
        "",
    ] {
        let refused = w.dapp.revoke_origin(ALPHA.into(), Some(id.into()));
        assert_eq!(reason(refused.unwrap_err()), "Invalid account id", "{id}");
    }
    assert_eq!(w.dapp.connected_sites().unwrap(), before);
}

// "without an id still revokes the whole site from both stores"
#[test]
fn without_an_id_revokes_the_whole_site_from_both_stores() {
    let w = wallet();
    assert_eq!(
        revoke(&w, ALPHA, None),
        [site(BETA, vec![vault(&w.first), multisig(&w.one)])]
    );
}

// "rejects revoking an insecure origin"
#[test]
fn refuses_an_insecure_origin() {
    let w = wallet();
    let refused = w.dapp.revoke_origin("http://example.com".into(), None);
    assert_eq!(reason(refused.unwrap_err()), "Invalid origin");
}

// "revokes one account from a site, then the site with its last account"
#[test]
fn a_revoked_active_account_is_no_longer_served() {
    let w = wallet();
    revoke(&w, ALPHA, Some(&w.first));
    // The active account lost its grant, so the site now sees nothing.
    assert_eq!(
        silent_accounts(&w, ALPHA),
        DappReply::Result { json: "[]".into() }
    );
    w.core.select_account(w.second.clone()).unwrap();
    let second = w.core.active_account().unwrap().unwrap().address;
    assert_eq!(
        silent_accounts(&w, ALPHA),
        DappReply::Result {
            json: format!(r#"["{second}"]"#)
        }
    );
    // The site's last vault account, then its multisigs: the last one takes the site with it.
    let after = revoke(&w, ALPHA, Some(&w.second));
    assert_eq!(
        after.iter().find(|site| site.origin == ALPHA),
        Some(&site(ALPHA, vec![multisig(&w.one), multisig(&w.two)]))
    );
    revoke(&w, ALPHA, Some(&w.one));
    let after = revoke(&w, ALPHA, Some(&w.two));
    assert!(after.iter().all(|site| site.origin != ALPHA));
    assert_eq!(
        silent_accounts(&w, ALPHA),
        DappReply::Result { json: "[]".into() }
    );
}

// "reports wallet locked when revoking with a locked session"
#[test]
fn locked_lists_and_revokes_nothing() {
    let w = wallet();
    let before = w.dapp.connected_sites().unwrap();
    w.core.lock();
    assert!(matches!(w.dapp.connected_sites(), Err(CoreError::Locked)));
    assert!(matches!(
        w.dapp.revoke_origin(ALPHA.into(), None),
        Err(CoreError::Locked)
    ));
    w.core.unlock(common::PASSWORD.into()).unwrap();
    assert_eq!(w.dapp.connected_sites().unwrap(), before);
}

// `multisig-grants.ts`: a ledger that can't be read lists nothing and refuses its half of a
// revoke. The vault half is written first, as `origins-ops.ts` does, so a broken side file never
// keeps a vault grant live.
#[test]
fn a_side_file_that_cannot_be_used_still_revokes_the_vault_grant() {
    for side in &UNUSABLE {
        let w = wallet();
        side.write(w.dir.path(), &w.core);
        let bytes = std::fs::read(w.dir.path().join("multisig-dapp.json")).unwrap();
        let vault_only = vec![
            site(ALPHA, vec![vault(&w.first), vault(&w.second)]),
            site(BETA, vec![vault(&w.first)]),
        ];
        assert_eq!(w.dapp.connected_sites().unwrap(), vault_only, "{side:?}");
        let refused = w.dapp.revoke_origin(ALPHA.into(), None);
        assert_eq!(
            reason(refused.unwrap_err()),
            "Couldn't read your connected sites. Try again."
        );
        let after = std::fs::read(w.dir.path().join("multisig-dapp.json")).unwrap();
        assert_eq!(after, bytes, "{side:?}");
        assert_eq!(
            w.dapp.connected_sites().unwrap(),
            [site(BETA, vec![vault(&w.first)])],
            "{side:?}"
        );
        assert_eq!(
            silent_accounts(&w, ALPHA),
            DappReply::Result { json: "[]".into() }
        );
    }
}

// `account-visibility-ops.ts` keeps grants; `multisig-account-ops.ts` drops a removed multisig.
#[test]
fn hiding_keeps_grants_and_removing_a_multisig_drops_them() {
    let w = wallet();
    w.core.set_account_hidden(w.second.clone(), true).unwrap();
    w.core.remove_multisig(w.one.clone(), true).unwrap();
    assert_eq!(
        w.dapp.connected_sites().unwrap(),
        [
            site(
                ALPHA,
                vec![vault(&w.first), vault(&w.second), multisig(&w.two)]
            ),
            site(BETA, vec![vault(&w.first)]),
        ]
    );
}
