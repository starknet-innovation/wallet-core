//! Flow tests for the Nostr and multisig surface: joins over recorded RPC bodies, the trust
//! judgement (including a saved contact forging a snapshot), and the checkpoint rules the review
//! fixed (Bramble's `mobile/docs/nostr-multisig.md` §4, §5).

use super::*;
use crate::coordination;
use crate::ffi_coordination::{CoordinationSyncOutcome, CoordinationSyncStep};
use crate::multisig_signer_read::{UnsupportedSigner, UnsupportedSignerKind};
use crate::portfolio::tokens::TokenPreferences;
use serde_json::{json, Value};

const PHRASE: &str = "habit hope tip crystal because grunt nation idea electric witness alert like";
const PASSWORD: &str = "a strong password";
const NOW: u64 = 1_750_000_000;

/// A host clock that never moves, so no session idles out mid-test.
struct StillClock;

impl crate::HostClock for StillClock {
    fn monotonic_ms(&self) -> u64 {
        1_000_000
    }

    fn boot_id(&self) -> String {
        "boot".into()
    }
}

/// A core whose STRK20 writes are on, as the flows under test need.
fn new_core(dir: &tempfile::TempDir) -> Arc<WalletCore> {
    let core = WalletCore::new(dir.path().to_string_lossy().into(), Arc::new(StillClock)).unwrap();
    crate::privacy::testing::set_capabilities(&core, crate::privacy::testing::ALL);
    core
}

/// An imported wallet with OpenZeppelin account 0 restored on Sepolia.
fn wallet(phrase: &str) -> (tempfile::TempDir, Arc<WalletCore>) {
    let dir = tempfile::tempdir().unwrap();
    let core = new_core(&dir);
    core.import_wallet(PASSWORD.into(), phrase.into()).unwrap();
    core.restore_recovered_accounts(
        NetworkId::Sepolia,
        vec![crate::RecoverySelection {
            family: crate::AccountFamily::OpenZeppelin,
            account_index: 0,
            ladder: None,
            class_hash: None,
            address: None,
        }],
    )
    .unwrap();
    (dir, core)
}

/// Another participant: a freshly generated wallet whose phrase is discarded unread, so no
/// phrase besides the published E2E one appears in source.
fn fresh_wallet() -> (tempfile::TempDir, Arc<WalletCore>) {
    let dir = tempfile::tempdir().unwrap();
    let core = new_core(&dir);
    drop(
        core.create_wallet_on_network(PASSWORD.into(), 12, NetworkId::Sepolia)
            .unwrap(),
    );
    (dir, core)
}

fn key(core: &WalletCore, index: usize) -> String {
    core.accounts(NetworkId::Sepolia).unwrap()[index]
        .public_key
        .clone()
}

/// The record id of OpenZeppelin account `index` on Sepolia.
fn account_id(core: &WalletCore, index: usize) -> String {
    let key = key(core, index);
    core.account_records(NetworkId::Sepolia)
        .unwrap()
        .into_iter()
        .find(|record| record.public_key == key)
        .unwrap()
        .id
}

fn respond(read: &MultisigAuthorityRead, result: Value) {
    let request = read.next_request().unwrap();
    let body = json!({"jsonrpc":"2.0","id":request.id,"result":result}).to_string();
    read.accept_response(request.id, body).unwrap();
}

/// Drives a read to `Available` with the given threshold and GUIDs (in node order).
fn available_read(address: &str, threshold: u32, guids: &[String]) -> Arc<MultisigAuthorityRead> {
    available_read_on(NetworkId::Sepolia, address, threshold, guids)
}

fn available_read_on(
    network: NetworkId,
    address: &str,
    threshold: u32,
    guids: &[String],
) -> Arc<MultisigAuthorityRead> {
    let read = MultisigAuthorityRead::new(network, address.into()).unwrap();
    finish_authority(&read, network, threshold, guids);
    read
}

fn finish_authority(
    read: &MultisigAuthorityRead,
    network: NetworkId,
    threshold: u32,
    guids: &[String],
) {
    respond(read, json!(felt::canonical(&network.chain_id())));
    respond(read, json!({"block_hash":"0xabc","block_number":7}));
    respond(read, json!(argent_multisig::class_hash()));
    respond(read, json!([format!("0x{threshold:x}")]));
    let mut signers = vec![json!(format!("0x{:x}", guids.len()))];
    signers.extend(guids.iter().map(|g| json!(g)));
    respond(read, Value::Array(signers));
    assert_eq!(read.status(), Some(MultisigAuthorityStatus::Available));
}

fn stored_record(dir: &tempfile::TempDir) -> Value {
    let text = std::fs::read_to_string(dir.path().join("multisigs.json")).unwrap();
    serde_json::from_str::<Value>(&text).unwrap()["records"][0].clone()
}

#[test]
fn nostr_key_needs_a_session() {
    let (_plain_dir, plain) = wallet(PHRASE);
    assert_eq!(plain.nostr_public_key().unwrap().len(), 64);
    plain.lock();
    assert!(matches!(plain.nostr_public_key(), Err(CoreError::Locked)));
    assert!(matches!(
        plain.contacts(NetworkId::Sepolia),
        Err(CoreError::Locked)
    ));
}

#[test]
fn a_join_stores_current_config_only_when_every_guid_resolves() {
    let (dir, core) = wallet(PHRASE);
    core.add_account(NetworkId::Sepolia).unwrap();
    let keys = [key(&core, 0), key(&core, 1)];
    let mut guids: Vec<String> = keys
        .iter()
        .map(|k| argent_multisig::signer_guid_hex(k).unwrap())
        .collect();
    guids.reverse();
    let joined = core
        .add_multisig(available_read("0x123", 2, &guids), None)
        .unwrap();
    assert!(joined.has_current_config);
    assert_eq!(joined.threshold, Some(2));
    assert_eq!(
        joined.local_signer_account_ids,
        [account_id(&core, 0), account_id(&core, 1)]
    );
    let record = stored_record(&dir);
    let normalized = argent_multisig_normalize(ArgentMultisigConfig {
        threshold: 2,
        signer_public_keys: keys.to_vec(),
    })
    .unwrap();
    assert_eq!(
        record["currentConfig"],
        json!({"signerPublicKeys": normalized.signer_public_keys, "threshold": 2})
    );
    assert_eq!(record["classHash"], json!(argent_multisig::class_hash()));

    // One GUID nobody here knows: no currentConfig, authority kept in `observed` only.
    let (other_dir, other) = wallet(PHRASE);
    let unknown = argent_multisig::signer_guid_hex("0x777").unwrap();
    let partial = other
        .add_multisig(
            available_read("0x456", 1, &[guids[0].clone(), unknown]),
            None,
        )
        .unwrap();
    assert!(!partial.has_current_config);
    assert_eq!(partial.signer_count, 2);
    assert!(partial.signer_public_keys.is_empty());
    let stored = stored_record(&other_dir);
    assert!(stored.get("currentConfig").is_none());
    let file: Value = serde_json::from_str(
        &std::fs::read_to_string(other_dir.path().join("multisigs.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(file["observed"][0]["threshold"], json!(1));

    let refused = MultisigAuthorityRead::new(NetworkId::Sepolia, "0x789".into()).unwrap();
    respond(&refused, json!("0x0"));
    assert!(
        core.add_multisig(refused, None).is_err(),
        "network-unavailable is refused"
    );
}

#[test]
fn setups_require_a_local_deployment_signer_and_rederive() {
    let (_dir, core) = wallet(PHRASE);
    let config = ArgentMultisigConfig {
        threshold: 1,
        signer_public_keys: vec![key(&core, 0), "0x456".into()],
    };
    // `isMultisigName`, as the extension's review request: refused, not trimmed.
    for bad in [String::new(), " Team ".into(), "x".repeat(49)] {
        assert_eq!(
            refusal(core.save_multisig_setup(
                NetworkId::Sepolia,
                Some(bad),
                config.clone(),
                "0x0".into(),
                account_id(&core, 0),
            )),
            "invalid Argent multisig deployment review request"
        );
    }
    assert!(core.multisigs(NetworkId::Sepolia).unwrap().is_empty());
    let saved = core
        .save_multisig_setup(
            NetworkId::Sepolia,
            Some("Team".into()),
            config,
            "0x0".into(),
            account_id(&core, 0),
        )
        .unwrap();
    assert_eq!(saved.name.as_deref(), Some("Team"));
    assert_eq!(saved.deployment.as_ref().unwrap().address, saved.address);
    assert_eq!(saved.local_signer_account_ids, [account_id(&core, 0)]);
    let outsider = ArgentMultisigConfig {
        threshold: 1,
        signer_public_keys: vec!["0x456".into()],
    };
    assert!(core
        .save_multisig_setup(
            NetworkId::Sepolia,
            None,
            outsider,
            "0x0".into(),
            account_id(&core, 0)
        )
        .is_err());
    assert_eq!(core.multisigs(NetworkId::Sepolia).unwrap().len(), 1);
    assert!(core.multisigs(NetworkId::Mainnet).unwrap().is_empty());
    core.remove_multisig(saved.id, true).unwrap();
    assert!(core.multisigs(NetworkId::Sepolia).unwrap().is_empty());
}

fn refusal(result: Result<MultisigRecord, CoreError>) -> String {
    match result {
        Err(CoreError::InvalidInput { reason }) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A saved setup named `name`, signed by account 0.
fn named_setup(core: &WalletCore, name: Option<&str>) -> Result<MultisigRecord, CoreError> {
    core.save_multisig_setup(
        NetworkId::Sepolia,
        name.map(Into::into),
        ArgentMultisigConfig {
            threshold: 1,
            signer_public_keys: vec![key(core, 0), "0x456".into()],
        },
        "0x0".into(),
        account_id(core, 0),
    )
}

/// The extension's `wallet.renameMultisig`: only `name` moves, `None` clears it
/// (`background-argent-multisig-rename.test.ts:16-39`, `repository-rename.test.ts:35-52`).
#[test]
fn renames_only_the_name_and_clears_it() {
    let (dir, core) = wallet(PHRASE);
    let saved = named_setup(&core, Some("Setup")).unwrap();
    let before = stored_record(&dir);
    let renamed = core
        .rename_multisig(saved.id.clone(), Some("Payroll".into()))
        .unwrap();
    assert_eq!(renamed.name.as_deref(), Some("Payroll"));
    let mut expected = before.clone();
    expected["name"] = json!("Payroll");
    assert_eq!(stored_record(&dir), expected);
    let cleared = core.rename_multisig(saved.id, None).unwrap();
    assert_eq!(cleared.name, None);
    let mut expected = before;
    expected.as_object_mut().unwrap().remove("name");
    assert_eq!(stored_record(&dir), expected);
}

/// `isMultisigName` and the unknown id (`background-argent-multisig-rename.test.ts:41-64`,
/// `repository-rename.test.ts:54-64`, `background-argent-multisig-inputs.test.ts:85-125`):
/// lengths are UTF-16 units and "untrimmed" is JavaScript's `trim`. A refusal writes nothing.
#[test]
fn rename_refuses_bad_names_and_unknown_ids_and_writes_nothing() {
    let (dir, core) = wallet(PHRASE);
    let saved = named_setup(&core, Some("Setup")).unwrap();
    let file = dir.path().join("multisigs.json");
    let before = std::fs::read(&file).unwrap();
    for bad in [
        String::new(),
        " Payroll".into(),
        "Payroll\u{feff}".into(),
        "\u{a0}Payroll".into(),
        "x".repeat(49),
        "\u{1f600}".repeat(25),
    ] {
        assert_eq!(
            refusal(core.rename_multisig(saved.id.clone(), Some(bad.clone()))),
            "invalid Argent multisig rename request",
            "{bad:?}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), before, "{bad:?}");
    }
    assert_eq!(
        refusal(core.rename_multisig("SN_SEPOLIA:0x123".into(), Some("Payroll".into()))),
        "Argent multisig not found"
    );
    assert_eq!(std::fs::read(&file).unwrap(), before);
    for good in ["x".repeat(48), "\u{1f600}".repeat(24), "Pay roll".into()] {
        let renamed = core
            .rename_multisig(saved.id.clone(), Some(good.clone()))
            .unwrap();
        assert_eq!(renamed.name, Some(good));
    }
}

/// A locked wallet renames nothing (the extension's "wallet locked" and its rollback,
/// `repository-rename.test.ts:66-75`: here the write runs under the session).
#[test]
fn rename_needs_an_unlocked_wallet() {
    let (_dir, core) = wallet(PHRASE);
    let saved = named_setup(&core, Some("Setup")).unwrap();
    core.lock();
    assert!(matches!(
        core.rename_multisig(saved.id.clone(), Some("Payroll".into())),
        Err(CoreError::Locked)
    ));
    core.unlock(PASSWORD.into()).unwrap();
    let rows = core.multisigs(NetworkId::Sepolia).unwrap();
    assert_eq!(rows[0].name.as_deref(), Some("Setup"));
}

/// A rename survives a re-add and a nameless re-save; a named re-save replaces it, as
/// `upsertMultisig` does (`repository-rename.test.ts:77-85`, `repository-enrich.test.ts:48-59`).
#[test]
fn a_stored_name_survives_a_re_add_and_a_nameless_re_save() {
    let (_dir, core) = wallet(PHRASE);
    let saved = named_setup(&core, Some("Setup")).unwrap();
    core.rename_multisig(saved.id.clone(), Some("Payroll".into()))
        .unwrap();
    let read = MultisigAuthorityRead::new(NetworkId::Sepolia, saved.address.clone()).unwrap();
    respond(
        &read,
        json!(felt::canonical(&NetworkId::Sepolia.chain_id())),
    );
    respond(&read, json!({"block_hash":"0xabc","block_number":7}));
    let request = read.next_request().unwrap();
    let body = json!({"jsonrpc":"2.0","id":request.id,
        "error":{"code":20,"message":"Contract not found"}});
    read.accept_response(request.id, body.to_string()).unwrap();
    assert_eq!(read.status(), Some(MultisigAuthorityStatus::Undeployed));
    let joined = core.add_multisig(read, None).unwrap();
    assert_eq!(joined.name.as_deref(), Some("Payroll"));
    let resaved = named_setup(&core, None).unwrap();
    assert_eq!(resaved.name.as_deref(), Some("Payroll"));
    let replaced = named_setup(&core, Some("Ops")).unwrap();
    assert_eq!(replaced.name.as_deref(), Some("Ops"));
}

/// Coordination sync flows (trust, checkpoints, lock and delete), split out to keep
/// each file under the size limit; they share this module's helpers.
#[path = "ffi_coordination_tests.rs"]
mod coordination_flows;

#[path = "privacy/multisig_key_tests.rs"]
mod multisig_key_tests;

#[path = "privacy/typed_relay_round_tests.rs"]
mod typed_relay_round_tests;

#[path = "privacy/multisig_share_first_tests.rs"]
mod multisig_share_first_tests;

#[path = "privacy/multisig_spend_tests.rs"]
mod multisig_spend_tests;

#[path = "privacy/multisig_relay_tests.rs"]
mod multisig_relay_tests;

#[path = "privacy/multisig_adversarial_tests.rs"]
mod multisig_adversarial_tests;

#[path = "privacy/multisig_hold_parity_tests.rs"]
mod multisig_hold_parity_tests;

#[path = "privacy/multisig_relay_parity_tests.rs"]
mod multisig_relay_parity_tests;

#[path = "privacy/capability_gate_tests.rs"]
mod capability_gate_tests;

/// Drives a `SignerLinked` read of `authority` against a node whose one page of events is
/// `events`, the multisig deployed at the pinned block (no bisection step).
fn signer_read(authority: &Arc<MultisigAuthorityRead>, events: Value) -> Arc<MultisigSignerRead> {
    let read = MultisigSignerRead::new(authority.clone()).unwrap();
    let replies = [
        json!(felt::canonical(&authority.network().chain_id())),
        json!({"block_hash": "0xabc", "block_number": 0}),
        json!(argent_multisig::class_hash()),
        json!({ "events": events }),
    ];
    for result in replies {
        let request = read.next_request().unwrap();
        let body = json!({"jsonrpc": "2.0", "id": request.id, "result": result}).to_string();
        read.accept_response(request.id, body).unwrap();
    }
    assert!(read.next_request().is_none());
    read
}

fn linked_event(guid: &str, data: &[&str]) -> Value {
    json!({"block_hash": "0xabc", "block_number": 0, "data": data, "from_address": "0xabf",
           "keys": ["0x1", guid], "transaction_hash": "0x789"})
}

/// `background-argent-multisig-watch.test.ts:115-141`: a deployed account whose signers nobody
/// here knows is completed from the keys it linked.
#[test]
fn a_join_completes_from_linked_signer_keys() {
    let (_dir, core) = wallet(PHRASE);
    let keys = ["0x888", "0x999"];
    let mut guids: Vec<String> = keys
        .iter()
        .map(|k| argent_multisig::signer_guid_hex(k).unwrap())
        .collect();
    guids.sort_by_key(|guid| felt::parse(guid).unwrap());
    let read = available_read("0xabf", 2, &guids);
    let events = json!(keys
        .iter()
        .map(|k| linked_event(&argent_multisig::signer_guid_hex(k).unwrap(), &["0x0", k]))
        .collect::<Vec<_>>());
    let signers = signer_read(&read, events);
    assert_eq!(signers.unsupported_signers(), Some(Vec::new()));
    let joined = core.add_multisig(read.clone(), Some(signers)).unwrap();
    assert!(joined.has_current_config);
    let normalized = argent_multisig_normalize(ArgentMultisigConfig {
        threshold: 2,
        signer_public_keys: keys.map(String::from).to_vec(),
    })
    .unwrap();
    assert_eq!(joined.signer_public_keys, normalized.signer_public_keys);

    // Without the read, the same join stays watch-only.
    let (_other_dir, other) = wallet(PHRASE);
    assert!(!other.add_multisig(read, None).unwrap().has_current_config);
}

/// `background-argent-multisig-watch.test.ts:143-168`: a non-Stark signer keeps the account
/// watch-only and is reported, never asked a Stark key; a refresh reports it the same way.
#[test]
fn a_non_stark_signer_is_reported_and_stays_watch_only() {
    let (_dir, core) = wallet(PHRASE);
    let read = available_read("0xac0", 1, &["0x123".into()]);
    let signers = signer_read(&read, json!([linked_event("0x123", &["0x4"])]));
    assert_eq!(
        signers.unsupported_signers(),
        Some(vec![UnsupportedSigner {
            guid: "0x123".into(),
            kind: UnsupportedSignerKind::Webauthn,
        }])
    );
    let joined = core
        .add_multisig(read.clone(), Some(signers.clone()))
        .unwrap();
    assert!(!joined.has_current_config);
    let refreshed = core.refresh_multisig(read, Some(signers), None).unwrap();
    assert!(!refreshed.has_current_config);
}

/// A signer read counts only for the authority read it was started from, and only once over.
#[test]
fn a_signer_read_of_another_account_or_unfinished_is_refused() {
    let (_dir, core) = wallet(PHRASE);
    let read = available_read("0xac1", 1, &["0x123".into()]);
    let other = available_read("0xac2", 1, &["0x123".into()]);
    let elsewhere = signer_read(&other, json!([]));
    assert!(core.add_multisig(read.clone(), Some(elsewhere)).is_err());
    let unfinished = MultisigSignerRead::new(read.clone()).unwrap();
    assert_eq!(unfinished.unsupported_signers(), None);
    assert!(core.add_multisig(read, Some(unfinished)).is_err());
    let undeployed = MultisigAuthorityRead::new(NetworkId::Sepolia, "0xac3".into()).unwrap();
    assert!(MultisigSignerRead::new(undeployed).is_err());
}
