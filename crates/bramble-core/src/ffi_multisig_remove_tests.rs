//! The extension's removal refusals (`multisig-account-ops.ts`) on mobile's stores: open
//! intents, a submission under way and its signing exception, and the two confirmations.

use std::sync::Arc;

use wallet_core::send::multisig_intent::{IntentState, SigningIntent, StaleReason};

use super::*;
use crate::multisig_store::{self, Record};

/// The published parity phrase.
const PHRASE: &str = "habit hope tip crystal because grunt nation idea electric witness alert like";

struct StillClock;

impl crate::HostClock for StillClock {
    fn monotonic_ms(&self) -> u64 {
        1_000_000
    }

    fn boot_id(&self) -> String {
        "boot".into()
    }
}

/// An unlocked wallet holding the Sepolia fixture multisig, deployed (`currentConfig` stored)
/// or not, with its ready intent (G5) handed back unstored.
fn wallet(deployed: bool) -> (tempfile::TempDir, Arc<WalletCore>, SigningIntent) {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/extension-multisig-transactions.json"
    ))
    .unwrap();
    let net = &fixture["networks"][0];
    let stage = &net["proposal"]["stages"][2]["intent"];
    let intent: SigningIntent = serde_json::from_str(stage.as_str().unwrap()).unwrap();
    let mut record: Record = serde_json::from_value(net["account"].clone()).unwrap();
    assert!(record.deployment.is_some());
    if !deployed {
        record.current_config = None;
    }
    let dir = tempfile::tempdir().unwrap();
    let core = WalletCore::new(dir.path().to_string_lossy().into(), Arc::new(StillClock)).unwrap();
    core.import_wallet("a strong password".into(), PHRASE.into())
        .unwrap();
    multisig_store::upsert_joined(dir.path(), record, None).unwrap();
    (dir, core, intent)
}

fn store(core: &WalletCore, intent: &SigningIntent) {
    multisig_intents::upsert(core.data_dir(), intent).unwrap();
}

fn reason(result: Result<(), CoreError>) -> (bool, String) {
    match result {
        Err(CoreError::InvalidInput { reason }) => (false, reason),
        Err(CoreError::MultisigRemovalUnconfirmed { reason }) => (true, reason),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn present(core: &WalletCore) -> bool {
    !multisig_store::load(core.data_dir())
        .unwrap()
        .records
        .is_empty()
}

#[test]
fn an_open_intent_blocks_removal_even_confirmed() {
    let (_dir, core, ready) = wallet(true);
    let id = ready.account_id.clone();
    for state in [IntentState::Collecting, IntentState::Ready] {
        let open = SigningIntent {
            state,
            signatures: if state == IntentState::Collecting {
                ready.signatures[..1].to_vec()
            } else {
                ready.signatures.clone()
            },
            ..ready.clone()
        };
        store(&core, &open);
        assert_eq!(
            reason(core.remove_multisig(id.clone(), true)),
            (false, REMOVAL_BLOCKED.into())
        );
    }
    // Submitted with no settled activity row: still open.
    store(
        &core,
        &SigningIntent {
            broadcast_transaction_hash: Some(ready.prepared.transaction_hash.clone()),
            state: IntentState::Submitted,
            ..ready.clone()
        },
    );
    assert_eq!(
        reason(core.remove_multisig(id, true)),
        (false, REMOVAL_BLOCKED.into())
    );
    assert!(present(&core));
}

#[test]
fn a_submission_under_way_blocks_but_a_terminal_intents_signing_claim_does_not() {
    let (_dir, core, ready) = wallet(true);
    let id = ready.account_id.clone();
    let stale = ready.marked_stale(StaleReason::Nonce);
    store(&core, &stale);
    let claim = OperationClaim::submit(core.data_dir(), &stale.id).unwrap();
    assert_eq!(
        reason(core.remove_multisig(id.clone(), true)),
        (false, REMOVAL_BLOCKED.into())
    );
    drop(claim);
    let guid = wallet_core::Felt::ONE;
    let _signing = OperationClaim::sign(core.data_dir(), &stale.id, &guid, 0).unwrap();
    // Terminal history still needs the second press.
    assert_eq!(
        reason(core.remove_multisig(id.clone(), false)),
        (true, HISTORY_UNCONFIRMED.into())
    );
    core.remove_multisig(id, true).unwrap();
    assert!(!present(&core));
    assert!(multisig_intents::load(core.data_dir()).unwrap().is_empty());
}

#[test]
fn an_undeployed_record_needs_confirmation_before_its_history() {
    let (_dir, core, ready) = wallet(false);
    let id = ready.account_id.clone();
    store(&core, &ready.marked_stale(StaleReason::Nonce));
    assert_eq!(
        reason(core.remove_multisig(id.clone(), false)),
        (true, UNDEPLOYED_UNCONFIRMED.into())
    );
    assert!(present(&core));
    core.remove_multisig(id, true).unwrap();
    assert!(!present(&core));
}

#[test]
fn an_undeployed_record_with_no_history_still_needs_confirmation() {
    let (_dir, core, ready) = wallet(false);
    assert_eq!(
        reason(core.remove_multisig(ready.account_id.clone(), false)),
        (true, UNDEPLOYED_UNCONFIRMED.into())
    );
    core.remove_multisig(ready.account_id, true).unwrap();
    assert!(!present(&core));
}

#[test]
fn a_deployed_record_with_no_history_is_removed_without_confirmation() {
    let (_dir, core, ready) = wallet(true);
    core.remove_multisig(ready.account_id, false).unwrap();
    assert!(!present(&core));
}

/// A submitted intent whose activity row shows it accepted is settled first (`settle`, as
/// `multisig_intents()` reads it), so it is terminal history, not open work.
#[test]
fn a_submitted_intent_whose_row_was_accepted_is_history_not_open_work() {
    use wallet_core::send::judge::{Observation, TxStatus};
    let (_dir, core, ready) = wallet(true);
    let id = ready.account_id.clone();
    let sent = SigningIntent {
        broadcast_transaction_hash: Some(ready.prepared.transaction_hash.clone()),
        state: IntentState::Submitted,
        ..ready.clone()
    };
    store(&core, &sent);
    let record = multisig_store::load(core.data_dir()).unwrap().records[0].clone();
    multisig_guard::journal(
        core.data_dir(),
        &sent,
        &record,
        &ready.prepared.transaction_hash,
        7,
    );
    let hash = crate::felt::parse(&ready.prepared.transaction_hash).unwrap();
    crate::activity::with_log(core.data_dir(), |log| {
        log.observe(
            &id,
            &hash,
            Observation::Found {
                status: TxStatus::Accepted,
                accepted_finality: true,
                finalized_on_l1: false,
                seen: true,
            },
        )
    });
    assert_eq!(
        reason(core.remove_multisig(id.clone(), false)),
        (true, HISTORY_UNCONFIRMED.into())
    );
    core.remove_multisig(id, true).unwrap();
    assert!(!present(&core));
}

/// An intent stored after the removal judged the account's intents (a proposal, an import or a
/// sync in between) refuses the removal rather than being deleted unseen.
#[test]
fn an_intent_stored_after_the_check_is_not_deleted_unseen() {
    let (_dir, core, ready) = wallet(true);
    let id = ready.account_id.clone();
    // Judged with none stored; this one arrives before the write.
    let later = ready.marked_stale(StaleReason::Nonce);
    store(&core, &later);
    assert!(
        !multisig_intents::remove_account_if_unchanged(core.data_dir(), &id, &[], || panic!(
            "removal must be refused"
        ))
        .unwrap()
    );
    assert_eq!(multisig_intents::load(core.data_dir()).unwrap().len(), 1);
    assert!(multisig_intents::remove_account_if_unchanged(
        core.data_dir(),
        &id,
        &[later.id],
        || Ok(())
    )
    .unwrap());
    assert!(multisig_intents::load(core.data_dir()).unwrap().is_empty());
}

/// Seals a viewing key row for `id`, and one of another multisig, under a pool this build does
/// not configure: every pool's row counts, and only this multisig's.
fn hold_viewing_key(core: &WalletCore, id: &str) {
    use crate::vault_wire::MultisigKey;
    let chain_id = crate::felt::canonical(&crate::NetworkId::Sepolia.chain_id());
    core.with_session(false, |session| {
        core.commit(session, |vault| {
            for multisig_id in [id, "SN_SEPOLIA:0xabc"] {
                vault.kept.multisig_strk20_viewing_keys.push(MultisigKey {
                    chain_id: chain_id.clone(),
                    multisig_id: multisig_id.into(),
                    pool_address: "0x456".into(),
                    scheme: crate::vault_rules::MULTISIG_VIEWING_KEY_SCHEME.into(),
                    viewing_key: "0x7".into(),
                });
            }
            // The vault holds its rows in scope order.
            vault
                .kept
                .multisig_strk20_viewing_keys
                .sort_by(|a, b| a.multisig_id.cmp(&b.multisig_id));
            Ok(())
        })
    })
    .unwrap();
}

/// The multisigs this wallet holds a viewing key for.
fn keys_held(core: &WalletCore) -> Vec<String> {
    core.with_session(false, |session| {
        let rows = &session.payload.kept.multisig_strk20_viewing_keys;
        Ok(rows.iter().map(|row| row.multisig_id.clone()).collect())
    })
    .unwrap()
}

/// The key comes from a throwaway phrase, so removal asks before deleting it, and the one
/// confirmation names every other thing it deletes.
#[test]
fn a_held_viewing_key_needs_confirmation_that_names_what_else_goes() {
    for (deployed, history, expected) in [
        (
            true,
            false,
            "confirm removal of an Argent multisig and its STRK20 viewing key",
        ),
        (
            true,
            true,
            "confirm removal of an Argent multisig, its STRK20 viewing key and terminal history",
        ),
        (
            false,
            false,
            "confirm removal of an undeployed Argent multisig and its STRK20 viewing key",
        ),
        (
            false,
            true,
            "confirm removal of an undeployed Argent multisig and its STRK20 viewing key",
        ),
    ] {
        let (_dir, core, ready) = wallet(deployed);
        let id = ready.account_id.clone();
        if history {
            store(&core, &ready.marked_stale(StaleReason::Nonce));
        }
        hold_viewing_key(&core, &id);
        assert_eq!(
            reason(core.remove_multisig(id.clone(), false)),
            (true, expected.into())
        );
        assert!(present(&core));
        assert_eq!(keys_held(&core).len(), 2);
        assert_eq!(
            multisig_intents::load(core.data_dir()).unwrap().len(),
            usize::from(history)
        );
        core.remove_multisig(id, true).unwrap();
        assert!(!present(&core));
        assert_eq!(keys_held(&core), ["SN_SEPOLIA:0xabc"]);
    }
}

#[test]
fn another_multisigs_viewing_key_asks_nothing() {
    let (_dir, core, ready) = wallet(true);
    hold_viewing_key(&core, "SN_SEPOLIA:0xdef");
    core.remove_multisig(ready.account_id, false).unwrap();
    assert!(!present(&core));
    assert_eq!(keys_held(&core).len(), 2);
}

#[test]
fn a_late_intent_write_needs_a_saved_account() {
    let (_dir, core, ready) = wallet(true);
    core.remove_multisig(ready.account_id.clone(), true)
        .unwrap();
    assert!(multisig_intents::upsert(core.data_dir(), &ready).is_err());
    assert!(multisig_intents::load(core.data_dir()).unwrap().is_empty());
}
