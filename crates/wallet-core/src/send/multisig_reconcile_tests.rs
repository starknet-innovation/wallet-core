//! The extension's reconcile cases (`tests/background/multisig/
//! background-argent-multisig-config.test.ts`) and one per rule in
//! `multisig-config-reconcile.ts`. Intents are built by hand: only the fields these rules read
//! matter, so none of them would pass `is_valid`.

use serde_json::json;

use super::*;
use crate::accounts::multisig::tests::class;
use crate::accounts::multisig::{normalize, ArgentMultisigConfig};
use crate::send::multisig_invoke::MultisigCall;

const ADDRESS: &str = "0xabc";
const ACCOUNT: &str = "SN_MAIN:0xabc";

fn record() -> Record {
    Record {
        account_contract_type: "argent-multisig".into(),
        address: ADDRESS.into(),
        class_hash: class().class_hash().into(),
        current_config: None,
        deployment: None,
        id: ACCOUNT.into(),
        name: None,
        network_id: "SN_MAIN".into(),
    }
}

/// `keys` at `threshold`, in GUID order, as a stored configuration holds them.
fn config(threshold: u32, keys: &[&str]) -> PublicConfig {
    let (normalized, _) = normalize(
        &ArgentMultisigConfig {
            threshold,
            signer_public_keys: keys.iter().map(|k| k.to_string()).collect(),
        },
        &class(),
    )
    .unwrap();
    PublicConfig {
        signer_public_keys: normalized.signer_public_keys,
        threshold,
    }
}

/// The chain's authority for `config`.
fn chain(config: &PublicConfig) -> ConfigSnapshot {
    ConfigSnapshot {
        class_hash: class().class_hash().into(),
        signer_guids: config
            .signer_public_keys
            .iter()
            .map(|key| signer_guid_hex(key).unwrap())
            .collect(),
        threshold: config.threshold,
    }
}

fn self_call(entrypoint: &str, calldata: &[&str]) -> MultisigCall {
    MultisigCall {
        calldata: calldata.iter().map(|v| v.to_string()).collect(),
        contract_address: ADDRESS.into(),
        entrypoint: entrypoint.into(),
    }
}

/// A submitted intent of `calls` at `nonce`, broadcast under `hash`.
fn intent(calls: Vec<MultisigCall>, nonce: &str, hash: &str) -> SigningIntent {
    SigningIntent {
        account_id: ACCOUNT.into(),
        broadcast_transaction_hash: Some(hash.into()),
        config_snapshot: ConfigSnapshot {
            class_hash: class().class_hash().into(),
            signer_guids: Vec::new(),
            threshold: 2,
        },
        id: format!("{ACCOUNT}:{hash}"),
        not_found_count: None,
        prepared: serde_json::from_value(json!({
            "accountDeploymentData": [], "calldata": [], "calls": calls,
            "chainId": "0x1", "feeDataAvailabilityMode": "L1", "nonce": nonce,
            "nonceDataAvailabilityMode": "L1", "paymasterData": [], "resourceBounds": {
                "l1DataGas": {"maxAmount": "0x0", "maxPricePerUnit": "0x0"},
                "l1Gas": {"maxAmount": "0x0", "maxPricePerUnit": "0x0"},
                "l2Gas": {"maxAmount": "0x0", "maxPricePerUnit": "0x0"}},
            "senderAddress": ADDRESS, "tip": "0x0", "version": "0x3", "transactionHash": hash
        }))
        .unwrap(),
        signatures: Vec::new(),
        stale_outcome: None,
        stale_reason: None,
        state: IntentState::Submitted,
        summary: "Change".into(),
    }
}

fn threshold_change(threshold: &str, nonce: &str, hash: &str) -> SigningIntent {
    intent(
        vec![self_call("change_threshold", &[threshold])],
        nonce,
        hash,
    )
}

fn accepted(hashes: &[&str]) -> Vec<String> {
    hashes.iter().map(|h| h.to_string()).collect()
}

const KEYS: [&str; 2] = ["0x111", "0x222"];

/// `config.test.ts:23-119`: threshold 2 → 1 (nonce 0x7), then 1 → 2 (nonce 0x8), each taken up
/// once accepted and the chain agrees, and the first never replayed.
#[test]
fn two_accepted_changes_advance_without_replay() {
    let two = config(2, &KEYS);
    let one = config(1, &KEYS);
    let mut first = threshold_change("0x1", "0x7", "0xa1");
    // The chain has not moved: nothing to take up (`:91-100`).
    assert_eq!(
        reconcile(
            &record(),
            &two,
            &chain(&two),
            &[first.clone()],
            &accepted(&["0xa1"]),
            &class()
        ),
        None
    );
    // The chain is at threshold one (`:101-108`).
    assert_eq!(
        reconcile(
            &record(),
            &two,
            &chain(&one),
            &[first.clone()],
            &accepted(&["0xa1"]),
            &class()
        ),
        Some(Reconciled {
            next: one.clone(),
            applied: vec![first.id.clone()]
        })
    );
    first.state = IntentState::Accepted;
    let second = threshold_change("0x2", "0x8", "0xa2");
    // Back at two (`:110-118`): only the second applies to the stored threshold one.
    let intents = [first, second.clone()];
    assert_eq!(
        reconcile(
            &record(),
            &one,
            &chain(&two),
            &intents,
            &accepted(&["0xa1", "0xa2"]),
            &class()
        ),
        Some(Reconciled {
            next: two,
            applied: vec![second.id]
        })
    );
}

/// Every intent the extension's candidate filter (`:221-242`) leaves out takes nothing up.
#[test]
fn only_accepted_single_signer_changes_are_candidates() {
    let two = config(2, &KEYS);
    let one = chain(&config(1, &KEYS));
    let base = threshold_change("0x1", "0x7", "0xa1");
    let row = accepted(&["0xa1"]);
    assert!(reconcile(
        &record(),
        &two,
        &one,
        std::slice::from_ref(&base),
        &row,
        &class()
    )
    .is_some());
    let mut cases = Vec::new();
    cases.push(SigningIntent {
        account_id: "SN_MAIN:0xabd".into(),
        ..base.clone()
    });
    for state in [
        IntentState::Collecting,
        IntentState::Ready,
        IntentState::Stale,
        IntentState::Rejected,
    ] {
        cases.push(SigningIntent {
            state,
            ..base.clone()
        });
    }
    cases.push(SigningIntent {
        broadcast_transaction_hash: None,
        ..base.clone()
    });
    let mut two_calls = base.clone();
    two_calls
        .prepared
        .calls
        .push(self_call("change_threshold", &["0x1"]));
    cases.push(two_calls);
    let mut transfer = base.clone();
    transfer.prepared.calls = vec![MultisigCall {
        contract_address: "0x4718".into(),
        ..self_call("transfer", &["0x1", "0x5", "0x0"])
    }];
    cases.push(transfer);
    let mut elsewhere = base.clone();
    elsewhere.prepared.calls[0].contract_address = "0xabd".into();
    cases.push(elsewhere);
    let mut odd_nonce = base.clone();
    odd_nonce.prepared.nonce = "seven".into();
    cases.push(odd_nonce);
    for case in cases {
        assert_eq!(
            reconcile(
                &record(),
                &two,
                &one,
                std::slice::from_ref(&case),
                &row,
                &class()
            ),
            None,
            "{case:?}"
        );
    }
    // A broadcast hash the log has not seen accepted.
    assert_eq!(
        reconcile(
            &record(),
            &two,
            &one,
            std::slice::from_ref(&base),
            &accepted(&["0xa2"]),
            &class()
        ),
        None
    );
    // The same hash in another spelling is the same hash (`sameFelt`).
    assert!(reconcile(
        &record(),
        &two,
        &one,
        &[base],
        &accepted(&["0x00a1"]),
        &class()
    )
    .is_some());
}

/// `:244-251`: two candidates at one nonce leave the record as it is.
#[test]
fn a_shared_nonce_takes_nothing_up() {
    let two = config(2, &KEYS);
    let one = chain(&config(1, &KEYS));
    let intents = [
        threshold_change("0x1", "0x7", "0xa1"),
        threshold_change("0x1", "0x7", "0xa2"),
    ];
    let row = accepted(&["0xa1", "0xa2"]);
    assert_eq!(
        reconcile(&record(), &two, &one, &intents, &row, &class()),
        None
    );
}

/// A change nobody here proposed (a stranger's signer) leads nowhere.
#[test]
fn a_change_this_wallet_never_saw_takes_nothing_up() {
    let two = config(2, &KEYS);
    let stranger = chain(&config(2, &["0x111", "0x333"]));
    let intents = [threshold_change("0x1", "0x7", "0xa1")];
    assert_eq!(
        reconcile(
            &record(),
            &two,
            &stranger,
            &intents,
            &accepted(&["0xa1"]),
            &class()
        ),
        None
    );
}

/// `matchingCandidateSuffix` (`:178-198`) tries the newest change alone first: when both `[B]`
/// and `[A, B]` reach the chain, only B is taken, so A is not marked accepted.
#[test]
fn the_shortest_matching_suffix_wins() {
    let current = config(1, &KEYS);
    let target = config(1, &["0x111", "0x222", "0x333"]);
    let a = threshold_change("0x2", "0x7", "0xa1");
    let b = intent(
        vec![self_call("add_signers", &["0x1", "0x1", "0x0", "0x333"])],
        "0x8",
        "0xa2",
    );
    let row = accepted(&["0xa1", "0xa2"]);
    let found = reconcile(
        &record(),
        &current,
        &chain(&target),
        &[a, b.clone()],
        &row,
        &class(),
    );
    assert_eq!(
        found,
        Some(Reconciled {
            next: target,
            applied: vec![b.id]
        })
    );
}

/// A suffix that no longer applies to the stored configuration is skipped (`:193-194`): X adds a
/// signer, A replaces it, B raises the threshold. B alone misses the chain, A then B fails (A's
/// signer is not configured yet), and all three reach it. Candidates go in nonce order whatever
/// order they are stored in.
#[test]
fn a_suffix_that_does_not_apply_is_skipped_and_order_is_by_nonce() {
    let current = config(1, &KEYS);
    let target = config(2, &["0x111", "0x222", "0x555"]);
    let x = intent(
        vec![self_call("add_signers", &["0x1", "0x1", "0x0", "0x333"])],
        "0x7",
        "0xa1",
    );
    let a = intent(
        vec![self_call(
            "replace_signer",
            &["0x0", "0x333", "0x0", "0x555"],
        )],
        "0x8",
        "0xa2",
    );
    let b = threshold_change("0x2", "0x9", "0xa3");
    let row = accepted(&["0xa1", "0xa2", "0xa3"]);
    let stored = [b.clone(), x.clone(), a.clone()];
    let found = reconcile(
        &record(),
        &current,
        &chain(&target),
        &stored,
        &row,
        &class(),
    );
    assert_eq!(
        found,
        Some(Reconciled {
            next: target,
            applied: vec![x.id, a.id, b.id]
        })
    );
}

#[test]
fn a_configuration_matches_only_in_the_chains_order() {
    let stored = config(2, &KEYS);
    let snapshot = chain(&stored);
    assert!(matches_chain(&stored, &snapshot));
    let reversed = PublicConfig {
        signer_public_keys: stored.signer_public_keys.iter().rev().cloned().collect(),
        threshold: 2,
    };
    assert!(!matches_chain(&reversed, &snapshot));
    assert!(!matches_chain(&config(1, &KEYS), &snapshot));
    let unreadable = PublicConfig {
        signer_public_keys: vec!["0x111".into(), "nope".into()],
        threshold: 2,
    };
    assert!(!matches_chain(&unreadable, &snapshot));
}

/// `markChangedIntentsStale` (`:51-66`): only the account's open intents with another snapshot.
#[test]
fn open_intents_on_another_snapshot_go_stale_for_config() {
    let current = chain(&config(2, &KEYS));
    let open = |state: IntentState, snapshot: &ConfigSnapshot, hash: &str| SigningIntent {
        config_snapshot: snapshot.clone(),
        broadcast_transaction_hash: None,
        state,
        ..threshold_change("0x1", "0x7", hash)
    };
    let other_threshold = ConfigSnapshot {
        threshold: 1,
        ..current.clone()
    };
    let other_order = ConfigSnapshot {
        signer_guids: current.signer_guids.iter().rev().cloned().collect(),
        ..current.clone()
    };
    let intents = vec![
        open(IntentState::Collecting, &other_threshold, "0xb1"),
        open(IntentState::Ready, &other_order, "0xb2"),
        open(IntentState::Collecting, &current, "0xb3"),
        SigningIntent {
            account_id: "SN_MAIN:0xabd".into(),
            ..open(IntentState::Collecting, &other_threshold, "0xb4")
        },
        SigningIntent {
            broadcast_transaction_hash: Some("0xb5".into()),
            ..open(IntentState::Submitted, &other_threshold, "0xb5")
        },
        open(IntentState::Stale, &other_threshold, "0xb6"),
    ];
    let stale = stale_on_config(&intents, ACCOUNT, &current);
    let ids: Vec<&str> = stale.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, [intents[0].id.as_str(), intents[1].id.as_str()]);
    assert!(stale
        .iter()
        .all(|i| i.state == IntentState::Stale && i.stale_reason == Some(StaleReason::Config)));
}
