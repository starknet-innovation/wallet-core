//! A proved CallSet around its account intent: one intent per proof, discarding the CallSet, and
//! a proof window that closes while co-owners sign the intent (the extension's
//! `refreshMultisigStrk20` → `retireIntent`). Driven from `account_approval`, on the proposer's
//! restarted core, right after the registration's intent `intent` was proposed from `callset`.

use super::callsets_tests::{estimates, finish_state, hold, tx_reply};
use super::multisig_relay_tests::{in_flight, unresolved};
use super::*;
use crate::{MultisigTxStep as Step, RpcPurpose, StepReply};
use crate::{PrivacyReply, Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use wallet_core::send::multisig_intent::{IntentState, StaleReason};

fn card(pair: &Pair, core: &Arc<WalletCore>, id: &str) -> Option<crate::Strk20CallSetReview> {
    core.multisig_strk20_callsets(pair.record.id.clone(), pair.read_for(core))
        .unwrap()
        .into_iter()
        .find(|card| card.id == id)
}

fn intent_state(core: &WalletCore, id: &str) -> (IntentState, Option<StaleReason>) {
    let intent = crate::multisig_intents::get(core.data_dir(), id)
        .unwrap()
        .unwrap();
    (intent.state, intent.stale_reason)
}

/// Runs a refresh's window read: the chain at 7040 and the pool's `validity`.
fn window(
    refresh: &crate::Strk20ProofRefresh,
    validity: &str,
) -> Result<Option<Strk20ProofStep>, Strk20ProofError> {
    let mut step = refresh.advance(PrivacyReply::Start { now_ms: 0 })?;
    while let Some(Strk20ProofStep::Rpc { id, purpose, .. }) = step {
        let result = match purpose {
            Strk20ProofPurpose::BlockNumber => json!(7040),
            Strk20ProofPurpose::ProofValidity => json!([validity]),
            _ => panic!("unexpected window read"),
        };
        step = refresh.advance(PrivacyReply::Rpc {
            id,
            body: json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
            now_ms: 0,
        })?;
    }
    Ok(step)
}

/// Every top-level file of `dir`, to put the data directory back afterwards.
fn snapshot(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

fn restore(dir: &std::path::Path, files: &[(std::path::PathBuf, Vec<u8>)]) {
    for (path, _) in snapshot(dir) {
        if !files.iter().any(|(kept, _)| *kept == path) {
            std::fs::remove_file(path).unwrap();
        }
    }
    for (path, bytes) in files {
        std::fs::write(path, bytes).unwrap();
    }
}

pub(super) fn one_intent_per_proof_until_it_expires(pair: &Pair, callset: &str, intent: &str) {
    let core = new_core(&pair.dirs[0]);
    core.unlock(PASSWORD.into()).unwrap();
    let account = &pair.record.id;
    let proved = card(pair, &core, callset).unwrap();
    assert_eq!(proved.proposed_intent_id.as_deref(), Some(intent));
    assert!(proved.proof_ready && proved.refresh && proved.change.is_empty());

    // A repeat propose, after a restart too, opens nothing and stores no second intent.
    let stored = crate::multisig_intents::load(core.data_dir())
        .unwrap()
        .len();
    let repeat = core
        .clone()
        .propose_multisig_strk20_account(callset.into(), pair.read_for(&core));
    assert!(
        matches!(repeat, Err(CoreError::InvalidInput { reason }) if reason == "This request is already proposed")
    );
    assert_eq!(
        crate::multisig_intents::load(core.data_dir())
            .unwrap()
            .len(),
        stored
    );
    // Its live intent keeps the CallSet, and another multisig's id finds nothing.
    assert!(core
        .discard_multisig_strk20_callset(account.clone(), callset.into())
        .is_err());
    assert!(core
        .discard_multisig_strk20_callset("other".into(), callset.into())
        .is_err());

    let files = snapshot(core.data_dir());
    // In its window, by the intent's id, nothing changes.
    let refresh = |id: &str| {
        core.clone()
            .refresh_multisig_strk20(id.into(), pair.read_for(&core))
    };
    assert!(matches!(
        window(&refresh(intent).unwrap(), "0x100"),
        Ok(None)
    ));
    assert_eq!(intent_state(&core, intent), (IntentState::Collecting, None));

    // Expired, by the CallSet's id: the intent goes stale for the proof, the proof and the link
    // go, and nothing proposes again over it.
    assert!(matches!(
        window(&refresh(callset).unwrap(), "0x1"),
        Err(Strk20ProofError::HeldProofExpired)
    ));
    assert_eq!(
        intent_state(&core, intent),
        (IntentState::Stale, Some(StaleReason::Proof))
    );
    let expired = card(pair, &core, callset).unwrap();
    assert!(!expired.proof_ready && !expired.prepared_here && !expired.refresh);
    assert_eq!(expired.proposed_intent_id, None);
    assert!(refresh(intent).is_err() && refresh(callset).is_err());
    assert!(core
        .clone()
        .propose_multisig_strk20_account(callset.into(), pair.read_for(&core))
        .is_err());

    // Discarded, the row goes; proposing again proves afresh from a new CallSet round, as the
    // extension's refresh compiles the action again.
    core.discard_multisig_strk20_callset(account.clone(), callset.into())
        .unwrap();
    assert!(card(pair, &core, callset).is_none());
    assert!(core
        .discard_multisig_strk20_callset(account.clone(), callset.into())
        .is_err());
    let again = hold(
        &core
            .clone()
            .prepare_multisig_strk20_registration(account.clone(), pair.read_for(&core))
            .unwrap(),
    );
    assert!(again.prepared_here && again.id != callset && again.proposed_intent_id.is_none());
    // A held request, never proved, can be discarded with nothing proposed.
    core.discard_multisig_strk20_callset(account.clone(), again.id.clone())
        .unwrap();
    assert!(card(pair, &core, &again.id).is_none());
    restore(core.data_dir(), &files);
    a_stale_intent_is_proposed_once_more(pair, callset, intent);
}

/// Answers a proposal's pool fee read with `fee`; the plan's first read is next.
fn past_fee(proposal: &crate::Strk20AccountProposal, fee: &str) -> Step {
    let Step::Rpc { id, .. } = proposal.advance(StepReply::Start).unwrap() else {
        panic!("expected the pool fee read")
    };
    proposal.advance(tx_reply(id, json!([fee]))).unwrap()
}

/// Answers the proposal plan's reads until it ends.
fn finish(proposal: &crate::Strk20AccountProposal, mut step: Step) -> Step {
    while let Step::Rpc { id, purpose, .. } = step {
        let result = match purpose {
            RpcPurpose::ChainId => json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
            RpcPurpose::Nonce => json!("0x0"),
            RpcPurpose::EstimateFee => estimates(),
            _ => panic!("unexpected proposal request {purpose:?}"),
        };
        step = proposal.advance(tx_reply(id, result)).unwrap();
    }
    step
}

/// A stale intent's proof is proposed again and the CallSet names the new intent. Of two
/// proposals that both passed the fee step, the later takes its intent back. A refresh opened
/// before the new proposal retires the intent the proof names when its window closes.
fn a_stale_intent_is_proposed_once_more(pair: &Pair, callset: &str, intent: &str) {
    let core = new_core(&pair.dirs[0]);
    core.unlock(PASSWORD.into()).unwrap();
    let dir = core.data_dir();
    let files = snapshot(dir);
    let stale = crate::multisig_intents::get(dir, intent).unwrap().unwrap();
    crate::multisig_intents::upsert(dir, &stale.marked_stale(StaleReason::Fee)).unwrap();
    let refresh = core
        .clone()
        .refresh_multisig_strk20(callset.into(), pair.read_for(&core))
        .unwrap();
    let propose = || {
        core.clone()
            .propose_multisig_strk20_account(callset.into(), pair.read_for(&core))
            .unwrap()
    };
    let (first, second) = (propose(), propose());
    let stored = crate::multisig_intents::load(dir).unwrap().len();
    // Two pool fees, so two different intents.
    let (first_step, second_step) = (past_fee(&first, "0x1"), past_fee(&second, "0x2"));
    let Step::Proposed { intent_id: moved } = finish(&first, first_step) else {
        panic!("expected the first proposal to store its intent")
    };
    assert!(matches!(
        finish(&second, second_step),
        Step::Failed {
            failure: crate::MultisigTxFailure::NotStored
        }
    ));
    assert_ne!(moved, intent);
    assert_eq!(
        crate::multisig_intents::load(dir).unwrap().len(),
        stored + 1
    );
    let card = card(pair, &core, callset).unwrap();
    assert_eq!(card.proposed_intent_id.as_deref(), Some(moved.as_str()));

    assert!(matches!(
        window(&refresh, "0x1"),
        Err(Strk20ProofError::HeldProofExpired)
    ));
    assert_eq!(
        intent_state(&core, &moved),
        (IntentState::Stale, Some(StaleReason::Proof))
    );
    restore(dir, &files);
}

/// After the intent was sent: refresh and discard are refused, and the card still names it.
pub(super) fn a_sent_intent_keeps_its_callset(pair: &Pair, callset: &str, intent: &str) {
    let core = new_core(&pair.dirs[0]);
    core.unlock(PASSWORD.into()).unwrap();
    assert_eq!(intent_state(&core, intent).0, IntentState::Submitted);
    let refresh = core
        .clone()
        .refresh_multisig_strk20(intent.into(), pair.read_for(&core));
    assert!(
        matches!(refresh, Err(CoreError::InvalidInput { reason }) if reason == wallet_core::send::multisig_stale::ALREADY_SENT)
    );
    assert!(core
        .discard_multisig_strk20_callset(pair.record.id.clone(), callset.into())
        .is_err());
    assert!(core
        .clone()
        .propose_multisig_strk20_account(callset.into(), pair.read_for(&core))
        .is_err());
    let card = card(pair, &core, callset).unwrap();
    assert_eq!(card.proposed_intent_id.as_deref(), Some(intent));
}

/// The proof's write, sent from `submit` as `body`, is lost: the journal and the proof were
/// written first. Submitting `intent` again is refused as in flight while the write is live, and
/// once its outcome is unknown, as an earlier write the person may unlock.
pub(super) fn a_lost_write_holds_the_scope(
    pair: &Pair,
    sender: &Arc<WalletCore>,
    intent: &str,
    (submit, id, body): (&crate::MultisigSubmission, u64, &str),
) {
    let journal = sender
        .data_dir()
        .join(wallet_core::send::maturity_store::MATURITY_FILE);
    assert!(journal.exists());
    let request: Value = serde_json::from_str(body).unwrap();
    assert_eq!(request["params"]["invoke_transaction"]["proof"], "cHJvb2Y=");
    let again = || {
        let read = sender.multisig_intent_read(intent.into(), NOW).unwrap();
        finish_state(&read, &pair.guids, "0x0");
        sender
            .clone()
            .submit_multisig_intent(intent.into(), read)
            .map(drop)
    };
    let live = again();
    assert!(in_flight(&live), "{live:?}");
    let lost = submit.advance(StepReply::TransportFailure { id, now_ms: NOW });
    assert!(matches!(
        lost.unwrap(),
        Step::Failed {
            failure: crate::MultisigTxFailure::SubmissionIndeterminate
        }
    ));
    let held = again();
    assert!(unresolved(&held), "{held:?}");
}
