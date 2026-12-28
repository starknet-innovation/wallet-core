//! `extension-account-recovery.jsonl`'s review and submit blocks (audit A14b) through the core's
//! recovery plan (`Invoke::recovery` in a `Plan`): each request answered with the reply the
//! extension's node gave the same method, entry point and block; the review's numbers, the
//! refusal's sentence, and at submit the hash, the signatures and the activity row compared with
//! the extension's.
//!
//! Where the requests differ, by design: the plan proves the chain first; it reads the backup
//! guardian once where `readEscapeState` reads it again; it reuses the restriction's
//! `get_deferred_remove_signers` where the Braavos flow reads it again; and after the write it
//! neither waits for the transaction nor re-reads the escape (the host's activity row follows it).
//!
//! Cases that cannot happen here, or end differently on purpose (PLAN A14b):
//! - "the active account changed": the extension's message names an account; a plan is built for
//!   one and holds it.
//! - "a guardian change not acknowledged" and "an owner escape acknowledged as a guardian
//!   change": Confirm acknowledges exactly the escape the review showed, so no other
//!   acknowledgement can be sent.
//! - "undeployed": the extension throws the node's own error; the plan refuses with nothing to
//!   remove.
//! - "the estimate reverts on the escape limit": the plan refuses that limit before estimating
//!   (from the last attempt and the block), so an estimate that still reverts ends as the node's
//!   error.

use std::cell::RefCell;

use serde_json::{json, Value};
use starknet_wallet_core::accounts::Ladder;
use starknet_wallet_core::allowances::calls::AllowanceChange;
use starknet_wallet_core::send::escape::PendingChangeKind;
use starknet_wallet_core::send::judge::{Observation, TxStatus};
use starknet_wallet_core::send::plan::{
    Invoke, Kind, PendingKind, PendingRecord, PendingRow, Plan, PlanHost, SignRefusal,
};
use starknet_wallet_core::send::recovery::{Recovery, RecoveryRefusal};
use starknet_wallet_core::send::types::{SendFailureCode, SendStep, StepReply};
use starknet_wallet_core::{account_key, felt, sign_stark_hash, Felt, SecretFelt, StarkSignature};

use crate::account_recovery_parity::{account, lines, selector_of};
use crate::privacy_support::PHRASE;

const NOW_MS: u64 = 1_790_000_000_000;
/// `SN_SEPOLIA`.
const SEPOLIA: &str = "0x534e5f5345504f4c4941";

struct Host {
    key: SecretFelt,
    signed: RefCell<Vec<(Felt, StarkSignature)>>,
    records: RefCell<Vec<PendingRecord>>,
}

impl Host {
    fn new() -> Self {
        Self {
            key: account_key(PHRASE, None, Ladder::Account, 0).unwrap(),
            signed: RefCell::default(),
            records: RefCell::default(),
        }
    }
}

impl PlanHost for Host {
    fn session_current(&self) -> bool {
        true
    }
    fn sign(&self, hash: &Felt, _renew: bool) -> Result<StarkSignature, SignRefusal> {
        let signature =
            sign_stark_hash(&self.key, &felt::canonical(hash)).map_err(|_| SignRefusal::Failed)?;
        self.signed.borrow_mut().push((*hash, signature.clone()));
        Ok(signature)
    }
    fn record_pending(&self, record: PendingRecord) -> PendingRow {
        self.records.borrow_mut().push(record);
        PendingRow::Created
    }
    fn record_allowances(&self, _hash: &Felt, _changes: &[AllowanceChange]) {}
    fn observe(&self, _hash: &Felt, _observation: Observation) -> Option<TxStatus> {
        None
    }
    fn explorer_url(&self, _hash: &str) -> Option<String> {
        None
    }
}

/// The recorded reply to `body`: the same method and entry point, at the same block when the
/// extension named one for that read.
fn reply_in(name: &str, requests: &[Value], body: &str) -> String {
    let request: Value = serde_json::from_str(body).unwrap();
    let method = &request["method"];
    let selector = selector_of(&request["params"]);
    let same = |e: &&Value| e["method"] == *method && selector_of(&e["params"]) == selector;
    // The plan proves the chain first; a refused review in the extension never asked.
    if *method == "starknet_chainId" && !requests.iter().any(|e| e["method"] == *method) {
        return json!({ "jsonrpc": "2.0", "id": request["id"], "result": SEPOLIA }).to_string();
    }
    let block = &request["params"]["block_id"];
    let exchange = requests
        .iter()
        .filter(same)
        .find(|e| e["params"]["block_id"] == *block)
        .or_else(|| requests.iter().find(same))
        .unwrap_or_else(|| panic!("{name}: the extension made no {method} {selector:?}"));
    // What is estimated and sent is the extension's, signature and validation flag included.
    if ["starknet_estimateFee", "starknet_addInvokeTransaction"].contains(&method.as_str().unwrap())
    {
        assert_eq!(request["params"], exchange["params"], "{name}: {method}");
    }
    let mut reply = exchange["reply"].clone();
    reply["jsonrpc"] = json!("2.0");
    reply["id"] = request["id"].clone();
    reply.to_string()
}

fn drive(
    name: &str,
    plan: &mut Plan,
    host: &Host,
    mut step: SendStep,
    requests: &[Value],
) -> SendStep {
    for _ in 0..64 {
        let SendStep::Rpc { id, body, .. } = &step else {
            return step;
        };
        let reply = reply_in(name, requests, body);
        step = plan
            .advance(host, StepReply::rpc(*id, reply, NOW_MS))
            .unwrap();
    }
    panic!("{name}: the plan did not stop");
}

/// The step a host picks: the one the extension's review answered, else the one the case is
/// about (Home's verdict: a ready escape completes, anything else starts).
fn step_of(case: &Value) -> Recovery {
    let named = case["response"]["step"]
        .as_str()
        .or(case["review"]["step"].as_str());
    let name = case["name"].as_str().unwrap();
    // The flow is the block's, whatever the account is.
    let braavos = case["block"].as_str().unwrap().starts_with("braavos");
    match (braavos, named) {
        (true, _) => Recovery::TwoFactor,
        (_, Some("complete")) => Recovery::GuardianComplete,
        (_, None) if name.contains("completion") => Recovery::GuardianComplete,
        _ => Recovery::GuardianStart,
    }
}

fn refusal_text(step: &SendStep) -> String {
    let SendStep::Failed { failure } = step else {
        panic!("not refused: {step:?}");
    };
    assert_eq!(
        failure.code,
        SendFailureCode::RecoveryRefused,
        "{failure:?}"
    );
    RecoveryRefusal::from_id(failure.detail.as_deref().unwrap())
        .unwrap()
        .to_string()
}

/// Reviews `case` over `requests`; `Err` with the step it stopped at when it did not review.
fn review(case: &Value, host: &Host, requests: &[Value]) -> Result<Plan, SendStep> {
    let name = case["name"].as_str().unwrap();
    let (account, _) = account(&case["account"]);
    let invoke = Invoke::recovery(&account, step_of(case)).unwrap();
    let mut plan = Plan::new(
        account,
        Kind::Invoke(Box::new(invoke)),
        bramble_core::SEND_POLICY,
    );
    let first = plan.advance(host, StepReply::Start).unwrap();
    match drive(name, &mut plan, host, first, requests) {
        SendStep::Review => Ok(plan),
        other => Err(other),
    }
}

fn assert_review(case: &Value, plan: &Plan, expected: &Value) {
    let name = case["name"].as_str().unwrap();
    let review = plan.recovery_review().unwrap();
    let replaces = review.replaces.map(|change| {
        json!({
            "kind": match change.kind {
                PendingChangeKind::OwnerEscape => "owner-escape",
                PendingChangeKind::GuardianChange => "guardian-change",
            },
            "readyAt": change.ready_at,
        })
    });
    let step = match review.step {
        Recovery::GuardianComplete => "complete",
        _ => "start",
    };
    let got = json!({
        "expiresAt": review.expires_at,
        "fee": { "overallFee": review.max_fee.to_decimal(), "unit": "FRI" },
        "readyAt": review.ready_at,
        "replaces": replaces,
        "step": step,
    });
    let mut want = expected.clone();
    for key in ["accountId", "ok"] {
        want.as_object_mut().unwrap().remove(key);
    }
    assert_eq!(got, want, "{name}");
    assert!(plan.current_review().unwrap().can_confirm, "{name}");
}

/// Cases with nothing to replay (no request reached the node in the extension).
fn without_reads(case: &Value) -> bool {
    let name = case["name"].as_str().unwrap();
    if name.starts_with("not a ") {
        let (account, _) = account(&case["account"]);
        let wrong = Invoke::recovery(&account, step_of(case)).unwrap_err();
        assert_eq!(wrong.to_string(), case["thrown"], "{name}");
        return true;
    }
    if name == "a Ledger account" {
        // The plan's own refusal before any read is pinned in wallet-core's `recovery_tests`.
        assert_eq!(
            RecoveryRefusal::Ledger.to_string(),
            case["response"]["error"]
        );
        return true;
    }
    false
}

#[test]
fn the_review_blocks_state_what_the_extension_states() {
    for block in ["argentReview", "braavosReview"] {
        let cases = lines(block);
        assert_eq!(cases.len(), if block == "argentReview" { 21 } else { 11 });
        for case in cases {
            let name = case["name"].as_str().unwrap();
            if without_reads(&case) {
                continue;
            }
            let host = Host::new();
            let requests = case["requests"].as_array().unwrap();
            match (review(&case, &host, requests), &case["thrown"]) {
                (Ok(plan), Value::Null) => {
                    assert_review(&case, &plan, &case["response"]);
                    assert_query_signatures(&case, &host);
                }
                (Err(step), _) if name == "undeployed" => {
                    let nothing = if block == "argentReview" {
                        RecoveryRefusal::NoGuardian
                    } else {
                        RecoveryRefusal::NoTwoFactor
                    };
                    assert_eq!(refusal_text(&step), nothing.to_string(), "{name}");
                }
                (Err(SendStep::Failed { failure }), _)
                    if name == "the estimate reverts on the escape limit" =>
                {
                    assert_eq!(failure.code, SendFailureCode::NodeError, "{name}");
                }
                (Err(step), Value::String(thrown)) => {
                    assert_eq!(&refusal_text(&step), thrown, "{name}");
                    // Nothing is signed but a Braavos estimate's query hash.
                    assert_query_signatures(&case, &host);
                }
                (outcome, _) => panic!("{name}: {:?}", outcome.err()),
            }
        }
    }
}

/// A Braavos estimate signs its query hash, as the extension's does; Ready signs nothing at review.
fn assert_query_signatures(case: &Value, host: &Host) {
    let name = case["name"].as_str().unwrap();
    let expected = case["signatures"].as_array().cloned().unwrap_or_default();
    let signed = host.signed.borrow();
    assert_eq!(signed.len(), expected.len().min(1), "{name}");
    for ((hash, signature), want) in signed.iter().zip(&expected) {
        assert_eq!(felt::canonical(hash), want["hash"], "{name}");
        assert_eq!(
            felt::parse(&signature.r),
            felt::parse(want["r"].as_str().unwrap())
        );
        assert_eq!(
            felt::parse(&signature.s),
            felt::parse(want["s"].as_str().unwrap())
        );
    }
}

const NOT_REPLAYED: [&str; 3] = [
    "the active account changed",
    "a guardian change not acknowledged",
    "an owner escape acknowledged as a guardian change",
];

#[test]
fn the_submit_blocks_sign_and_refuse_as_the_extension_does() {
    for block in ["argentSubmit", "braavosSubmit"] {
        for case in lines(block) {
            let name = case["name"].as_str().unwrap();
            if NOT_REPLAYED.contains(&name) {
                continue;
            }
            let host = Host::new();
            let mut plan = review(&case, &host, case["reviewRequests"].as_array().unwrap())
                .unwrap_or_else(|step| panic!("{name}: review ended {step:?}"));
            assert_review(&case, &plan, &case["review"]);
            let confirmed = plan.advance(&host, StepReply::Confirm).unwrap();
            let requests = case["submitRequests"].as_array().unwrap();
            let end = drive(name, &mut plan, &host, confirmed, requests);
            // Every hash signed, in order: Braavos's query hash at review and again at submit,
            // then the transaction. A refused submit signs no transaction.
            let signed = host.signed.borrow();
            let expected = case["signatures"].as_array().unwrap();
            assert_eq!(signed.len(), expected.len(), "{name}");
            for ((hash, signature), want) in signed.iter().zip(expected) {
                assert_eq!(felt::canonical(hash), want["hash"], "{name}");
                assert_eq!(
                    felt::parse(&signature.r),
                    felt::parse(want["r"].as_str().unwrap())
                );
                assert_eq!(
                    felt::parse(&signature.s),
                    felt::parse(want["s"].as_str().unwrap())
                );
            }
            if let Value::String(thrown) = &case["thrown"] {
                assert_eq!(&refusal_text(&end), thrown, "{name}");
                assert!(host.records.borrow().is_empty(), "{name}: recorded");
                continue;
            }
            let SendStep::Broadcast { hash } = end else {
                panic!("{name}: ended {end:?}");
            };
            assert_eq!(hash, case["response"]["transactionHash"], "{name}");
            let records = host.records.borrow();
            let row = &case["activityAfter"][0];
            assert_eq!(records.len(), 1, "{name}");
            assert_eq!(felt::canonical(&records[0].hash), row["hash"], "{name}");
            assert_eq!(records[0].summary, row["summary"], "{name}");
            assert!(
                matches!(records[0].kind, PendingKind::Invoke { .. }),
                "{name}"
            );
        }
    }
}

#[cfg(feature = "testing")]
mod export {
    use super::*;
    use crate::common::{own, pending};
    use bramble_core::catalogs::accounts::AccountFamily;
    use bramble_core::{recovery_refusal_message, NetworkId, RecoveryStep, SendError};

    /// `prepare_recovery` builds the plan from a vault record; its review reads as the core's.
    #[test]
    fn a_vault_account_reviews_through_the_wallet() {
        let (_dir, _clock, core) = pending();
        core.restore_recovered_accounts(
            NetworkId::Sepolia,
            vec![own(AccountFamily::Argent, 0, None)],
        )
        .unwrap();
        let case = lines("argentReview")
            .into_iter()
            .find(|c| c["name"] == "starting replaces a pending owner escape")
            .unwrap();
        let address = felt::parse(case["account"]["address"].as_str().unwrap()).unwrap();
        let id = core
            .account_records(NetworkId::Sepolia)
            .unwrap()
            .into_iter()
            .find(|a| felt::parse(&a.address) == Some(address))
            .unwrap()
            .id;
        // The other family's step is refused before a plan exists, with the extension's text.
        let Err(SendError::RecoveryRefused { reason }) = core
            .clone()
            .prepare_recovery(id.clone(), RecoveryStep::TwoFactor)
        else {
            panic!("a Ready account took a 2FA removal");
        };
        assert_eq!(
            recovery_refusal_message(reason).as_deref(),
            Some("Account recovery is only available for Braavos accounts")
        );
        let plan = core
            .clone()
            .prepare_recovery(id, RecoveryStep::GuardianStart)
            .unwrap();
        assert_eq!(plan.recovery_review(), None);
        let requests = case["requests"].as_array().unwrap();
        let mut step = plan.advance(StepReply::Start).unwrap();
        while let SendStep::Rpc { id, body, .. } = &step {
            let reply = reply_in("export", requests, body);
            step = plan.advance(StepReply::rpc(*id, reply, NOW_MS)).unwrap();
        }
        assert_eq!(step, SendStep::Review);
        let review = plan.recovery_review().unwrap();
        let response = &case["response"];
        assert_eq!(review.step, RecoveryStep::GuardianStart);
        assert_eq!(review.max_fee, response["fee"]["overallFee"]);
        assert_eq!(Some(review.ready_at), response["readyAt"].as_u64());
        assert_eq!(review.expires_at, response["expiresAt"].as_u64());
        assert_eq!(
            review.replaces,
            Some(bramble_core::ReplacedEscape::OwnerEscape)
        );
        assert_eq!(
            review.replaces_ready_at,
            response["replaces"]["readyAt"].as_u64()
        );
    }
}
