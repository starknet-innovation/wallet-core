use super::*;

#[test]
fn every_refusal_has_one_id_that_reads_back() {
    let mut seen = std::collections::HashSet::new();
    for (refusal, id) in IDS {
        assert_eq!(refusal.id(), id);
        assert_eq!(RecoveryRefusal::from_id(id), Some(refusal));
        assert!(seen.insert(id), "{id} twice");
    }
    assert_eq!(RecoveryRefusal::from_id("anything else"), None);
}

#[test]
fn the_entrypoints_are_the_accounts_own() {
    for (step, name) in [
        (Recovery::GuardianStart, TRIGGER_ESCAPE_GUARDIAN),
        (Recovery::GuardianComplete, ESCAPE_GUARDIAN),
        (Recovery::TwoFactor, DEFERRED_REMOVE_SIGNERS),
    ] {
        assert_eq!(step.call(&Felt::ONE).entrypoint, name);
    }
    assert_eq!(
        crate::kms::selector(TRIGGER_ESCAPE_GUARDIAN),
        super::super::plan_probe::selector(
            "0x29ce6d1019e7bef00e94df2973d8d36e9e9b6c5f8783275441c9e466cb8b43"
        )
    );
    assert_eq!(
        crate::kms::selector(ESCAPE_GUARDIAN),
        super::super::plan_probe::selector(
            "0x3ad2979f59dc1535593f6af33e41945239f4811966bcd49314582a892ebcee8"
        )
    );
    assert_eq!(
        crate::kms::selector(DEFERRED_REMOVE_SIGNERS),
        super::super::plan_probe::selector(
            "0x2a507ab0a32b1a7c2edf394ab941b06593c2a402a5f1a3b9ac3fcb62db0c01a"
        )
    );
}

// --- The carve-out: only `Invoke::recovery` builds a self-call the plan lets through. ---

use crate::allowances::calls::AllowanceChange;
use crate::kms::{NetworkId, StarkSignature};
use crate::ledger::{DeviceKey, LedgerPath, PathComponent, Version};
use crate::send::fees::{Headroom, TransactionFee};
use crate::send::invoke::InvokeRefusal;
use crate::send::judge::{Observation, TxStatus};
use crate::send::multisig_review::CallReviewError;
use crate::send::plan::{Kind, Plan, PlanHost};
use crate::send::review_flags::ReviewContext;
use crate::send::types::{
    Authorization, PendingRecord, Policy, SendFailureCode, SendStep, SignRefusal, StepReply,
};

const POLICY: Policy = Policy {
    fee_margin_percent: 50,
    reviewed_fee_headroom: Headroom {
        numerator: 3,
        denominator: 2,
    },
    confirmation_delays_ms: &[0],
    max_invoke_calls: 16,
    max_call_calldata_felts: 4_096,
    gateway_hosts: &[],
};

fn ready(address: u64) -> Account {
    Account {
        network: NetworkId::Sepolia,
        address: Felt::from(address),
        public_key: Felt::from(3u8),
        authorization: Authorization::ArgentSignerArray {
            classes: Vec::new(),
        },
        deployment: None,
    }
}

fn braavos(address: u64) -> Account {
    Account {
        authorization: Authorization::Braavos {
            signing_classes: Vec::new(),
            implementation: Felt::ZERO,
        },
        ..ready(address)
    }
}

/// A host that never signs and records nothing: a refusal at start reaches none of it.
struct NoHost;

impl PlanHost for NoHost {
    fn session_current(&self) -> bool {
        true
    }
    fn sign(&self, _: &Felt, _: bool) -> Result<StarkSignature, SignRefusal> {
        Err(SignRefusal::Failed)
    }
    fn record_pending(&self, _: PendingRecord) -> crate::send::plan::PendingRow {
        crate::send::plan::PendingRow::Unsaved
    }
    fn record_allowances(&self, _: &Felt, _: &[AllowanceChange]) {}
    fn observe(&self, _: &Felt, _: Observation) -> Option<TxStatus> {
        None
    }
    fn record_fee(&self, _: &Felt, _: &TransactionFee) {}
    fn explorer_url(&self, _: &str) -> Option<String> {
        None
    }
}

fn first_step(plan: &mut Plan) -> SendStep {
    plan.advance(&NoHost, StepReply::Start).unwrap()
}

fn refused(step: &SendStep) -> (SendFailureCode, Option<&str>) {
    match step {
        SendStep::Failed { failure } => (failure.code, failure.detail.as_deref()),
        other => panic!("not refused: {other:?}"),
    }
}

const STEPS: [Recovery; 3] = [
    Recovery::GuardianStart,
    Recovery::GuardianComplete,
    Recovery::TwoFactor,
];

fn account_for(step: Recovery) -> Account {
    if step.is_guardian() {
        ready(0xacc)
    } else {
        braavos(0xacc)
    }
}

#[test]
fn a_reviewed_batch_never_carries_a_recovery_call() {
    // A host or a dapp builds batches through `Invoke::reviewed`: the exact recovery call, alone
    // or beside another, is the self-call it refuses.
    for step in STEPS {
        let account = account_for(step);
        let call = step.call(&account.address);
        let other = Call {
            contract_address: Felt::from(0xbeefu32),
            entrypoint: "transfer".into(),
            calldata: Vec::new(),
        };
        for calls in [vec![call.clone()], vec![other, call]] {
            assert_eq!(
                Invoke::reviewed(&account, calls, &POLICY, &ReviewContext::default()),
                Err(InvokeRefusal::Review(CallReviewError::AccountSelfCall)),
            );
        }
    }
}

#[test]
fn a_reviewed_batch_is_held_to_the_self_call_refusal_at_start() {
    // Even a batch that names no recovery: the plan re-checks it, and `recovery` stays unset.
    let account = ready(0xacc);
    let call = Call {
        contract_address: Felt::from(0xbeefu32),
        entrypoint: "transfer".into(),
        calldata: Vec::new(),
    };
    let invoke =
        Invoke::reviewed(&account, vec![call], &POLICY, &ReviewContext::default()).unwrap();
    assert_eq!(invoke.recovery_step(), None);
}

#[test]
fn the_constructor_refuses_the_other_family() {
    assert_eq!(
        Invoke::recovery(&braavos(1), Recovery::GuardianStart),
        Err(RecoveryRefusal::NotReady)
    );
    assert_eq!(
        Invoke::recovery(&braavos(1), Recovery::GuardianComplete),
        Err(RecoveryRefusal::NotReady)
    );
    assert_eq!(
        Invoke::recovery(&ready(1), Recovery::TwoFactor),
        Err(RecoveryRefusal::NotBraavos)
    );
    let mut stark = ready(1);
    stark.authorization = Authorization::StarkPair;
    assert_eq!(
        Invoke::recovery(&stark, Recovery::GuardianStart),
        Err(RecoveryRefusal::NotReady)
    );
}

#[test]
fn the_built_batch_is_the_one_fixed_call_with_the_extensions_text() {
    for step in STEPS {
        let account = account_for(step);
        let invoke = Invoke::recovery(&account, step).unwrap();
        assert_eq!(invoke.recovery_step(), Some(step));
        assert!(step.matches(&account.address, &invoke));
        assert_eq!(invoke.activity_summary(), step.summary());
        assert_eq!(invoke.signed_calls().len(), 1);
        assert_eq!(invoke.signed_calls()[0].contract_address, account.address);
    }
}

#[test]
fn a_recovery_for_another_account_or_network_never_starts() {
    for step in STEPS {
        let built_for = account_for(step);
        let invoke = Invoke::recovery(&built_for, step).unwrap();
        let mut elsewhere = account_for(step);
        elsewhere.address = Felt::from(0xdeadu32);
        let mut other_network = account_for(step);
        other_network.network = NetworkId::Mainnet;
        for account in [elsewhere, other_network] {
            let mut plan = Plan::new(account, Kind::Invoke(Box::new(invoke.clone())), POLICY);
            let step = first_step(&mut plan);
            assert_eq!(refused(&step).0, SendFailureCode::PreparationUnavailable);
            assert_eq!(plan.signatures_made(), 0);
        }
    }
}

#[test]
fn a_recovery_on_a_plan_of_the_other_family_refuses_before_any_read() {
    // Built for a Ready account, run on a Braavos one at the same address: refused by family.
    let invoke = Invoke::recovery(&ready(0xacc), Recovery::GuardianStart).unwrap();
    let mut plan = Plan::new(braavos(0xacc), Kind::Invoke(Box::new(invoke)), POLICY);
    assert_eq!(
        refused(&first_step(&mut plan)),
        (SendFailureCode::RecoveryRefused, Some("not-ready"))
    );
}

#[test]
fn a_ledger_account_is_refused_before_any_read() {
    let h = PathComponent::hardened;
    let path = LedgerPath::new([
        h(2645),
        h(1_195_502_025),
        h(734_980_059),
        h(0),
        h(0),
        PathComponent::plain(0),
    ])
    .unwrap();
    let device = DeviceKey {
        path,
        app_minimum: Version {
            major: 2,
            minor: 0,
            patch: 0,
        },
    };
    for step in STEPS {
        let account = account_for(step);
        let invoke = Invoke::recovery(&account, step).unwrap();
        let mut plan =
            Plan::new(account, Kind::Invoke(Box::new(invoke)), POLICY).with_device(device, 0);
        assert_eq!(
            refused(&first_step(&mut plan)),
            (SendFailureCode::RecoveryRefused, Some("ledger"))
        );
    }
}

#[test]
fn a_matching_recovery_starts_with_the_chain() {
    for step in STEPS {
        let account = account_for(step);
        let invoke = Invoke::recovery(&account, step).unwrap();
        let mut plan = Plan::new(account, Kind::Invoke(Box::new(invoke)), POLICY);
        assert!(matches!(first_step(&mut plan), SendStep::Rpc { .. }));
    }
}
