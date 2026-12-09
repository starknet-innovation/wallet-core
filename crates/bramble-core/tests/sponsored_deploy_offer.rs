//! Audit A17's `offer` block: `deploySponsorship` replayed through
//! `WalletCore::deploy_sponsorship` over a reviewed Deploy plan (`sponsored_deploy_harness.rs`).
//!
//! Departures, each listed in `SKIPPED` or asserted below:
//! - the review's undeployed verdict and fee are the offer's (plan D5): the chain and estimate
//!   are the plan's, and the balance is scaled from the fixture's fee of 1000 to the review's;
//! - both networks are on (plan D1), so "sponsorship off for the network" has no counterpart;
//! - this wallet holds no Xverse or older OpenZeppelin record; their classes are the
//!   `deployments` block's (`sponsored_deploy_parity.rs`).

use bramble_core::{DeploySponsorship, SponsoredDeployReply};
use serde_json::{json, Value};

use crate::sponsored_deploy_harness::{cases, same_entries, sponsorship, World};

const SKIPPED: [&str; 3] = [
    "Xverse Argent 0.4.0, short of the fee",
    "an older OpenZeppelin class",
    "sponsorship off for the network",
];

#[test]
fn the_offer_follows_the_extension() {
    let mut skipped = Vec::new();
    for case in cases("offer", 27) {
        let name = case["name"].as_str().unwrap();
        let world = (case["relayOff"] != true)
            .then(|| World::new(&case))
            .flatten();
        let Some(mut world) = world else {
            skipped.push(name.to_string());
            continue;
        };
        world.seed_store();
        let chain = case["chain"].as_str().unwrap_or("undeployed");
        let (plan, fee) = world.reviewed_plan(chain);
        let deployment = world.sponsorship(plan, fee);
        let first = deployment.advance(SponsoredDeployReply::Start);
        let quote = case.get("quote").cloned().unwrap_or(Value::Null);
        let step = world.run(&deployment, first, &quote, &|_| {});
        let want = match case["answer"]["sponsorship"].as_str().unwrap() {
            "available" => DeploySponsorship::Available,
            "held" => DeploySponsorship::Held,
            "none" => DeploySponsorship::None,
            other => panic!("{name}: {other}"),
        };
        assert_eq!(sponsorship(&step), want, "{name}");
        assert_eq!(json!(world.methods), case["methods"], "{name}");
        same_entries(&world, &case["entriesAfter"], name);
        assert_eq!(world.rows(), vec![], "{name}");
        if want != DeploySponsorship::Available {
            // An offer that is not available ends there.
            let after = deployment.advance(SponsoredDeployReply::Confirm { now_unix_ms: 0 });
            assert!(
                matches!(after, bramble_core::SponsoredDeployStep::Failed { .. }),
                "{name}"
            );
        }
    }
    assert_eq!(skipped, SKIPPED);
}

/// The offer needs the plan's session: a lock after the review is no offer (plan D7).
#[test]
fn a_locked_wallet_is_never_offered() {
    let case = cases("offer", 27).remove(0);
    let mut world = World::new(&case).unwrap();
    let (plan, fee) = world.reviewed_plan("undeployed");
    world.core.lock();
    let deployment = world.sponsorship(plan, fee);
    let first = deployment.advance(SponsoredDeployReply::Start);
    let step = world.run(&deployment, first, &Value::Null, &|_| {});
    assert_eq!(sponsorship(&step), DeploySponsorship::None);
    assert!(world.methods.is_empty());
}

/// `guardDeployments`: while an earlier attempt holds the account, the plan's own Deploy route
/// is refused after its review and before anything is signed (audit A17, plan D3).
#[test]
fn a_held_account_is_never_deployed_self_paid() {
    let case = cases("offer", 27)
        .into_iter()
        .find(|case| case["name"] == "an attempt inside its hold")
        .unwrap();
    let world = World::new(&case).unwrap();
    world.seed_store();
    let (plan, _) = world.reviewed_plan("undeployed");
    let mut node = crate::send_support::sepolia(false);
    let step = plan.advance(bramble_core::StepReply::Confirm).unwrap();
    let end = crate::send_support::run_until(&plan, &world.core, &mut node, step, |_, w| w);
    let failure = crate::send_support::failure(end);
    assert_eq!(
        failure.code,
        bramble_core::SendFailureCode::DeploymentInProgress
    );
    assert!(world
        .core
        .activity(world.record_id.clone())
        .unwrap()
        .is_empty());
    // A reboot ends the hold (plan D2).
    world.clock.reboot("boot-2", 5);
    world.core.unlock(crate::common::PASSWORD.into()).unwrap();
    let (plan, _) = world.reviewed_plan("undeployed");
    let step = plan.advance(bramble_core::StepReply::Confirm).unwrap();
    let end = crate::send_support::run_until(&plan, &world.core, &mut node, step, |_, w| w);
    assert!(matches!(
        end,
        bramble_core::SendStep::Rpc { is_write: true, .. }
    ));
}
