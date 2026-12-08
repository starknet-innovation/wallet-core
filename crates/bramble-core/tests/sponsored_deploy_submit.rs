//! Audit A17's `submit` block: `submitSponsoredAccountDeployment` replayed through an offered
//! `SponsoredDeployment` and `Confirm` (`sponsored_deploy_harness.rs`).
//!
//! The extension submits without an offer; here a submission follows an `Available` offer on
//! the Deploy screen (plan D4), so each scenario is offered on a clean store first and its
//! stored attempts, chain and Activity rows are in place by `Confirm`, as if another press had
//! left them. Departures, each listed in `SKIPPED` or asserted below:
//! - both networks are on (plan D1);
//! - a vault record always reproduces its address, so the data error cannot arise;
//! - a class the sponsor does not take is never offered, so it never reaches `Confirm`;
//! - the relay's hash is kept canonical.

use bramble_core::{DeploySponsorship, SponsoredDeployReply, SponsoredDeployStep};
use serde_json::{json, Value};
use starknet_wallet_core::felt;

use crate::sponsored_deploy_harness::{cases, same_entries, sponsorship, World, NOW};

const SKIPPED: [&str; 2] = [
    "sponsorship off for the network",
    "deployment data that cannot reproduce the address",
];

/// The fixture's response as this export's step.
fn expected(response: &Value) -> SponsoredDeployStep {
    let hash = response["transactionHash"]
        .as_str()
        .map(|hash| felt::canonical(&felt::parse(hash).unwrap()));
    if response["submissionUnknown"] == true {
        return SponsoredDeployStep::OutcomeUnknown {
            transaction_hash: hash,
        };
    }
    if let Some(message) = response["error"].as_str() {
        return SponsoredDeployStep::Failed {
            message: message.into(),
        };
    }
    match hash {
        Some(transaction_hash) => SponsoredDeployStep::Submitted { transaction_hash },
        None => {
            assert_eq!(response, &json!({ "ok": true, "sponsored": false }));
            SponsoredDeployStep::Declined
        }
    }
}

#[test]
fn the_submission_follows_the_extension() {
    let mut skipped = Vec::new();
    for case in cases("submit", 37) {
        let name = case["name"].as_str().unwrap();
        let skip = SKIPPED.contains(&name);
        let world = (!skip).then(|| World::new(&case)).flatten();
        let Some(mut world) = world else {
            skipped.push(name.to_string());
            continue;
        };
        let (plan, _) = world.reviewed_plan("undeployed");
        let deployment = world
            .core
            .clone()
            .deploy_sponsorship(plan, Some("0".into()), NOW);
        let first = deployment.advance(SponsoredDeployReply::Start);
        let offered = sponsorship(&world.run(&deployment, first, &Value::Null, &|_| {}));
        world.methods.clear();
        let want = expected(&case["response"]);
        if offered != DeploySponsorship::Available {
            assert_eq!(want, SponsoredDeployStep::Declined, "{name}: never offered");
            assert_eq!(case["methods"], json!([]), "{name}");
            continue;
        }
        world.seed_store();
        world.seed_activity();
        let lock = case["locksDuringQuote"] == true;
        let quote = case.get("quote").cloned().unwrap_or(Value::Null);
        let confirmed = deployment.advance(SponsoredDeployReply::Confirm { now_unix_ms: NOW });
        let step = world.run(&deployment, confirmed, &quote, &|core| {
            if lock {
                core.lock();
            }
        });
        assert_eq!(step, want, "{name}");
        assert_eq!(json!(world.methods), case["methods"], "{name}");
        same_entries(&world, &case["entriesAfter"], name);
        if !lock {
            let mine: Vec<&Value> = case["rowsAfter"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| {
                    row["accountId"]
                        .as_str()
                        .unwrap()
                        .ends_with(&world.fixture_address)
                })
                .collect();
            let want: Vec<(String, String, bool)> = mine
                .iter()
                .map(|row| {
                    assert_eq!(row["kind"], "deploy");
                    assert_eq!(row["origin"], "wallet");
                    assert_eq!(row["status"], "pending");
                    let hash = felt::parse(row["hash"].as_str().unwrap()).unwrap();
                    (
                        felt::canonical(&hash),
                        row["summary"].as_str().unwrap().to_string(),
                        row["feePayer"] == "sponsor",
                    )
                })
                .collect();
            assert_eq!(world.rows(), want, "{name}");
        }
    }
    assert_eq!(skipped, SKIPPED);
}

/// A refused broadcast sent nothing: a cancel while the chain is read again declines it as the
/// extension does when the chain cannot say, so the budget's window is recorded and no hold or
/// marker is left behind.
#[test]
fn a_cancel_after_a_refused_broadcast_declines_it() {
    let case = cases("submit", 37)
        .into_iter()
        .find(|case| case["name"] == "broadcast refused: budget")
        .unwrap();
    let mut world = World::new(&case).unwrap();
    let (plan, _) = world.reviewed_plan("undeployed");
    let deployment = world
        .core
        .clone()
        .deploy_sponsorship(plan, Some("0".into()), NOW);
    let first = deployment.advance(SponsoredDeployReply::Start);
    let offered = sponsorship(&world.run(&deployment, first, &Value::Null, &|_| {}));
    assert_eq!(offered, DeploySponsorship::Available);
    let mut step = deployment.advance(SponsoredDeployReply::Confirm { now_unix_ms: NOW });
    let mut posts = 0;
    let reread = loop {
        step = match step {
            SponsoredDeployStep::Rpc { id, .. } if posts == 0 => {
                let body = json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": 20, "message": "Contract not found"}});
                deployment.advance(SponsoredDeployReply::Rpc {
                    id,
                    body: body.to_string(),
                })
            }
            SponsoredDeployStep::Http { request } => {
                let sent: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
                let (status, body) = if posts == 0 {
                    let result = json!({
                        "deployment": sent["params"]["transaction"]["deployment"],
                        "parameters": sent["params"]["parameters"], "type": "deploy",
                    });
                    let body = json!({"id": "bramble-strk20", "jsonrpc": "2.0", "result": result});
                    (200, body.to_string())
                } else {
                    let refusal = &case["execute"][0];
                    let status = refusal["status"].as_u64().unwrap() as u16;
                    (status, refusal["body"].as_str().unwrap().to_string())
                };
                posts += 1;
                let outcome = bramble_core::HttpOutcome {
                    status,
                    retry_after: None,
                    body: Some(body.into_bytes()),
                    timed_out: false,
                };
                deployment.advance(SponsoredDeployReply::Http { outcome })
            }
            other => break other,
        };
    };
    assert!(
        matches!(reread, SponsoredDeployStep::Rpc { .. }),
        "{reread:?}"
    );
    deployment.cancel();
    same_entries(&world, &case["entriesAfter"], "cancelled reread");
}
