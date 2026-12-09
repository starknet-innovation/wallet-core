//! The gateway table and refusal windows against the extension's fixture.

use super::*;

fn fixture() -> Vec<Value> {
    include_str!("../tests/fixtures/extension-sponsored-deploy.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect()
}

/// The fixture's `refusalWindow` block, around a UTC midnight.
#[test]
fn refusal_windows_replay_the_extension() {
    let cases: Vec<Value> = fixture()
        .into_iter()
        .filter(|case| case["block"] == "refusalWindow")
        .collect();
    assert_eq!(cases.len(), 25);
    for case in cases {
        let reason = case["reason"].as_str().unwrap();
        let now = case["now"].as_u64().unwrap();
        let until = refusal_window_end(reason, now);
        assert_eq!(serde_json::json!(until), case["until"], "{}", case["name"]);
    }
}

/// The fixture's `wire` `networks` line: both gateways, at the extension's URLs.
#[test]
fn both_networks_use_the_extensions_gateway() {
    let line = fixture()
        .into_iter()
        .find(|case| case["block"] == "wire" && case["name"] == "networks")
        .unwrap();
    for network in [NetworkId::Mainnet, NetworkId::Sepolia] {
        let relay = relay(network).unwrap();
        assert_eq!(line["networks"][network.catalog_id()]["url"], relay.url);
        assert_eq!(relay.rpc_id, "bramble-strk20");
    }
}

#[test]
fn refusal_windows_follow_the_extension() {
    let midnight = 1_796_688_000_000;
    assert_eq!(
        refusal_window_end("sponsorship_budget_exhausted", midnight - 1),
        Some(midnight)
    );
    assert_eq!(
        refusal_window_end("sponsorship_budget_exhausted", midnight),
        Some(midnight + DAY_MS)
    );
    assert_eq!(
        refusal_window_end("sponsored_deploy_already_attempted", 0),
        Some(HOUR_MS)
    );
    assert_eq!(refusal_window_end("Sponsorship_Budget_Exhausted", 0), None);
    assert_eq!(refusal_window_end("", 0), None);
}
