//! The protected half of a batch against a canned node: what is listed (deployed and protected,
//! or undeployed and funded), what is not, and every failure pausing the scan.

use std::collections::HashSet;

use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

use super::*;
use crate::accounts::scan_rules::ScanLimits;
use crate::kms::{selector, NetworkId};

const PQ_CLASS: &str = "0xa60c75061c9650d7f15e11e1bb687917da5bddf23a36eeddee24b2611d6754";
const OZ: &str = "0x1d1777db36cdd06dd62cfde77b1b6ae06412af95d57a13dc40ac77b8a702381";
const SEPOLIA: &str = "0x534e5f5345504f4c4941";

fn pq_class() -> Felt {
    Felt::from_hex(PQ_CLASS).unwrap()
}

fn config() -> ScanConfig {
    ScanConfig {
        network: NetworkId::Sepolia,
        shapes: Vec::new(),
        limits: ScanLimits {
            batch_size: 1,
            default_count: 1,
            max_index: 1,
            max_scanned_indexes: 1,
        },
        reserved_indexes: Vec::new(),
        tokens: vec![Felt::from(0x7u8)],
        privacy_pool: None,
        authorizations: Vec::new(),
        pq_classes: vec![pq_class()],
    }
}

fn probe(address: u64) -> Probe {
    Probe {
        found: Found {
            family: AccountFamily::OpenZeppelin,
            ladder: Ladder::Account,
            class_hash: pq_class(),
            account_index: 3,
            address: Felt::from(address),
            deployed: false,
            funded: false,
            live_class: None,
            restriction: None,
            privacy_elsewhere: false,
            pq: None,
        },
        address_scheme: PqScheme::SlhDsa,
        read: None,
    }
}

/// What the node holds at an address: its class (none when undeployed), its balance, and the
/// scheme and mode its getters report.
#[derive(Clone, Copy)]
struct Account {
    class: Option<&'static str>,
    balance: u64,
    scheme: u64,
    mode: u64,
}

const UNUSED: Account = Account {
    class: None,
    balance: 0,
    scheme: 0,
    mode: 0,
};

fn reply(request: &Value, node: &dyn Fn(u64) -> Account) -> Value {
    let params = &request["params"];
    let called = params["request"]["entry_point_selector"].as_str();
    let getter = ["get_pq_scheme", "get_pq_mode", "get_pq_public_key"]
        .into_iter()
        .find(|name| called == Some(felt::canonical(&selector(name)).as_str()));
    // A balance read names the token; its account is the calldata.
    let address = match (called, getter) {
        (Some(_), None) => &params["request"]["calldata"][0],
        (Some(_), Some(_)) => &params["request"]["contract_address"],
        (None, _) => &params["contract_address"],
    };
    let account = address
        .as_str()
        .map(|a| node(u64::from_str_radix(a.trim_start_matches("0x"), 16).unwrap()));
    match request["method"].as_str().unwrap() {
        "starknet_chainId" => json!({ "result": SEPOLIA }),
        "starknet_blockHashAndNumber" => {
            json!({ "result": { "block_hash": "0xb", "block_number": 9 } })
        }
        "starknet_getClassHashAt" => match account.unwrap().class {
            Some(class) => json!({ "result": class }),
            None => json!({ "error": { "code": 20, "message": "Contract not found" } }),
        },
        "starknet_call" => {
            let account = account.unwrap();
            match getter {
                Some("get_pq_scheme") => json!({ "result": [format!("{:#x}", account.scheme)] }),
                Some("get_pq_mode") => json!({ "result": [format!("{:#x}", account.mode)] }),
                Some(_) => json!({ "result": ["0x2", "0x11", "0x22"] }),
                None => json!({ "result": [format!("{:#x}", account.balance), "0x0"] }),
            }
        }
        other => panic!("unexpected {other}"),
    }
}

fn respond(requests: &[Request], node: &dyn Fn(u64) -> Account) -> Vec<Response> {
    requests
        .iter()
        .map(|request| {
            let sent: Value = serde_json::from_str(&request.body).unwrap();
            let mut body = json!({ "jsonrpc": "2.0", "id": request.id });
            let answer = reply(&sent, node);
            body.as_object_mut()
                .unwrap()
                .extend(answer.as_object().unwrap().clone());
            Response {
                id: request.id,
                body: body.to_string(),
            }
        })
        .collect()
}

/// Runs the stage to the end against `node`, checking no id is ever reused.
fn run(probes: Vec<Probe>, node: &dyn Fn(u64) -> Account) -> Result<Vec<Found>, Error> {
    let config = config();
    let mut next_id = 1;
    let (mut stage, mut requests) = stage(probes, &mut next_id);
    let mut seen = HashSet::new();
    loop {
        for request in &requests {
            assert!(seen.insert(request.id), "id {} reused", request.id);
        }
        let responses = respond(&requests, node);
        match stage.submit(&config, &responses, &mut next_id)? {
            PqProgress::More(next, more) => (stage, requests) = (next, more),
            PqProgress::Done(found) => return Ok(found),
        }
    }
}

#[test]
fn lists_protected_and_funded_addresses_only() {
    let node = |address| match address {
        // Deployed and protected: listed with the chain's signer, not its creation one.
        1 => Account {
            class: Some(PQ_CLASS),
            scheme: 2,
            mode: 2,
            ..UNUSED
        },
        // Undeployed and funded: listed at its creation signer.
        2 => Account {
            balance: 5,
            ..UNUSED
        },
        // Undeployed and empty.
        3 => UNUSED,
        // Deployed under another class (never read further), or protected class with no signer.
        4 => Account {
            class: Some(OZ),
            scheme: 1,
            mode: 1,
            ..UNUSED
        },
        5 => Account {
            class: Some(PQ_CLASS),
            ..UNUSED
        },
        _ => unreachable!(),
    };
    let found = run((1..=5).map(probe).collect(), &node).unwrap();
    let listed: Vec<_> = found
        .iter()
        .map(|found| (found.address, found.deployed, found.funded, found.pq))
        .collect();
    let pick = |scheme, mode| {
        Some(PqPick {
            address_scheme: PqScheme::SlhDsa,
            scheme,
            mode,
        })
    };
    assert_eq!(
        listed,
        [
            (
                Felt::ONE,
                true,
                false,
                pick(PqScheme::Falcon, PqMode::PqOnly)
            ),
            (
                Felt::TWO,
                false,
                true,
                pick(PqScheme::SlhDsa, PqMode::Hybrid)
            ),
        ]
    );
}

#[test]
fn every_failure_pauses_the_scan() {
    let config = config();
    let mut next_id = 1;
    let error = |id: u64| {
        let body =
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32603, "message": "x" } });
        vec![Response {
            id,
            body: body.to_string(),
        }]
    };
    // A node error on the class probe, and a missing response.
    let (failing, requests) = stage(vec![probe(1)], &mut next_id);
    assert!(failing
        .submit(&config, &error(requests[0].id), &mut next_id)
        .is_err());
    let (silent, _) = stage(vec![probe(1)], &mut next_id);
    assert!(silent.submit(&config, &[], &mut next_id).is_err());
    // A deployed address whose signer read fails, and an undeployed one whose balance does.
    let deployed = |_| Account {
        class: Some(PQ_CLASS),
        ..UNUSED
    };
    for node in [&deployed as &dyn Fn(u64) -> Account, &|_| UNUSED] {
        let (reading, requests) = stage(vec![probe(1)], &mut next_id);
        let responses = respond(&requests, node);
        let Ok(PqProgress::More(reading, requests)) =
            reading.submit(&config, &responses, &mut next_id)
        else {
            panic!("the probe leads to a read");
        };
        assert!(reading
            .submit(&config, &error(requests[0].id), &mut next_id)
            .is_err());
    }
}
