//! `extension-strk20-requests.jsonl`'s `read` block (audit A19): `wallet_strk20InvokeTransaction`
//! params through the extension's bridge, background and wire mapping, read here by
//! `read_page_request`. A batch the extension refuses must get its code and `data`; one it
//! queues must be read here (served) or answered 163 (unsupported: the core does not serve it
//! yet), never 114.

use bramble_core::dapp::{read_page_request, PageRequest};
use serde_json::Value;
use starknet_wallet_core::dapp::WalletRpcError;

/// Batches the extension queues that the core serves.
const SERVED: &[&str] = &[
    "an invoke alone",
    "an OPEN transfer filled by an invoke",
    "an OPEN transfer settled by a shadow invoke",
    "a shadow nonce of 2^64 - 2",
];

/// Batches the extension queues that the core does not serve yet: answered 163.
const UNSUPPORTED: &[&str] = &[
    "a deposit alone",
    "a transfer alone",
    "a withdrawal alone",
    "a zero deposit",
    "a deposit above u128",
    "an open note index past the batch's OPEN transfers",
];

/// A lone `register`, read as one whatever the account holds; its answer is the session's.
const REGISTER: &[&str] = &["register alone", "register with an api_version"];

/// Where the core answers differently, and why. The extension's 120 for these comes from its
/// relay quote: the relay fee's withdrawal is in the token the batch deposits (the generator's
/// stub quotes the batch's own token), so `assertNoPrivacyLeak` refuses it. The core quotes no
/// relay for a deposit batch it does not serve, so it answers 163.
const DEPARTURES: &[(&str, &str)] = &[
    (
        "a deposit and an invoke",
        "the extension's 120 follows from its relay quote; the core answers 163",
    ),
    (
        "a deposit beside a shadow invoke with no OPEN transfer",
        "held on a notice that closes with the relay quote's 120; the core answers 163 at once",
    ),
];

fn lines() -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/extension-strk20-requests.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn read(line: &Value) -> Result<PageRequest, WalletRpcError> {
    read_page_request(
        "wallet_strk20InvokeTransaction",
        Some(&line["params"].to_string()),
    )
}

fn code(name: &str, answer: Result<PageRequest, WalletRpcError>) -> i64 {
    match answer {
        Err(error) => error.code,
        Ok(request) => panic!("{name}: read as {request:?}"),
    }
}

#[test]
fn the_reader_answers_what_the_extension_refuses_and_admits() {
    let lines = lines();
    let reads: Vec<&Value> = lines.iter().filter(|l| l["block"] == "read").collect();
    assert_eq!(reads.len(), 32);
    let mut named = 0;
    for line in reads {
        let name = line["name"].as_str().unwrap();
        let answer = read(line);
        if SERVED.contains(&name) {
            assert_eq!(line["queued"], "strk20-invoke", "{name}");
            assert!(
                matches!(answer, Ok(PageRequest::Strk20Invoke(_))),
                "{name}: {answer:?}"
            );
        } else if UNSUPPORTED.contains(&name) {
            assert_eq!(line["queued"], "strk20-invoke", "{name}");
            assert_eq!(code(name, answer), 163, "{name}");
        } else if REGISTER.contains(&name) {
            assert_eq!(line["request"], "register", "{name}");
            assert!(
                matches!(answer, Ok(PageRequest::Strk20Register { spec: true })),
                "{name}: {answer:?}"
            );
        } else if let Some((_, why)) = DEPARTURES.iter().find(|(n, _)| *n == name) {
            assert_eq!(code(name, answer), 163, "{name}: {why}");
        } else {
            let wire = &line["wire"];
            assert!(line.get("queued").is_none(), "{name}: unlisted queued case");
            let error = answer.expect_err(name);
            assert_eq!(Some(error.code), wire["code"].as_i64(), "{name}");
            assert_eq!(error.message, wire["message"].as_str().unwrap(), "{name}");
            assert_eq!(error.data.as_deref(), wire["data"].as_str(), "{name}");
            continue;
        }
        named += 1;
    }
    assert_eq!(
        named,
        SERVED.len() + UNSUPPORTED.len() + REGISTER.len() + DEPARTURES.len()
    );
}
