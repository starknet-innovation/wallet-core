//! Messages signed for relay (audit A18) against what the extension's own code produced
//! (`fixtures/extension-relay-signatures.jsonl`, `bun run mobile:parity`): `terms`
//! (`outsideExecutionTerms`) and `record` (`recordRelaySignature` over the log, with
//! `updateStatuses`, `list` and the stored array after each step).

use std::cell::RefCell;
use std::collections::BTreeMap;

use serde_json::{json, Value};
use starknet_wallet_core::activity::relay_signatures::{
    RelayRevision, RelaySignatureInput, RelaySignatureLog, RelayStatus, RelayUserFee,
};
use starknet_wallet_core::dapp::{outside_execution_terms, OutsideExecutionTerms, Revision};
use starknet_wallet_core::host::Storage;
use starknet_wallet_core::js::json;
use starknet_wallet_core::{felt, Error};

const FILE: &str = "relay-signatures.v1.json";

// starknet.js's `encodeValue` turns a boolean into a felt for any type, but the core's encoder
// (the same reading the hash and the sign gate use) has no boolean felt. Typed data spelling a
// nonce `true` never passes the sign gate, so no row is ever recorded for one.
const TERMS_DEPARTURES: [&str; 1] = ["v2 nonce a boolean"];

pub(crate) fn rows(block: &str) -> Vec<Value> {
    include_str!("fixtures/extension-relay-signatures.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["block"] == block)
        .collect()
}

#[derive(Default)]
pub(crate) struct Memory(pub(crate) RefCell<BTreeMap<String, Vec<u8>>>);

impl Storage for Memory {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.0.borrow().get(key).cloned())
    }
    fn write(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        self.0.borrow_mut().insert(key.into(), value.to_vec());
        Ok(())
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), Error> {
        Err(Error::storage("rename"))
    }
}

impl Memory {
    pub(crate) fn stored(&self) -> Value {
        self.0
            .borrow()
            .get(FILE)
            .map_or(Value::Null, |bytes| serde_json::from_slice(bytes).unwrap())
    }

    pub(crate) fn seed(&self, value: &Value) {
        self.write(FILE, value.to_string().as_bytes()).unwrap();
    }

    pub(crate) fn log(&self) -> RelaySignatureLog<'_> {
        RelaySignatureLog {
            storage: self,
            file: FILE,
        }
    }
}

fn terms_json(terms: &OutsideExecutionTerms) -> Value {
    json!({
        "callCount": terms.call_count,
        "caller": felt::canonical(&terms.caller),
        "executeBefore": terms.execute_before,
        "nonce": felt::canonical(&terms.nonce),
        "revision": if terms.revision == Revision::Zero { "1" } else { "2" },
    })
}

fn terms_of(typed_data: &Value) -> Option<OutsideExecutionTerms> {
    outside_execution_terms(&json::parse(&typed_data.to_string()).unwrap())
}

#[test]
fn terms_match_the_extension() {
    let rows = rows("terms");
    assert!(rows.len() > 20);
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let ours = terms_of(&row["typedData"]).map_or(Value::Null, |t| terms_json(&t));
        if TERMS_DEPARTURES.contains(&name) {
            assert_ne!(ours, row["terms"], "{name} is listed as a departure");
            assert_eq!(ours, Value::Null, "{name}");
            continue;
        }
        assert_eq!(ours, row["terms"], "{name}");
    }
}

fn status(text: &str) -> RelayStatus {
    serde_json::from_value(json!(text)).unwrap()
}

/// `recordRelaySignature`'s input from a fixture step: `None` when the document has no terms.
fn input(step: &Value, default_document: &Value) -> Option<RelaySignatureInput> {
    let document = step.get("typedData").unwrap_or(default_document);
    let terms = terms_of(document)?;
    let user_fee = step.get("userFee").map(|fee| RelayUserFee {
        amount: fee["amount"].as_str().unwrap().into(),
        decimals: u8::try_from(fee["decimals"].as_u64().unwrap()).unwrap(),
        token: fee["token"].as_str().unwrap().into(),
    });
    Some(RelaySignatureInput {
        account_id: step["accountId"].as_str().unwrap().into(),
        call_count: terms.call_count,
        // `CHECKABLE_FAMILIES`: Argent and OpenZeppelin.
        checkable: matches!(step["family"].as_str(), Some("argent" | "openzeppelin")),
        execute_before: terms.execute_before,
        message_hash: step["messageHash"].as_str().unwrap().into(),
        network_id: step["networkId"].as_str().unwrap().into(),
        nonce: felt::canonical(&terms.nonce),
        origin: step["origin"].as_str().unwrap().into(),
        revision: match terms.revision {
            Revision::Zero => RelayRevision::V1,
            Revision::One => RelayRevision::V2,
        },
        user_fee,
    })
}

fn listed(rows: &[starknet_wallet_core::activity::relay_signatures::RelaySignature]) -> Value {
    serde_json::to_value(rows).unwrap()
}

#[test]
fn the_log_matches_the_extension() {
    let default_document = rows("terms")
        .into_iter()
        .find(|row| row["name"] == "v2")
        .unwrap()["typedData"]
        .clone();
    let cases = rows("record");
    assert!(cases.len() >= 7);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let storage = Memory::default();
        let log = storage.log();
        for (index, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name}, step {index}");
            let scope = (
                step["accountId"].as_str().unwrap_or_default(),
                step["networkId"].as_str().unwrap_or_default(),
            );
            match step["op"].as_str().unwrap() {
                "seed" => storage.seed(&step["value"]),
                "list" => {
                    let rows = log.list(scope.0, scope.1).unwrap();
                    assert_eq!(listed(&rows), step["listed"], "{at}");
                }
                "update" => {
                    let reads: Vec<(String, RelayStatus)> = step["reads"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|read| {
                            (
                                read[0].as_str().unwrap().into(),
                                status(read[1].as_str().unwrap()),
                            )
                        })
                        .collect();
                    let checked_at = step["checkedAt"].as_u64().unwrap();
                    let rows = log
                        .update_statuses(scope.0, scope.1, &reads, checked_at)
                        .unwrap();
                    assert_eq!(listed(&rows), step["listed"], "{at}");
                }
                "record" => {
                    if let Some(input) = input(step, &default_document) {
                        log.record(input, step["now"].as_u64().unwrap()).unwrap();
                    }
                }
                other => panic!("{at}: unknown op {other}"),
            }
            if let Some(stored) = step.get("stored") {
                assert_eq!(&storage.stored(), stored, "{at}");
            }
        }
    }
}
