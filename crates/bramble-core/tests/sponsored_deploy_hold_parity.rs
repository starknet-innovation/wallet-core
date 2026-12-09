//! Audit A17's attempt store (`fixtures/extension-sponsored-deploy.jsonl`): the `store` block
//! (`PendingDeployments`' load, reserve and updates) and the `hold` block
//! (`sponsoredAttemptState`, and whether `guardDeployments` let the deploy route through).
//!
//! Each stored list becomes this store's file, `{"version":1,"entries":[...]}`, with a
//! `holdBoot` of `"boot"` and the monotonic clock reading the extension's wall clock, so a hold
//! ends where the extension's does. Departures, each asserted below:
//! - a stored value that is not a list is unreadable, not empty and readable (plan D6);
//! - an `SN_DEVNET` entry is dropped: mobile has no devnet;
//! - addresses and hashes are kept in canonical spelling;
//! - the hold also ends on another boot (plan D2), which the extension's clock cannot see.

use crate::plan_support::MemoryStorage;
use serde_json::{json, Value};
use starknet_wallet_core::gasless::sponsored_pending::{
    AttemptState, AttemptTime, OnChain, PendingAccount, PendingDeployments, PendingEntry,
    PendingPolicy, Reserve,
};
use starknet_wallet_core::host::{ClockReading, Storage};
use starknet_wallet_core::kms::NetworkId;
use starknet_wallet_core::{felt, Error, Felt};

use crate::sponsored_deploy_parity::cases;

const POLICY: PendingPolicy = PendingPolicy {
    file: "pending-deployments.json",
    limit: 256,
    hold_ms: 180_000,
};
const ACCOUNT: &str = "0x50646a35dbd03e4023cc13be40a1e277813b5bc514ce7842765317a3db3c688";

fn felt_of(text: &str) -> Felt {
    felt::parse(text).unwrap_or_else(|| panic!("a felt: {text}"))
}

fn at(now: u64) -> AttemptTime {
    AttemptTime {
        unix_ms: now,
        clock: ClockReading {
            boot_id: "boot".into(),
            monotonic_ms: now,
        },
    }
}

fn account(value: &Value) -> PendingAccount {
    PendingAccount {
        network: NetworkId::from_catalog_id(value["networkId"].as_str().unwrap()).unwrap(),
        address: felt_of(value["address"].as_str().unwrap()),
    }
}

/// An entry as the extension writes it.
fn extension(entry: &PendingEntry) -> Value {
    let mut out = json!({
        "address": felt::canonical(&entry.account.address),
        "holdUntil": entry.hold_until,
        "networkId": entry.account.network.catalog_id(),
        "since": entry.since,
    });
    if let Some(hash) = &entry.hash {
        out["hash"] = json!(felt::canonical(hash));
    }
    if let Some(until) = entry.refused_until {
        out["refusedUntil"] = json!(until);
    }
    out
}

/// The extension's entry in this store's spelling, or `None` for one mobile drops.
fn expected(entry: &Value) -> Option<Value> {
    if entry["networkId"] == "SN_DEVNET" {
        return None;
    }
    let mut entry = entry.clone();
    for key in ["address", "hash"] {
        if let Some(text) = entry.get(key).and_then(Value::as_str) {
            entry[key] = json!(felt::canonical(&felt_of(text)));
        }
    }
    Some(entry)
}

/// Compares what this store wrote with the extension's (`{count, last}` for a long list).
fn same_list(ours: &[Value], theirs: &Value, name: &str) {
    match theirs {
        Value::Null => assert!(ours.is_empty(), "{name}"),
        Value::Array(list) => {
            let list: Vec<Value> = list.iter().filter_map(expected).collect();
            assert_eq!(ours, list, "{name}");
        }
        _ => {
            assert_eq!(
                ours.len() as u64,
                theirs["count"].as_u64().unwrap(),
                "{name}"
            );
            assert_eq!(ours.last().cloned(), expected(&theirs["last"]), "{name}");
        }
    }
}

fn written(storage: &FlakyStorage) -> Vec<Value> {
    let bytes = storage.inner.values.borrow()[POLICY.file].clone();
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    file["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let mut entry = entry.clone();
            entry.as_object_mut().unwrap().remove("holdBoot");
            entry
        })
        .collect()
}

/// `MemoryStorage` whose reads can fail.
#[derive(Default)]
struct FlakyStorage {
    inner: MemoryStorage,
    read_fails: bool,
}

impl Storage for FlakyStorage {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        if self.read_fails {
            return Err(Error::storage("test"));
        }
        self.inner.read(key)
    }
    fn write(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        self.inner.write(key, value)
    }
    fn rename(&self, from: &str, to: &str) -> Result<(), Error> {
        self.inner.rename(from, to)
    }
}

/// The extension's stored value as this store's file.
fn storage_for(stored: &Value, read_fails: bool, write_fails: bool) -> FlakyStorage {
    let storage = FlakyStorage {
        read_fails,
        ..FlakyStorage::default()
    };
    storage.inner.fail_writes.set(write_fails);
    if !stored.is_null() {
        let entries = match stored {
            Value::Array(list) => Value::Array(
                list.iter()
                    .map(|entry| match entry {
                        Value::Object(_) => {
                            let mut entry = entry.clone();
                            entry["holdBoot"] = json!("boot");
                            entry
                        }
                        other => other.clone(),
                    })
                    .collect(),
            ),
            other => other.clone(),
        };
        let file = json!({ "version": 1, "entries": entries });
        storage
            .inner
            .values
            .borrow_mut()
            .insert(POLICY.file.into(), serde_json::to_vec(&file).unwrap());
    }
    storage
}

#[test]
fn the_store_follows_the_extension() {
    for case in cases("store", 12) {
        let name = case["name"].as_str().unwrap();
        let not_a_list = !case["stored"].is_null() && !case["stored"].is_array();
        let storage = storage_for(
            &case["stored"],
            case["readFails"] == true,
            case["writeFails"] == true,
        );
        let mut store = PendingDeployments::load(&storage, POLICY);
        if not_a_list {
            // Departure (D6): not a list is a store this wallet did not write.
            assert!(!store.readable(), "{name}");
            assert_eq!(
                store.reserve(
                    &account(&json!({"address": ACCOUNT, "networkId": "SN_SEPOLIA"})),
                    &at(0)
                ),
                Reserve::Full
            );
            assert!(!store.save(&storage), "{name}: never overwritten");
            continue;
        }
        for step in case["steps"].as_array().unwrap() {
            let op = step["op"].as_str().unwrap();
            let answer = &step["answer"];
            let label = format!("{name}: {op}");
            let now = step["now"].as_u64().unwrap_or(0);
            let mutated = match op {
                "load" => false,
                "readable" => {
                    assert_eq!(json!(store.readable()), answer["ok"], "{label}");
                    false
                }
                "reserve" => {
                    let got = match store.reserve(&account(&step["account"]), &at(now)) {
                        Reserve::Reserved => "reserved",
                        Reserve::Exists => "exists",
                        Reserve::Full => "full",
                    };
                    assert_eq!(json!(got), answer["ok"], "{label}");
                    false
                }
                "entry" => {
                    let got = store.entry(&account(&step["account"])).map(extension);
                    let want = expected(&answer["ok"]).filter(|_| !answer["ok"].is_null());
                    assert_eq!(got, want, "{label}");
                    false
                }
                "recordHash" => {
                    let hash = felt_of(step["hash"].as_str().unwrap());
                    store.record_hash(&account(&step["account"]), hash);
                    true
                }
                "recordRefusal" => {
                    let until = step["until"].as_u64().unwrap();
                    store.record_refusal(&account(&step["account"]), now, until);
                    true
                }
                "endHold" => {
                    store.end_hold(&account(&step["account"]));
                    true
                }
                "forget" => {
                    store.forget(&account(&step["account"]));
                    true
                }
                "persist" => true,
                other => panic!("{name}: unknown op {other}"),
            };
            if mutated {
                assert_eq!(store.save(&storage), answer.get("ok").is_some(), "{label}");
                if !step["stored"].is_null() {
                    same_list(&written(&storage), &step["stored"], &label);
                }
            }
        }
    }
}

#[test]
fn the_hold_follows_the_extension() {
    for case in cases("hold", 16) {
        let name = case["name"].as_str().unwrap();
        let mine = json!({ "address": ACCOUNT, "networkId": "SN_SEPOLIA" });
        let stored = match &case["entry"] {
            Value::Null => Value::Null,
            overrides => {
                let mut entry = json!({ "address": ACCOUNT, "holdUntil": 180_000, "networkId": "SN_SEPOLIA", "since": 0 });
                for (key, value) in overrides.as_object().unwrap() {
                    entry[key] = value.clone();
                }
                json!([entry])
            }
        };
        let storage = storage_for(&stored, false, false);
        let mut store = PendingDeployments::load(&storage, POLICY);
        let on_chain = match case["chain"].as_str().unwrap() {
            "deployed" => OnChain::Deployed,
            "undeployed" => OnChain::Undeployed,
            // Another class at the address, or a failed read: neither is a verdict.
            "mismatch" | "fails" => OnChain::Unknown,
            other => panic!("{name}: chain {other}"),
        };
        let rows = case["rows"].as_array().unwrap().clone();
        let failed = |hash: &Felt| {
            rows.iter().any(|row| {
                felt::parse(row["hash"].as_str().unwrap()).as_ref() == Some(hash)
                    && matches!(row["status"].as_str(), Some("rejected" | "reverted"))
            })
        };
        let now = case["now"].as_u64().unwrap();
        let state = store.attempt_state(&account(&mine), &at(now), on_chain, failed);
        let got = match state {
            AttemptState::None => "none",
            AttemptState::Deployed => "deployed",
            AttemptState::Held => "held",
            AttemptState::MayLand => "may-land",
            AttemptState::Refused => "refused",
        };
        assert_eq!(json!(got), case["attempt"], "{name}");
        let after: Vec<Value> = store.entries().iter().map(extension).collect();
        same_list(&after, &case["entryAfter"], name);
        // `guardDeployments` sends nothing exactly when the attempt is held.
        let sent = u64::from(state != AttemptState::Held);
        assert_eq!(json!(sent), case["guard"]["sent"], "{name}");
        if state == AttemptState::Held {
            // Departure (D2): another boot ends the hold the extension would still keep.
            let entry = store.entry(&account(&mine)).unwrap();
            let rebooted = AttemptTime {
                clock: ClockReading {
                    boot_id: "rebooted".into(),
                    ..at(now).clock
                },
                ..at(now)
            };
            assert!(!entry.held(&rebooted), "{name}");
        }
    }
}
