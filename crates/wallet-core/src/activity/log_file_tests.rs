use serde_json::{json, Value};

use std::cell::Cell;

use super::*;
use crate::activity::feed::{stored, typed};
use crate::activity::store::{ActivityLog, ACTIVITY_FILE};
use crate::history::activity::{entry_from_json, entry_to_json};
use crate::host::{testing::Memory, Storage};
use crate::js::json;
use crate::send::judge::{Observation, TxStatus};
use crate::{Error, Felt};

const SCOPE: &str = "SN_MAIN:0xa";

fn full_row(hash: &str) -> Value {
    json!({
        "accountId": SCOPE, "amount": "1.5", "chargedFeeRead": true, "counterparty": "0x9",
        "direction": "out", "failureNotice": "pending",
        "feePaid": {"amount": "0x5", "unit": "FRI"}, "feePayer": "sponsor",
        "finalizedOnL1": false, "hash": hash, "kind": "transfer", "networkId": "SN_MAIN",
        "notFoundCount": 2, "origin": "wallet", "relay": {"executeBefore": 5, "nonce": "0x7"},
        "seenOnChain": true, "status": "reverted", "submittedAt": 1_790_000_000_000u64,
        "submittedPrice": {"currency": "usd", "pricedAt": 1_790_000_000_000u64, "unitPrice": 0.1},
        "summary": "Sent 1.5 STRK", "token": "STRK", "tokenAddress": "0x53",
        "userFee": {"amount": "15", "token": "USDC", "tokenAddress": "0x53"},
    })
}

// A file whose scope holds a good row, `row` as raw text, and another good row.
fn file_with(row: &str) -> Vec<u8> {
    let (first, last) = (full_row("0x1"), full_row("0x3"));
    format!(r#"{{"version":1,"scopes":{{"{SCOPE}":[{first},{row},{last}]}}}}"#).into_bytes()
}

fn hashes(log: &Log) -> Vec<&str> {
    log.scopes[SCOPE].iter().map(|e| e.hash.as_str()).collect()
}

/// A bad row costs itself only, whichever way it is bad, and a row whose fault the format
/// forgives (an unknown key, a repeated one, an explicit `null`) is kept, last value winning.
#[test]
fn a_row_stands_or_falls_alone() {
    let good = full_row("0x2").to_string();
    let with = |key: &str, value: &str| {
        let mut row = full_row("0x2");
        row[key] = Value::Null;
        row.to_string()
            .replace(&format!(r#""{key}":null"#), &format!(r#""{key}":{value}"#))
    };
    let appended = |tail: &str| format!("{},{tail}}}", &good[..good.len() - 1]);
    let kept = [
        good.clone(),
        appended(r#""bogus":{"a":[1]}"#),
        appended(r#""account_id":7"#),
        appended(r#""summary":"Sent again""#),
        appended(r#""feePaid":{"amount":"0x6","unit":"WEI"}"#),
        with("amount", "null"),
        with("feePaid", "null"),
        with("feePaid", r#"{"amount":"0x4","amount":"0x5","unit":"FRI"}"#),
        with("summary", r#""\u0041 \ud83d\ude00""#),
    ];
    for row in kept {
        let log = decode(&file_with(&row), None).unwrap();
        assert_eq!(hashes(&log), ["0x1", "0x2", "0x3"], "{row}");
    }
    let last_wins = decode(&file_with(&appended(r#""summary":"Sent again""#)), None).unwrap();
    assert_eq!(last_wins.scopes[SCOPE][1].summary, "Sent again");
    let dropped = [
        "null".into(),
        "7".into(),
        "[]".into(),
        "{}".into(),
        with("hash", "null"),
        with("hash", r#""0xAB""#),
        with("submittedAt", "5.0"),
        with("submittedAt", "-1"),
        with("submittedAt", "9007199254740992"),
        with("notFoundCount", "4294967296"),
        with("chargedFeeRead", "false"),
        with("status", r#""lost""#),
        with("accountId", r#""SN_MAIN:0xb""#),
        with("networkId", r#""SN_SEPOLIA""#),
        with("tokenAddress", r#""0x053""#),
        with("relay", r#"{"executeBefore":5.0,"nonce":"0x7"}"#),
        with("feePaid", r#"{"amount":"0x05","unit":"FRI"}"#),
        appended(r#""summary":7"#),
        appended(r#""hash":"""#),
    ];
    for row in dropped {
        let log = decode(&file_with(&row), None).unwrap();
        assert_eq!(hashes(&log), ["0x1", "0x3"], "{row}");
    }
    // Text `serde_json` cannot hold as a value fails the file, even under a key no row has.
    for value in ["1e999", r#""\ud800""#, "tru"] {
        let row = appended(&format!(r#""bogus":{value}"#));
        assert!(decode(&file_with(&row), None).is_none(), "{value}");
    }
}

/// The direct parse and the value-by-value one agree on a file both can read, and saving it
/// writes the same bytes back.
#[test]
fn both_readings_agree_and_the_bytes_are_stable() {
    let sync = json!({"accountId": SCOPE, "syncedAt": 5, "unavailable": true});
    let body = serde_json::to_vec(&FileRef {
        version: 1,
        scopes: &BTreeMap::from([(
            SCOPE.to_string(),
            vec![serde_json::from_value(full_row("0x1")).unwrap()],
        )]),
        sync: &[serde_json::from_value(sync.clone()).unwrap()],
    })
    .unwrap();
    // `Value` sorts its keys, so a struct out of alphabetical order would differ here.
    let rows = json!({ SCOPE: [full_row("0x1")] });
    let sorted = format!(r#"{{"version":1,"scopes":{rows},"sync":[{sync}]}}"#);
    assert_eq!(String::from_utf8(body.clone()).unwrap(), sorted);
    let direct: File<Scopes<Entry>, Vec<SyncRecord>> = serde_json::from_slice(&body).unwrap();
    let by_value = by_value(&body).unwrap();
    assert_eq!(direct.scopes, by_value.scopes);
    assert_eq!(direct.sync, by_value.sync);
    let log = decode(&body, None).unwrap();
    assert_eq!(encode(&log.scopes, &log.sync).unwrap(), body);
    // One scope's reading is that scope as the whole reading holds it, sync records and all.
    let one = decode(&body, Some(SCOPE)).unwrap();
    assert_eq!((one.scopes, one.sync), (log.scopes, log.sync.clone()));
    let other = decode(&body, Some("SN_MAIN:0xb")).unwrap();
    assert!(other.scopes.is_empty() && other.sync == log.sync);
}

/// `typed` and `stored` are the JSON readings of the same row, field for field.
#[test]
fn typed_rows_match_their_json_reading() {
    let optional = [
        "amount",
        "chargedFeeRead",
        "counterparty",
        "direction",
        "failureNotice",
        "feePaid",
        "feePayer",
        "finalizedOnL1",
        "notFoundCount",
        "origin",
        "relay",
        "seenOnChain",
        "submittedPrice",
        "tokenAddress",
        "userFee",
    ];
    let mut rows = vec![full_row("0x1")];
    for key in optional {
        let mut row = full_row("0x1");
        row.as_object_mut().unwrap().remove(key);
        rows.push(row);
    }
    let mut padded = full_row("0x1");
    padded["accountId"] = json!("SN_MAIN:0x0a");
    rows.push(padded);
    for (key, bad) in [("direction", "up"), ("origin", "site"), ("kind", "x")] {
        let mut row = full_row("0x1");
        row[key] = json!(bad);
        rows.push(row);
    }
    let mut read = 0;
    for row in rows {
        let entry: Entry = serde_json::from_value(row.clone()).unwrap();
        let expected = entry_from_json(&json::parse(&row.to_string()).unwrap());
        assert_eq!(typed(&entry), expected, "{row}");
        if let Some(record) = expected {
            assert_eq!(stored(&record), Some(entry));
            assert_eq!(entry_to_json(&record), row);
            read += 1;
        }
    }
    assert_eq!(read, 1 + optional.len());
}

/// Storage counting its reads and writes.
#[derive(Default)]
struct Counting(Memory, Cell<(usize, usize)>);

impl Counting {
    fn take(&self) -> (usize, usize) {
        self.1.take()
    }
}

impl Storage for Counting {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        let (reads, writes) = self.1.get();
        self.1.set((reads + 1, writes));
        self.0.read(key)
    }
    fn write(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        let (reads, writes) = self.1.get();
        self.1.set((reads, writes + 1));
        self.0.write(key, value)
    }
    fn rename(&self, from: &str, to: &str) -> Result<(), Error> {
        self.0.rename(from, to)
    }
}

/// Polling a transaction whose answer has not changed writes nothing, unless the file is not what
/// a save would leave (a dropped row, another spelling); a drain with nothing owed reads once.
#[test]
fn a_repeated_answer_writes_nothing() {
    let storage = Counting::default();
    let mut row = full_row("0x2");
    row["status"] = json!("preconfirmed");
    row["failureNotice"] = json!("delivered");
    row.as_object_mut().unwrap().remove("relay");
    let hash = Felt::from(2u8);
    let seen = |status| Observation::Found {
        status,
        accepted_finality: false,
        finalized_on_l1: false,
        seen: true,
    };
    let spoiled = format!(r#"{{"version":1,"scopes":{{"{SCOPE}":[7,{row}]}}}}"#);
    storage.0.write(ACTIVITY_FILE, spoiled.as_bytes()).unwrap();
    let mut log = ActivityLog::new(&storage);
    let mut observe = |status| log.observe(SCOPE, &hash, seen(status));
    assert_eq!(
        observe(TxStatus::Preconfirmed),
        Some(TxStatus::Preconfirmed)
    );
    assert_eq!(storage.take().1, 1, "the first answer resets the misses");
    let saved = storage.0.read(ACTIVITY_FILE).unwrap();
    assert_eq!(
        observe(TxStatus::Preconfirmed),
        Some(TxStatus::Preconfirmed)
    );
    assert_eq!(storage.take().1, 0);
    assert_eq!(storage.0.read(ACTIVITY_FILE).unwrap(), saved);

    // The same row in a file with a row to drop: the save that drops it still happens.
    let text = String::from_utf8(saved.clone().unwrap()).unwrap();
    let spoiled = text.replacen('[', "[7,", 1);
    storage.0.write(ACTIVITY_FILE, spoiled.as_bytes()).unwrap();
    observe(TxStatus::Preconfirmed);
    assert_eq!(storage.take().1, 1);
    assert_eq!(storage.0.read(ACTIVITY_FILE).unwrap(), saved);

    assert_eq!(observe(TxStatus::Accepted), Some(TxStatus::Accepted));
    assert_eq!(storage.take().1, 1);
    assert!(log.drain_notices(SCOPE, u64::MAX).is_empty());
    assert_eq!(storage.take(), (1, 0));
    assert_eq!(
        log.observe(SCOPE, &hash, seen(TxStatus::Pending)),
        Some(TxStatus::Accepted)
    );
}

/// `drain_notices` retires an expired row and hands its notice out once, in one call.
#[test]
fn a_drain_retires_and_delivers_once() {
    let storage = Memory::default();
    let mut row = full_row("0x2");
    for key in ["failureNotice", "relay"] {
        row.as_object_mut().unwrap().remove(key);
    }
    row["status"] = json!("pending");
    let file = format!(r#"{{"version":1,"scopes":{{"{SCOPE}":[{row}]}}}}"#);
    storage.write(ACTIVITY_FILE, file.as_bytes()).unwrap();
    let mut log = ActivityLog::new(&storage);
    assert!(log.drain_notices(SCOPE, 1_790_000_000_000).is_empty());
    let taken = log.drain_notices(SCOPE, u64::MAX);
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].status, "pending");
    assert!(log.drain_notices(SCOPE, u64::MAX).is_empty());
}
