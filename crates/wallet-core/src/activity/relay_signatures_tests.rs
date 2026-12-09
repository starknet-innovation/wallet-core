//! The log's own edges; its record, read and status rules against the extension are
//! `bramble-core`'s `relay_signatures_parity` (`extension-relay-signatures.jsonl`).

use super::*;
use crate::host::testing::Memory;

const FILE: &str = "relay-signatures.v1.json";
const ACCOUNT: &str = "SN_SEPOLIA:0x1";

fn input(hash: &str) -> RelaySignatureInput {
    RelaySignatureInput {
        account_id: ACCOUNT.into(),
        call_count: 1,
        checkable: true,
        execute_before: Some(1_700_000_000),
        message_hash: hash.into(),
        network_id: "SN_SEPOLIA".into(),
        nonce: "0x7".into(),
        origin: "https://app.example".into(),
        revision: RelayRevision::V2,
        user_fee: None,
    }
}

struct Broken;

impl Storage for Broken {
    fn read(&self, _: &str) -> Result<Option<Vec<u8>>, Error> {
        Err(Error::storage("read"))
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<(), Error> {
        Err(Error::storage("write"))
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), Error> {
        Err(Error::storage("rename"))
    }
}

#[test]
fn a_storage_failure_is_an_error_and_garbage_reads_as_empty() {
    let log = RelaySignatureLog {
        storage: &Broken,
        file: FILE,
    };
    assert!(log.list(ACCOUNT, "SN_SEPOLIA").is_err());
    assert!(log.record(input("0x1"), 1).is_err());
    let storage = Memory::default();
    storage.write(FILE, b"{not json").unwrap();
    let log = RelaySignatureLog {
        storage: &storage,
        file: FILE,
    };
    assert_eq!(log.list(ACCOUNT, "SN_SEPOLIA").unwrap(), []);
    assert!(log.record(input("0x1"), 1).unwrap());
    assert_eq!(log.list(ACCOUNT, "SN_SEPOLIA").unwrap().len(), 1);
}

// `recordRequiredRelaySignature` reads the log back: a row the cap evicts at once, or input the
// log drops, is not stored.
#[test]
fn record_answers_whether_the_row_was_kept() {
    let storage = Memory::default();
    let log = RelaySignatureLog {
        storage: &storage,
        file: FILE,
    };
    for n in 0..MAX_RELAY_SIGNATURES {
        assert!(log.record(input(&format!("0x{:x}", n + 1)), 10).unwrap());
    }
    assert!(!log.record(input("0xfff"), 9).unwrap());
    assert!(!log.record(input("0xABC"), 11).unwrap());
    assert!(log.record(input("0xabc"), 11).unwrap());
    assert_eq!(log.list(ACCOUNT, "SN_SEPOLIA").unwrap().len(), 100);
}

#[test]
fn a_null_field_is_not_an_absent_one() {
    let row = serde_json::json!({
        "accountId": ACCOUNT, "callCount": 1, "checkable": true, "checkedAt": null,
        "messageHash": "0x1", "networkId": "SN_SEPOLIA", "nonce": "0x7",
        "origin": "Bramble", "revision": "2", "signedAt": 1, "status": "signed",
    });
    assert_eq!(RelaySignature::from_json(&row), None);
    let mut row = row;
    row.as_object_mut().unwrap().remove("checkedAt");
    assert!(RelaySignature::from_json(&row).is_some());
}
