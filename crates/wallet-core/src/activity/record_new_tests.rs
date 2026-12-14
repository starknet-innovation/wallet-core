//! `recordIfAbsent` across scopes, and `failed_anywhere`.

use super::super::store::{ActivityLog, Entry};
use crate::host::testing::Memory;
use crate::host::Storage;
use crate::send::judge::{Observation, TxStatus};
use crate::{Error, Felt};

const MINE: &str = "SN_SEPOLIA:0x208361e3911b1d93a704400b88e7e53a89171fce64dbb48f8479e4f44b398d9";
const OTHER: &str = "SN_SEPOLIA:0x1";

fn deploy(scope: &str, hash: &str) -> Entry {
    Entry {
        account_id: scope.into(),
        amount: None,
        counterparty: None,
        direction: None,
        failure_notice: None,
        fee_payer: Some("sponsor".into()),
        user_fee: None,
        relay: None,
        fee_paid: None,
        origin: Some("wallet".into()),
        submitted_price: None,
        finalized_on_l1: None,
        hash: hash.into(),
        kind: "deploy".into(),
        network_id: "SN_SEPOLIA".into(),
        not_found_count: None,
        seen_on_chain: None,
        charged_fee_read: None,
        status: "pending".into(),
        submitted_at: 1,
        summary: "Deploy account contract".into(),
        token: None,
        token_address: None,
    }
}

#[test]
fn writes_only_a_hash_no_scope_holds() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    assert!(log.record(deploy(OTHER, "0x5ab")));
    assert_eq!(log.record_if_absent(deploy(MINE, "0x05ab")), Some(false));
    assert!(
        log.list(MINE).is_empty(),
        "nothing written for this account"
    );
    assert_eq!(log.record_if_absent(deploy(MINE, "0x5ac")), Some(true));
    assert_eq!(log.list(MINE).len(), 1);
    assert_eq!(log.record_if_absent(deploy(MINE, "0x5ac")), Some(false));
    let mut invalid = deploy(MINE, "0x5ad");
    invalid.fee_payer = Some("someone".into());
    assert_eq!(log.record_if_absent(invalid), Some(false));
}

/// Reads succeed; writes fail.
struct ReadOnly(Memory);

impl Storage for ReadOnly {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.0.read(key)
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<(), Error> {
        Err(Error::storage("full"))
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), Error> {
        Err(Error::storage("rename"))
    }
}

#[test]
fn a_log_that_cannot_be_written_or_set_aside_cannot_say() {
    let storage = ReadOnly(Memory::default());
    assert_eq!(
        ActivityLog::new(&storage).record_if_absent(deploy(MINE, "0x5ab")),
        None
    );
    storage.0 .0.borrow_mut().insert(
        super::super::store::ACTIVITY_FILE.into(),
        b"not json".to_vec(),
    );
    assert_eq!(
        ActivityLog::new(&storage).record_if_absent(deploy(MINE, "0x5ab")),
        None
    );
}

#[test]
fn a_failed_row_of_any_account_counts() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let hash = Felt::from(0x5ab_u64);
    assert!(log.record(deploy(OTHER, "0x5ab")));
    assert!(!log.failed_anywhere(&hash));
    let failed = Observation::Found {
        status: TxStatus::Reverted,
        accepted_finality: false,
        finalized_on_l1: false,
        seen: true,
    };
    log.observe(OTHER, &hash, failed);
    assert!(log.failed_anywhere(&hash));
    assert!(!log.failed_anywhere(&Felt::from(0x5ac_u64)));
}
