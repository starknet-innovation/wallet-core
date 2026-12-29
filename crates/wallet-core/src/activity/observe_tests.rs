//! A readable log with a failed write must never confirm the unsaved status.

use super::*;

struct ReadOnly(Memory);

impl Storage for ReadOnly {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, crate::Error> {
        self.0.read(key)
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<(), crate::Error> {
        Err(crate::Error::storage("write"))
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), crate::Error> {
        unreachable!("valid log")
    }
}

#[test]
fn failed_observations_are_distinct_from_missing_and_read_only_queries() {
    let store = ReadOnly(Memory::default());
    let hash = Felt::from(0xabu8);
    assert!(ActivityLog::new(&store.0).record(entry("0x0ab", 1)));
    let mut log = ActivityLog::new(&store);
    let next = found(TxStatus::Preconfirmed);
    assert!(log.try_observe(SCOPE, &Felt::ONE, next).unwrap().is_none());
    assert_eq!(
        log.try_observe(SCOPE, &hash, Observation::Unknown).unwrap(),
        Some(TxStatus::Pending)
    );
    assert!(log.try_observe(SCOPE, &hash, next).is_err());
    assert_eq!(log.observe(SCOPE, &hash, next), None);
    let mut reopened = ActivityLog::new(&store.0);
    assert_eq!(reopened.list(SCOPE)[0].status, "pending");
    assert_eq!(
        reopened.observe(SCOPE, &hash, next),
        Some(TxStatus::Preconfirmed)
    );
    assert_eq!(
        ActivityLog::new(&store).list(SCOPE)[0].status,
        "preconfirmed"
    );
}
