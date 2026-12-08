//! The attempt store's own rules; `bramble-core`'s `sponsored_deploy_hold_parity.rs` replays the
//! extension's `store` and `hold` blocks.

use super::*;
use crate::host::testing::Memory;
use crate::Error;

const POLICY: PendingPolicy = PendingPolicy {
    file: "pending-deployments.json",
    limit: 3,
    hold_ms: 180_000,
};

fn account(n: u64) -> PendingAccount {
    PendingAccount {
        network: NetworkId::Sepolia,
        address: Felt::from(n),
    }
}

fn at(unix_ms: u64, monotonic_ms: u64, boot: &str) -> AttemptTime {
    AttemptTime {
        unix_ms,
        clock: ClockReading {
            boot_id: boot.into(),
            monotonic_ms,
        },
    }
}

fn stored(storage: &Memory, text: &str) {
    storage
        .0
        .borrow_mut()
        .insert(POLICY.file.into(), text.as_bytes().to_vec());
}

#[test]
fn reserves_once_persists_and_reloads() {
    let storage = Memory::default();
    let mut pending = PendingDeployments::load(&storage, POLICY);
    assert!(pending.readable());
    let now = at(1_000, 50, "boot");
    assert_eq!(pending.reserve(&account(1), &now), Reserve::Reserved);
    assert_eq!(pending.reserve(&account(1), &now), Reserve::Exists);
    assert!(pending.save(&storage));
    let reloaded = PendingDeployments::load(&storage, POLICY);
    let entry = reloaded.entry(&account(1)).unwrap();
    assert_eq!((entry.since, entry.hold_until), (1_000, 180_050));
    assert!(entry.held(&at(0, 180_049, "boot")));
    assert!(!entry.held(&at(0, 180_050, "boot")));
    assert!(
        !entry.held(&at(0, 60, "rebooted")),
        "a reboot ends the hold"
    );
}

#[test]
fn a_full_store_sheds_only_expired_refusals() {
    let storage = Memory::default();
    let mut pending = PendingDeployments::load(&storage, POLICY);
    let now = at(10, 0, "boot");
    pending.reserve(&account(1), &now);
    pending.reserve(&account(2), &now);
    pending.record_refusal(&account(3), 10, 100);
    assert_eq!(
        pending.reserve(&account(4), &at(99, 0, "boot")),
        Reserve::Full
    );
    assert_eq!(
        pending.reserve(&account(4), &at(100, 0, "boot")),
        Reserve::Reserved
    );
    assert!(pending.entry(&account(3)).is_none());
}

#[test]
fn an_unreadable_store_reserves_nothing_and_is_never_written() {
    for text in [
        "not json",
        r#"{"version":2,"entries":[]}"#,
        r#"{"entries":[]}"#,
        "[]",
    ] {
        let storage = Memory::default();
        stored(&storage, text);
        let mut pending = PendingDeployments::load(&storage, POLICY);
        assert!(!pending.readable(), "{text}");
        assert_eq!(pending.reserve(&account(1), &at(0, 0, "b")), Reserve::Full);
        assert!(!pending.save(&storage));
        assert_eq!(storage.0.borrow()[POLICY.file], text.as_bytes());
    }
    let marker = |n: u64| {
        format!(r#"{{"address":"{n:#x}","holdUntil":0,"networkId":"SN_SEPOLIA","since":0}}"#)
    };
    let over = (1..=4).map(marker).collect::<Vec<_>>().join(",");
    let storage = Memory::default();
    stored(&storage, &format!(r#"{{"version":1,"entries":[{over}]}}"#));
    assert!(
        !PendingDeployments::load(&storage, POLICY).readable(),
        "over the limit"
    );
}

struct Unreadable;

impl Storage for Unreadable {
    fn read(&self, _: &str) -> Result<Option<Vec<u8>>, Error> {
        Err(Error::storage("read"))
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn rename(&self, _: &str, _: &str) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn a_failed_read_is_unreadable() {
    assert!(!PendingDeployments::load(&Unreadable, POLICY).readable());
}

#[test]
fn invalid_entries_are_dropped_one_by_one() {
    let storage = Memory::default();
    stored(
        &storage,
        r#"{"version":1,"entries":[
            {"address":"0x1","holdUntil":0,"networkId":"SN_SEPOLIA","since":0},
            {"address":"0x1","holdUntil":5,"networkId":"SN_SEPOLIA","since":9},
            {"address":"0xABC","holdUntil":0,"networkId":"SN_SEPOLIA","since":0},
            {"address":"0x2","holdUntil":0,"networkId":"SN_DEVNET","since":0},
            {"address":"0x3","holdUntil":1.5,"networkId":"SN_SEPOLIA","since":0},
            {"address":"0x4","hash":"0x0","holdUntil":0,"networkId":"SN_SEPOLIA","since":0},
            {"address":"0x5","extra":1,"holdUntil":0,"networkId":"SN_SEPOLIA","since":0},
            {"address":"0x6","hash":"0x7","holdUntil":0,"networkId":"SN_SEPOLIA","since":0}
        ]}"#,
    );
    let pending = PendingDeployments::load(&storage, POLICY);
    let kept: Vec<_> = pending
        .entries()
        .iter()
        .map(|entry| (entry.account.address, entry.since))
        .collect();
    assert_eq!(kept, vec![(Felt::from(1u64), 0), (Felt::from(6u64), 0)]);
}

#[test]
fn the_attempt_state_follows_the_extension() {
    let storage = Memory::default();
    let mut pending = PendingDeployments::load(&storage, POLICY);
    let start = at(0, 0, "boot");
    pending.reserve(&account(1), &start);
    pending.record_hash(&account(1), Felt::from(0x5ab_u64));
    let inside = at(60_000, 60_000, "boot");
    let never = |_: &Felt| false;
    assert!(pending.needs_chain(&account(1)));
    assert_eq!(
        pending.attempt_state(&account(1), &inside, OnChain::Unknown, |_| true),
        AttemptState::Held,
        "a failed hash ends the hold only while the chain confirms it empty"
    );
    assert_eq!(
        pending.attempt_state(&account(1), &inside, OnChain::Undeployed, never),
        AttemptState::Held
    );
    assert_eq!(
        pending.attempt_state(&account(1), &inside, OnChain::Undeployed, |_| true),
        AttemptState::MayLand
    );
    assert_eq!(
        pending.entry(&account(1)).unwrap().hold_until,
        0,
        "marker kept"
    );
    assert_eq!(
        pending.attempt_state(&account(1), &inside, OnChain::Deployed, never),
        AttemptState::Deployed
    );
    assert!(pending.entry(&account(1)).is_none());
    pending.record_refusal(&account(2), 0, 100);
    assert!(!pending.needs_chain(&account(2)));
    let refused = |unix_ms| at(unix_ms, 0, "boot");
    assert_eq!(
        pending.attempt_state(&account(2), &refused(99), OnChain::Unknown, never),
        AttemptState::Refused
    );
    assert_eq!(
        pending.attempt_state(&account(2), &refused(100), OnChain::Unknown, never),
        AttemptState::None
    );
    assert!(pending.entry(&account(2)).is_none());
}
