//! `paid-recipients.test.ts`: only rows this wallet recorded for its own submissions feed the
//! poisoning check's "recipients you paid" set.

use super::super::store::{ActivityLog, Entry};
use super::wallet_paid_recipients;
use crate::host::testing::Memory;
use crate::Felt;

const CAP: usize = 50;
const ACCOUNT: &str = "SN_MAIN:0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcde";

fn row(counterparty: Option<&str>, submitted_at: u64) -> Entry {
    Entry {
        account_id: ACCOUNT.into(),
        amount: None,
        counterparty: counterparty.map(str::to_string),
        direction: None,
        failure_notice: None,
        fee_payer: None,
        user_fee: None,
        relay: None,
        fee_paid: None,
        origin: Some("wallet".into()),
        submitted_price: None,
        finalized_on_l1: None,
        hash: format!("0x{:x}", submitted_at + 1),
        kind: "transfer".into(),
        network_id: "SN_MAIN".into(),
        not_found_count: None,
        seen_on_chain: None,
        charged_fee_read: None,
        status: "accepted".into(),
        submitted_at,
        summary: "Sent 1 ETH".into(),
        token: None,
        token_address: None,
    }
}

fn felt(value: u64) -> Felt {
    Felt::from(value)
}

#[test]
fn keeps_wallet_origin_counterparties_canonical_and_deduplicated() {
    let rows = [row(Some("0x0000abc"), 2), row(Some("0xABC"), 1)];
    assert_eq!(wallet_paid_recipients(&rows, "SN_MAIN", CAP), [felt(0xabc)]);
}

#[test]
fn keeps_the_payee_of_an_invoke_row() {
    let mut invoke = row(Some("0xdef"), 1);
    invoke.kind = "invoke".into();
    assert_eq!(
        wallet_paid_recipients(&[invoke], "SN_MAIN", CAP),
        [felt(0xdef)]
    );
}

#[test]
fn ignores_chain_discovered_counterparty_less_zero_and_non_felt_rows() {
    let mut legacy = row(Some("0xabc"), 1);
    legacy.origin = None;
    let rows = [
        legacy,
        row(None, 2),
        row(Some("0x0"), 3),
        row(Some("not-a-felt"), 4),
    ];
    assert!(wallet_paid_recipients(&rows, "SN_MAIN", CAP).is_empty());
}

#[test]
fn keeps_only_the_asked_network() {
    let mut sepolia = row(Some("0xabc"), 1);
    sepolia.network_id = "SN_SEPOLIA".into();
    assert!(wallet_paid_recipients(&[sepolia], "SN_MAIN", CAP).is_empty());
}

#[test]
fn caps_at_the_newest_recipients() {
    let rows: Vec<Entry> = (0..CAP as u64 + 5)
        .map(|index| row(Some(&format!("0x{:x}", index + 1)), index))
        .collect();
    let paid = wallet_paid_recipients(&rows, "SN_MAIN", CAP);
    assert_eq!(paid.len(), CAP);
    assert_eq!(paid[0], felt(CAP as u64 + 5));
}

#[test]
fn the_log_reads_every_scope() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    assert!(log.record(row(Some("0xabc"), 1)));
    let mut other = row(Some("0xdef"), 2);
    other.account_id = "SN_MAIN:0x1".into();
    assert!(log.record(other));
    assert_eq!(
        log.wallet_paid_recipients("SN_MAIN", CAP),
        [felt(0xdef), felt(0xabc)]
    );
}
