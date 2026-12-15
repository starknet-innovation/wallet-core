//! The charged fee's rules on the mainnet shape; every branch is in bramble-core's
//! `gasless_charged_parity.rs` against the extension's own output.

use super::*;
use crate::history::activity::{FeeUnit, TransactionFee};
use crate::host::testing::Memory;
use crate::send::judge::Observation;

const ACCOUNT: &str = "0x3fa78c2861131190760b151f3ee110f473940eca3fec8cc423ecc307b5241a3";
const FORWARDER: &str = "0x127021a1b5a52d3174c2ab077c2b043c80369250d29428cee956d76ee51584f";
const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const HASH: &str = "0x5c2b9cd7d7e5a3f0b6fdb1b3a7ac2d3b4d5e6f708192a3b4c5d6e7f8091a2b3";
const CAP: u128 = 2_740_000_000_000_000_000;
const CHARGED: u128 = 1_680_000_000_000_000_000;

fn transfer(from: &str, to: &str, amount: u128) -> ReceiptEvent {
    ReceiptEvent {
        data: vec![format!("{amount:#x}"), "0x0".into()],
        from_address: STRK.into(),
        keys: vec![TRANSFER_EVENT_KEY.into(), from.into(), to.into()],
    }
}

fn events() -> Vec<ReceiptEvent> {
    vec![
        transfer(ACCOUNT, FORWARDER, CAP),
        transfer(FORWARDER, "0x56be", CHARGED),
        transfer(FORWARDER, ACCOUNT, CAP - CHARGED),
    ]
}

fn row() -> Entry {
    let cap = U256::from_u128(CAP);
    serde_json::from_value(serde_json::json!({
        "accountId": format!("SN_MAIN:{ACCOUNT}"), "hash": HASH, "kind": "transfer",
        "networkId": "SN_MAIN", "origin": "wallet", "status": "pending", "submittedAt": 1,
        "summary": gasless_fee_summary("Sent 5 USDC to 0x1234…5678", &cap, 18, "STRK"),
        "userFee": {"amount": CAP.to_string(), "token": "STRK", "tokenAddress": STRK},
    }))
    .unwrap()
}

#[test]
fn the_cap_less_the_refund_is_the_charge() {
    let charged = charged_gasless_fee(ACCOUNT, &CAP.to_string(), &events(), FORWARDER, STRK);
    assert_eq!(charged, Some(U256::from_u128(CHARGED)));
    // Paid less than the cap: nothing is proven.
    let short = [transfer(ACCOUNT, FORWARDER, CAP - 1)];
    assert_eq!(
        charged_gasless_fee(ACCOUNT, &CAP.to_string(), &short, FORWARDER, STRK),
        None
    );
}

#[test]
fn an_accepted_row_records_its_charge_once_and_never_the_relayers_fee() {
    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let (scope, hash) = (row().account_id, felt::parse(HASH).unwrap());
    assert!(log.record(row()));
    assert!(!log.wants_charged_fee(&scope, &hash), "not yet accepted");
    let accepted = Observation::Found {
        status: TxStatus::Accepted,
        accepted_finality: true,
        finalized_on_l1: false,
        seen: true,
    };
    log.observe(&scope, &hash, accepted);
    assert!(log.wants_charged_fee(&scope, &hash));
    assert!(!log.wants_fee(&scope, &hash));
    let decimals = |address: &str| same_felt(address, STRK).then_some(18);
    assert!(log.record_charged_fee(&scope, &hash, &events(), Some(FORWARDER), decimals));
    let fee = TransactionFee {
        amount: "0x64".into(),
        unit: FeeUnit::Fri,
    };
    assert!(!log.record_fee(&scope, &hash, &fee));
    let after = log.list(&scope).remove(0);
    assert_eq!(
        after.summary,
        "Sent 5 USDC to 0x1234…5678 (network fee 1.68 STRK)"
    );
    assert_eq!(after.user_fee.unwrap()["amount"], CHARGED.to_string());
    assert_eq!((after.charged_fee_read, after.fee_paid), (Some(true), None));
    assert!(!log.wants_charged_fee(&scope, &hash));
}

#[test]
fn a_charge_above_the_signed_cap_never_lands() {
    let mut entry = row();
    let charged = ChargedFee {
        amount: (CAP + 1).to_string(),
        summary: "raised".into(),
    };
    merge_charged_fee(&mut entry, Some(&charged), true);
    assert_eq!(entry.user_fee, row().user_fee);
    assert_eq!(entry.summary, row().summary);
    assert_eq!(entry.charged_fee_read, Some(true));
}
