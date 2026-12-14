//! Unit tests for the Starkscan lane; the extension's own cases are replayed in `bramble-core`'s
//! `history_parity.rs`.

use super::*;

fn outcome(status: u16, body: Option<&str>) -> HttpOutcome {
    HttpOutcome {
        status,
        retry_after: None,
        body: body.map(|b| b.as_bytes().to_vec()),
        timed_out: false,
    }
}

#[test]
fn cooldown_follows_the_extension() {
    assert_eq!(cooldown_ms(&outcome(429, Some("{}")), 0.0), Some(30_000.0));
    assert_eq!(cooldown_ms(&outcome(503, Some("")), 0.0), Some(30_000.0));
    assert_eq!(cooldown_ms(&outcome(404, Some("{}")), 0.0), None);
    assert_eq!(cooldown_ms(&outcome(0, None), 0.0), Some(30_000.0));
    let mut limited = outcome(429, Some("{}"));
    limited.retry_after = Some("900".into());
    assert_eq!(cooldown_ms(&limited, 0.0), Some(300_000.0));
}

const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const POLICY: HistoryPolicy = HistoryPolicy {
    explorer_api_base: "https://starkscan.co/v1",
    untracked_token_name: "Untracked token",
    preconfirmed_hint: "hint",
};

const ACCOUNT: &str = "SN_MAIN:0x1";
const NOW: f64 = 1_796_817_600_000.0; // 2026-12-09T12:00:00Z

fn strk() -> TokenConfig {
    TokenConfig {
        id: "SN_MAIN:STRK".into(),
        network: NetworkId::Mainnet,
        address: STRK.into(),
        symbol: "STRK".into(),
        name: "Starknet Token".into(),
        decimals: 18,
    }
}

// One incoming STRK transfer to 0x1 per stamp, hashed from `first` up.
fn page(first: usize, stamps: &[&str]) -> HttpOutcome {
    let items: Vec<String> = stamps
        .iter()
        .enumerate()
        .map(|(i, stamp)| {
            format!(
                r#"{{"standard":"erc20","sourceTier":"finalized","blockNumber":1,"txIndex":0,"logIndex":0,"transferIndex":0,"tokenId":null,"tokenSymbol":null,"tokenName":null,"actionContext":null,"timestampIso":"{stamp}","txHash":"0x{:x}","tokenAddress":"{STRK}","fromAddress":"0xabc","toAddress":"0x1","amount":"1000000000000000000","rawValue":"1000000000000000000","tokenDecimals":18}}"#,
                0xf000 + first + i
            )
        })
        .collect();
    let body = format!(r#"{{"items":[{}],"nextCursor":null}}"#, items.join(","));
    outcome(200, Some(&body))
}

fn stamps_kept(stamps: &[&str], now_ms: f64) -> Vec<u64> {
    let rows = transfers_to_activity(
        &page(0, stamps),
        ACCOUNT,
        NetworkId::Mainnet,
        &[strk()],
        &POLICY,
        now_ms,
    );
    let mut kept: Vec<u64> = rows
        .unwrap_or_default()
        .iter()
        .map(|e| e.submitted_at)
        .collect();
    kept.sort_unstable();
    kept
}

#[test]
fn rows_dated_past_the_clock_and_its_skew_are_dropped() {
    let at = |text: &str| parse_iso_timestamp(text).map_or(0, |t| t as u64);
    let stamps = [
        "2026-12-09T11:00:00Z",
        "2026-12-09T13:00:00Z",     // exactly the skew: kept
        "2026-12-09T13:00:00.001Z", // one millisecond past it
        "9999-12-31T00:00:00Z",
    ];
    assert_eq!(MAX_FUTURE_SKEW_MS, 3_600_000.0);
    assert_eq!(
        stamps_kept(&stamps, NOW),
        vec![at(stamps[0]), at(stamps[1])]
    );
    // A clock that is not a usable stamp bounds nothing, so it keeps nothing.
    for clock in [f64::NAN, f64::INFINITY] {
        assert!(stamps_kept(&stamps, clock).is_empty());
    }
}

// Audit M1: a hostile explorer's pages, far-future or dated just ahead of the wallet's own rows,
// never shed a row the wallet recorded.
#[test]
fn hostile_pages_never_evict_the_wallets_own_rows() {
    use super::super::activity::{ActivityKind, ActivityOrigin, TransferDirection, TxStatus};
    use super::super::activity_book::ActivityBook;
    use crate::activity::ActivityLog;
    use crate::host::testing::Memory;

    let storage = Memory::default();
    let mut log = ActivityLog::new(&storage);
    let own: Vec<ActivityEntry> = (0..200u64)
        .map(|i| ActivityEntry {
            account_id: ACCOUNT.into(),
            amount: Some("1".into()),
            counterparty: Some("0x2".into()),
            direction: Some(TransferDirection::Out),
            failure_notice: None,
            fee_paid: None,
            fee_payer: None,
            finalized_on_l1: None,
            hash: format!("0x{:x}", 0x1000 + i),
            kind: ActivityKind::Transfer,
            network: NetworkId::Mainnet,
            not_found_count: None,
            origin: Some(ActivityOrigin::Wallet),
            relay: None,
            seen_on_chain: Some(true),
            charged_fee_read: None,
            status: TxStatus::Accepted,
            submitted_at: 1_700_000_000_000 + i,
            submitted_price: None,
            summary: "Sent 1 STRK to 0x0000…0002".into(),
            token: Some("STRK".into()),
            token_address: Some(STRK.into()),
            user_fee: None,
        })
        .collect();
    log.merge(ACCOUNT, &own, NOW as u64);
    let own_left = |log: &mut ActivityLog<'_>| {
        log.scope(ACCOUNT)
            .iter()
            .filter(|e| e.origin == Some(ActivityOrigin::Wallet))
            .count()
    };
    assert_eq!(own_left(&mut log), 200);

    let mut book = ActivityBook::new(POLICY);
    for round in 0..16 {
        // Even rounds are dated 9999 and refused; odd ones sit at the clock, newer than every
        // wallet row, and are accepted but rank below them.
        let stamp = if round % 2 == 0 {
            "9999-12-31T00:00:00Z"
        } else {
            "2026-12-09T12:00:00Z"
        };
        let pending = book
            .starkscan_apply(
                &mut log,
                ACCOUNT.into(),
                NetworkId::Mainnet,
                vec![strk()],
                page(round * 100, &[stamp; 25]),
                NOW,
            )
            .expect("an answering page");
        pending.finish(&mut log, &[]);
    }
    let scope = log.scope(ACCOUNT);
    assert_eq!(scope.len(), 200);
    assert_eq!(own_left(&mut log), 200, "every wallet-recorded row stays");
    assert!(scope.iter().all(|e| e.submitted_at <= NOW as u64));
}

#[test]
fn retry_after_forms() {
    assert_eq!(parse_retry_after_ms(Some(" 12 "), 0.0), Some(12_000.0));
    assert_eq!(parse_retry_after_ms(Some("1.5"), 0.0), None);
    assert_eq!(parse_retry_after_ms(Some("012"), 0.0), None);
    let date = parse_retry_after_ms(Some("Thu, 01 Jan 1970 00:01:00 GMT"), 30_000.0);
    assert_eq!(date, Some(30_000.0));
}
