//! Audit M2: wraps that never open must not starve a co-signer's sync. Not in the extension,
//! which skips such a wrap without a receipt and keeps any date: fifty of them, newer than a real
//! share, then fill every sync's candidates. Here a wrap that does not open is receipted (and not
//! counted as received), and one dated past the skew allowance is never a candidate.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::multisig_sync_import::{
    chain_at, cosigned, nonce_of, proposal_package, receipts, share,
};
use crate::multisig_tx_support::{Wallet, NOW_MS};

use bramble_core::coordination::NOSTR_WRAP_FUTURE_SKEW_SECONDS;
use bramble_core::{CoordinationSyncOutcome, CoordinationSyncStep, MultisigStateRead, RelayStep};
use serde_json::{json, Value};

const NOW: u64 = NOW_MS / 1_000;

/// A kind-1059 event for `recipient` that no key opens: what anyone may publish for a known
/// Nostr public key.
fn junk(recipient: &str, n: u64, created_at: u64) -> Value {
    json!({
        "content": "x", "created_at": created_at, "id": format!("{:064x}", n + 1),
        "kind": 1059, "pubkey": "cd".repeat(32), "sig": "ef".repeat(64),
        "tags": [["p", recipient]]
    })
}

/// A relay holding `events` answers one REQ as a relay does: newest first within the filter.
fn answer(events: &[Value], request: &str) -> Vec<String> {
    let request: Value = serde_json::from_str(request).unwrap();
    let (subscription, filter) = (&request[1], &request[2]);
    let at = |event: &Value| event["created_at"].as_u64().unwrap();
    let since = filter["since"].as_u64().unwrap();
    let until = filter["until"].as_u64().unwrap_or(u64::MAX);
    let mut page: Vec<&Value> = events
        .iter()
        .filter(|event| (since..=until).contains(&at(event)))
        .collect();
    page.sort_by_key(|event| std::cmp::Reverse(at(event)));
    page.truncate(filter["limit"].as_u64().unwrap() as usize);
    let mut frames: Vec<String> = page
        .into_iter()
        .map(|event| json!(["EVENT", subscription, event]).to_string())
        .collect();
    frames.push(json!(["EOSE", subscription]).to_string());
    frames
}

/// One sync at `NOW` against one relay holding `events`, paging as the judge asks. Returns the
/// outcome and how many chain reads were handed out.
fn sync_paged(
    wallet: &Wallet,
    events: &[Value],
    chain: &dyn Fn(&MultisigStateRead),
) -> (CoordinationSyncOutcome, usize) {
    let plan = wallet
        .core
        .coordination_sync_begin(wallet.multisig_id(), NOW)
        .unwrap();
    plan.relay_ended(1);
    let mut request = plan.open_frame(0);
    'pages: loop {
        for frame in answer(events, &request) {
            match plan.accept_frame(0, frame) {
                RelayStep::Continue => {}
                RelayStep::Finish { .. } => break 'pages,
                RelayStep::NextPage { request: next, .. } => {
                    request = next;
                    continue 'pages;
                }
            }
        }
        break;
    }
    let mut reads = 0;
    let mut step = wallet
        .core
        .coordination_sync_open(plan.clone(), wallet.tokens())
        .unwrap();
    loop {
        match step {
            CoordinationSyncStep::Read { read } => {
                reads += 1;
                chain(&read);
                step = wallet
                    .core
                    .coordination_sync_import(plan.clone(), read)
                    .unwrap();
            }
            CoordinationSyncStep::Done { outcome } => return (outcome, reads),
        }
    }
}

#[test]
fn unopenable_wraps_are_receipted_so_the_next_sync_reaches_the_share() {
    let wallet = cosigned();
    let proposal = proposal_package(&wallet);
    let chain = chain_at(&wallet, &nonce_of(&proposal));
    let to = wallet.core.nostr_public_key().unwrap();
    // Fifty junk wraps newer than the share, a little ahead of `NOW` but inside the allowance.
    let mut events: Vec<Value> = (0..50).map(|n| junk(&to, n, NOW + 10 + n)).collect();
    events.push(share(&wallet, &proposal));

    // The first sync's candidates are the junk: all receipted, none counted as received.
    let (outcome, reads) = sync_paged(&wallet, &events, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (0, 0, 0));
    let receipted = receipts(&wallet);
    assert_eq!(receipted.len(), 50);
    assert!((0..50).all(|n| receipted.contains(&format!("{:064x}", n + 1))));

    // The next sync pages past the receipted junk and imports the share, the junk no candidate.
    let (outcome, reads) = sync_paged(&wallet, &events, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (1, 1, 1));
    let (outcome, reads) = sync_paged(&wallet, &events, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (0, 0, 0));
}

#[test]
fn wraps_dated_past_the_skew_allowance_are_never_candidates() {
    let wallet = cosigned();
    let proposal = proposal_package(&wallet);
    let chain = chain_at(&wallet, &nonce_of(&proposal));
    let to = wallet.core.nostr_public_key().unwrap();
    let skew = NOSTR_WRAP_FUTURE_SKEW_SECONDS as u64;
    // A first page of forty-nine far ahead and one just past the allowance, then one exactly at
    // it beside the share.
    let mut events: Vec<Value> = (0..49).map(|n| junk(&to, n, NOW + 86_400 + n)).collect();
    events.push(junk(&to, 50, NOW + skew));
    events.push(junk(&to, 51, NOW + skew + 1));
    events.push(share(&wallet, &proposal));

    // One sync reaches the share: the far wraps fill a page but the next starts at the bound.
    let (outcome, reads) = sync_paged(&wallet, &events, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (1, 1, 1));
    let receipted = receipts(&wallet);
    assert!(receipted.contains(&format!("{:064x}", 51)), "at the bound");
    assert!(
        !receipted.contains(&format!("{:064x}", 52)),
        "past the bound"
    );
    assert!(!receipted.contains(&format!("{:064x}", 1)), "far ahead");
    assert_eq!(receipted.len(), 2, "the share and the wrap at the bound");
}
