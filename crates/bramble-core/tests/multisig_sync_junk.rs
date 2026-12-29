//! Audit M2: wraps that never open must not starve a co-signer's sync. Not in the extension,
//! which skips such a wrap without a receipt and keeps any date: fifty of them, newer than a real
//! share, then fill every sync's candidates. Here an authentic wrap (its id and signature verify)
//! that does not open is receipted (and not counted as received), and one dated past the skew
//! allowance is never a candidate. A forged wrap is dropped without a receipt: receipting it would
//! let a hostile relay mark a real share's id seen. Public relays refuse a badly signed event, so
//! only a hostile relay serves one, in its own lane.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::multisig_support::fixture;
use crate::multisig_sync_import::{
    chain_at, cosigned, id_of, node_down, nonce_of, proposal_package, receipts, share,
};
use crate::multisig_tx_support::{Wallet, NOW_MS};

use bramble_core::coordination::NOSTR_WRAP_FUTURE_SKEW_SECONDS;
use bramble_core::testing::nostr_public_key_at;
use bramble_core::{CoordinationSyncOutcome, CoordinationSyncStep, MultisigStateRead, RelayStep};
use serde_json::{json, Value};

const NOW: u64 = NOW_MS / 1_000;

/// A kind-1059 event for `recipient` that no key opens and whose id and signature are made up:
/// what a hostile relay may serve.
fn junk(recipient: &str, n: u64, created_at: u64) -> Value {
    json!({
        "content": "x", "created_at": created_at, "id": format!("{:064x}", n + 1),
        "kind": 1059, "pubkey": "cd".repeat(32), "sig": "ef".repeat(64),
        "tags": [["p", recipient]]
    })
}

/// `(created_at, id, signature)` of kind-1059 events with content `"x"` and the fixture wallet's
/// `p` tag, signed (BIP-340, Krusty's `sign_nostr_event_id`) by the published phrase's Nostr
/// address 2: authentic, so any relay may hold them, and no key opens them.
const SIGNED: [(u64, &str, &str); 4] = [
    (1_790_000_010, "f064370198cfdd3cc71b1cd176c41a33aeeacd5a950fa1004aaa8f69a55ebe2d", "fca646bc23dc408d66ed4ee871a5431f1c3d38052efa57587c4d8586ccef99655635096bebcfd60a32dfcacc486c6fcf42bb0d61410aa717b0c939fe27f8256b"),
    (1_790_000_011, "0be104e8d89f4369e737e29375c16865f4385787a55b674813a38e96c8b0e89c", "298efc84ef1ab1c384aa946acd80b8428e67480c639e6831ef0d77e93b3d449f8967128f5854945aa4e13cebb22ce9589b25e284216b700f9ffdf12c9d56bb12"),
    (1_790_003_600, "5464d201bd96f6a6da5b054c183be3e689bd3c28b77d72dbb723bd2d8157586d", "0ed3a42fb933b2de149139707f95cd78d8881aa7443d386e1c77cde5c2bf89ca00114da11081733cc071a7c04f3932b3d206895c0ace7d63b8fbf46c8b8c6d9d"),
    (1_790_003_601, "e1a686fb2e97f944f4d2349d7fa05f9c4a99595fe5345dd50c051c6d6dfbc0fc", "318e3d455b65010696e13829250352710d49eb611455db47772a322a9ede5283987c891ab29ec544d3c1135f0ab527dd2f09d8d7592a72f62c8573d348bce73e"),
];

/// The authentic unopenable wrap dated `created_at` (one of `SIGNED`).
fn signed(wallet: &Wallet, created_at: u64) -> Value {
    let (_, id, sig) = SIGNED.iter().find(|(at, ..)| *at == created_at).unwrap();
    let phrase = fixture()["mnemonic"].as_str().unwrap().to_string();
    json!({
        "content": "x", "created_at": created_at, "id": id, "kind": 1059,
        "pubkey": nostr_public_key_at(&phrase, 2).unwrap(), "sig": sig,
        "tags": [["p", wallet.core.nostr_public_key().unwrap()]]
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

/// Drives relay `relay` of `plan` holding `events`, paging as the judge asks.
fn serve(plan: &bramble_core::NostrSyncPlan, relay: u32, events: &[Value]) {
    let mut request = plan.open_frame(relay);
    'pages: loop {
        for frame in answer(events, &request) {
            match plan.accept_frame(relay, frame) {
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
}

/// One sync at `NOW` against the two relays holding `first` and `second` (an empty one has
/// failed). Returns the outcome and how many chain reads were handed out.
fn sync_relays(
    wallet: &Wallet,
    first: &[Value],
    second: &[Value],
    chain: &dyn Fn(&MultisigStateRead),
) -> (CoordinationSyncOutcome, usize) {
    let plan = wallet
        .core
        .coordination_sync_begin(wallet.multisig_id(), NOW)
        .unwrap();
    for (relay, events) in [(0, first), (1, second)] {
        if events.is_empty() {
            plan.relay_ended(relay);
        } else {
            serve(&plan, relay, events);
        }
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

/// One sync at `NOW` against one relay holding `events`.
fn sync_paged(
    wallet: &Wallet,
    events: &[Value],
    chain: &dyn Fn(&MultisigStateRead),
) -> (CoordinationSyncOutcome, usize) {
    sync_relays(wallet, events, &[], chain)
}

#[test]
fn authentic_wraps_that_do_not_open_are_receipted_but_not_counted() {
    let wallet = cosigned();
    let proposal = proposal_package(&wallet);
    let chain = chain_at(&wallet, &nonce_of(&proposal));
    let events = [
        signed(&wallet, NOW + 10),
        signed(&wallet, NOW + 11),
        share(&wallet, &proposal),
    ];

    let (outcome, reads) = sync_paged(&wallet, &events, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (1, 1, 1));
    let receipted = receipts(&wallet);
    assert_eq!(receipted.len(), 3);
    assert!(events.iter().all(|event| receipted.contains(&id_of(event))));
    let (outcome, reads) = sync_paged(&wallet, &events, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (0, 0, 0));
}

#[test]
fn forged_wraps_are_dropped_unreceipted_and_leave_other_relays_their_share() {
    let wallet = cosigned();
    let proposal = proposal_package(&wallet);
    let chain = chain_at(&wallet, &nonce_of(&proposal));
    let to = wallet.core.nostr_public_key().unwrap();
    // A hostile relay's fifty forged wraps, newer than the share an honest relay holds.
    let forged: Vec<Value> = (0..50).map(|n| junk(&to, n, NOW + 10 + n)).collect();
    let honest = [share(&wallet, &proposal)];

    let (outcome, reads) = sync_relays(&wallet, &forged, &honest, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (1, 1, 1));
    assert_eq!(receipts(&wallet), vec![id_of(&honest[0])], "no forged wrap");
}

#[test]
fn a_forged_wrap_under_a_shares_id_does_not_hide_the_share() {
    let wallet = cosigned();
    let proposal = proposal_package(&wallet);
    let chain = chain_at(&wallet, &nonce_of(&proposal));
    let real = share(&wallet, &proposal);
    let mut forged = real.clone();
    forged["content"] = json!("x");

    // A relay serves only the forgery: dropped, and its id is not receipted.
    let (outcome, reads) = sync_paged(&wallet, &[forged.clone()], &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (0, 0, 0));
    assert!(!receipts_or_none(&wallet).contains(&id_of(&real)));

    // The next sync reaches the real share, beside the forgery on another relay.
    let (outcome, reads) = sync_relays(&wallet, &[forged], std::slice::from_ref(&real), &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (1, 1, 1));
    assert_eq!(receipts(&wallet), vec![id_of(&real)]);
}

// Both default relays usually hold a share. The second copy is the same event in every field, so it
// is neither opened nor read for again, and the outcome is what one relay alone gives.
#[test]
fn a_wrap_both_relays_hold_is_judged_once() {
    let wallet = cosigned();
    let proposal = proposal_package(&wallet);
    let real = [share(&wallet, &proposal)];

    // Unreachable node: retried by the next sync, not by the other relay's copy in this one.
    let (outcome, reads) = sync_relays(&wallet, &real, &real, &node_down);
    assert_eq!((outcome.received, outcome.imported, reads), (0, 0, 1));
    assert!(receipts_or_none(&wallet).is_empty());

    let chain = chain_at(&wallet, &nonce_of(&proposal));
    let (outcome, reads) = sync_relays(&wallet, &real, &real, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (1, 1, 1));
    assert_eq!(receipts(&wallet), vec![id_of(&real[0])]);
}

/// The receipts so far, none when no checkpoint was written.
fn receipts_or_none(wallet: &Wallet) -> Vec<String> {
    let path = wallet.dir.path().join("coordination.json");
    if !path.exists() {
        return Vec::new();
    }
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    serde_json::from_value(file["checkpoints"][0]["eventIds"].clone()).unwrap_or_default()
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
    let (at_bound, past_bound) = (signed(&wallet, NOW + skew), signed(&wallet, NOW + skew + 1));
    events.push(at_bound.clone());
    events.push(past_bound.clone());
    events.push(share(&wallet, &proposal));

    // One sync reaches the share: the far wraps fill a page but the next starts at the bound.
    let (outcome, reads) = sync_paged(&wallet, &events, &chain);
    assert_eq!((outcome.received, outcome.imported, reads), (1, 1, 1));
    let receipted = receipts(&wallet);
    assert!(receipted.contains(&id_of(&at_bound)), "at the bound");
    assert!(!receipted.contains(&id_of(&past_bound)), "past the bound");
    assert!(!receipted.contains(&format!("{:064x}", 1)), "far ahead");
    assert_eq!(receipted.len(), 2, "the share and the wrap at the bound");
}
