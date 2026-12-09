//! `DappSession`'s SNIP-9 outside executions over a real vault (`src/dapp_sign.rs`): reviewed
//! as an invoke's calls are, flagged on the card, refused at approval when a payee mimics an
//! address the person knows. After the extension's
//! `tests/background/approvals/outside-execution-sign.test.ts`.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common;

use bramble_core::{DappCard, DappSession, RiskFlagCode};
use common::account_id;
use common::dapp::*;
use common::imported;

const STRK: &str = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const MAX_U128: &str = "0xffffffffffffffffffffffffffffffff";

fn sign_card(dapp: &DappSession) -> (Vec<String>, Vec<RiskFlagCode>) {
    match dapp.pending_approvals(NOW)[0].card.clone() {
        DappCard::SignTypedData {
            outside_execution,
            call_summaries,
            flags,
            ..
        } => (
            {
                // Flagged by the primary type alone, calls or none.
                assert!(outside_execution);
                call_summaries
            },
            flags.into_iter().map(|flag| flag.code).collect(),
        ),
        other => panic!("not a sign card: {other:?}"),
    }
}

/// `address` with its visible `0x` + four and last four kept (`addressLabel`), the rest changed.
fn lookalike(address: &str) -> String {
    let padded = format!("{:0>64}", address.trim_start_matches("0x"));
    format!("0x{}{}{}", &padded[..4], "1".repeat(56), &padded[60..])
}

// `outside-execution-sign.test.ts` over a real vault: "queues an unlimited approve with its flag
// and decoded summary", then signs on approval like any typed data.
#[test]
fn an_outside_execution_is_reviewed_as_an_invoke_and_signs_on_approval() {
    let (dir, _clock, core) = imported();
    let dapp = connected(&core);
    let spender = "0x0123000000000000000000000000000000000000000000000000000000000456";
    let document = outside_execution(&[(
        STRK,
        "approve",
        vec![spender.into(), MAX_U128.into(), MAX_U128.into()],
    )]);
    let card = pending_id(sign_request(&dapp, SITE, &document, 1));
    let (summaries, flags) = sign_card(&dapp);
    assert_eq!(summaries.len(), 1, "{summaries:?}");
    assert!(
        flags.contains(&RiskFlagCode::UnlimitedApproval),
        "{flags:?}"
    );
    let reply = approved(&dapp, card, account_id(&core));
    let signature = signature(&reply);
    assert!(verifies(&core, &document, &signature[0], &signature[1]));
    // Listed as signed for relay (`recordRelaySignature`), under the hash just signed, at the
    // approval's time; OpenZeppelin's nonce view is read.
    let account = core.active_account().unwrap().unwrap();
    assert_eq!(
        relay_rows(dir.path()),
        vec![serde_json::json!({
            "accountId": account.id,
            "callCount": 1,
            "checkable": true,
            "executeBefore": 0xe8d4a50fff_u64,
            "messageHash": message_hash(&document, &account.address),
            "networkId": "SN_SEPOLIA",
            "nonce": "0x1",
            "origin": SITE,
            "revision": "2",
            "signedAt": NOW as u64,
            "status": "signed",
        })]
    );
}

// Only a signed outside execution is listed: plain typed data, a denied card and a refused one
// leave the relay log as it was.
#[test]
fn nothing_but_a_signed_outside_execution_is_listed_for_relay() {
    let (dir, _clock, core) = imported();
    let dapp = connected(&core);
    let card = pending_id(sign_request(&dapp, SITE, &sepolia_mail(), 1));
    signature(&approved(&dapp, card, account_id(&core)));
    let card = pending_id(sign_request(&dapp, SITE, &outside_execution(&[]), 2));
    assert_eq!(dapp.deny(card, NOW).len(), 1);
    let own = core.active_account().unwrap().unwrap().address;
    let document = outside_execution(&[(
        STRK,
        "transfer",
        vec![lookalike(&own), "0x1".into(), "0x0".into()],
    )]);
    let card = pending_id(sign_request(&dapp, SITE, &document, 3));
    assert_eq!(code(&approved(&dapp, card, account_id(&core))), 163);
    assert_eq!(relay_rows(dir.path()), Vec::<serde_json::Value>::new());
}

// An outside execution with no calls is still one: the card carries the flag (the extension's
// `signing.outsideExecution` warning) with nothing to summarise.
#[test]
fn an_outside_execution_with_no_calls_is_still_flagged() {
    let (_dir, _clock, core) = imported();
    let dapp = connected(&core);
    pending_id(sign_request(&dapp, SITE, &outside_execution(&[]), 1));
    let (summaries, flags) = sign_card(&dapp);
    assert!(
        summaries.is_empty() && flags.is_empty(),
        "{summaries:?} {flags:?}"
    );
}

// "refuses a call to the account contract itself".
#[test]
fn an_outside_execution_calling_the_account_itself_is_refused() {
    let (_dir, _clock, core) = imported();
    let dapp = connected(&core);
    let own = core.active_account().unwrap().unwrap().address;
    let document = outside_execution(&[(own.as_str(), "transfer", vec!["0x1".into()])]);
    assert_eq!(code(&sign_request(&dapp, SITE, &document, 1)), 163);
    assert!(dapp.pending_approvals(NOW).is_empty());
}

// "queues a v2 transfer to a lookalike with its flag and refuses it at approval".
#[test]
fn an_outside_execution_paying_a_lookalike_is_flagged_then_refused() {
    let (_dir, _clock, core) = imported();
    let dapp = connected(&core);
    let own = core.active_account().unwrap().unwrap().address;
    let document = outside_execution(&[(
        STRK,
        "transfer",
        vec![lookalike(&own), "0x1".into(), "0x0".into()],
    )]);
    let card = pending_id(sign_request(&dapp, SITE, &document, 1));
    let (_, flags) = sign_card(&dapp);
    assert!(flags.contains(&RiskFlagCode::AddressPoisoning), "{flags:?}");
    assert_eq!(code(&approved(&dapp, card, account_id(&core))), 163);
}

// A Ledger account's outside execution is reviewed as any other's: a lookalike payee is flagged
// on the card and refused at approval, before the device is asked for anything.
#[test]
fn a_ledger_accounts_outside_execution_paying_a_lookalike_never_reaches_the_device() {
    let (_dir, _clock, core) = imported();
    add_ledger(&core, &ledger_key());
    let dapp = connected(&core);
    let account = core.active_account().unwrap().unwrap();
    let document = outside_execution(&[(
        STRK,
        "transfer",
        vec![lookalike(&account.address), "0x1".into(), "0x0".into()],
    )]);
    let card = pending_id(sign_request(&dapp, SITE, &document, 1));
    let (_, flags) = sign_card(&dapp);
    assert!(flags.contains(&RiskFlagCode::AddressPoisoning), "{flags:?}");
    let chain = ready_chain("argent 0.4.0", &account.public_key);
    let mut device = common::ledger_device::Device::holding(ledger_key());
    let step = dapp.approve_sign_typed_data(card.clone(), account.id, NOW);
    let reply = settled_reply(drive(&dapp, &card, step, &chain, Some(&mut device)));
    assert_eq!(code(&reply), 163);
    assert_eq!(device.apdus, 0);
}
