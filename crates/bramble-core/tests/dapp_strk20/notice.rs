//! A shadow invoke card's structured facts (`strk20BatchTexts`' shadow lines), and the close-only
//! notice (`strk20-notice.ts`) a shadow request is held on when it cannot reach a card: no
//! anonymizer on the network, or a scope record the vault's bounds would refuse. The requests
//! fixture records neither, so these follow the extension's code as read.

use super::shadow::{empty_walk, expect_rpc, viewing_public, ANONYMIZER, LABEL, STRK};
use super::{http, request, rpc};
use bramble_core::{
    DappCard, DappReply, DappSession, DappStrk20Step, MultisigCall, NetworkId, Strk20CollectPolicy,
    Strk20NoticeKind, Strk20ProofPurpose, Strk20ProofStep, Strk20SettledToken,
    Strk20ShadowInvokeReview, Strk20ShadowSettlement,
};
use serde_json::json;
use starknet_wallet_core::felt;

use crate::common::dapp::{code, connected, NOW, SITE};
use crate::wallet_privacy_support::{
    self as support, account_id, wallet_with_clock, MAINNET_CHAIN,
};

const ETH: &str = "0x49d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";
const OTHER: &str = "0x999";
const UNTRACKED: &str = "0x777";
const NO_ANONYMIZER: &str =
    "strk20 services unavailable: no shadow account anonymizer is configured for this network";

fn shadow_batch(nonce: &str, opens: &[(&str, &str)]) -> String {
    let mut actions: Vec<_> = opens
        .iter()
        .map(|(token, to)| json!({"type":"transfer","token":token,"recipient":to,"amount":"OPEN"}))
        .collect();
    actions.push(json!({
        "type":"shadow_account_invoke", "dapp_name":LABEL, "nonce":nonce,
        "calls":[
            {"contract_address":"0x123","entry_point":"swap","calldata":["0x5","0x06"]},
            {"contract_address":"0x456","entry_point":"stake","calldata":[]}
        ],
        "collect_policy":{"type":"all"}
    }));
    json!({ "actions": actions }).to_string()
}

fn only_card(dapp: &DappSession) -> DappCard {
    let mut listed = dapp.pending_approvals(NOW);
    assert_eq!(listed.len(), 1);
    listed.remove(0).card
}

#[test]
fn a_shadow_invoke_card_states_what_it_runs_settles_and_collects() {
    let (_dir, wallet) = support::wallet();
    let dapp = connected(&wallet);
    let account = account_id(&wallet, NetworkId::Mainnet);
    let own = felt::canonical(&felt::parse(account.split_once(':').unwrap().1).unwrap());
    let params = shadow_batch("0x10", &[(STRK, &own), (ETH, OTHER), (UNTRACKED, "0x0999")]);
    request(&dapp, "wallet_strk20InvokeTransaction", Some(&params), 1);
    let DappCard::Strk20Invoke {
        shadow, actions, ..
    } = only_card(&dapp)
    else {
        panic!("expected the invoke card");
    };
    assert_eq!(actions.len(), 4);
    let token = |address: &str, symbol: Option<&str>| Strk20SettledToken {
        address: address.into(),
        symbol: symbol.map(str::to_owned),
    };
    assert_eq!(
        shadow,
        Some(Strk20ShadowInvokeReview {
            origin: SITE.into(),
            label: LABEL.into(),
            nonce: 16,
            anonymizer: ANONYMIZER.into(),
            settlements: vec![
                Strk20ShadowSettlement {
                    recipient: own.clone(),
                    own: true,
                    tokens: vec![token(STRK, Some("STRK"))],
                },
                Strk20ShadowSettlement {
                    recipient: OTHER.into(),
                    own: false,
                    tokens: vec![token(ETH, Some("ETH")), token(UNTRACKED, None)],
                },
            ],
            collect: Strk20CollectPolicy::All,
            calls: vec![
                MultisigCall {
                    calldata: vec!["0x5".into(), "0x6".into()],
                    contract_address: "0x123".into(),
                    entrypoint: "swap".into(),
                },
                MultisigCall {
                    calldata: vec![],
                    contract_address: "0x456".into(),
                    entrypoint: "stake".into(),
                },
            ],
        })
    );

    // No OPEN transfer: nothing settles. A plain invoke has no shadow facts.
    let (_dir, wallet) = support::wallet();
    let dapp = connected(&wallet);
    let params = shadow_batch("0x0", &[])
        .replace(r#"{"type":"all"}"#, r#"{"type":"exact","amount":"0x2a"}"#);
    request(&dapp, "wallet_strk20InvokeTransaction", Some(&params), 2);
    let DappCard::Strk20Invoke {
        shadow: Some(review),
        ..
    } = only_card(&dapp)
    else {
        panic!("expected shadow facts");
    };
    assert!(review.settlements.is_empty());
    assert_eq!(
        review.collect,
        Strk20CollectPolicy::Exact {
            amount: "42".into()
        }
    );
    let plain = json!({"actions":[{"type":"invoke","contract":"0x123","calldata":["0x1"]}]});
    let (_dir, wallet) = support::wallet();
    let dapp = connected(&wallet);
    request(
        &dapp,
        "wallet_strk20InvokeTransaction",
        Some(&plain.to_string()),
        3,
    );
    assert!(matches!(
        only_card(&dapp),
        DappCard::Strk20Invoke { shadow: None, .. }
    ));
}

#[test]
fn a_network_without_an_anonymizer_holds_shadow_requests_on_a_notice() {
    let commitment = r#"{"dapp_name":"checkout","nonce":"0x1"}"#;
    let batch = shadow_batch("0x1", &[]);
    for (method, params) in [
        ("wallet_strk20ShadowAccountCommitment", commitment),
        ("wallet_strk20InvokeTransaction", batch.as_str()),
    ] {
        let clock = crate::common::FakeClock::new();
        let (_dir, wallet) = wallet_with_clock(clock.clone());
        wallet.ensure_network_account(NetworkId::Sepolia).unwrap();
        let dapp = connected(&wallet);
        let card = request(&dapp, method, Some(params), 1);
        assert_eq!(
            only_card(&dapp),
            DappCard::Strk20Notice {
                kind: Strk20NoticeKind::NoAnonymizer
            },
            "{method}"
        );
        // Nothing to approve: the notice stays until it is closed.
        assert!(matches!(dapp.approve_strk20(card.clone(), NOW),
            DappStrk20Step::Settled { replies } if replies.is_empty()));
        let replies = dapp.deny(card, NOW);
        assert_eq!(replies[0].request_id, 1);
        assert_eq!(
            replies[0].reply,
            DappReply::Error {
                code: 163,
                message: "The wallet request failed".into(),
                data: Some(NO_ANONYMIZER.into())
            },
            "{method}"
        );
        // Unanswered, it expires as any card does.
        request(&dapp, method, Some(params), 2);
        clock.advance(bramble_core::dapp::DAPP_QUEUE_LIMITS.ttl_ms + 1);
        let expired = dapp.settle_expired();
        assert_eq!(expired[0].request_id, 2);
        assert_eq!(code(&expired[0].reply), 113);
    }
}

/// Shares the commitment for `nonce`, which records it in the scope.
fn share(dapp: &DappSession, registered: &str, nonce: u64) {
    let params = json!({"dapp_name":LABEL,"nonce":format!("{nonce:#x}")}).to_string();
    let card = request(
        dapp,
        "wallet_strk20ShadowAccountCommitment",
        Some(&params),
        nonce,
    );
    let chain = expect_rpc(
        dapp.approve_strk20(card.clone(), NOW),
        Strk20ProofPurpose::ChainId,
    );
    let registration = expect_rpc(
        rpc(dapp, &card, chain, json!(MAINNET_CHAIN)),
        Strk20ProofPurpose::Registration,
    );
    let DappStrk20Step::Prepare {
        step: Strk20ProofStep::Post { id, .. },
        ..
    } = rpc(dapp, &card, registration, json!([registered]))
    else {
        panic!("expected commitment discovery");
    };
    let DappStrk20Step::Settled { replies } = http(dapp, &card, id, empty_walk()) else {
        panic!("expected the commitment");
    };
    assert!(
        matches!(replies[0].reply, DappReply::Result { .. }),
        "nonce {nonce}"
    );
}

#[test]
fn a_full_scope_record_holds_a_new_nonce_on_a_notice() {
    let (_dir, wallet) = support::wallet();
    let dapp = connected(&wallet);
    let (registered, _) = viewing_public();
    for nonce in 0..64 {
        share(&dapp, &registered, nonce);
    }
    let held = |method: &str, params: &str, id: u64| {
        let card = request(&dapp, method, Some(params), id);
        assert_eq!(
            only_card(&dapp),
            DappCard::Strk20Notice {
                kind: Strk20NoticeKind::RecordLimit
            },
            "{method}"
        );
        let replies = dapp.deny(card, NOW);
        assert_eq!(code(&replies[0].reply), 163);
        assert!(
            matches!(&replies[0].reply, DappReply::Error { message, data: None, .. }
                if message == "The wallet request failed")
        );
    };
    held(
        "wallet_strk20ShadowAccountCommitment",
        r#"{"dapp_name":"checkout","nonce":"0x40"}"#,
        100,
    );
    held(
        "wallet_strk20InvokeTransaction",
        &shadow_batch("0x40", &[]),
        101,
    );
    // A nonce already recorded still fits.
    request(
        &dapp,
        "wallet_strk20ShadowAccountCommitment",
        Some(r#"{"dapp_name":"checkout","nonce":"0x3f"}"#),
        102,
    );
    assert!(matches!(
        only_card(&dapp),
        DappCard::Strk20ShadowCommitment { .. }
    ));
}
