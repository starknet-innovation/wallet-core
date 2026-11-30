//! P17's NFT `wallet_watchAsset` through the mobile bridge and the actual watched-NFT store.
#![cfg(feature = "testing")]

use bramble_core::{
    DappCard, DappReply, DappSession, DappWatchNftStep, HttpOutcome, NetworkId, NftStandard,
    RpcReply, RpcRequest, TokenPreferences, WalletCore,
};
use serde_json::{json, Value};

use crate::common::dapp::{code, pending_id, NOW, SITE};
use crate::common::{account_id, imported, PASSWORD};
use crate::send_support::{canon, reply_body};

const NET: NetworkId = NetworkId::Sepolia;
const NFT: &str = r#"{"type":"ERC721","options":{"address":"0x99","tokenId":"42"}}"#;

fn ask(dapp: &DappSession, origin: &str, params: &str, request_id: u64) -> DappReply {
    dapp.request(
        origin.into(),
        "wallet_watchAsset".into(),
        Some(params.into()),
        NET,
        request_id,
    )
    .unwrap()
}

fn start(dapp: &DappSession, core: &WalletCore, card: &str) -> RpcRequest {
    let DappWatchNftStep::Read {
        network: NET,
        request,
        next_endpoint: false,
    } = dapp.approve_watch_nft(card.into(), account_id(core), NOW)
    else {
        panic!("expected an ownership read");
    };
    request
}

fn rpc(id: u64, value: &Value) -> RpcReply {
    RpcReply {
        id,
        status: 200,
        body: Some(reply_body(id, value)),
    }
}

fn owner_reply(id: u64, core: &WalletCore) -> RpcReply {
    rpc(
        id,
        &json!({"result": [core.active_account().unwrap().unwrap().address]}),
    )
}

fn answer_json(reply: &DappReply) -> Value {
    match reply {
        DappReply::Result { json } => {
            json!({ "result": serde_json::from_str::<Value>(json).unwrap() })
        }
        DappReply::Error {
            code,
            message,
            data: None,
        } => json!({ "error": {"code": code, "message": message} }),
        other => panic!("expected an answer: {other:?}"),
    }
}

fn refused(step: DappWatchNftStep, request_id: u64) {
    let DappWatchNftStep::Settled { settled } = step else {
        panic!("expected a refusal: {step:?}");
    };
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].request_id, request_id);
    assert_eq!(code(&settled[0].reply), 163);
}

fn assert_exchange(request: &RpcRequest, exchange: &Value) {
    let body: Value = serde_json::from_str(&request.body).unwrap();
    assert_eq!(body["method"], exchange["method"]);
    assert_eq!(body["params"]["block_id"], exchange["params"]["block_id"]);
    let actual = &body["params"]["request"];
    let expected = &exchange["params"]["request"];
    for field in ["contract_address", "entry_point_selector"] {
        assert_eq!(
            canon(actual[field].as_str().unwrap()),
            canon(expected[field].as_str().unwrap())
        );
    }
    let calldata = |value: &Value| {
        value["calldata"]
            .as_array()
            .unwrap()
            .iter()
            .map(|felt| canon(felt.as_str().unwrap()))
            .collect::<Vec<_>>()
    };
    assert_eq!(calldata(actual), calldata(expected));
}

#[test]
fn the_approval_matches_the_extensions_watch_asset_fixtures() {
    let cases: Vec<Value> = include_str!("fixtures/extension-nfts.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|case: &Value| case["block"] == "watchAsset")
        .collect();
    assert_eq!(cases.len(), 16);
    let (_dir, _, core) = imported();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
        core.set_nfts_shown(!name.contains("turned off")).unwrap();
        let origin = case["origin"].as_str().unwrap();
        let params = case["params"].to_string();
        let first = ask(&dapp, origin, &params, 1);
        let expected_answers = case["answers"].as_array().unwrap();
        let Some(expected_card) = case["cards"].as_array().unwrap().first() else {
            assert_eq!(code(&first), 114, "{name}");
            assert!(dapp.pending_approvals(NOW).is_empty(), "{name}");
            continue;
        };
        let card = pending_id(first);
        for id in 2..=expected_answers.len() as u64 {
            assert_eq!(pending_id(ask(&dapp, origin, &params, id)), card, "{name}");
        }
        assert!(core.watched_nfts().unwrap().is_empty(), "{name}");
        assert_eq!(account_id(&core), case["account"]["id"], "{name}");
        let listed = dapp.pending_approvals(NOW);
        assert_eq!(listed.len(), 1, "{name}");
        assert_eq!(listed[0].origin, origin, "{name}");
        assert_eq!(listed[0].approval_id, card, "{name}");
        let DappCard::WatchNft {
            contract,
            network,
            token_id,
            standard,
        } = &listed[0].card
        else {
            panic!("expected an NFT card: {name}");
        };
        let nft = &expected_card["nft"];
        assert_eq!(
            canon(contract),
            canon(nft["contract"].as_str().unwrap()),
            "{name}"
        );
        assert_eq!(network.catalog_id(), nft["networkId"], "{name}");
        assert_eq!(token_id.as_str(), nft["tokenId"], "{name}");
        assert_eq!(
            *standard,
            if nft["standard"] == "ERC721" {
                NftStandard::Erc721
            } else {
                NftStandard::Erc1155
            },
            "{name}"
        );

        let exchanges = case["exchanges"].as_array().unwrap();
        let settled = if expected_answers[0]["error"]["code"] == 113 {
            assert!(exchanges.is_empty());
            dapp.deny(card.clone(), NOW)
        } else {
            let mut step = dapp.approve_watch_nft(card.clone(), account_id(&core), NOW);
            for exchange in exchanges {
                let DappWatchNftStep::Read {
                    network: NET,
                    request,
                    next_endpoint: false,
                } = step
                else {
                    panic!("expected the recorded call for {name}: {step:?}");
                };
                assert_exchange(&request, exchange);
                step = dapp.answer_watch_nft_read(
                    card.clone(),
                    rpc(request.id, &exchange["reply"]),
                    false,
                );
            }
            let DappWatchNftStep::Settled { settled } = step else {
                panic!("expected settlement for {name}: {step:?}");
            };
            settled
        };
        assert_eq!(settled.len(), expected_answers.len(), "{name}");
        for (index, (settled, expected)) in settled.iter().zip(expected_answers).enumerate() {
            assert_eq!(settled.request_id, index as u64 + 1, "{name}");
            assert_eq!(&answer_json(&settled.reply), expected, "{name}");
        }
        assert!(dapp.pending_approvals(NOW).is_empty());
        let watches = core.watched_nfts().unwrap();
        let stored: Vec<_> = watches.iter().map(|nft| nft.to_json()).collect();
        assert_eq!(json!(stored), case["watched"], "{name}");
        for watch in watches {
            core.remove_nft(watch.id).unwrap();
        }
    }
}

#[test]
fn failover_restarts_with_a_fresh_id_and_ignores_the_old_reply() {
    let (_dir, _, core) = imported();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    let card = pending_id(ask(&dapp, SITE, NFT, 1));
    let first = start(&dapp, &core, &card);
    assert!(dapp.pending_approvals(NOW).is_empty());
    assert_eq!(
        dapp.approve_watch_nft(card.clone(), account_id(&core), NOW),
        DappWatchNftStep::Ignored
    );
    let error = rpc(first.id, &json!({"error":{"code":40}}));
    let DappWatchNftStep::Read {
        request: fallback,
        next_endpoint: false,
        ..
    } = dapp.answer_watch_nft_read(card.clone(), error, true)
    else {
        panic!("expected a fallback on the same endpoint");
    };
    let failure = |id| RpcReply {
        id,
        status: 0,
        body: None,
    };
    let DappWatchNftStep::Read {
        network: NET,
        request: retry,
        next_endpoint: true,
    } = dapp.answer_watch_nft_read(card.clone(), failure(fallback.id), true)
    else {
        panic!("expected a fresh endpoint");
    };
    assert!(retry.id > fallback.id && fallback.id > first.id);
    let params = |request: RpcRequest| {
        serde_json::from_str::<Value>(&request.body).unwrap()["params"].clone()
    };
    assert_eq!(params(first), params(retry.clone()));
    assert_eq!(
        dapp.answer_watch_nft_read(card.clone(), owner_reply(fallback.id, &core), false),
        DappWatchNftStep::Ignored
    );
    refused(
        dapp.answer_watch_nft_read(card, failure(retry.id), false),
        1,
    );
    assert!(core.watched_nfts().unwrap().is_empty());
}

#[test]
fn withdrawal_keeps_only_the_remaining_waiters_and_drops_an_abandoned_read() {
    let (_dir, _, core) = imported();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    let card = pending_id(ask(&dapp, SITE, NFT, 1));
    let same = r#"{"type":"ERC1155","options":{"address":"0x099","tokenId":"0x2a"}}"#;
    assert_eq!(pending_id(ask(&dapp, SITE, same, 2)), card);
    let request = start(&dapp, &core, &card);
    dapp.withdraw(vec![1, 2]);
    assert_eq!(
        dapp.answer_watch_nft_read(card.clone(), owner_reply(request.id, &core), false),
        DappWatchNftStep::Ignored
    );
    assert!(core.watched_nfts().unwrap().is_empty());

    let next = pending_id(ask(&dapp, SITE, NFT, 3));
    assert_ne!(next, card);
    assert_eq!(pending_id(ask(&dapp, SITE, NFT, 4)), next);
    let request = start(&dapp, &core, &next);
    dapp.withdraw(vec![3]);
    let DappWatchNftStep::Settled { settled } =
        dapp.answer_watch_nft_read(next.clone(), owner_reply(request.id, &core), false)
    else {
        panic!("the remaining page must be answered");
    };
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].request_id, 4);
    assert_eq!(answer_json(&settled[0].reply), json!({"result":true}));
    assert_eq!(core.watched_nfts().unwrap().len(), 1);
    assert_eq!(
        dapp.answer_watch_nft_read(next, owner_reply(request.id, &core), false),
        DappWatchNftStep::Ignored
    );
}

#[test]
fn changed_account_network_session_or_display_switch_voids_the_watch() {
    let (_dir, _, core) = imported();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    let original = account_id(&core);
    let other = core.add_regular_account(NET).unwrap();
    for (index, change) in ["account", "network", "session", "hidden"]
        .into_iter()
        .enumerate()
    {
        let request_id = index as u64 + 1;
        core.select_account(original.clone()).unwrap();
        let card = pending_id(ask(&dapp, SITE, NFT, request_id));
        let request = start(&dapp, &core, &card);
        let reply = owner_reply(request.id, &core);
        match change {
            "account" => core.select_account(other.id.clone()).unwrap(),
            "network" => {
                core.ensure_network_account(NetworkId::Mainnet).unwrap();
            }
            "session" => {
                core.lock();
                core.unlock(PASSWORD.into()).unwrap();
            }
            "hidden" => core.set_nfts_shown(false).unwrap(),
            _ => unreachable!(),
        }
        refused(dapp.answer_watch_nft_read(card, reply, false), request_id);
        assert!(core.watched_nfts().unwrap().is_empty(), "{change}");
    }
}

#[test]
fn a_read_remains_subject_to_expiry_and_the_idle_lock() {
    let (_dir, clock, core) = imported();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    let card = pending_id(ask(&dapp, SITE, NFT, 1));
    let request = start(&dapp, &core, &card);
    clock.advance(bramble_core::dapp::DAPP_QUEUE_LIMITS.ttl_ms);
    assert_eq!(
        dapp.answer_watch_nft_read(card, owner_reply(request.id, &core), false),
        DappWatchNftStep::Ignored
    );
    let expired = dapp.settle_expired();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].request_id, 1);
    assert_eq!(code(&expired[0].reply), 113);

    clock.advance(
        bramble_core::testing::IDLE_LOCK_MS - bramble_core::dapp::DAPP_QUEUE_LIMITS.ttl_ms - 1,
    );
    let card = pending_id(ask(&dapp, SITE, NFT, 2));
    let request = start(&dapp, &core, &card);
    let reply = owner_reply(request.id, &core);
    clock.advance(1);
    refused(dapp.answer_watch_nft_read(card, reply, false), 2);
    assert!(core.watched_nfts().is_err());
}

#[test]
fn a_reviewed_account_must_match_and_a_blocked_site_cannot_finish_a_read() {
    let (_dir, _, core) = imported();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    let card = pending_id(ask(&dapp, SITE, NFT, 1));
    refused(dapp.approve_watch_nft(card, "stale account".into(), NOW), 1);

    let card = pending_id(ask(&dapp, SITE, NFT, 2));
    let request = start(&dapp, &core, &card);
    assert!(dapp.refresh_phishing_feed(NOW).is_some());
    dapp.answer_phishing_feed(
        HttpOutcome {
            status: 200,
            retry_after: None,
            body: Some(br#"{"blacklist":["app.example"]}"#.to_vec()),
            timed_out: false,
        },
        NOW,
    );
    assert!(dapp.is_blocked_site(SITE.into()));
    refused(
        dapp.answer_watch_nft_read(card, owner_reply(request.id, &core), false),
        2,
    );
    assert_eq!(code(&ask(&dapp, SITE, NFT, 3)), 163);
    assert!(core.watched_nfts().unwrap().is_empty());
}

#[test]
fn approved_reads_keep_their_place_in_the_queue_until_evicted() {
    let (_dir, _, core) = imported();
    let dapp = DappSession::new(core.clone(), TokenPreferences::new(None));
    let limits = bramble_core::dapp::DAPP_QUEUE_LIMITS;
    let card = pending_id(ask(&dapp, SITE, NFT, 1));
    let request = start(&dapp, &core, &card);
    for i in 1..limits.max_per_origin {
        let params =
            json!({"type":"ERC721", "options":{"address":"0x99", "tokenId":i.to_string()}});
        pending_id(ask(&dapp, SITE, &params.to_string(), i as u64 + 1));
    }
    let over_cap = r#"{"type":"ERC721","options":{"address":"0x99","tokenId":"0"}}"#;
    assert_eq!(code(&ask(&dapp, SITE, over_cap, 100)), 163);
    for i in limits.max_per_origin..=limits.max_pending {
        pending_id(ask(
            &dapp,
            &format!("https://site-{i}.example"),
            NFT,
            i as u64 + 1,
        ));
    }
    assert_eq!(
        dapp.answer_watch_nft_read(card, owner_reply(request.id, &core), false),
        DappWatchNftStep::Ignored
    );
    let evicted = dapp.settle_expired();
    assert_eq!(evicted.len(), 1);
    assert_eq!(evicted[0].request_id, 1);
    assert_eq!(code(&evicted[0].reply), 113);
    assert!(core.watched_nfts().unwrap().is_empty());
}
