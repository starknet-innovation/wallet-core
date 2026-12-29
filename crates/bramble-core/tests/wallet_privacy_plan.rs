//! Mobile's `PrivacyReadPlan`: the FFI object's delegation to the shared core's plan, and the
//! wallet's own checks over a real `WalletCore` (a lock between steps, even one followed by a new
//! unlock; an unknown account or a locked wallet at prepare). The plan's rules (reply ordering,
//! budgets, the page cap, retries, the pinned `block_ref`, size bounds) are wallet-core's
//! `crates/bramble-core/tests/privacy_plan.rs`.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::wallet_privacy_support as privacy_support;

use bramble_core::testing::strk20_viewing_key;
use bramble_core::{
    NetworkId, PrivacyError, PrivacyFailure, PrivacyPurpose, PrivacyReply, PrivacyStep,
};
use privacy_support::{account_id, mainnet_plan, wallet, wire, MAINNET_CHAIN, NOW, PHRASE};
use serde_json::json;

fn chain_reply(id: u64, now: u64) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: format!(r#"{{"jsonrpc":"2.0","id":{id},"result":"{MAINNET_CHAIN}"}}"#),
        now_ms: now,
    }
}

/// The pool's key for the account read as zero (never registered): the read goes on.
fn clear_key_reply(id: u64, now: u64) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: format!(r#"{{"jsonrpc":"2.0","id":{id},"result":["0x0"]}}"#),
        now_ms: now,
    }
}

fn id_of(step: &PrivacyStep) -> u64 {
    match step {
        PrivacyStep::Post { id, .. } | PrivacyStep::Rpc { id, .. } => *id,
        other => panic!("no id on {other:?}"),
    }
}

fn http(status: u16, body: serde_json::Value) -> (u16, Vec<u8>) {
    (status, body.to_string().into_bytes())
}

fn registered() -> (u16, Vec<u8>) {
    http(
        200,
        json!({ "block_ref": "0x1", "sender_registered": true }),
    )
}

#[test]
fn a_lock_fails_the_next_derivation_even_after_a_new_unlock() {
    let (_dir, core) = wallet();
    let plan = mainnet_plan(&core);
    let chain = plan.advance(PrivacyReply::Start { now_ms: NOW }).unwrap();
    let key = plan.advance(chain_reply(id_of(&chain), NOW)).unwrap();
    let preflight = plan.advance(clear_key_reply(id_of(&key), NOW)).unwrap();
    assert!(matches!(
        preflight,
        PrivacyStep::Post {
            purpose: PrivacyPurpose::PreflightCheck,
            ..
        }
    ));
    core.lock();
    core.unlock(privacy_support::PASSWORD.into()).unwrap();
    let (status, body) = registered();
    let step = plan
        .advance(PrivacyReply::Http {
            id: id_of(&preflight),
            status,
            body,
            now_ms: NOW,
        })
        .unwrap();
    assert_eq!(
        step,
        PrivacyStep::Failed {
            failure: PrivacyFailure::Locked
        }
    );
}

#[test]
fn preparing_needs_an_unlocked_wallet_a_known_account_and_routing() {
    let (_dir, core) = wallet();
    assert_eq!(
        core.clone()
            .prepare_privacy_read(
                account_id(&core, NetworkId::Sepolia),
                bramble_core::TokenPreferences::new(None)
            )
            .err(),
        Some(PrivacyError::NotConfigured)
    );
    assert_eq!(
        core.clone()
            .prepare_privacy_read(
                "SN_MAIN:0x5".into(),
                bramble_core::TokenPreferences::new(None)
            )
            .err(),
        Some(PrivacyError::UnknownAccount)
    );
    let mainnet = account_id(&core, NetworkId::Mainnet);
    core.lock();
    assert_eq!(
        core.clone()
            .prepare_privacy_read(mainnet, bramble_core::TokenPreferences::new(None))
            .err(),
        Some(PrivacyError::Locked)
    );
}

#[test]
fn the_ffi_plan_delegates_and_redacts_the_key_in_debug() {
    let (_dir, core) = wallet();
    let plan = mainnet_plan(&core);
    let chain = plan.advance(PrivacyReply::Start { now_ms: NOW }).unwrap();
    assert!(matches!(
        chain,
        PrivacyStep::Rpc {
            purpose: PrivacyPurpose::ChainId,
            ..
        }
    ));
    let key = plan.advance(chain_reply(id_of(&chain), NOW)).unwrap();
    let preflight = plan.advance(clear_key_reply(id_of(&key), NOW)).unwrap();
    let PrivacyStep::Post {
        url,
        body,
        purpose: PrivacyPurpose::PreflightCheck,
        ..
    } = &preflight
    else {
        panic!("expected the preflight post");
    };
    let discovery = bramble_core::privacy_discovery_url(NetworkId::Mainnet).unwrap();
    assert_eq!(url, &format!("{discovery}/v1/sync/preflight_check"));
    let keys = &wire()["viewingKeys"];
    let key = strk20_viewing_key(
        PHRASE,
        0,
        keys["chainId"].as_str().unwrap(),
        keys["pool"].as_str().unwrap(),
    )
    .unwrap();
    assert!(std::str::from_utf8(body).unwrap().contains(&key));
    let debug = format!("{preflight:?}");
    assert!(debug.contains("[redacted"));
    assert!(!debug.contains(key.trim_start_matches("0x")));
    // An out-of-order reply is the core's refusal, mapped, and closes the plan; so does `cancel`.
    assert_eq!(
        plan.advance(PrivacyReply::Start { now_ms: NOW }),
        Err(PrivacyError::OutOfOrder)
    );
    assert_eq!(
        plan.advance(PrivacyReply::Start { now_ms: NOW }),
        Err(PrivacyError::PlanClosed)
    );
    let plan = mainnet_plan(&core);
    plan.close();
    assert_eq!(
        plan.advance(PrivacyReply::Start { now_ms: NOW }),
        Err(PrivacyError::PlanClosed)
    );
}

/// `trackPrivatelyHeldTokens` through the export (audit A11c): the read covers the curated
/// tokens too; a curated one held privately (USDC.e) is tracked and reported, one not held
/// (USDT) stays untracked and is not reported.
#[test]
fn a_privately_held_curated_token_is_tracked_and_reported() {
    const USDC_E: &str = "0x053c91253bc9682c04929ca02ed00b3e423f6710d2ee7e0d5ebb06f3ecf368a8";
    const USDT: &str = "0x068f5c6a61780768455de69077e07e89787839bf8166decfbf92b645209c0fb8";
    let (_dir, core) = wallet();
    let prefs = bramble_core::TokenPreferences::new(None);
    let plan = core
        .clone()
        .prepare_privacy_read(account_id(&core, NetworkId::Mainnet), prefs.clone())
        .unwrap();
    let note = |token: &str, n: u64| {
        json!({ "amount": "5", "block_number": 7, "index": n, "note_id": format!("0x{:x}", n + 1),
                "salt": "12345", "sender_addr": privacy_support::SENDER, "token": token })
    };
    let page = json!({
        "block_ref": "0x5a1f00d",
        "channels": [{ "channel_key": "0x77", "sender_addr": privacy_support::SENDER }],
        "cursor": { "channel_discovery_complete": true },
        "notes": [note(privacy_support::ETH, 0), note(USDC_E, 1)],
        "subchannels": [],
    });
    let script = privacy_support::Script {
        preflight: vec![registered()].into(),
        pages: vec![http(200, page)].into(),
        fee: vec![r#"{"jsonrpc":"2.0","id":0,"result":["0x5"]}"#.into()].into(),
        pool_key: None,
    };
    let run = privacy_support::drive(&plan, script, &mut privacy_support::steady);
    let Some(Ok(state)) = run.outcome else {
        panic!("expected a finished read, got {:?}", run.outcome);
    };
    let reported: Vec<(&str, &str)> = state
        .balances
        .iter()
        .map(|b| (b.symbol.as_str(), b.balance.as_str()))
        .collect();
    assert_eq!(reported, [("ETH", "5"), ("STRK", "0"), ("USDC.e", "5")]);
    let tracked = |address: &str| {
        prefs
            .tracked(NetworkId::Mainnet)
            .iter()
            .any(|t| starknet_wallet_core::js::felt::same_felt(&t.token.address, address))
    };
    assert!(tracked(USDC_E) && !tracked(USDT));
    assert!(prefs.persisted().unwrap().contains("USDC.e"));
}

#[test]
#[cfg(debug_assertions)]
fn discovery_override_freezes_on_first_read() {
    use bramble_core::{privacy_discovery_url, set_privacy_discovery_override};

    // The discovery override is process-wide. Give this test a clean process,
    // independent of other tests starting reads, and never reset the latch.
    const CHILD: &str = "BRAMBLE_DISCOVERY_OVERRIDE_TEST";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let network = NetworkId::Mainnet;
    let original = privacy_discovery_url(network).unwrap();
    let endpoint = "https://discovery.example";
    let set = |url: Option<&str>| set_privacy_discovery_override(network, url.map(str::to_owned));
    set(Some(endpoint)).unwrap();
    set(None).unwrap();
    assert_eq!(privacy_discovery_url(network).unwrap(), original);
    let (_dir, core) = wallet();
    let plan = mainnet_plan(&core);
    set(Some(endpoint)).unwrap();
    let chain = plan.advance(PrivacyReply::Start { now_ms: NOW }).unwrap();
    for late in [
        Some("https://late.example"),
        None,
        Some("http://invalid.example"),
    ] {
        assert_eq!(set(late), Err(PrivacyError::OverrideUnavailable));
        assert_eq!(privacy_discovery_url(network).as_deref(), Some(endpoint));
    }

    // The prepared plan retained its own route, and a later plan uses the frozen one.
    let key = plan.advance(chain_reply(id_of(&chain), NOW)).unwrap();
    let post = plan.advance(clear_key_reply(id_of(&key), NOW)).unwrap();
    assert!(
        matches!(post, PrivacyStep::Post { url, .. } if url == format!("{original}/v1/sync/preflight_check"))
    );
    drop(plan);
    let later = mainnet_plan(&core);
    let chain = later.advance(PrivacyReply::Start { now_ms: NOW }).unwrap();
    let key = later.advance(chain_reply(id_of(&chain), NOW)).unwrap();
    let post = later.advance(clear_key_reply(id_of(&key), NOW)).unwrap();
    assert!(
        matches!(post, PrivacyStep::Post { url, .. } if url == format!("{endpoint}/v1/sync/preflight_check"))
    );
    assert_eq!(set(None), Err(PrivacyError::OverrideUnavailable));
}

#[test]
fn closing_the_first_read_does_not_reopen_override_configuration() {
    let (_dir, core) = wallet();
    let plan = mainnet_plan(&core);
    plan.advance(PrivacyReply::Start { now_ms: NOW }).unwrap();
    plan.close();
    drop(core);
    assert_eq!(
        bramble_core::set_privacy_discovery_override(NetworkId::Mainnet, None),
        Err(PrivacyError::OverrideUnavailable)
    );
}
