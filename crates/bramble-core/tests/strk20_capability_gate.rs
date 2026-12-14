//! The single-signer and dapp STRK20 writes refuse in the core while their capability is off
//! (production's `CAPABILITIES`), so a mis-gated screen cannot reach a write; each proceeds once
//! only its own capability is on.
#![cfg(feature = "testing")]

use std::sync::Arc;

use bramble_core::testing::privacy::{set_capabilities, ALL};
use bramble_core::{
    DappReply, DappSession, DappStrk20Step, NetworkId, PrivacyCapabilities, Strk20ProofError,
    Strk20SpendError, WalletCore,
};
use serde_json::json;

use crate::common::dapp::{connected, pending_id, NOW, SITE};
use crate::wallet_privacy_support::{account_id, wallet};

const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const AMOUNT: &str = "0.000000000000000005";
const NONE: PrivacyCapabilities = PrivacyCapabilities {
    can_register: false,
    can_shield: false,
    can_send_privately: false,
    can_unshield: false,
};

/// Every write on except the one `off` turns off.
fn without(off: fn(&mut PrivacyCapabilities)) -> PrivacyCapabilities {
    let mut capabilities = ALL;
    off(&mut capabilities);
    capabilities
}

fn register(core: &Arc<WalletCore>) -> Result<(), Strk20ProofError> {
    let account = account_id(core, NetworkId::Mainnet);
    core.clone().prepare_strk20_registration(account).map(drop)
}

fn shield(core: &Arc<WalletCore>) -> Result<(), Strk20ProofError> {
    let account = account_id(core, NetworkId::Mainnet);
    core.clone()
        .prepare_strk20_shield(account, STRK.into(), AMOUNT.into(), None)
        .map(drop)
}

fn send(core: &Arc<WalletCore>, unshield: bool) -> Result<(), Strk20SpendError> {
    let (account, core) = (account_id(core, NetworkId::Mainnet), core.clone());
    let (token, amount, to) = (STRK.into(), AMOUNT.into(), "0x123".into());
    if unshield {
        core.prepare_strk20_unshield(account, token, amount, to)
    } else {
        core.prepare_strk20_private_send(account, token, amount, to)
    }
    .map(drop)
}

fn refused<T>(result: Result<T, Strk20ProofError>) -> bool {
    matches!(result, Err(Strk20ProofError::Refused))
}

fn spend_refused(result: Result<(), Strk20SpendError>) -> bool {
    matches!(
        result,
        Err(Strk20SpendError::Proof {
            error: Strk20ProofError::Refused
        })
    )
}

#[test]
fn production_capabilities_refuse_every_single_signer_write() {
    let (_dir, core) = wallet();
    set_capabilities(&core, bramble_core::privacy_capabilities());
    assert_eq!(bramble_core::privacy_capabilities(), NONE);
    assert!(refused(register(&core)));
    assert!(refused(shield(&core)));
    assert!(spend_refused(send(&core, false)));
    assert!(spend_refused(send(&core, true)));
}

#[test]
fn each_single_signer_write_follows_its_own_capability() {
    let (_dir, core) = wallet();
    set_capabilities(&core, without(|c| c.can_register = false));
    assert!(refused(register(&core)));
    assert!(shield(&core).is_ok());
    assert!(send(&core, false).is_ok());
    assert!(send(&core, true).is_ok());

    set_capabilities(&core, without(|c| c.can_shield = false));
    assert!(register(&core).is_ok());
    assert!(refused(shield(&core)));

    set_capabilities(&core, without(|c| c.can_send_privately = false));
    assert!(spend_refused(send(&core, false)));
    assert!(send(&core, true).is_ok());

    set_capabilities(&core, without(|c| c.can_unshield = false));
    assert!(send(&core, false).is_ok());
    assert!(spend_refused(send(&core, true)));
}

/// The Shadow accounts sweep is a private send: refused before any read while sending privately
/// is off, and past the gate (to the vault's own refusal, as no scope is recorded) with only
/// another write off.
#[test]
fn a_shadow_sweep_follows_sending_privately() {
    let (_dir, core) = wallet();
    let sweep = |core: &Arc<WalletCore>| {
        core.clone()
            .prepare_strk20_shadow_sweep(
                account_id(core, NetworkId::Mainnet),
                SITE.into(),
                "Market".into(),
                "0x1".into(),
                bramble_core::TokenPreferences::new(None),
            )
            .map(drop)
    };
    let reason = |result: Result<(), bramble_core::CoreError>| match result {
        Err(bramble_core::CoreError::InvalidInput { reason }) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    };
    set_capabilities(&core, without(|c| c.can_send_privately = false));
    assert_eq!(reason(sweep(&core)), "unsupported STRK20 action");
    set_capabilities(&core, without(|c| c.can_unshield = false));
    assert_eq!(reason(sweep(&core)), "shadow account scope not recorded");
}

/// Approves a site's request: `Some(true)` when the write started (then cancelled, so its
/// maturity claim is released), `Some(false)` when the approval was refused.
fn approve(dapp: &DappSession, method: &str, params: Option<String>) -> Option<bool> {
    let reply = dapp
        .request(SITE.into(), method.into(), params, NetworkId::Mainnet, 9)
        .unwrap();
    let card = pending_id(reply);
    match dapp.approve_strk20(card.clone(), NOW) {
        DappStrk20Step::Prepare { .. } => {
            dapp.cancel_strk20(card);
            Some(true)
        }
        DappStrk20Step::Settled { replies }
            if replies.len() == 1 && matches!(replies[0].reply, DappReply::Error { .. }) =>
        {
            Some(false)
        }
        _ => None,
    }
}

fn invoke(withdraw: bool) -> Option<String> {
    let mut actions = Vec::new();
    if withdraw {
        actions.push(json!({"type":"withdraw", "token":STRK, "amount":"0x5", "recipient":"0x123"}));
    }
    actions.push(json!({"type":"invoke", "contract":"0x123", "calldata":["0x5"]}));
    Some(json!({ "actions": actions }).to_string())
}

#[test]
fn dapp_writes_follow_the_capability_of_every_action_they_carry() {
    let (_dir, core) = wallet();
    let dapp = connected(&core);
    let register = || approve(&dapp, "mc_strk20Register", None);
    let spec = || Some(r#"{"actions":[{"type":"register"}]}"#.to_string());
    let call = "wallet_strk20InvokeTransaction";

    set_capabilities(&core, without(|c| c.can_register = false));
    assert_eq!(register(), Some(false));
    assert_eq!(approve(&dapp, call, spec()), Some(false));
    assert_eq!(approve(&dapp, call, invoke(true)), Some(true));

    set_capabilities(&core, without(|c| c.can_send_privately = false));
    assert_eq!(register(), Some(true));
    assert_eq!(approve(&dapp, call, spec()), Some(true));
    assert_eq!(approve(&dapp, call, invoke(false)), Some(false));

    // A withdrawal ahead of the invoke also needs unshielding.
    set_capabilities(&core, without(|c| c.can_unshield = false));
    assert_eq!(approve(&dapp, call, invoke(false)), Some(true));
    assert_eq!(approve(&dapp, call, invoke(true)), Some(false));
}

/// The apps' DEBUG capability switch: a debug core (every test build) takes the override, and
/// the per-core read the apps gate on reports it.
#[test]
fn a_debug_core_takes_the_capability_switch_and_reports_it() {
    let (_dir, core) = crate::wallet_privacy_support::core();
    set_capabilities(&core, bramble_core::privacy_capabilities());
    assert_eq!(core.strk20_capabilities(), NONE);
    core.debug_set_privacy_capabilities(ALL).unwrap();
    assert_eq!(core.strk20_capabilities(), ALL);
    core.debug_set_privacy_capabilities(NONE).unwrap();
    assert_eq!(core.strk20_capabilities(), NONE);
}
