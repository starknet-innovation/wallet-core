//! The multisig STRK20 writes refuse in the core while their capability is off, so a mis-gated
//! screen cannot reach a write; each proceeds once only its own capability is on.

use super::multisig_key_tests::Pair;
use super::multisig_relay_tests::{proved, submit};
use super::multisig_spend_tests::{script, RECIPIENT, STRK};
use super::*;
use crate::privacy::testing::{set_capabilities, ALL};
use crate::{PrivacyCapabilities, Strk20ProofError, Strk20SpendError, Strk20SpendKind};

const AMOUNT: &str = "0.000000000000000005";

/// Every write on except the one `off` turns off.
fn without(off: fn(&mut PrivacyCapabilities)) -> PrivacyCapabilities {
    let mut capabilities = ALL;
    off(&mut capabilities);
    capabilities
}

fn unsupported<T>(result: Result<T, CoreError>) -> bool {
    matches!(result, Err(CoreError::InvalidInput { reason }) if reason == "unsupported STRK20 action")
}

#[test]
fn the_shared_key_follows_registration() {
    let pair = Pair::new();
    let (core, id) = (&pair.wallets[0], &pair.record.id);
    set_capabilities(core, without(|c| c.can_register = false));
    assert!(unsupported(
        core.create_multisig_strk20_key(id.clone(), pair.read_for(core))
    ));
    assert!(unsupported(core.clone().share_multisig_strk20_key(
        id.clone(),
        pair.read_for(core),
        NOW
    )));
    assert!(unsupported(
        core.clone()
            .prepare_multisig_strk20_registration(id.clone(), pair.read_for(core))
    ));

    set_capabilities(core, without(|c| c.can_shield = false));
    core.create_multisig_strk20_key(id.clone(), pair.read_for(core))
        .unwrap();
    assert!(unsupported(core.clone().prepare_multisig_strk20_shield(
        id.clone(),
        STRK.into(),
        "1".into(),
        pair.read_for(core),
    )));
    assert!(!unsupported(
        core.clone()
            .prepare_multisig_strk20_registration(id.clone(), pair.read_for(core))
    ));
    // A relay invite only approves the pool's deposit for a sponsored shield.
    let tokens = TokenPreferences::new(None);
    assert!(unsupported(core.sign_multisig_strk20_relay(
        "x".into(),
        "y".into(),
        pair.read_for(core),
        tokens.clone(),
        NOW
    )));
    assert!(unsupported(core.share_multisig_strk20_relay(
        "x".into(),
        pair.read_for(core),
        NOW
    )));
    set_capabilities(core, without(|c| c.can_register = false));
    assert!(!unsupported(core.sign_multisig_strk20_relay(
        "x".into(),
        "y".into(),
        pair.read_for(core),
        tokens,
        NOW
    )));
}

#[test]
fn a_multisig_spend_review_follows_its_kind() {
    let pair = Pair::new();
    script(&pair);
    let core = &pair.wallets[0];
    let open = |kind| {
        let (id, read) = (pair.record.id.clone(), pair.read_for(core));
        let (token, amount, to) = (STRK.into(), AMOUNT.into(), RECIPIENT.into());
        match kind {
            Strk20SpendKind::PrivateSend => core
                .clone()
                .prepare_multisig_strk20_private_send(id, token, amount, to, read),
            Strk20SpendKind::Unshield => core
                .clone()
                .prepare_multisig_strk20_unshield(id, token, amount, to, read),
        }
        .map(drop)
    };
    let refused = |result| {
        matches!(
            result,
            Err(Strk20SpendError::Proof {
                error: Strk20ProofError::Refused
            })
        )
    };
    set_capabilities(core, without(|c| c.can_send_privately = false));
    assert!(refused(open(Strk20SpendKind::PrivateSend)));
    assert!(open(Strk20SpendKind::Unshield).is_ok());
    set_capabilities(core, without(|c| c.can_unshield = false));
    assert!(open(Strk20SpendKind::PrivateSend).is_ok());
    assert!(refused(open(Strk20SpendKind::Unshield)));
}

#[test]
fn a_held_callset_is_signed_shared_resumed_proposed_and_relayed_only_while_its_kind_is_on() {
    let pair = Pair::new();
    let (held, _) = proved(&pair, Strk20SpendKind::Unshield);
    let core = &pair.wallets[0];
    let id = || held.id.clone();
    set_capabilities(core, without(|c| c.can_unshield = false));
    assert!(unsupported(core.sign_multisig_strk20_callset(
        id(),
        "signer".into(),
        pair.read_for(core)
    )));
    assert!(unsupported(core.share_multisig_strk20_callset(
        id(),
        pair.read_for(core),
        NOW
    )));
    assert!(unsupported(
        core.clone()
            .resume_multisig_strk20_callset(id(), pair.read_for(core))
    ));
    assert!(unsupported(
        core.clone()
            .propose_multisig_strk20_account(id(), pair.read_for(core))
    ));
    assert!(unsupported(submit(&pair, &held.id)));

    set_capabilities(core, without(|c| c.can_send_privately = false));
    assert!(submit(&pair, &held.id).is_ok());
}
