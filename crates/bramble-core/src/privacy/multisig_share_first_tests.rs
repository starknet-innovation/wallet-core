//! "Share the key first": registering a multisig's private balance waits until a co-owner is
//! known to hold its viewing key.

use super::multisig_key_tests::Pair;
use super::*;
use crate::privacy::multisig_key::MultisigStrk20KeyStatus::{Absent, Held};

const SHARE_FIRST: &str = "Share the key with a co-owner first.";

fn prepare(
    core: &Arc<WalletCore>,
    id: &str,
    read: Arc<MultisigAuthorityRead>,
) -> Result<(), String> {
    core.clone()
        .prepare_multisig_strk20_registration(id.into(), read)
        .map(|session| session.cancel())
        .map_err(|error| match error {
            CoreError::InvalidInput { reason } => reason,
            other => format!("{other:?}"),
        })
}

fn shared_keys(pair: &Pair, wallet: usize) -> Option<Value> {
    let file = pair.dirs[wallet]
        .path()
        .join(crate::privacy::callsets::FILE);
    let stored: Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    stored.get("shared_keys").cloned()
}

#[test]
fn registration_waits_for_a_share_and_the_recipient_is_not_held_back() {
    let pair = Pair::new();
    let [sender, recipient] = &pair.wallets;
    let id = &pair.record.id;
    sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .unwrap();
    assert_eq!(
        prepare(sender, id, pair.read_for(sender)),
        Err(SHARE_FIRST.into())
    );
    // A deposit waits too.
    let strk = wallet_core::portfolio::registry::strk_address(crate::networks::all()).unwrap();
    let shield = sender.clone().prepare_multisig_strk20_shield(
        id.clone(),
        strk.to_string(),
        "1".into(),
        pair.read_for(sender),
    );
    assert!(matches!(shield, Err(CoreError::InvalidInput { reason }) if reason == SHARE_FIRST));
    // Wraps alone are not a share: nothing reached a co-owner until a relay took one, and a
    // publish every relay refused is not one either.
    let refused = sender
        .clone()
        .share_multisig_strk20_key(id.clone(), pair.read_for(sender), NOW)
        .unwrap();
    assert_eq!(
        prepare(sender, id, pair.read_for(sender)),
        Err(SHARE_FIRST.into())
    );
    refused.answer_all(false);
    assert!(refused.outcome().is_err());
    assert_eq!(
        prepare(sender, id, pair.read_for(sender)),
        Err(SHARE_FIRST.into())
    );

    let event = pair.share();
    assert_eq!(prepare(sender, id, pair.read_for(sender)), Ok(()));
    assert_eq!(pair.import(&event, &pair.guids).received, 1);
    assert_eq!(prepare(recipient, id, pair.read_for(recipient)), Ok(()));

    // Forgetting, or a fresh key, makes this wallet's copy the only one again.
    recipient.forget_multisig_strk20_key(id.clone()).unwrap();
    recipient
        .create_multisig_strk20_key(id.clone(), pair.read_for(recipient))
        .unwrap();
    assert_eq!(
        prepare(recipient, id, pair.read_for(recipient)),
        Err(SHARE_FIRST.into())
    );
    sender.forget_multisig_strk20_key(id.clone()).unwrap();
    assert_eq!(shared_keys(&pair, 0), None);
}

#[test]
fn a_multisig_with_no_co_owner_registers_without_a_share() {
    let pair = Pair::new();
    let core = &pair.wallets[0];
    let own = core
        .accounts(NetworkId::Mainnet)
        .unwrap()
        .remove(0)
        .public_key;
    let guids = [argent_multisig::signer_guid_hex(&own).unwrap()];
    let record = core
        .add_multisig(
            available_read_on(NetworkId::Mainnet, "0x456", 1, &guids),
            None,
        )
        .unwrap();
    let read = || {
        let read = core
            .clone()
            .multisig_strk20_authority_read(record.id.clone())
            .unwrap();
        finish_authority(&read, NetworkId::Mainnet, 1, &guids);
        read
    };
    core.create_multisig_strk20_key(record.id.clone(), read())
        .unwrap();
    assert_eq!(prepare(core, &record.id, read()), Ok(()));
}

#[test]
fn a_failed_key_removal_keeps_the_multisig_for_a_retry() {
    let pair = Pair::new();
    let sender = &pair.wallets[0];
    let id = &pair.record.id;
    sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .unwrap();
    pair.share();
    assert_eq!(shared_keys(&pair, 0), Some(json!([id])));
    let vault = pair.dirs[0].path().join("vault.json");
    let moved = pair.dirs[0].path().join("vault-test.json");
    std::fs::rename(&vault, &moved).unwrap();
    assert!(sender.remove_multisig(id.clone(), true).is_err());
    std::fs::rename(moved, vault).unwrap();
    assert_eq!(sender.multisig_strk20_key_status(id.clone()).unwrap(), Held);
    sender.remove_multisig(id.clone(), true).unwrap();
    assert_eq!(shared_keys(&pair, 0), None);
    sender.add_multisig(pair.read.clone(), None).unwrap();
    assert_eq!(
        sender.multisig_strk20_key_status(id.clone()).unwrap(),
        Absent
    );
}

// The extension marks a key shared once `recipients > 0` and only in the session that published
// it: a key forgotten and replaced, or a lock, while the host publishes records nothing.
#[test]
fn a_publish_records_the_share_only_for_the_key_it_carried() {
    let pair = Pair::new();
    let sender = &pair.wallets[0];
    let id = &pair.record.id;
    let share = || {
        sender
            .clone()
            .share_multisig_strk20_key(id.clone(), pair.read_for(sender), NOW)
            .unwrap()
    };
    sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .unwrap();

    let replaced = share();
    sender.forget_multisig_strk20_key(id.clone()).unwrap();
    sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .unwrap();
    replaced.accept_all();
    assert!(matches!(
        replaced.outcome(),
        Err(CoreError::InvalidInput { reason })
            if reason == "multisig viewing key is absent or in conflict"
    ));
    assert_eq!(
        prepare(sender, id, pair.read_for(sender)),
        Err(SHARE_FIRST.into())
    );

    let locked = share();
    sender.lock();
    sender.unlock(PASSWORD.into()).unwrap();
    locked.accept_all();
    assert!(matches!(locked.outcome(), Err(CoreError::Locked)));
    assert_eq!(
        prepare(sender, id, pair.read_for(sender)),
        Err(SHARE_FIRST.into())
    );

    let plan = share();
    plan.accept_all();
    assert_eq!(plan.outcome().unwrap().recipients, 1);
    assert_eq!(prepare(sender, id, pair.read_for(sender)), Ok(()));
    assert_eq!(shared_keys(&pair, 0), Some(json!([id])));
}
