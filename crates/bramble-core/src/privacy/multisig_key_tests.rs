use super::*;
use crate::privacy::multisig_key::MultisigStrk20KeyStatus::{Absent, Conflict, Held};
use wallet_core::privacy::plan::PrivacyHost;

struct Pair {
    dirs: [tempfile::TempDir; 2],
    wallets: [Arc<WalletCore>; 2],
    record: MultisigRecord,
    read: Arc<MultisigAuthorityRead>,
    guids: Vec<String>,
}

impl Pair {
    fn new() -> Self {
        Self::with_ledger_recipient(false)
    }

    /// With `ledger`, the recipient's only co-owner account is a Ledger one: its phrase account
    /// is not a signer.
    fn with_ledger_recipient(ledger: bool) -> Self {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let wallets = dirs.each_ref().map(new_core);
        let network = NetworkId::Mainnet;
        let accounts = [0, 1].map(|index| {
            let core = &wallets[index];
            drop(
                core.create_wallet_on_network(PASSWORD.into(), 12, network)
                    .unwrap(),
            );
            if ledger && index == 1 {
                let key = wallet_core::SecretFelt::new(wallet_core::Felt::from(0x1ed6e5_u64));
                let added = core
                    .add_ledger_account(
                        crate::LedgerAccountRequest {
                            network,
                            family: crate::AccountFamily::Argent,
                            scheme: crate::ledger::LedgerScheme::Ready,
                            account_index: 0,
                            public_key_x: wallet_core::sign_stark_hash(&key, "0x1")
                                .unwrap()
                                .public_key,
                        },
                        Vec::new(),
                    )
                    .unwrap();
                return (added.address, added.public_key);
            }
            let account = core.accounts(network).unwrap().remove(0);
            (account.address, account.public_key)
        });
        let guids: Vec<_> = accounts
            .iter()
            .map(|(_, public_key)| argent_multisig::signer_guid_hex(public_key).unwrap())
            .collect();
        for (our, their) in [(0, 1), (1, 0)] {
            wallets[our]
                .save_contact(
                    network,
                    "Co-owner".into(),
                    accounts[their].0.clone(),
                    Some(accounts[their].1.clone()),
                    Some(wallets[their].nostr_public_key().unwrap()),
                )
                .unwrap();
        }
        let read = available_read_on(network, "0x123", 2, &guids);
        let record = wallets[0].add_multisig(read.clone()).unwrap();
        wallets[1].add_multisig(read.clone()).unwrap();
        Self {
            dirs,
            wallets,
            record,
            read,
            guids,
        }
    }

    fn read_for(&self, core: &Arc<WalletCore>) -> Arc<MultisigAuthorityRead> {
        let read = core
            .clone()
            .multisig_strk20_authority_read(self.record.id.clone())
            .unwrap();
        finish_authority(&read, NetworkId::Mainnet, 2, &self.guids);
        read
    }

    fn import(&self, event: &Value, guids: &[String]) -> CoordinationSyncOutcome {
        self.sync(1, &[event], guids)
    }

    fn sync(&self, to: usize, events: &[&Value], guids: &[String]) -> CoordinationSyncOutcome {
        let recipient = &self.wallets[to];
        let plan = recipient
            .coordination_sync_begin(self.record.id.clone(), NOW)
            .unwrap();
        for event in events {
            plan.accept_frame(0, json!(["EVENT", "mcw-1", event]).to_string());
        }
        plan.accept_frame(0, json!(["EOSE", "mcw-1"]).to_string());
        plan.relay_ended(1);
        let mut step = recipient
            .coordination_sync_open(plan.clone(), TokenPreferences::new(None))
            .unwrap();
        loop {
            let read = match step {
                CoordinationSyncStep::Done { outcome } => return outcome,
                CoordinationSyncStep::Read { read } => read,
            };
            let mut signers = vec![json!(format!("0x{:x}", guids.len()))];
            signers.extend(guids.iter().map(|guid| json!(guid)));
            for result in [
                json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
                json!({"block_hash":"0xabc","block_number":7}),
                json!(argent_multisig::class_hash()),
                json!([format!("0x{:x}", guids.len())]),
                Value::Array(signers),
                json!("0x0"),
            ] {
                let request = read.next_request().unwrap();
                let body = json!({"jsonrpc":"2.0","id":request.id,"result":result}).to_string();
                read.accept_response(request.id, body).unwrap();
            }
            step = recipient
                .coordination_sync_import(plan.clone(), read)
                .unwrap();
        }
    }

    fn share(&self) -> Value {
        let key = self.wallets[0]
            .share_multisig_strk20_key(self.record.id.clone(), self.read_for(&self.wallets[0]), NOW)
            .unwrap();
        assert_eq!(key.events.len(), 1);
        serde_json::from_str(&key.events[0]).unwrap()
    }
}

#[test]
fn two_wallets_share_only_with_live_signers_and_keep_the_key_across_unlock() {
    let pair = Pair::new();
    let [sender, recipient] = &pair.wallets;
    let id = &pair.record.id;
    assert_eq!(
        sender
            .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
            .unwrap(),
        Held
    );
    let event = pair.share();
    let sender_guid = argent_multisig::signer_guid_hex(
        &sender.accounts(NetworkId::Mainnet).unwrap()[0].public_key,
    )
    .unwrap();
    let recipient_guid = pair
        .guids
        .iter()
        .find(|guid| **guid != sender_guid)
        .unwrap()
        .clone();
    assert_eq!(pair.import(&event, &[recipient_guid]).received, 0);
    assert_eq!(
        recipient.multisig_strk20_key_status(id.clone()).unwrap(),
        Absent
    );
    assert_eq!(pair.import(&event, &pair.guids).received, 1);

    recipient.lock();
    recipient.unlock(PASSWORD.into()).unwrap();
    assert_eq!(
        recipient.multisig_strk20_key_status(id.clone()).unwrap(),
        Held
    );

    let route = crate::privacy::config::route_for(NetworkId::Mainnet).unwrap();
    let chain = felt::canonical(&NetworkId::Mainnet.chain_id());
    let open = |core: &Arc<WalletCore>| {
        core.clone()
            .prepare_multisig_privacy_read(id.clone(), pair.read_for(core))
            .unwrap()
    };
    let (sender_plan, recipient_plan) = (open(sender), open(recipient));
    let first = sender_plan
        .viewing_key(&chain, &route.pool_address)
        .unwrap();
    let second = recipient_plan
        .viewing_key(&chain, &route.pool_address)
        .unwrap();
    assert!(first.expose_secret() == second.expose_secret());
    assert!(recipient_plan.viewing_key(&chain, "0x1").is_none());
    recipient.forget_multisig_strk20_key(id.clone()).unwrap();
    recipient
        .create_multisig_strk20_key(id.clone(), pair.read_for(recipient))
        .unwrap();
    assert!(recipient_plan
        .viewing_key(&chain, &route.pool_address)
        .is_none());
    let current = open(recipient);
    recipient.lock();
    recipient.unlock(PASSWORD.into()).unwrap();
    assert!(current.viewing_key(&chain, &route.pool_address).is_none());
}

#[test]
fn conflicting_offer_keeps_the_original_and_failed_writes_roll_back() {
    let pair = Pair::new();
    let [sender, recipient] = &pair.wallets;
    let id = &pair.record.id;
    let vault = pair.dirs[0].path().join("vault.json");
    let moved = pair.dirs[0].path().join("vault-test.json");
    std::fs::rename(&vault, &moved).unwrap();
    assert!(sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .is_err());
    assert_eq!(
        sender.multisig_strk20_key_status(id.clone()).unwrap(),
        Absent
    );
    std::fs::rename(moved, vault).unwrap();

    for wallet in [sender, recipient] {
        assert_eq!(
            wallet
                .create_multisig_strk20_key(id.clone(), pair.read_for(wallet))
                .unwrap(),
            Held
        );
    }
    let route = crate::privacy::config::route_for(NetworkId::Mainnet).unwrap();
    let chain = felt::canonical(&NetworkId::Mainnet.chain_id());
    let original = recipient
        .clone()
        .prepare_multisig_privacy_read(id.clone(), pair.read_for(recipient))
        .unwrap();
    assert!(original.viewing_key(&chain, &route.pool_address).is_some());

    let event = pair.share();
    assert_eq!(pair.import(&event, &pair.guids).received, 0);
    assert_eq!(
        recipient.multisig_strk20_key_status(id.clone()).unwrap(),
        Conflict
    );
    assert!(original.viewing_key(&chain, &route.pool_address).is_none());
    recipient.lock();
    recipient.unlock(PASSWORD.into()).unwrap();
    assert_eq!(
        recipient.multisig_strk20_key_status(id.clone()).unwrap(),
        Conflict
    );
    recipient.forget_multisig_strk20_key(id.clone()).unwrap();
    assert_eq!(pair.import(&event, &pair.guids).received, 1);
    assert_eq!(
        recipient.multisig_strk20_key_status(id.clone()).unwrap(),
        Held
    );
    recipient.remove_multisig(id.clone()).unwrap();
    recipient.add_multisig(pair.read.clone()).unwrap();
    assert_eq!(
        recipient.multisig_strk20_key_status(id.clone()).unwrap(),
        Absent
    );
}

#[test]
fn sharing_requires_authority_from_this_wallet_and_unlock_generation() {
    let pair = Pair::new();
    let [sender, recipient] = &pair.wallets;
    let id = &pair.record.id;
    let old = pair.read_for(sender);
    sender
        .create_multisig_strk20_key(id.clone(), old.clone())
        .unwrap();
    assert!(sender
        .share_multisig_strk20_key(id.clone(), pair.read_for(recipient), NOW)
        .is_err());
    assert!(sender
        .share_multisig_strk20_key(id.clone(), pair.read.clone(), NOW)
        .is_err());
    sender.lock();
    sender.unlock(PASSWORD.into()).unwrap();
    assert!(sender
        .share_multisig_strk20_key(id.clone(), old, NOW)
        .is_err());
    let mut stale = sender.now();
    stale.monotonic_ms -= crate::privacy::multisig_key::AUTHORITY_MAX_AGE_MS;
    let read = MultisigAuthorityRead::for_wallet(
        sender,
        sender.session_generation().unwrap(),
        stale,
        NetworkId::Mainnet,
        &pair.record.address,
    )
    .unwrap();
    finish_authority(&read, NetworkId::Mainnet, 2, &pair.guids);
    assert!(sender
        .share_multisig_strk20_key(id.clone(), read, NOW)
        .is_err());
    assert_eq!(pair.share()["kind"], 1059);
}

#[test]
fn multisig_registration_callset_collects_two_signers_after_restart() {
    use crate::{PrivacyReply, Strk20ProofPurpose, Strk20ProofStep};
    let pair = Pair::new();
    let [sender, recipient] = &pair.wallets;
    let account = &pair.record.id;
    sender
        .create_multisig_strk20_key(account.clone(), pair.read_for(sender))
        .unwrap();
    let session = sender
        .clone()
        .prepare_multisig_strk20_registration(account.clone(), pair.read_for(sender))
        .unwrap();
    let mut step = session.advance(PrivacyReply::Start { now_ms: 0 }).unwrap();
    let review = loop {
        let reply = match step {
            Strk20ProofStep::Rpc { id, purpose, .. } => {
                let result = match purpose {
                    Strk20ProofPurpose::ChainId => json!(felt::canonical(&NetworkId::Mainnet.chain_id())),
                    Strk20ProofPurpose::Maturity => json!(7010),
                    Strk20ProofPurpose::Readiness => json!("0x123"),
                    Strk20ProofPurpose::Registration => json!(["0x0"]),
                    Strk20ProofPurpose::PoolNonce => json!("0x2a"),
                    _ => panic!("unexpected RPC request"),
                };
                PrivacyReply::Rpc { id, body: json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(), now_ms: 0 }
            }
            Strk20ProofStep::Post { id, purpose: Strk20ProofPurpose::OutgoingState, .. } => {
                PrivacyReply::Http {
                    id,
                    status: 200,
                    body: br#"{"block_ref":7000,"channels":[],"cursor":{"channel_discovery_complete":true,"total_n_channels":0},"subchannels":[]}"#.to_vec(),
                    now_ms: 0,
                }
            }
            Strk20ProofStep::Held { review } => break review,
            _ => panic!("unexpected preparation step"),
        };
        step = session.advance(reply).unwrap();
    };
    assert!(review.prepared_here);
    assert_eq!((review.signed, review.threshold), (0, 2));
    // Even with the finished handle alive, a fresh preparation can take the scope.
    sender
        .clone()
        .prepare_multisig_strk20_registration(account.clone(), pair.read_for(sender))
        .unwrap()
        .cancel();

    let restarted = new_core(&pair.dirs[0]);
    restarted.unlock(PASSWORD.into()).unwrap();
    let signer = restarted
        .account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0);
    let id = &review.id;
    let signed = restarted
        .sign_multisig_strk20_callset(id.clone(), signer.id.clone(), pair.read_for(&restarted))
        .unwrap();
    assert_eq!(signed.signed, 1);
    let shared = restarted
        .share_multisig_strk20_callset(id.clone(), pair.read_for(&restarted), NOW)
        .unwrap();
    let wrap: Value = serde_json::from_str(&shared.events[0]).unwrap();
    assert_eq!(
        pair.import(&wrap, &pair.guids).received,
        0,
        "key is missing"
    );
    assert_eq!(
        pair.sync(1, &[&wrap, &pair.share(), &wrap], &pair.guids)
            .received,
        2
    );
    // A stored round that no longer validates gives way to the next copy instead of
    // holding that wrap open until the lookback drops it.
    let file = pair.dirs[1].path().join(crate::privacy::callsets::FILE);
    let mut stored: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    stored["rows"][0]["authorization"]["fragments"][0]["s"] = json!("0x1");
    std::fs::write(&file, stored.to_string()).unwrap();
    let again = restarted
        .share_multisig_strk20_callset(id.clone(), pair.read_for(&restarted), NOW)
        .unwrap();
    let again: Value = serde_json::from_str(&again.events[0]).unwrap();
    assert_eq!(pair.import(&again, &pair.guids).received, 1);

    let signer = recipient
        .account_records(NetworkId::Mainnet)
        .unwrap()
        .remove(0);
    let changed = recipient
        .clone()
        .multisig_strk20_authority_read(account.clone())
        .unwrap();
    finish_authority(&changed, NetworkId::Mainnet, 1, &pair.guids);
    assert!(recipient
        .sign_multisig_strk20_callset(id.clone(), signer.id.clone(), changed)
        .is_err());

    let review = recipient
        .sign_multisig_strk20_callset(id.clone(), signer.id.clone(), pair.read_for(recipient))
        .unwrap();
    assert_eq!((review.signed, review.threshold), (2, 2));
    assert!(!review.prepared_here);
    let reply = recipient
        .share_multisig_strk20_callset(id.clone(), pair.read_for(recipient), NOW)
        .unwrap();
    let reply: Value = serde_json::from_str(&reply.events[0]).unwrap();
    assert_eq!(pair.sync(0, &[&reply, &reply], &pair.guids).received, 1);

    let cards = restarted
        .multisig_strk20_callsets(account.clone(), pair.read_for(&restarted))
        .unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!((cards[0].signed, cards[0].threshold), (2, 2));
    assert!(cards[0].prepared_here);
}

#[test]
fn an_unreadable_callset_wrap_is_final_and_a_relay_invite_waits() {
    let pair = Pair::new();
    let wrap = |content: &str| -> Value {
        let recipient = pair.wallets[1].nostr_public_key().unwrap();
        let event = pair.wallets[0]
            .with_phrase(|phrase| {
                Ok(wallet_core::wrap_nostr_application_data(
                    phrase,
                    0,
                    0,
                    &recipient,
                    crate::coordination::MULTISIG_STRK20_AUTHORIZATION_IDENTIFIER,
                    content,
                    NOW,
                    None,
                )?)
            })
            .unwrap();
        serde_json::from_str(&event).unwrap()
    };
    let garbage = wrap(r#"{"version":1,"kind":"call-set","authorization":{}}"#);
    assert_eq!(pair.import(&garbage, &pair.guids).received, 1);
    let relay = wrap(r#"{"version":1,"kind":"relay","invite":{}}"#);
    assert_eq!(pair.import(&relay, &pair.guids).received, 0);
}

#[test]
fn a_failed_key_removal_keeps_the_multisig_for_a_retry() {
    let pair = Pair::new();
    let sender = &pair.wallets[0];
    let id = &pair.record.id;
    sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .unwrap();
    let vault = pair.dirs[0].path().join("vault.json");
    let moved = pair.dirs[0].path().join("vault-test.json");
    std::fs::rename(&vault, &moved).unwrap();
    assert!(sender.remove_multisig(id.clone()).is_err());
    std::fs::rename(moved, vault).unwrap();
    assert_eq!(sender.multisig_strk20_key_status(id.clone()).unwrap(), Held);
    sender.remove_multisig(id.clone()).unwrap();
    sender.add_multisig(pair.read.clone()).unwrap();
    assert_eq!(
        sender.multisig_strk20_key_status(id.clone()).unwrap(),
        Absent
    );
}

#[test]
fn a_wallet_whose_only_co_owner_is_a_ledger_account_accepts_reads_and_shares_the_key() {
    let pair = Pair::with_ledger_recipient(true);
    let [sender, recipient] = &pair.wallets;
    let id = &pair.record.id;
    sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .unwrap();
    assert_eq!(pair.import(&pair.share(), &pair.guids).received, 1);
    assert_eq!(
        recipient.multisig_strk20_key_status(id.clone()).unwrap(),
        Held
    );

    let route = crate::privacy::config::route_for(NetworkId::Mainnet).unwrap();
    let chain = felt::canonical(&NetworkId::Mainnet.chain_id());
    let plan = recipient
        .clone()
        .prepare_multisig_privacy_read(id.clone(), pair.read_for(recipient))
        .unwrap();
    assert!(plan.viewing_key(&chain, &route.pool_address).is_some());
    let back = recipient
        .share_multisig_strk20_key(id.clone(), pair.read_for(recipient), NOW)
        .unwrap();
    assert_eq!(back.events.len(), 1);

    recipient.forget_multisig_strk20_key(id.clone()).unwrap();
    assert_eq!(
        recipient
            .create_multisig_strk20_key(id.clone(), pair.read_for(recipient))
            .unwrap(),
        Held
    );
}
