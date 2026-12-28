use super::*;
use crate::privacy::multisig_key::MultisigStrk20KeyStatus::{Absent, Conflict, Held};
use wallet_core::privacy::plan::PrivacyHost;

pub(super) struct Pair {
    pub(super) dirs: [tempfile::TempDir; 2],
    pub(super) wallets: [Arc<WalletCore>; 2],
    pub(super) record: MultisigRecord,
    pub(super) read: Arc<MultisigAuthorityRead>,
    pub(super) guids: Vec<String>,
}

impl Pair {
    pub(super) fn new() -> Self {
        Self::with_ledger_recipient(false)
    }

    /// With `ledger`, the recipient's only co-owner account is a Ledger one: its phrase account
    /// is not a signer.
    pub(super) fn with_ledger_recipient(ledger: bool) -> Self {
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
        let record = wallets[0].add_multisig(read.clone(), None).unwrap();
        wallets[1].add_multisig(read.clone(), None).unwrap();
        Self {
            dirs,
            wallets,
            record,
            read,
            guids,
        }
    }

    pub(super) fn read_for(&self, core: &Arc<WalletCore>) -> Arc<MultisigAuthorityRead> {
        let read = core
            .clone()
            .multisig_strk20_authority_read(self.record.id.clone())
            .unwrap();
        finish_authority(&read, NetworkId::Mainnet, 2, &self.guids);
        read
    }

    pub(super) fn import(&self, event: &Value, guids: &[String]) -> CoordinationSyncOutcome {
        self.sync(1, &[event], guids)
    }

    pub(super) fn sync(
        &self,
        to: usize,
        events: &[&Value],
        guids: &[String],
    ) -> CoordinationSyncOutcome {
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

    /// The sender's key share, as published: a relay took it.
    pub(super) fn share(&self) -> Value {
        let (sender, id) = (&self.wallets[0], &self.record.id);
        let key = sender
            .clone()
            .share_multisig_strk20_key(id.clone(), self.read_for(sender), NOW)
            .unwrap();
        assert_eq!(key.events().len(), 1);
        key.accept_all();
        key.outcome().unwrap();
        serde_json::from_str(&key.events()[0]).unwrap()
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
            .prepare_multisig_privacy_read(
                id.clone(),
                pair.read_for(core),
                crate::TokenPreferences::new(None),
            )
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
        .prepare_multisig_privacy_read(
            id.clone(),
            pair.read_for(recipient),
            crate::TokenPreferences::new(None),
        )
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
    recipient.remove_multisig(id.clone(), true).unwrap();
    recipient.add_multisig(pair.read.clone(), None).unwrap();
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
        .clone()
        .share_multisig_strk20_key(id.clone(), pair.read_for(recipient), NOW)
        .is_err());
    assert!(sender
        .clone()
        .share_multisig_strk20_key(id.clone(), pair.read.clone(), NOW)
        .is_err());
    sender.lock();
    sender.unlock(PASSWORD.into()).unwrap();
    assert!(sender
        .clone()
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
        .clone()
        .share_multisig_strk20_key(id.clone(), read, NOW)
        .is_err());
    assert_eq!(pair.share()["kind"], 1059);
}

#[path = "callsets_tests.rs"]
mod callsets_tests;

#[path = "callsets_refresh_tests.rs"]
mod callsets_refresh_tests;

#[path = "callsets_lifecycle_tests.rs"]
mod callsets_lifecycle_tests;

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
    // An invite naming no multisig here is final, as the extension's `parsedPackage` has it.
    let relay = wrap(r#"{"version":1,"kind":"relay","invite":{}}"#);
    assert_eq!(pair.import(&relay, &pair.guids).received, 1);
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
        .prepare_multisig_privacy_read(
            id.clone(),
            pair.read_for(recipient),
            crate::TokenPreferences::new(None),
        )
        .unwrap();
    assert!(plan.viewing_key(&chain, &route.pool_address).is_some());
    let back = recipient
        .clone()
        .share_multisig_strk20_key(id.clone(), pair.read_for(recipient), NOW)
        .unwrap();
    assert_eq!(back.events().len(), 1);

    recipient.forget_multisig_strk20_key(id.clone()).unwrap();
    assert_eq!(
        recipient
            .create_multisig_strk20_key(id.clone(), pair.read_for(recipient))
            .unwrap(),
        Held
    );
}

// `multisig-strk20-key-ops.ts:256-258`: no saved co-signer card, in the extension's words.
#[test]
fn a_key_share_with_no_saved_cosigner_is_refused_in_the_extensions_words() {
    let pair = Pair::new();
    let sender = &pair.wallets[0];
    let id = &pair.record.id;
    sender
        .create_multisig_strk20_key(id.clone(), pair.read_for(sender))
        .unwrap();
    for contact in sender.contacts(NetworkId::Mainnet).unwrap() {
        sender.remove_contact(contact.id).unwrap();
    }
    assert!(matches!(
        sender.clone().share_multisig_strk20_key(id.clone(), pair.read_for(sender), NOW),
        Err(CoreError::InvalidInput { reason })
            if reason == "Save a co-signer wallet card before sharing securely"
    ));
}
