//! A multisig's typed-data relay round between two wallets: a co-owner's invite imported by the
//! sync, carded, signed, shared back and merged, and every way it is refused (tampered typed data,
//! another chain or spender, an expired window, a duplicate or foreign fragment, a signer rotation
//! after the invite, a lock during the sync).

use super::multisig_key_tests::Pair;
use super::*;
use crate::privacy::callsets::Strk20RelayInviteReview;
use crate::Strk20CallSetOffer;
use wallet_core::dapp::typed_data::CheckedTypedData;

const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const SN_MAIN: &str = "0x534e5f4d41494e";
const SN_SEPOLIA: &str = "0x534e5f5345504f4c4941";

/// The paymaster's outside execution for one approval, as starknet.js's `getTypedData` writes it.
fn typed(chain: &str, spender: &str, before: u64) -> Value {
    json!({
        "types": {
            "StarknetDomain": [
                {"name": "name", "type": "shortstring"}, {"name": "version", "type": "shortstring"},
                {"name": "chainId", "type": "shortstring"}, {"name": "revision", "type": "shortstring"}],
            "OutsideExecution": [
                {"name": "Caller", "type": "ContractAddress"}, {"name": "Nonce", "type": "felt"},
                {"name": "Execute After", "type": "u128"}, {"name": "Execute Before", "type": "u128"},
                {"name": "Calls", "type": "Call*"}],
            "Call": [
                {"name": "To", "type": "ContractAddress"}, {"name": "Selector", "type": "selector"},
                {"name": "Calldata", "type": "felt*"}]
        },
        "primaryType": "OutsideExecution",
        "domain": {"name": "Account.execute_from_outside", "version": "2", "chainId": chain, "revision": "1"},
        "message": {
            "Caller": "0x7e1a7", "Nonce": "0x5", "Execute After": "0x1",
            "Execute Before": format!("{before:#x}"),
            "Calls": [{
                "To": STRK,
                "Selector": felt::canonical(&wallet_core::kms::selector("approve")),
                "Calldata": [spender, "0xde0b6b3a7640000", "0x0"]
            }]
        }
    })
}

fn pool() -> String {
    crate::privacy::config::route_for(NetworkId::Mainnet)
        .unwrap()
        .pool_address
}

struct Round {
    pair: Pair,
    keys: Vec<String>,
}

impl Round {
    fn new() -> Self {
        let pair = Pair::new();
        let keys = pair
            .wallets
            .iter()
            .map(|core| {
                core.accounts(NetworkId::Mainnet).unwrap()[0]
                    .public_key
                    .clone()
            })
            .collect();
        Self { pair, keys }
    }

    fn hash(&self, typed: &Value, chain: NetworkId) -> String {
        let value = wallet_core::js::json::parse(&typed.to_string()).unwrap();
        let checked =
            CheckedTypedData::check(&value, &crate::dapp::DAPP_POLICY.typed_data).unwrap();
        let account = felt::parse(&self.pair.record.address).unwrap();
        felt::canonical(
            &checked
                .message_hash_for_chain(&account, &chain.chain_id())
                .unwrap(),
        )
    }

    fn invite(&self, typed: Value, hash: &str, fragments: Value) -> Value {
        json!({
            "accountAddress": self.pair.record.address,
            "accountId": self.pair.record.id,
            "fragments": fragments,
            "id": format!("{}:{hash}", self.pair.record.id),
            "messageHash": hash,
            "signerPublicKeys": self.keys,
            "summary": "Transfer from this multisig's private balance",
            "threshold": 2,
            "typedData": typed,
        })
    }

    fn honest(&self) -> Value {
        let typed = typed(SN_MAIN, &pool(), NOW + 600);
        let hash = self.hash(&typed, NetworkId::Mainnet);
        self.invite(typed, &hash, json!([]))
    }

    /// Wallet 0 wraps `invite` to wallet 1 as a relay package.
    fn wrap(&self, invite: &Value) -> Value {
        let content = json!({"invite": invite, "kind": "relay", "version": 1}).to_string();
        let recipient = self.pair.wallets[1].nostr_public_key().unwrap();
        let event = self.pair.wallets[0]
            .with_phrase(|phrase| {
                Ok(wallet_core::wrap_nostr_application_data(
                    phrase,
                    0,
                    0,
                    &recipient,
                    crate::coordination::MULTISIG_STRK20_AUTHORIZATION_IDENTIFIER,
                    &content,
                    NOW,
                    None,
                )?)
            })
            .unwrap();
        serde_json::from_str(&event).unwrap()
    }

    fn cards(&self, at: usize, now: u64) -> Vec<Strk20RelayInviteReview> {
        let core = &self.pair.wallets[at];
        core.multisig_strk20_relay_invites(
            self.pair.record.id.clone(),
            self.pair.read_for(core),
            TokenPreferences::new(None),
            now,
        )
        .unwrap()
    }

    fn sign(&self, at: usize, id: &str, now: u64) -> Result<Strk20RelayInviteReview, CoreError> {
        let core = &self.pair.wallets[at];
        let account = core.account_records(NetworkId::Mainnet).unwrap()[0]
            .id
            .clone();
        core.sign_multisig_strk20_relay(
            id.into(),
            account,
            self.pair.read_for(core),
            TokenPreferences::new(None),
            now,
        )
    }

    fn share(&self, at: usize, id: &str) -> Vec<Value> {
        let core = &self.pair.wallets[at];
        core.share_multisig_strk20_relay(id.into(), self.pair.read_for(core), NOW)
            .unwrap()
            .events()
            .iter()
            .map(|event| serde_json::from_str(event).unwrap())
            .collect()
    }
}

#[test]
fn a_relay_invite_is_imported_signed_shared_and_merged() {
    let round = Round::new();
    let invite = round.honest();
    let id = invite["id"].as_str().unwrap().to_string();
    assert_eq!(
        round
            .pair
            .import(&round.wrap(&invite), &round.pair.guids)
            .received,
        1
    );
    let [card] = round.cards(1, NOW).try_into().unwrap();
    assert_eq!(card.title, "Token approval");
    assert_eq!(
        card.lines[2..],
        [
            "Allow the privacy pool to spend 1 STRK".to_string(),
            "Relayer 0x000000000000000000000000000000000000000000000000000000000007e1a7".into()
        ]
    );
    assert_eq!((card.signed, card.offer), (0, Strk20CallSetOffer::Sign));

    let signed = round.sign(1, &id, NOW).unwrap();
    assert_eq!(
        (signed.signed, signed.offer),
        (1, Strk20CallSetOffer::Share)
    );
    // Signing again changes nothing.
    assert_eq!(round.sign(1, &id, NOW).unwrap(), signed);

    // The co-owner's copy carries its fragment back; the proposer merges it and signs too.
    let back = round.share(1, &id);
    assert_eq!(back.len(), 1);
    assert_eq!(
        round.pair.sync(0, &[&back[0]], &round.pair.guids).received,
        1
    );
    let [mine] = round.cards(0, NOW).try_into().unwrap();
    assert_eq!((mine.signed, mine.offer), (1, Strk20CallSetOffer::Sign));
    let full = round.sign(0, &id, NOW).unwrap();
    assert_eq!((full.signed, full.offer), (2, Strk20CallSetOffer::Share));
}

#[test]
fn a_tampered_or_foreign_invite_is_final_and_not_kept() {
    let round = Round::new();
    let honest = round.honest();
    let hash = honest["messageHash"].as_str().unwrap();
    let mut tampered = honest.clone();
    tampered["typedData"]["message"]["Calls"][0]["Calldata"][1] = json!("0x1bc16d674ec80000");
    let sepolia = typed(SN_SEPOLIA, &pool(), NOW + 600);
    let spender = typed(SN_MAIN, "0xbad", NOW + 600);
    let expired = typed(SN_MAIN, &pool(), NOW - 1);
    let short = typed(SN_MAIN, &pool(), NOW + 29);
    let mut with_proof = honest.clone();
    with_proof["proof"] = json!({"data": "cHJvb2Y=", "proof_facts": ["0x1"]});
    let mut other_threshold = honest.clone();
    other_threshold["threshold"] = json!(1);
    let mut wrong_id = honest.clone();
    wrong_id["id"] = json!(format!("{}:0x1", round.pair.record.id));
    let cases = [
        ("tampered", tampered),
        (
            "wrong chain",
            round.invite(
                sepolia.clone(),
                &round.hash(&sepolia, NetworkId::Sepolia),
                json!([]),
            ),
        ),
        (
            "other spender",
            round.invite(
                spender.clone(),
                &round.hash(&spender, NetworkId::Mainnet),
                json!([]),
            ),
        ),
        (
            "expired",
            round.invite(
                expired.clone(),
                &round.hash(&expired, NetworkId::Mainnet),
                json!([]),
            ),
        ),
        (
            "window under thirty seconds",
            round.invite(
                short.clone(),
                &round.hash(&short, NetworkId::Mainnet),
                json!([]),
            ),
        ),
        ("proof bytes", with_proof),
        ("another threshold", other_threshold),
        ("another id", wrong_id),
    ];
    for (name, invite) in cases {
        let outcome = round.pair.import(&round.wrap(&invite), &round.pair.guids);
        assert_eq!(outcome.received, 1, "{name}: final");
        assert!(round.cards(1, NOW).is_empty(), "{name}: not kept");
    }
    assert!(round
        .sign(1, &format!("{}:{hash}", round.pair.record.id), NOW)
        .is_err());
}

#[test]
fn only_distinct_member_fragments_over_the_same_hash_are_kept() {
    let round = Round::new();
    let invite = round.honest();
    let id = invite["id"].as_str().unwrap().to_string();
    round.pair.import(&round.wrap(&invite), &round.pair.guids);
    let signed = round.sign(1, &id, NOW).unwrap();
    assert_eq!(signed.signed, 1);
    let stored = crate::privacy::callsets::relay_invite::Store::load(round.pair.dirs[1].path())
        .unwrap()
        .get(&id, NetworkId::Mainnet)
        .unwrap();
    let fragment = serde_json::from_str::<Value>(&stored.json()).unwrap()["fragments"][0].clone();
    // The same fragment twice, or over another hash, is refused whole.
    let duplicate = round.invite(
        invite["typedData"].clone(),
        invite["messageHash"].as_str().unwrap(),
        json!([fragment, fragment]),
    );
    let mut wrong_hash = fragment.clone();
    wrong_hash["r"] = json!("0x1");
    let forged = round.invite(
        invite["typedData"].clone(),
        invite["messageHash"].as_str().unwrap(),
        json!([wrong_hash]),
    );
    for bad in [duplicate, forged] {
        assert_eq!(
            round
                .pair
                .import(&round.wrap(&bad), &round.pair.guids)
                .received,
            1,
            "final"
        );
    }
    let [card] = round.cards(1, NOW).try_into().unwrap();
    assert_eq!(card.signed, 1);
}

#[test]
fn a_signer_rotation_after_the_invite_refuses_the_signature() {
    let round = Round::new();
    let invite = round.honest();
    let id = invite["id"].as_str().unwrap().to_string();
    round.pair.import(&round.wrap(&invite), &round.pair.guids);
    let core = &round.pair.wallets[1];
    let rotated = core
        .clone()
        .multisig_strk20_authority_read(round.pair.record.id.clone())
        .unwrap();
    let mut guids = round.pair.guids.clone();
    guids[0] = argent_multisig::signer_guid_hex("0x1ed6e5").unwrap();
    finish_authority(&rotated, NetworkId::Mainnet, 2, &guids);
    let account = core.account_records(NetworkId::Mainnet).unwrap()[0]
        .id
        .clone();
    assert!(core
        .sign_multisig_strk20_relay(id, account, rotated, TokenPreferences::new(None), NOW)
        .is_err());
    // Past the window it is refused too, even with the signer set unchanged.
    assert!(round
        .sign(1, invite["id"].as_str().unwrap(), NOW + 571)
        .is_err());
    assert!(round.cards(1, NOW + 571).is_empty());
}

#[test]
fn a_lock_during_the_sync_stops_it_before_the_invite_is_kept() {
    let round = Round::new();
    let core = &round.pair.wallets[1];
    let plan = core
        .coordination_sync_begin(round.pair.record.id.clone(), NOW)
        .unwrap();
    let event = round.wrap(&round.honest());
    plan.accept_frame(0, json!(["EVENT", "mcw-1", event]).to_string());
    plan.accept_frame(0, json!(["EOSE", "mcw-1"]).to_string());
    plan.relay_ended(1);
    let step = core
        .coordination_sync_open(plan.clone(), TokenPreferences::new(None))
        .unwrap();
    let CoordinationSyncStep::Read { read } = step else {
        panic!("the invite waits for its authority read");
    };
    core.lock();
    assert!(matches!(
        core.coordination_sync_import(plan, read),
        Err(CoreError::Locked)
    ));
    core.unlock(PASSWORD.into()).unwrap();
    assert!(round.cards(1, NOW).is_empty());
}

#[test]
fn an_unreadable_invite_store_does_not_stop_removing_the_multisig() {
    let round = Round::new();
    let core = &round.pair.wallets[1];
    let file = round.pair.dirs[1]
        .path()
        .join(crate::privacy::callsets::relay_invite::FILE);
    for junk in [
        "{not json".to_string(),
        r#"{"version":2,"invites":[]}"#.into(),
    ] {
        std::fs::write(&file, junk).unwrap();
        core.remove_multisig(round.pair.record.id.clone(), true)
            .unwrap();
        assert!(
            !file.exists(),
            "the unreadable store is dropped, it holds no secret"
        );
        core.add_multisig(round.pair.read.clone(), None).unwrap();
    }
}

#[test]
fn the_invite_store_never_grows_past_what_it_can_read_back() {
    let round = Round::new();
    let file = round.pair.dirs[1]
        .path()
        .join(crate::privacy::callsets::relay_invite::FILE);
    // Another multisig's row fills the file to just under the read cap.
    let store = |pad: usize| {
        let row = json!({"accountId": "SN_MAIN:0x1", "pad": "x".repeat(pad)}).to_string();
        json!({"version": 1, "invites": [row]}).to_string()
    };
    let empty = store(0).len();
    let store = store(1024 * 1024 - 500 - empty);
    assert_eq!(store.len(), 1024 * 1024 - 500);
    std::fs::write(&file, &store).unwrap();
    let outcome = round
        .pair
        .import(&round.wrap(&round.honest()), &round.pair.guids);
    assert_eq!(outcome.received, 0, "full: the wrap waits");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), store);
}

#[test]
fn an_expired_invite_makes_room_for_a_live_one() {
    use crate::privacy::callsets::relay_invite::{Invite, Store, Upsert};
    let round = Round::new();
    let dir = round.pair.dirs[1].path();
    let invite = |before: u64| {
        let typed = typed(SN_MAIN, &pool(), before);
        let hash = round.hash(&typed, NetworkId::Mainnet);
        let value = round.invite(typed, &hash, json!([]));
        let value = wallet_core::js::json::parse(&value.to_string()).unwrap();
        Invite::read(&value, NetworkId::Mainnet).unwrap()
    };
    let mut store = Store::load(dir).unwrap();
    for at in 0..8 {
        let row = invite(NOW + 600 + at);
        assert_eq!(
            store.upsert(dir, &row, NetworkId::Mainnet, NOW).unwrap(),
            Upsert::Stored
        );
    }
    let later = invite(NOW + 2_000);
    assert_eq!(
        store.upsert(dir, &later, NetworkId::Mainnet, NOW).unwrap(),
        Upsert::Full,
        "eight live rounds hold the store"
    );
    // Once they have expired, a live round takes one's place.
    let now = NOW + 1_000;
    assert_eq!(
        store.upsert(dir, &later, NetworkId::Mainnet, now).unwrap(),
        Upsert::Stored
    );
    assert_eq!(
        Store::load(dir).unwrap().invites(NetworkId::Mainnet).len(),
        8
    );
}
