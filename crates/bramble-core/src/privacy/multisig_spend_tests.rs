//! A multisig's private send and unshield up to the held CallSet: the review over the shared key,
//! the frozen fee compiled into the CallSet (`proveRelay`), a co-owner's review of that fee, and
//! resume only with the held fee plan.

use super::multisig_key_tests::Pair;
use super::*;
use crate::privacy::types::{PrivacyPurpose, PrivacyReply, PrivacyStep};
use crate::{
    Strk20CallSetKind, Strk20CallSetReview, Strk20ProofPurpose as Purpose, Strk20ProofStep,
    Strk20SpendKind, Strk20SpendSession, Strk20SpendStep as Step,
};
use wallet_core::privacy::hashes::compute_note_id;
use wallet_core::{Felt, SecretFelt};

pub(super) const STRK: &str = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
pub(super) const RECIPIENT: &str =
    "0x5d1c7e4b1a2f3e6c8d9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1";
pub(super) const FEE_RECIPIENT: &str = "0xfee";
const RECIPIENT_KEY: &str = "0x456";
const POOL_FEE: &str = "0x2a";
const CHAIN: &str = "0x534e5f4d41494e";

pub(super) fn rpc(id: u64, result: Value) -> PrivacyReply {
    let body = json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
    PrivacyReply::Rpc {
        id,
        body,
        now_ms: 0,
    }
}

pub(super) fn http(id: u64, body: Value) -> PrivacyReply {
    PrivacyReply::Http {
        id,
        status: 200,
        body: body.to_string().into_bytes(),
        now_ms: 0,
    }
}

pub(super) fn notes() -> Value {
    let key = SecretFelt::new(Felt::from(0x77u64));
    let id = compute_note_id(&key, &felt::parse(STRK).unwrap(), 0);
    json!({
        "block_ref": 7000, "channels": [{"sender_addr": RECIPIENT, "channel_key": "0x77"}],
        "cursor": {"channel_discovery_complete": true}, "subchannels": [],
        "notes": [{"amount": "100", "block_number": 7000, "index": 0,
            "note_id": felt::canonical(&id), "salt": "101", "sender_addr": RECIPIENT, "token": STRK}],
    })
}

pub(super) struct Script<'a> {
    pair: &'a Pair,
    key: SecretFelt,
    pub(super) own_key: String,
    fee: &'a str,
}

impl Script<'_> {
    pub(super) fn open(&self, kind: Strk20SpendKind) -> Arc<Strk20SpendSession> {
        let sender = self.pair.wallets[0].clone();
        let (id, read) = (self.pair.record.id.clone(), self.pair.read_for(&sender));
        let amount = "0.000000000000000005".to_string();
        match kind {
            Strk20SpendKind::PrivateSend => sender.prepare_multisig_strk20_private_send(
                id,
                STRK.into(),
                amount,
                RECIPIENT.into(),
                read,
            ),
            Strk20SpendKind::Unshield => sender.prepare_multisig_strk20_unshield(
                id,
                STRK.into(),
                amount,
                RECIPIENT.into(),
                read,
            ),
        }
        .unwrap()
    }

    pub(super) fn answer(&self, purpose: Purpose, body: &str) -> Value {
        let request: Value = serde_json::from_str(body).unwrap();
        match purpose {
            Purpose::ChainId => json!(CHAIN),
            Purpose::Readiness => json!("0x321"),
            Purpose::Maturity | Purpose::BlockNumber => json!(7010),
            Purpose::Registration => {
                let subject = &request["params"]["request"]["calldata"][0];
                if subject == RECIPIENT {
                    json!([RECIPIENT_KEY])
                } else {
                    assert_eq!(subject, &json!(self.pair.record.address));
                    json!([self.own_key])
                }
            }
            Purpose::PoolNonce => json!("0x2a"),
            Purpose::PoolFee => json!([POOL_FEE]),
            _ => panic!("unexpected RPC"),
        }
    }

    /// Drives the spend review to its `Review`.
    pub(super) fn review(
        &self,
        session: &Strk20SpendSession,
    ) -> Result<(), crate::Strk20SpendError> {
        let mut step = session.advance(PrivacyReply::Start { now_ms: 0 })?;
        loop {
            let reply = match step {
                Step::Proof {
                    step:
                        Strk20ProofStep::Rpc {
                            id, body, purpose, ..
                        },
                } => rpc(id, self.answer(purpose, &body)),
                Step::BalanceRead {
                    step: PrivacyStep::Rpc { id, purpose, .. },
                    ..
                } => rpc(
                    id,
                    match purpose {
                        PrivacyPurpose::ChainId => json!(CHAIN),
                        PrivacyPurpose::PoolKey => json!([self.own_key]),
                        PrivacyPurpose::PoolFee => json!([POOL_FEE]),
                        _ => panic!("unexpected balance RPC"),
                    },
                ),
                Step::BalanceRead {
                    step: PrivacyStep::Post { id, purpose, .. },
                    ..
                } => http(
                    id,
                    match purpose {
                        PrivacyPurpose::PreflightCheck => {
                            json!({"block_ref": 7000, "sender_registered": true})
                        }
                        PrivacyPurpose::IncomingState => notes(),
                        _ => panic!("unexpected balance POST"),
                    },
                ),
                Step::RelayQuote { id, body, .. } => {
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    let parameters = &body["params"]["parameters"];
                    assert_eq!(parameters["fee_mode"]["pool_fee_token"], json!(STRK));
                    http(
                        id,
                        json!({"jsonrpc": "2.0", "id": id, "result": {
                            "type": "apply_action", "parameters": parameters,
                            "fee": {"estimated_fee_in_strk": "0x1", "gas_token_price_in_strk": "0x2",
                                "suggested_max_fee_in_strk": "0x3"},
                            "fee_action": {"type": "withdraw", "recipient": FEE_RECIPIENT,
                                "token": STRK, "amount": self.fee},
                        }}),
                    )
                }
                Step::Review { review } => {
                    assert_eq!(review.account_id, self.pair.record.id);
                    assert_eq!(
                        review.fee_recipient,
                        felt::canonical(&felt::parse(FEE_RECIPIENT).unwrap())
                    );
                    return Ok(());
                }
                _ => panic!("unexpected review step"),
            };
            step = session.advance(reply)?;
        }
    }

    /// The multisig's own channel, and the recipient's for a private send.
    pub(super) fn outgoing(&self) -> Value {
        let own = felt::parse(&self.pair.record.address).unwrap();
        let own_key = felt::parse(&self.own_key).unwrap();
        let channel = wallet_core::compute_channel_key(&own, &self.key, &own, &own_key);
        json!({
            "block_ref": 7000, "subchannels": [],
            "cursor": {"channel_discovery_complete": true, "total_n_channels": 1},
            "channels": [
                {"recipient_addr": self.pair.record.address, "recipient_public_key": self.own_key,
                    "channel_key": channel.expose_secret_hex().as_str()},
                {"recipient_addr": RECIPIENT, "recipient_public_key": RECIPIENT_KEY,
                    "channel_key": "0x1", "precomputed": true},
            ],
        })
    }

    /// Drives the CallSet preparation to its durable `Held`.
    pub(super) fn hold(
        &self,
        preparation: &crate::Strk20CallSetPreparation,
    ) -> Strk20CallSetReview {
        let mut step = preparation
            .advance(PrivacyReply::Start { now_ms: 0 })
            .unwrap();
        loop {
            let reply = match step {
                Strk20ProofStep::Rpc {
                    id, body, purpose, ..
                } => rpc(id, self.answer(purpose, &body)),
                Strk20ProofStep::Post { id, purpose, .. } => http(
                    id,
                    match purpose {
                        Purpose::OutgoingState => self.outgoing(),
                        Purpose::IncomingState => notes(),
                        _ => panic!("unexpected proof POST"),
                    },
                ),
                Strk20ProofStep::Held { review } => return review,
                _ => panic!("unexpected preparation step"),
            };
            step = preparation.advance(reply).unwrap();
        }
    }
}

pub(super) fn script(pair: &Pair) -> Script<'_> {
    let sender = &pair.wallets[0];
    sender
        .create_multisig_strk20_key(pair.record.id.clone(), pair.read_for(sender))
        .unwrap();
    let key = sender.multisig_strk20_key_for_tests(&pair.record.id);
    let own_key = wallet_core::stark_public_key(&key).unwrap();
    Script {
        pair,
        key,
        own_key,
        fee: POOL_FEE,
    }
}

#[test]
fn a_multisig_spend_holds_its_callset_with_the_frozen_fee() {
    for (kind, callset) in [
        (Strk20SpendKind::PrivateSend, Strk20CallSetKind::Transfer),
        (Strk20SpendKind::Unshield, Strk20CallSetKind::Withdraw),
    ] {
        let pair = Pair::new();
        let script = script(&pair);
        let session = script.open(kind);
        script.review(&session).unwrap();
        let preparation = session.confirm_multisig().unwrap();
        // The review is consumed once.
        assert!(session.confirm_multisig().is_err());
        let held = script.hold(&preparation);
        assert_eq!(held.kind, callset);
        assert_eq!((held.signed, held.threshold), (0, 2));
        assert_eq!(held.fee_token_address.as_deref(), Some(STRK));
        assert_eq!(held.fee_amount.as_deref(), Some("42"));
        // The 100 STRK note less 5 sent and the 42 fee comes back to the multisig: the card's
        // "Keep 53 STRK in this multisig" line, which a co-owner reads too.
        let kept = crate::Strk20CallSetChange {
            token_address: STRK.into(),
            amount: "53".into(),
        };
        assert_eq!(held.change, [kept]);
        assert_eq!(
            held.fee_recipient,
            Some(felt::canonical(&felt::parse(FEE_RECIPIENT).unwrap()))
        );
        let file = pair.dirs[0].path().join(crate::privacy::callsets::FILE);
        let stored: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            stored["rows"][0]["held"]["plan"],
            json!({"token": STRK, "recipient": held.fee_recipient, "amount": "42"})
        );
        co_owner_reviews_the_fee_and_resume_keeps_the_plan(&pair, &held, &file);
    }
}

fn co_owner_reviews_the_fee_and_resume_keeps_the_plan(
    pair: &Pair,
    held: &Strk20CallSetReview,
    file: &std::path::Path,
) {
    let card = sign_both(pair, held);
    assert!(!card.prepared_here);
    assert_eq!(card.change, held.change);
    assert_eq!(
        (
            card.fee_token_address.as_ref(),
            card.fee_amount.as_ref(),
            card.fee_recipient.as_ref()
        ),
        (
            held.fee_token_address.as_ref(),
            held.fee_amount.as_ref(),
            held.fee_recipient.as_ref()
        )
    );
    let (sender, id) = (&pair.wallets[0], &held.id);

    // A held plan that no longer names the signed fee is refused; the frozen one resumes.
    let original = std::fs::read(file).unwrap();
    let mut altered: Value = serde_json::from_slice(&original).unwrap();
    altered["rows"][0]["held"]["plan"]["amount"] = json!("41");
    std::fs::write(file, altered.to_string()).unwrap();
    let resume = || {
        sender
            .clone()
            .resume_multisig_strk20_callset(id.clone(), pair.read_for(sender))
    };
    assert!(resume().is_err());
    altered["rows"][0]["held"]["plan"] = Value::Null;
    std::fs::write(file, altered.to_string()).unwrap();
    assert!(resume().is_err());
    std::fs::write(file, &original).unwrap();
    resume().unwrap().cancel();
}

#[test]
fn a_quote_the_callset_would_not_carry_is_refused_before_review() {
    let pair = Pair::new();
    let mut script = script(&pair);
    // A fee in the pool fee token must equal the pool's fee exactly.
    script.fee = "0x29";
    let session = script.open(Strk20SpendKind::Unshield);
    assert!(matches!(
        script.review(&session),
        Err(crate::Strk20SpendError::InvalidQuote)
    ));
    assert!(session.confirm_multisig().is_err());
}

/// Both owners sign the held CallSet and the sender receives the co-owner's fragment. Returns
/// the co-owner's card from before it signed.
pub(super) fn sign_both(pair: &Pair, held: &Strk20CallSetReview) -> Strk20CallSetReview {
    let [sender, co_owner] = &pair.wallets;
    let id = &held.id;
    let signer = |core: &Arc<WalletCore>| {
        core.account_records(NetworkId::Mainnet)
            .unwrap()
            .remove(0)
            .id
    };
    sender
        .sign_multisig_strk20_callset(id.clone(), signer(sender), pair.read_for(sender))
        .unwrap();
    let shared = sender
        .share_multisig_strk20_callset(id.clone(), pair.read_for(sender), NOW)
        .unwrap();
    let wrap: Value = serde_json::from_str(&shared.events()[0]).unwrap();
    assert_eq!(
        pair.sync(1, &[&pair.share(), &wrap], &pair.guids).received,
        2
    );
    // The co-owner sees the same fee, decoded from the calls it signs.
    let card = co_owner
        .multisig_strk20_callsets(pair.record.id.clone(), pair.read_for(co_owner))
        .unwrap()
        .remove(0);
    co_owner
        .sign_multisig_strk20_callset(id.clone(), signer(co_owner), pair.read_for(co_owner))
        .unwrap();
    let back = co_owner
        .share_multisig_strk20_callset(id.clone(), pair.read_for(co_owner), NOW)
        .unwrap();
    let back: Value = serde_json::from_str(&back.events()[0]).unwrap();
    assert_eq!(pair.sync(0, &[&back], &pair.guids).received, 1);
    card
}
