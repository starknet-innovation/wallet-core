//! The cards `DappSession` holds for the person: listing them with their sites' warnings, and
//! declining one of any kind.

use starknet_wallet_core::dapp::{connect::deny_connect, SiteWarning};
use starknet_wallet_core::js::json::JsValue;
use starknet_wallet_core::nft::NftStandard;

use crate::dapp_session::{
    error, result, Card, DappReply, DappSession, DappSettled, Shape, Waiter,
};
use crate::dapp_sign::SignRow;
use crate::dapp_strk20_card::{Strk20NoticeKind, Strk20ShadowInvokeReview};
use crate::dapp_watch::WatchCard;
use crate::networks::NetworkId;
use crate::portfolio::model::TokenConfig;
use crate::send::types::RiskFlag;

/// A card: the site asking, what the wallet warns about it, and what it asks for. A blocked
/// site's card can only be denied.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DappApproval {
    pub approval_id: String,
    pub origin: String,
    pub blocked: bool,
    pub warnings: Vec<SiteWarning>,
    pub card: DappCard,
}

/// What a card asks the person.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DappCard {
    /// Connect: the account it would see is the active one, which the host reads beside it and
    /// echoes back to `approve_connect`.
    Connect,
    /// Sign SNIP-12 typed data as `account_id` (echoed back to `approve_sign_typed_data`) on
    /// `network`. `summary` is `"<primaryType> · <domain.name>"`; `typed_data_json` is the
    /// document the signature commits to, for the app's "Raw typed data" disclosure; `domain`
    /// and `message` are its decoded rows (the extension's `signing.domain` and
    /// `signing.message`), the primary type the message's first signed row. `outside_execution`
    /// is set for a SNIP-9 `OutsideExecution` primary type, calls or none, and the app shows the
    /// extension's `signing.outsideExecution` warning for it. A SNIP-9 outside execution
    /// also carries its calls' summaries and the review's flags, as an invoke card does (both
    /// empty for any other document). One request, one card.
    SignTypedData {
        account_id: String,
        address: String,
        network: NetworkId,
        summary: String,
        typed_data_json: String,
        domain: Vec<SignRow>,
        message: Vec<SignRow>,
        outside_execution: bool,
        call_summaries: Vec<String>,
        flags: Vec<RiskFlag>,
    },
    /// Switch the wallet to `network` ("Switch network to …"). Approving lands on the account
    /// the site's grant holds there, or the wallet's own pick, which the site does not see until
    /// it connects again.
    SwitchChain { network: NetworkId },
    /// Track `token`, as the chain describes it, for the site. `already_tracked`: the wallet
    /// tracked its address when the card was queued, so this is a notice whose approve and deny
    /// both answer `true` and write nothing.
    WatchAsset {
        token: TokenConfig,
        already_tracked: bool,
    },
    /// Submit a call batch from `account_id` on `network` (echoed by the card's id alone): each
    /// call's summary and the review's flags. Approving starts a plan whose own review shows the
    /// fee and takes the person's confirm.
    ///
    /// `multisig_threshold` is set for a presented Argent multisig (`account_id` is its id): 1
    /// submits through the same plan, signed by this wallet's member; above 1 approving saves the
    /// calls as a proposal the other signers finish, and nothing is sent (the extension's
    /// `multisigThreshold`).
    Invoke {
        account_id: String,
        address: String,
        network: NetworkId,
        call_summaries: Vec<String>,
        flags: Vec<RiskFlag>,
        multisig_threshold: Option<u32>,
    },
    Strk20Register {
        account_id: String,
        address: String,
        network: NetworkId,
    },
    Strk20Balances {
        account_id: String,
        address: String,
        network: NetworkId,
        /// Empty means every nonzero private balance.
        tokens: Vec<String>,
    },
    /// Watch a collectible. `standard` is the site's claim, and ownership is read on approval.
    WatchNft {
        contract: String,
        network: NetworkId,
        token_id: String,
        standard: NftStandard,
    },
    Strk20ShadowCommitment {
        account_id: String,
        address: String,
        network: NetworkId,
        label: String,
        nonce: Option<String>,
        anonymizer: String,
    },
    /// A private action batch from `account_id`: each action's summary, and for a batch with a
    /// `shadow_account_invoke` its structured facts (`shadow`), which the card states as the
    /// extension's `strk20Review.shadow.*` lines.
    Strk20Invoke {
        account_id: String,
        address: String,
        network: NetworkId,
        actions: Vec<String>,
        address_poisoning: bool,
        shadow: Option<Strk20ShadowInvokeReview>,
    },
    /// A close-only notice (the extension's `strk20-unavailable`): the request cannot reach a
    /// card, and the site learns why only when the person closes it with `deny`, which answers
    /// `kind`'s refusal. Expiry answers USER_REFUSED_OP. There is nothing to approve.
    Strk20Notice { kind: Strk20NoticeKind },
}

#[uniffi::export]
impl DappSession {
    /// The cards waiting for the person, oldest first, each with its site's warnings as of
    /// `now_ms` (the host's wall clock).
    pub fn pending_approvals(&self, now_ms: f64) -> Vec<DappApproval> {
        let listed: Vec<(String, String, DappCard)> = {
            let mut state = crate::wallet::guard(&self.state);
            let now = self.wallet.now().monotonic_ms;
            state
                .queue
                .list(now)
                .into_iter()
                .filter_map(|approval| {
                    let card = match &approval.payload {
                        Card::Connect => DappCard::Connect,
                        Card::Sign(sign) => sign.card(),
                        Card::SwitchChain(network) => DappCard::SwitchChain { network: *network },
                        Card::Invoke(card) => card.card(),
                        Card::Strk20(card) => card.card(),
                        Card::Strk20Notice(kind) => DappCard::Strk20Notice { kind: *kind },
                        Card::WatchNft(card) => card.review()?,
                        Card::WatchAsset(card) => DappCard::WatchAsset {
                            token: card.token.clone(),
                            already_tracked: card.already_tracked,
                        },
                    };
                    Some((
                        approval.id.as_str().to_owned(),
                        approval.origin.clone(),
                        card,
                    ))
                })
                .collect()
        };
        listed
            .into_iter()
            .map(|(approval_id, origin, card)| {
                let insight = self.insight(&origin, now_ms);
                DappApproval {
                    approval_id,
                    origin,
                    blocked: insight.blocked,
                    warnings: insight.warnings,
                    card,
                }
            })
            .collect()
    }

    /// The person declined `approval_id`'s card, of any kind: every request waiting on it is
    /// told so (USER_REFUSED_OP). Closing a `Strk20Notice` answers its kind's refusal instead.
    pub fn deny(&self, approval_id: String, now_ms: f64) -> Vec<DappSettled> {
        let Some((origin, card, waiters)) = self.claim(&approval_id, |_| true) else {
            return Vec::new();
        };
        self.record_seen(&origin, now_ms);
        // Closing an already-tracked notice answers as tracked, so a site cannot tell a notice
        // from a card the person approved (audit M1).
        if let Card::WatchAsset(WatchCard {
            already_tracked: true,
            ..
        }) = card
        {
            return settled(waiters, |_| result(&JsValue::Bool(true)));
        }
        if let Card::Strk20Notice(kind) = card {
            return settled(waiters, |_| error(kind.refusal()));
        }
        settled(waiters, |_| error(deny_connect()))
    }
}

/// Each waiter's answer: `reply` for the shape its request was asked in.
pub(crate) fn settled(
    waiters: Vec<Waiter>,
    reply: impl Fn(Shape) -> DappReply,
) -> Vec<DappSettled> {
    waiters
        .into_iter()
        .map(|waiter| DappSettled {
            request_id: waiter.request_id,
            reply: reply(waiter.shape),
        })
        .collect()
}
