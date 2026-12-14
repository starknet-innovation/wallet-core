//! What a queued STRK20 request shows the person: its card, the structured facts of a shadow
//! account invoke (`strk20BatchTexts`' shadow lines), and the close-only notice a shadow request
//! is held on when it cannot reach a card (`strk20-notice.ts`).

use starknet_wallet_core::dapp::WalletRpcError;
use starknet_wallet_core::send::invoke::activity_origin;
use wallet_core::catalog::TokenInfo;
use wallet_core::privacy::proof::{CollectPolicy, ReviewedAction};
use wallet_core::Felt;

use crate::dapp::strk20_invoke_request::InvokeRequest;
use crate::dapp_cards::DappCard;
use crate::dapp_session::DappSession;
use crate::privacy::private_invoke;
use crate::{felt, MultisigCall, NetworkId};

pub(crate) enum Strk20Request {
    /// `spec`: asked as `wallet_strk20InvokeTransaction`'s `register` action.
    Register {
        spec: bool,
    },
    Invoke(InvokeRequest),
    Balances(Vec<String>),
    ShadowCommitment {
        label: String,
        nonce: Option<Felt>,
    },
}

pub(crate) struct Strk20Card {
    pub(crate) request: Strk20Request,
    pub(crate) account_id: String,
    pub(crate) address: String,
    pub(crate) network: NetworkId,
    pub(crate) generation: u64,
    pub(crate) address_poisoning: bool,
    /// Set when queued, for an invoke batch with a `shadow_account_invoke`.
    pub(crate) shadow: Option<Strk20ShadowInvokeReview>,
}

impl Strk20Card {
    pub(crate) fn card(&self) -> DappCard {
        let account_id = self.account_id.clone();
        let address = self.address.clone();
        let network = self.network;
        match &self.request {
            Strk20Request::Invoke(request) => DappCard::Strk20Invoke {
                account_id,
                address,
                network,
                actions: private_invoke::summaries(request),
                address_poisoning: self.address_poisoning,
                shadow: self.shadow.clone(),
            },
            Strk20Request::Register { .. } => DappCard::Strk20Register {
                account_id,
                address,
                network,
            },
            Strk20Request::ShadowCommitment { label, nonce } => DappCard::Strk20ShadowCommitment {
                account_id,
                address,
                network,
                label: label.clone(),
                nonce: nonce.as_ref().map(felt::canonical),
                anonymizer: felt::canonical(&crate::strk20::MAINNET_ANONYMIZER),
            },
            Strk20Request::Balances(tokens) => DappCard::Strk20Balances {
                account_id,
                address,
                network,
                tokens: tokens.clone(),
            },
        }
    }
}

/// A `shadow_account_invoke`'s facts, as the extension's card states them
/// (`shadowInvokeSummaries`): derived from the parsed, validated request and the wallet's own
/// state, never from text the site supplied for display. Output only.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Strk20ShadowInvokeReview {
    /// The verified origin the calls run for, cut as the card names it (`activityOrigin`).
    pub origin: String,
    /// The site's scope label (`dapp_name`), bound to the origin before proving.
    pub label: String,
    /// The shadow account's nonce: the card's "#<nonce>" (always below 2^64 - 1).
    pub nonce: u64,
    /// The anonymizer the calls run through, canonical hex; bound into the approval.
    pub anonymizer: String,
    /// The batch's `OPEN` transfers grouped by recipient, in batch order. Empty: nothing settles
    /// back into private notes (`strk20Review.shadow.settlesNothing`).
    pub settlements: Vec<Strk20ShadowSettlement>,
    /// With `All`, a settlement whose recipient is not this account takes the shadow account's
    /// whole balance of its tokens (`strk20Review.shadow.collectsAllTo`); `Diff` and `Exact`
    /// may leave a remainder in the shadow account, which only this wallet can move.
    pub collect: Strk20CollectPolicy,
    /// The calls, in order: target, entry point name and calldata, canonical hex.
    pub calls: Vec<MultisigCall>,
}

/// The tokens one recipient's open notes settle (`settledTokens`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Strk20ShadowSettlement {
    /// Canonical hex.
    pub recipient: String,
    /// The recipient is this account: "Settles … back into private notes". Otherwise the card
    /// names the recipient (`strk20Review.shadow.settlesTo`).
    pub own: bool,
    pub tokens: Vec<Strk20SettledToken>,
}

/// A settled token: the wallet's trusted symbol for it, or none (the card names the address).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Strk20SettledToken {
    pub address: String,
    pub symbol: Option<String>,
}

/// A `shadow_account_invoke`'s `collect_policy`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Strk20CollectPolicy {
    All,
    Diff,
    /// `amount` in base units, decimal.
    Exact {
        amount: String,
    },
}

/// The facts of `request`'s shadow invoke for `origin`, run by `own` (the account's address),
/// with token symbols only from `trusted`; None for a batch without one.
pub(crate) fn shadow_review(
    origin: &str,
    request: &InvokeRequest,
    own: &Felt,
    trusted: &[TokenInfo],
) -> Option<Strk20ShadowInvokeReview> {
    let (label, nonce) = request.shadow.as_ref()?;
    let (calls, collect) = request.actions.iter().find_map(|action| match action {
        ReviewedAction::ShadowInvoke { calls, collect, .. } => Some((calls, collect)),
        _ => None,
    })?;
    let mut settlements: Vec<Strk20ShadowSettlement> = Vec::new();
    for action in &request.actions {
        let ReviewedAction::OpenTransfer { token, recipient } = action else {
            continue;
        };
        let address = felt::canonical(token);
        let symbol = trusted
            .iter()
            .find(|info| felt::parse(&info.address).as_ref() == Some(token))
            .map(|info| info.symbol.clone());
        let recipient = felt::canonical(recipient);
        let entry = Strk20SettledToken { address, symbol };
        match settlements.iter_mut().find(|s| s.recipient == recipient) {
            Some(group) => group.tokens.push(entry),
            None => settlements.push(Strk20ShadowSettlement {
                own: felt::parse(&recipient).as_ref() == Some(own),
                recipient,
                tokens: vec![entry],
            }),
        }
    }
    Some(Strk20ShadowInvokeReview {
        origin: activity_origin(origin),
        label: label.clone(),
        nonce: u64::try_from(*nonce).ok()?,
        anonymizer: felt::canonical(&crate::strk20::MAINNET_ANONYMIZER),
        settlements,
        collect: match collect {
            CollectPolicy::All => Strk20CollectPolicy::All,
            CollectPolicy::Diff => Strk20CollectPolicy::Diff,
            CollectPolicy::Exact(amount) => Strk20CollectPolicy::Exact {
                amount: amount.to_string(),
            },
        },
        calls: calls
            .iter()
            .map(|call| MultisigCall {
                calldata: call.calldata.iter().map(felt::canonical).collect(),
                contract_address: felt::canonical(&call.contract_address),
                entrypoint: call.entrypoint.clone(),
            })
            .collect(),
    })
}

/// Why a shadow request is held on a close-only notice instead of a card (`Strk20NoticeReason`).
/// Closing it (`DappSession::deny`) answers the refusal the request would have had at once;
/// unanswered, it expires like any card (USER_REFUSED_OP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Strk20NoticeKind {
    /// No shadow account anonymizer is configured for the account's network (the extension's
    /// not-set-up line).
    NoAnonymizer,
    /// The shadow account record would exceed its bounds (`record-limit`).
    RecordLimit,
}

impl Strk20NoticeKind {
    /// What Close answers: `MISSING_ANONYMIZER_REFUSAL` and `SHADOW_ACCOUNT_RECORD_LIMIT` through
    /// `errorForMessage` (`siteError` hands the first to the site as 163's `data`).
    pub(crate) fn refusal(self) -> WalletRpcError {
        match self {
            Self::NoAnonymizer => WalletRpcError::unknown_error().with_data(
                "strk20 services unavailable: no shadow account anonymizer is configured for this network",
            ),
            Self::RecordLimit => WalletRpcError::unknown_error(),
        }
    }
}

impl DappSession {
    /// The notice `card` is held on before it is queued, if any: a shadow commitment, or a batch
    /// with a `shadow_account_invoke`, on a network with no anonymizer, or whose scope record
    /// the vault's bounds would refuse.
    pub(crate) fn strk20_notice(
        &self,
        origin: &str,
        card: &Strk20Card,
    ) -> Option<Strk20NoticeKind> {
        let (label, nonce) = match &card.request {
            Strk20Request::ShadowCommitment { label, nonce } => (label, *nonce),
            Strk20Request::Invoke(InvokeRequest {
                shadow: Some((label, nonce)),
                ..
            }) => (label, Some(*nonce)),
            _ => return None,
        };
        crate::privacy::shadow::notice(
            &self.wallet,
            &card.account_id,
            card.network,
            origin,
            label,
            nonce,
        )
    }
}
