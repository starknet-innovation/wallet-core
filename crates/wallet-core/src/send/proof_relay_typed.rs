//! The paymaster's typed-data route (`invoke_and_apply_action`): the public approvals a relayed
//! batch that deposits must authorize. A quote's typed data is bound by `bindPaymasterTypedData`
//! (`gasless::sponsored_shield`'s binding, for every approval); a stored one is signed only over
//! its hash recomputed through `dapp::typed_data` (`signedPublicInvoke`).

use serde_json::{json, Value};

use super::super::calls::Call;
use crate::dapp::budget::JsonBudget;
use crate::dapp::typed_data::CheckedTypedData;
use crate::gasless::sponsored_shield::{self, Quote};
use crate::js::json::JsValue;
use crate::{felt, Felt, NetworkId};

/// `MIN_QUOTE_LIFETIME_SECONDS`: what a quote's window must still hold.
pub const QUOTE_LIFETIME_SECONDS: u64 = 30;
/// `signedPublicInvoke`'s margin: what the window must still hold when the data is signed.
pub const SIGN_LIFETIME_SECONDS: u64 = 10;

/// What a quote with approvals is judged against: the wallet's own approvals, chain and clock.
pub struct Approvals<'a> {
    pub calls: &'a [Call],
    pub network: NetworkId,
    /// Unix seconds.
    pub now: u64,
}

/// A bound paymaster authorization: the plan's `authorization` review and its `typedData`.
pub struct RelayAuthorization {
    quote: Quote,
    public_call_count: usize,
}

impl RelayAuthorization {
    pub fn caller(&self) -> Felt {
        self.quote.caller
    }

    pub fn execute_after(&self) -> u64 {
        self.quote.execute_after
    }

    pub fn execute_before(&self) -> u64 {
        self.quote.execute_before
    }

    pub fn public_call_count(&self) -> usize {
        self.public_call_count
    }

    /// The SNIP-12 hash of [`Self::typed_data`] for the account.
    pub fn message_hash(&self) -> Felt {
        self.quote.message_hash
    }

    /// The execution rebuilt from the approvals: what is stored, signed and posted.
    pub fn typed_data(&self) -> &Value {
        self.quote.typed_data()
    }

    /// `isPaymasterAuthorizationLive`.
    pub fn is_live(&self, now: u64, minimum: u64) -> bool {
        self.quote.live(now, minimum)
    }
}

/// `bindPaymasterTypedData` with its 30-second quote lifetime.
pub fn bind_typed_data(
    supplied: &Value,
    account: Felt,
    with: &Approvals<'_>,
) -> Option<RelayAuthorization> {
    let quote = sponsored_shield::authorization(supplied, account, with.network, with.calls)?;
    quote
        .live(with.now, QUOTE_LIFETIME_SECONDS)
        .then_some(RelayAuthorization {
            quote,
            public_call_count: with.calls.len(),
        })
}

/// The hash stored typed data signs for `account` on `network`, recomputed through
/// `dapp::typed_data` (its gate and chain binding): `Some` only when it equals `stored`. Run it
/// under the session hold that signs, so nothing changes between the check and the signature.
pub fn relay_typed_hash(
    typed: &JsValue,
    account: &Felt,
    network: NetworkId,
    stored: &Felt,
    budget: &JsonBudget,
) -> Option<Felt> {
    let hash = CheckedTypedData::check(typed, budget)
        .ok()?
        .message_hash_for_chain(account, &network.chain_id())
        .ok()?;
    (hash == *stored).then_some(hash)
}

/// The signed public half of a submission (`signedPublicInvoke`): the typed data as stored and
/// the account's signature over [`relay_typed_hash`].
pub struct SignedInvoke {
    pub user_address: Felt,
    pub typed_data: Value,
    pub signature: Vec<Felt>,
}

impl SignedInvoke {
    pub(super) fn wire(&self) -> Value {
        json!({
            "signature": self.signature.iter().map(felt::canonical).collect::<Vec<_>>(),
            "typed_data": self.typed_data,
            "user_address": felt::canonical(&self.user_address),
        })
    }
}
