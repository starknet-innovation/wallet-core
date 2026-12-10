//! `reviewMultisigStrk20TypedData` (`typed-review.ts`): the only typed data a relay signs is the
//! paymaster's outside execution for public token approvals to the pool. It is rebuilt from the
//! decoded approvals with this wallet's account, chain and clock (`bind_typed_data`), and its hash
//! is read through `dapp::typed_data`, so a foreign domain, another primary type, a window under
//! thirty seconds, or any other call is refused rather than shown.

use wallet_core::js::json::JsValue;
use wallet_core::portfolio::model::TokenConfig;
use wallet_core::send::calls::Call;
use wallet_core::send::proof_relay::{bind_typed_data, relay_typed_hash, Approvals};
use wallet_core::send::u256::U256;
use wallet_core::{js::felt::address_text, rpc, Felt};

use crate::{catalogs::networks, felt, NetworkId};

/// What a review is decoded against: this wallet's own record, pool and tracked tokens.
pub(crate) struct Scope<'a> {
    pub account: Felt,
    pub network: NetworkId,
    pub pool: Felt,
    pub tokens: &'a [TokenConfig],
}

/// A decoded card: the title, then one line per fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypedReview {
    pub title: String,
    pub lines: Vec<String>,
}

/// `a ?? b` over two keys: the first that is neither absent nor `null`.
fn either<'a>(value: &'a JsValue, upper: &str, lower: &str) -> Option<&'a JsValue> {
    let present = |key| value.get(key).filter(|item| **item != JsValue::Null);
    present(upper).or_else(|| present(lower))
}

fn text(value: Option<&JsValue>) -> Option<Felt> {
    felt::parse(value?.as_str()?)
}

/// `approvalFrom`: a tracked token's `approve` of the pool, both amount words under 2^128.
fn approval(value: &JsValue, scope: &Scope<'_>) -> Option<(Call, String)> {
    value.as_object()?;
    let to = text(either(value, "To", "to"))?;
    let selector = text(either(value, "Selector", "selector"))?;
    let calldata = either(value, "Calldata", "calldata")?.as_array()?;
    let token = scope
        .tokens
        .iter()
        .find(|token| felt::parse(&token.address) == Some(to))?;
    let [spender, low, high] = calldata else {
        return None;
    };
    let (spender, low, high) = (text(Some(spender))?, text(Some(low))?, text(Some(high))?);
    let (low, high) = (u128::try_from(low).ok()?, u128::try_from(high).ok()?);
    if selector != wallet_core::selector("approve") || spender != scope.pool {
        return None;
    }
    let amount = U256 { high, low }.to_decimal();
    let formatted = rpc::format_amount(&amount, token.decimals, token.decimals).ok()?;
    let call = Call {
        contract_address: to,
        entrypoint: "approve".into(),
        calldata: vec![spender, Felt::from(low), Felt::from(high)],
    };
    let line = format!(
        "Allow the privacy pool to spend {formatted} {}",
        token.symbol
    );
    Some((call, line))
}

/// The relay typed data as the signer should read it, or `None` unless every call (one to
/// eight) is a tracked token's `approve` of the pool, the execution rebuilds to the same hash for
/// this account and chain with a live window, and that hash is `message_hash`.
pub(crate) fn review(
    value: &JsValue,
    message_hash: &Felt,
    now: u64,
    scope: &Scope<'_>,
) -> Option<TypedReview> {
    let message = value.get("message").filter(|m| m.as_object().is_some())?;
    value.as_object()?;
    let calls = either(message, "Calls", "calls")?
        .as_array()
        .filter(|calls| (1..=8).contains(&calls.len()))?;
    let (calls, lines): (Vec<Call>, Vec<String>) = calls
        .iter()
        .map(|call| approval(call, scope))
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .unzip();
    let supplied = serde_json::from_str(&value.to_json()).ok()?;
    let approvals = Approvals {
        calls: &calls,
        network: scope.network,
        now,
    };
    let bound = bind_typed_data(&supplied, scope.account, &approvals)?;
    let budget = &crate::dapp::DAPP_POLICY.typed_data;
    if bound.message_hash() != *message_hash
        || relay_typed_hash(value, &scope.account, scope.network, message_hash, budget).is_none()
    {
        return None;
    }
    let mut out = vec![
        format!("Account {}", address_text(&felt::canonical(&scope.account))),
        format!("Network {}", networks::info(scope.network).name),
    ];
    out.extend(lines);
    out.push(format!(
        "Relayer {}",
        address_text(&felt::canonical(&bound.caller()))
    ));
    Some(TypedReview {
        title: "Token approval".into(),
        lines: out,
    })
}
