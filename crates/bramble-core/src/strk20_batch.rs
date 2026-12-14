//! What the extension makes of a site's STRK20 action batch before any card (audit A19): its
//! schema (`readStrk20Actions` in `wallet-protocol/src/privacy/strk20.ts`), its batch rule
//! (`strk20BatchRefusal`, `strk20-batch.ts`) and its leak rule over the batch alone
//! (`assertNoPrivacyLeak`, `privacy/src/service.ts`). The reader asks these first, so a batch
//! the extension refuses gets the extension's answer, and one it accepts but the core does not
//! serve yet is answered as unsupported, never as invalid.

use std::collections::BTreeSet;

use starknet_wallet_core::js::json::JsValue;
use starknet_wallet_core::{felt, Felt};

/// `STRK20_LIMITS.actions`.
const MAX_ACTIONS: usize = 32;
/// `STRK20_LIMITS.shadowAccountCalls`.
pub(crate) const MAX_SHADOW_CALLS: usize = 16;
/// `STRK20_LIMITS.actionCalldataItems` and `invokeCalldataFelts`.
pub(crate) const MAX_CALLDATA: usize = 4_096;

/// One action as the batch rule reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Shape {
    Deposit { token: Felt },
    Withdraw { token: Felt },
    Transfer { token: Felt, open: bool },
    Invoke,
    Shadow { selector: bool, nonce: Felt },
}

/// `STRK20_BATCH_REFUSALS`, in `strk20BatchRefusal`'s order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    MultipleInvokes,
    EntryPointSelector,
    UnlistableNonce,
    OpenWithoutInvoke,
    OpenAfterInvoke,
    OpenPerToken,
    MultipleScreeningSubjects,
}

impl Refusal {
    /// The extension's text, which a site gets as the error's `data`.
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::MultipleInvokes => {
                "a batch may contain at most one invoke or shadow_account_invoke action"
            }
            Self::EntryPointSelector => {
                "shadow_account_invoke call entry_point must be a function name; a 0x selector \
                 would be hashed as a name and call a different function"
            }
            Self::UnlistableNonce => {
                "a shadow account nonce must be below 2^64 - 1 (0xffffffffffffffff); the \
                 anonymizer's get_shadow_accounts view cannot list a larger one"
            }
            Self::OpenWithoutInvoke => {
                "an OPEN transfer needs an invoke or shadow_account_invoke action in the same \
                 batch to fill it"
            }
            Self::OpenAfterInvoke => {
                "every OPEN transfer must come before the invoke or shadow_account_invoke action"
            }
            Self::OpenPerToken => {
                "a shadow_account_invoke settles at most one OPEN transfer per token"
            }
            Self::MultipleScreeningSubjects => {
                "a public deposit cannot share a batch with a shadow_account_invoke that settles \
                 OPEN transfers (MULTIPLE_SCREENING_SUBJECTS)"
            }
        }
    }
}

/// `readStrk20Actions`: 1 to 32 actions, each one the schema accepts; `None` otherwise.
pub(crate) fn shapes(actions: &[JsValue]) -> Option<Vec<Shape>> {
    if actions.is_empty() || actions.len() > MAX_ACTIONS {
        return None;
    }
    actions.iter().map(shape).collect()
}

/// `strk20BatchRefusal`: the first rule the batch breaks.
pub(crate) fn refusal(actions: &[Shape]) -> Option<Refusal> {
    let invokes: Vec<usize> = positions(actions, |a| {
        matches!(a, Shape::Invoke | Shape::Shadow { .. })
    });
    if invokes.len() > 1 {
        return Some(Refusal::MultipleInvokes);
    }
    let invoke = invokes.first().map(|&index| (index, &actions[index]));
    if let Some((_, Shape::Shadow { selector, nonce })) = invoke {
        if *selector {
            return Some(Refusal::EntryPointSelector);
        }
        if *nonce >= Felt::from(u64::MAX) {
            return Some(Refusal::UnlistableNonce);
        }
    }
    let opens = positions(actions, |a| matches!(a, Shape::Transfer { open: true, .. }));
    if opens.is_empty() {
        return None;
    }
    let Some((at, invoke)) = invoke else {
        return Some(Refusal::OpenWithoutInvoke);
    };
    if opens.iter().any(|&index| index > at) {
        return Some(Refusal::OpenAfterInvoke);
    }
    if !matches!(invoke, Shape::Shadow { .. }) {
        return None;
    }
    let mut tokens = BTreeSet::new();
    let repeated = opens.iter().any(|&index| match &actions[index] {
        Shape::Transfer { token, .. } => !tokens.insert(*token),
        _ => false,
    });
    if repeated {
        return Some(Refusal::OpenPerToken);
    }
    actions
        .iter()
        .any(|a| matches!(a, Shape::Deposit { .. }))
        .then_some(Refusal::MultipleScreeningSubjects)
}

/// `assertNoPrivacyLeak` over the batch alone: a token both deposited and withdrawn links the
/// public and private sides. (The extension also counts the relay fee's withdrawal, known only
/// once a relay quotes a batch the core does not serve yet.)
pub(crate) fn leaks(actions: &[Shape]) -> bool {
    let withdrawn: BTreeSet<Felt> = actions
        .iter()
        .filter_map(|a| match a {
            Shape::Withdraw { token } => Some(*token),
            _ => None,
        })
        .collect();
    actions
        .iter()
        .any(|a| matches!(a, Shape::Deposit { token } if withdrawn.contains(token)))
}

fn positions(actions: &[Shape], keep: impl Fn(&Shape) -> bool) -> Vec<usize> {
    (0..actions.len()).filter(|&i| keep(&actions[i])).collect()
}

fn felt_of(value: Option<&JsValue>) -> Option<Felt> {
    strk20_felt(value?.as_str()?)
}

/// `isStrk20Felt`: `0x` and 1 to 64 hex digits in either case, within the field.
pub(crate) fn strk20_felt(text: &str) -> Option<Felt> {
    let digits = text.strip_prefix("0x")?;
    (text.len() <= 66)
        .then(|| felt::parse(&format!("0x{}", digits.to_ascii_lowercase())))
        .flatten()
}

/// `isStrk20Address`: a non-zero felt.
fn address_of(value: Option<&JsValue>) -> Option<Felt> {
    felt_of(value).filter(|address| *address != Felt::ZERO)
}

fn only(value: &JsValue, allowed: &[&str]) -> bool {
    value.as_object().is_some_and(|entries| {
        entries
            .iter()
            .all(|(key, _)| allowed.contains(&key.as_str()))
    })
}

/// `readStrk20Action`.
fn shape(value: &JsValue) -> Option<Shape> {
    let token = || address_of(value.get("token"));
    let fields = ["amount", "recipient", "token", "type"];
    match value.get("type")?.as_str()? {
        "deposit" if only(value, &fields) => {
            felt_of(value.get("amount"))?;
            if let Some(recipient) = value.get("recipient") {
                address_of(Some(recipient))?;
            }
            Some(Shape::Deposit { token: token()? })
        }
        "withdraw" if only(value, &fields) => {
            address_of(value.get("recipient"))?;
            felt_of(value.get("amount"))?;
            Some(Shape::Withdraw { token: token()? })
        }
        "transfer" if only(value, &fields) => {
            address_of(value.get("recipient"))?;
            let open = value.get("amount")?.as_str() == Some("OPEN");
            if !open {
                felt_of(value.get("amount"))?;
            }
            Some(Shape::Transfer {
                token: token()?,
                open,
            })
        }
        "invoke" if only(value, &["calldata", "contract", "type"]) => {
            address_of(value.get("contract"))?;
            let calldata = value.get("calldata")?.as_array()?;
            (calldata.len() <= MAX_CALLDATA && calldata.iter().all(is_calldata_item))
                .then_some(Shape::Invoke)
        }
        "shadow_account_invoke"
            if only(
                value,
                &["calls", "collect_policy", "dapp_name", "nonce", "type"],
            ) =>
        {
            let name = value.get("dapp_name")?.as_str()?;
            let ascii = (1..=31).contains(&name.len())
                && name.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
            if !ascii {
                felt_of(value.get("dapp_name"))?;
            }
            let nonce = felt_of(value.get("nonce"))?;
            let calls = value.get("calls")?.as_array()?;
            if calls.is_empty() || calls.len() > MAX_SHADOW_CALLS {
                return None;
            }
            let entry_points = calls.iter().map(entry_point).collect::<Option<Vec<_>>>()?;
            collect_policy(value.get("collect_policy")?)?;
            Some(Shape::Shadow {
                selector: entry_points.iter().any(|name| name.starts_with("0x")),
                nonce,
            })
        }
        _ => None,
    }
}

/// `isStrk20CalldataItem`: a felt, `${openNoteIds[N]}` or `${poolAddress}`.
fn is_calldata_item(item: &JsValue) -> bool {
    let Some(text) = item.as_str() else {
        return false;
    };
    text == "${poolAddress}"
        || text
            .strip_prefix("${openNoteIds[")
            .and_then(|rest| rest.strip_suffix("]}"))
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        || felt_of(Some(item)).is_some()
}

/// `readStrk20InvokeCall`, returning its entry point.
fn entry_point(call: &JsValue) -> Option<&str> {
    if !only(call, &["calldata", "contract_address", "entry_point"]) {
        return None;
    }
    address_of(call.get("contract_address"))?;
    let calldata = call.get("calldata")?.as_array()?;
    if calldata.len() > MAX_CALLDATA || !calldata.iter().all(|item| felt_of(Some(item)).is_some()) {
        return None;
    }
    let name = call.get("entry_point")?.as_str()?;
    let selector = name.strip_prefix("0x").is_some_and(|digits| {
        (1..=64).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit())
    });
    let (first, rest) = name.as_bytes().split_first()?;
    let function = (first.is_ascii_alphabetic() || *first == b'_')
        && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    (selector || function).then_some(name)
}

/// `readCollectPolicy`.
fn collect_policy(value: &JsValue) -> Option<()> {
    match value.get("type")?.as_str()? {
        "all" | "diff" if only(value, &["type"]) => Some(()),
        "exact" if only(value, &["amount", "type"]) => felt_of(value.get("amount")).map(|_| ()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shapes_of(actions: serde_json::Value) -> Vec<Shape> {
        let parsed = starknet_wallet_core::js::json::parse(&actions.to_string()).unwrap();
        shapes(parsed.as_array().unwrap()).unwrap()
    }

    /// `assertNoPrivacyLeak`: depositing and withdrawing one token links the two sides; another
    /// token does not, nor does a transfer of it.
    #[test]
    fn a_token_deposited_and_withdrawn_leaks() {
        let deposit = json!({"type": "deposit", "token": "0xA", "amount": "0x1"});
        let withdraw = |token| json!({"type": "withdraw", "token": token, "amount": "0x1", "recipient": "0x2"});
        let transfer =
            json!({"type": "transfer", "token": "0xa", "amount": "0x1", "recipient": "0x2"});
        assert!(leaks(&shapes_of(json!([deposit, withdraw("0x0a")]))));
        assert!(!leaks(&shapes_of(json!([deposit, withdraw("0xb")]))));
        assert!(!leaks(&shapes_of(json!([deposit, transfer]))));
    }
}
