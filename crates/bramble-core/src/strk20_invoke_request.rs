//! Bounded Bramble provider reader for a private invoke batch.

use std::collections::BTreeSet;

use starknet_wallet_core::dapp::budget::parse_within;
use starknet_wallet_core::dapp::request::{is_api_version, is_shadow_dapp_name};
use starknet_wallet_core::dapp::WalletRpcError;
use starknet_wallet_core::js::json::JsValue;
use starknet_wallet_core::privacy::proof::{CollectPolicy, InvokeArg, ReviewedAction};
use starknet_wallet_core::send::calls::Call;
use starknet_wallet_core::{felt, Felt};

use super::{strk20_batch, PageRequest, PROVIDER_BUDGET};
#[cfg(feature = "mobile")]
use crate::strk20::shadow_dapp_name;
use crate::strk20::{invoke_calldata_item, listable_shadow_nonce};

const MAX_SHADOW_CALLS: usize = 16;
const MAX_CALLDATA: usize = 4_096;

#[derive(Clone, Debug, PartialEq)]
pub struct InvokeRequest {
    // The label is kept for consent and the scope record. The placeholder in the parsed
    // shadow action is replaced with the verified origin's felt before constructing a proof.
    pub(crate) shadow: Option<(String, Felt)>,
    pub(crate) actions: Vec<ReviewedAction>,
}

impl InvokeRequest {
    #[cfg(feature = "mobile")]
    pub(crate) fn bound_actions(&self, origin: &str) -> Option<Vec<ReviewedAction>> {
        let mut actions = self.actions.clone();
        if let Some((label, _)) = &self.shadow {
            let dapp_name = shadow_dapp_name(origin, label)?;
            for action in &mut actions {
                if let ReviewedAction::ShadowInvoke {
                    dapp_name: name, ..
                } = action
                {
                    *name = dapp_name;
                }
            }
        }
        Some(actions)
    }
}

pub(super) fn read(params: Option<&str>) -> Result<PageRequest, WalletRpcError> {
    let invalid = WalletRpcError::invalid_request_payload;
    let params = params
        .and_then(|text| parse_within(text, &PROVIDER_BUDGET))
        .ok_or_else(invalid)?;
    if !only(&params, &["actions", "api_version"])
        || params
            .get("api_version")
            .is_some_and(|value| !value.as_str().is_some_and(is_api_version))
    {
        return Err(invalid());
    }
    let actions = params
        .get("actions")
        .and_then(JsValue::as_array)
        .ok_or_else(invalid)?;
    if matches!(actions, [action] if only(action, &["type"]) && action.get("type").and_then(JsValue::as_str) == Some("register"))
    {
        return Ok(PageRequest::Strk20Register { spec: true });
    }
    // What the extension refuses gets its answer; what it accepts and the core does not serve
    // yet (a deposit, a batch without one invoke, an amount the reviewed actions cannot hold)
    // is unsupported, never invalid.
    let shapes = strk20_batch::shapes(actions).ok_or_else(invalid)?;
    if let Some(refusal) = strk20_batch::refusal(&shapes) {
        return Err(invalid().with_data(refusal.text()));
    }
    if strk20_batch::leaks(&shapes) {
        return Err(WalletRpcError::privacy_leak());
    }
    let unsupported = WalletRpcError::unknown_error;
    let mut shadow = None;
    let actions = actions
        .iter()
        .map(|value| action(value, &mut shadow))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(unsupported)?;
    let invocations = actions
        .iter()
        .enumerate()
        .filter(|(_, action)| {
            matches!(
                action,
                ReviewedAction::Invoke { .. } | ReviewedAction::ShadowInvoke { .. }
            )
        })
        .collect::<Vec<_>>();
    let [(position, invoke)] = invocations.as_slice() else {
        return Err(unsupported());
    };
    let mut tokens = BTreeSet::new();
    let mut opens = 0;
    for (index, action) in actions.iter().enumerate() {
        if let ReviewedAction::OpenTransfer { token, .. } = action {
            opens += 1;
            if index >= *position || (shadow.is_some() && !tokens.insert(*token)) {
                return Err(unsupported());
            }
        }
    }
    if matches!(invoke, ReviewedAction::Invoke { calldata, .. } if calldata.iter().any(|item| matches!(item, InvokeArg::OpenNoteId(index) if *index >= opens)))
    {
        return Err(unsupported());
    }
    Ok(PageRequest::Strk20Invoke(InvokeRequest { shadow, actions }))
}

fn only(value: &JsValue, allowed: &[&str]) -> bool {
    value.as_object().is_some_and(|entries| {
        entries
            .iter()
            .all(|(key, _)| allowed.contains(&key.as_str()))
    })
}

fn wire_felt(value: &str) -> Option<Felt> {
    (value.len() <= 66).then(|| felt::parse(value)).flatten()
}

fn address(value: &JsValue, field: &str) -> Option<Felt> {
    wire_felt(value.get(field)?.as_str()?).filter(|address| *address != Felt::ZERO)
}

fn action(value: &JsValue, shadow: &mut Option<(String, Felt)>) -> Option<ReviewedAction> {
    let kind = value.get("type")?.as_str()?;
    Some(match kind {
        "transfer" | "withdraw" if only(value, &["type", "token", "amount", "recipient"]) => {
            let token = address(value, "token")?;
            let recipient = address(value, "recipient")?;
            let amount = value.get("amount")?.as_str()?;
            if kind == "transfer" && amount == "OPEN" {
                return Some(ReviewedAction::OpenTransfer { token, recipient });
            }
            let amount = wire_felt(amount)?;
            u128::try_from(amount).ok().filter(|amount| *amount > 0)?;
            if kind == "transfer" {
                ReviewedAction::Transfer {
                    token,
                    recipient,
                    amount,
                }
            } else {
                ReviewedAction::Withdraw {
                    token,
                    recipient,
                    amount,
                }
            }
        }
        "invoke" if only(value, &["type", "contract", "calldata"]) => {
            let calldata = value.get("calldata")?.as_array()?;
            if calldata.len() > MAX_CALLDATA {
                return None;
            }
            ReviewedAction::Invoke {
                contract: address(value, "contract")?,
                calldata: calldata
                    .iter()
                    .map(|item| {
                        let item = item.as_str()?;
                        if item.starts_with("0x") {
                            return wire_felt(item).map(InvokeArg::Felt);
                        }
                        invoke_calldata_item(item)
                    })
                    .collect::<Option<Vec<_>>>()?,
            }
        }
        "shadow_account_invoke"
            if only(
                value,
                &["type", "calls", "collect_policy", "dapp_name", "nonce"],
            ) =>
        {
            if shadow.is_some() {
                return None;
            }
            let label = value.get("dapp_name")?.as_str()?.to_owned();
            let nonce = wire_felt(value.get("nonce")?.as_str()?)?;
            if !is_shadow_dapp_name(&label) || !listable_shadow_nonce(nonce) {
                return None;
            }
            let calls = value.get("calls")?.as_array()?;
            if calls.is_empty() || calls.len() > MAX_SHADOW_CALLS {
                return None;
            }
            let calls = calls.iter().map(call).collect::<Option<Vec<_>>>()?;
            let collect = collect_policy(value.get("collect_policy")?)?;
            *shadow = Some((label, nonce));
            ReviewedAction::ShadowInvoke {
                dapp_name: Felt::ZERO,
                nonce,
                calls,
                collect,
            }
        }
        _ => return None,
    })
}

fn call(value: &JsValue) -> Option<Call> {
    if !only(value, &["entry_point", "contract_address", "calldata"]) {
        return None;
    }
    let name = value.get("entry_point")?.as_str()?;
    let (first, rest) = name.as_bytes().split_first()?;
    if name.len() > super::DAPP_POLICY.invoke_limits.entrypoint_chars
        || !(first.is_ascii_alphabetic() || *first == b'_')
        || !rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return None;
    }
    let items = value.get("calldata")?.as_array()?;
    if items.len() > MAX_CALLDATA {
        return None;
    }
    Some(Call {
        contract_address: address(value, "contract_address")?,
        entrypoint: name.into(),
        calldata: items
            .iter()
            .map(|item| wire_felt(item.as_str()?))
            .collect::<Option<Vec<_>>>()?,
    })
}

fn collect_policy(value: &JsValue) -> Option<CollectPolicy> {
    Some(match value.get("type")?.as_str()? {
        "all" if only(value, &["type"]) => CollectPolicy::All,
        "diff" if only(value, &["type"]) => CollectPolicy::Diff,
        "exact" if only(value, &["type", "amount"]) => {
            CollectPolicy::Exact(u128::try_from(wire_felt(value.get("amount")?.as_str()?)?).ok()?)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn enforces_open_note_order_and_indices() {
        let open = json!({"type":"transfer", "token":"0x1", "recipient":"0x2", "amount":"OPEN"});
        let invoke = |arg| json!({"type":"invoke","contract":"0x3","calldata":[arg]});
        let read = |actions| super::read(Some(&json!({"actions":actions}).to_string()));
        let call = invoke("${openNoteIds[0]}");
        assert!(read(json!([open, call])).is_ok());
        assert!(read(json!([call, open])).is_err());
        assert!(read(json!([open, invoke("${openNoteIds[1]}")])).is_err());
        assert!(read(json!([call, call])).is_err());
    }

    #[test]
    fn requires_listable_nonces_and_named_entrypoints() {
        let read = |nonce, name| {
            super::read(Some(
                &json!({"actions":[{
                    "type":"shadow_account_invoke", "nonce":nonce, "dapp_name":"checkout",
                    "collect_policy":{"type":"diff"},
                    "calls":[{"entry_point":name,"contract_address":"0x7","calldata":[]}]
                }]})
                .to_string(),
            ))
        };
        assert!(read("0xfffffffffffffffe", "_swap1").is_ok());
        assert!(read("0xffffffffffffffff", "_swap1").is_err());
        assert!(read("0x0", "0x123").is_err());
        assert!(read("0x0", "swap\n").is_err());
    }
}
