//! Bounded wire contract for the STRK20 paymaster's apply_action route.

use serde::Deserialize;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::calls::Call;
use super::proof_invoke::{check_shape, Proof, SubmissionUnavailable};
use crate::{felt, selector, Felt};

pub const MAX_REPLY_BYTES: usize = 1024 * 1024;
pub const TIMEOUT_MS: u64 = 20_000;

#[derive(Clone, Copy)]
pub enum FeeBound {
    Exact(u128),
    AtMost(u128),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FeeWithdrawal {
    pub token: Felt,
    pub recipient: Felt,
    pub amount: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteRefusal {
    UnsupportedToken,
    InvalidReply,
}

fn parameters(token: &Felt) -> Value {
    json!({
        "version": "0x1",
        "fee_mode": {
            "mode": "sponsored_private",
            "pool_fee_token": felt::canonical(token),
            "tip": "normal",
        },
    })
}

fn body(id: u64, method: &str, token: &Felt, action: Value) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": {
                "parameters": parameters(token),
                "transaction": {"type": "apply_action", "apply_action": action},
            },
        })
        .to_string()
        .into_bytes(),
    )
}

pub fn quote_body(id: u64, pool: &Felt, token: &Felt) -> Zeroizing<Vec<u8>> {
    body(
        id,
        "paymaster_buildTransaction",
        token,
        json!({
            "pool_address": felt::canonical(pool),
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    id: u64,
    jsonrpc: String,
    #[serde(default, deserialize_with = "present")]
    result: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    error: Option<Value>,
}

fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn answer(id: u64, status: u16, bytes: &[u8]) -> Option<Envelope> {
    if !(200..300).contains(&status) || bytes.len() > MAX_REPLY_BYTES {
        return None;
    }
    let envelope: Envelope = serde_json::from_slice(bytes).ok()?;
    (envelope.id == id
        && envelope.jsonrpc == "2.0"
        && envelope.result.is_some() != envelope.error.is_some())
    .then_some(envelope)
}

fn only(map: &Map<String, Value>, keys: &[&str]) -> bool {
    map.keys().all(|key| keys.contains(&key.as_str()))
}

fn amount(value: &Value) -> Option<u128> {
    u128::try_from(felt::parse(value.as_str()?)?).ok()
}

fn quote_parameters(value: &Value, token: Felt) -> Option<()> {
    let parameters = value.as_object()?;
    let mode = parameters.get("fee_mode")?.as_object()?;
    (only(parameters, &["version", "fee_mode", "time_bounds"])
        && parameters.get("version")?.as_str()? == "0x1"
        && parameters.get("time_bounds").is_none_or(Value::is_null)
        && only(mode, &["mode", "pool_fee_token", "tip"])
        && mode.get("mode")?.as_str()? == "sponsored_private"
        && mode
            .get("pool_fee_token")
            .is_none_or(|value| value.as_str().and_then(felt::parse) == Some(token))
        && mode
            .get("tip")
            .is_none_or(|value| value.as_str() == Some("normal")))
    .then_some(())
}

fn quote_estimate(value: &Value) -> Option<()> {
    let fee = value.as_object()?;
    let required = [
        "estimated_fee_in_strk",
        "gas_token_price_in_strk",
        "suggested_max_fee_in_strk",
    ];
    let optional = [
        "estimated_fee_in_gas_token",
        "suggested_max_fee_in_gas_token",
    ];
    (fee.len() == required.len() || fee.len() == required.len() + optional.len()).then_some(())?;
    for key in required {
        felt::parse(fee.get(key)?.as_str()?)?;
    }
    if fee.len() != required.len() {
        for key in optional {
            felt::parse(fee.get(key)?.as_str()?)?;
        }
    }
    Some(())
}

fn quote(value: &Value, sender: Felt, token: Felt, bound: FeeBound) -> Option<FeeWithdrawal> {
    let result = value.as_object()?;
    if !only(result, &["type", "parameters", "fee", "fee_action"])
        || result.get("type")?.as_str()? != "apply_action"
    {
        return None;
    }
    quote_parameters(result.get("parameters")?, token)?;
    quote_estimate(result.get("fee")?)?;
    let withdrawal = result.get("fee_action")?.as_object()?;
    let recipient = felt::parse_non_zero(withdrawal.get("recipient")?.as_str()?)?;
    let amount = amount(withdrawal.get("amount")?)?;
    let within = match bound {
        FeeBound::Exact(fee) => amount == fee,
        FeeBound::AtMost(ceiling) => amount != 0 && amount <= ceiling,
    };
    (withdrawal.len() == 4
        && withdrawal.get("type")?.as_str()? == "withdraw"
        && felt::parse_non_zero(withdrawal.get("token")?.as_str()?)? == token
        && recipient != sender
        && within)
        .then_some(FeeWithdrawal {
            token,
            recipient,
            amount,
        })
}

pub fn judge_quote(
    id: u64,
    status: u16,
    bytes: &[u8],
    sender: Felt,
    token: Felt,
    bound: FeeBound,
) -> Result<FeeWithdrawal, QuoteRefusal> {
    let answer = answer(id, status, bytes).ok_or(QuoteRefusal::InvalidReply)?;
    if let Some(error) = answer.error {
        return Err(
            if error.get("code").and_then(Value::as_i64) == Some(151)
                && error.get("message").and_then(Value::as_str).is_some()
            {
                QuoteRefusal::UnsupportedToken
            } else {
                QuoteRefusal::InvalidReply
            },
        );
    }
    answer
        .result
        .as_ref()
        .and_then(|result| quote(result, sender, token, bound))
        .ok_or(QuoteRefusal::InvalidReply)
}

pub fn execute_body(
    id: u64,
    pool: &Felt,
    token: &Felt,
    call: &Call,
    proof: &Proof,
) -> Result<Zeroizing<Vec<u8>>, SubmissionUnavailable> {
    check_shape(pool, std::slice::from_ref(call), proof)?;
    Ok(body(
        id,
        "paymaster_executeTransaction",
        token,
        json!({
            "apply_actions_call": {
                "to": felt::canonical(pool),
                "selector": felt::canonical(&selector(&call.entrypoint)),
                "calldata": call.calldata.iter().map(felt::canonical).collect::<Vec<_>>(),
            },
            "proof": proof.data,
            "proof_facts": proof.proof_facts.iter().map(felt::canonical).collect::<Vec<_>>(),
        }),
    ))
}

/// The relay's hash is a receipt lookup hint. Only a chain observation can settle its claim.
pub fn judge_execute(id: u64, status: u16, bytes: &[u8]) -> Option<Felt> {
    let result = answer(id, status, bytes)?.result?;
    felt::parse_non_zero(result.get("transaction_hash")?.as_str()?)
}

#[path = "proof_relay_journal.rs"]
mod journal;
pub use journal::{PendingRelay, RelaySpend};

#[cfg(test)]
#[path = "proof_relay_multisig_parity_tests.rs"]
mod multisig_parity_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freezes_only_the_requested_fee_and_rejects_ambiguous_envelopes() {
        let token = Felt::THREE;
        let valid = json!({
            "id": 17, "jsonrpc": "2.0", "result": {
                "type": "apply_action", "parameters": parameters(&token),
                "fee": {"estimated_fee_in_strk": "0x1", "gas_token_price_in_strk": "0x2",
                    "suggested_max_fee_in_strk": "0x3"},
                "fee_action": {"type": "withdraw", "recipient": "0x2", "token": "0x03", "amount": "0x5"}
            }
        });
        let check = |body: &Value, bound| {
            judge_quote(
                17,
                200,
                body.to_string().as_bytes(),
                Felt::ONE,
                token,
                bound,
            )
        };
        assert!(check(&valid, FeeBound::AtMost(5)).is_ok());
        assert!(check(&valid, FeeBound::AtMost(4)).is_err());
        assert!(check(&valid, FeeBound::Exact(6)).is_err());
        for (field, value) in [
            ("recipient", json!("0x0001")),
            ("token", json!("0x4")),
            ("amount", json!("0x100000000000000000000000000000000")),
        ] {
            let mut tampered = valid.clone();
            tampered["result"]["fee_action"][field] = value;
            assert!(check(&tampered, FeeBound::AtMost(u128::MAX)).is_err());
        }
        let mut typed_data = valid.clone();
        typed_data["result"]["typed_data"] = Value::Null;
        assert!(check(&typed_data, FeeBound::Exact(5)).is_err());
        // The typed-data route (an `invoke` quote the account signs) fails closed for now.
        let mut invoke = valid.clone();
        invoke["result"]["type"] = json!("invoke");
        invoke["result"]["typed_data"] = json!({});
        invoke["result"]
            .as_object_mut()
            .unwrap()
            .remove("fee_action");
        assert!(check(&invoke, FeeBound::AtMost(u128::MAX)).is_err());
        assert_eq!(
            judge_execute(
                17,
                502,
                br#"{"id":17,"jsonrpc":"2.0","result":{"transaction_hash":"0xa"}}"#
            ),
            None
        );
        assert_eq!(
            judge_execute(
                17,
                200,
                br#"{"id":17,"jsonrpc":"2.0","error":null,"result":{"transaction_hash":"0xa"}}"#
            ),
            None
        );
        assert_eq!(
            judge_execute(
                17,
                200,
                br#"{"id":18,"jsonrpc":"2.0","result":{"transaction_hash":"0xa"}}"#
            ),
            None
        );
    }
}
