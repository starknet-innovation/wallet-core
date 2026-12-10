//! Wire contract for a sponsored shield. The public SNIP-9 execution grants only the
//! reviewed deposit allowance. The separate pool call carries the already judged proof.

use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::typed_data::{OUTSIDE_EXECUTION_DOMAIN, OUTSIDE_EXECUTION_TYPES_V2};
use crate::send::calls::Call;
use crate::send::proof_invoke::Proof;
use crate::send::proof_relay::MAX_REPLY_BYTES;
use crate::{felt, kms, Felt, NetworkId};

const TRANSACTION_TYPE: &str = "invoke_and_apply_action";
const TYPES_V1: &str = r#"{"StarkNetDomain":[{"name":"name","type":"felt"},{"name":"version","type":"felt"},{"name":"chainId","type":"felt"}],"OutsideExecution":[{"name":"caller","type":"felt"},{"name":"nonce","type":"felt"},{"name":"execute_after","type":"felt"},{"name":"execute_before","type":"felt"},{"name":"calls_len","type":"felt"},{"name":"calls","type":"OutsideCall*"}],"OutsideCall":[{"name":"to","type":"felt"},{"name":"selector","type":"felt"},{"name":"calldata_len","type":"felt"},{"name":"calldata","type":"felt*"}]}"#;

pub struct Quote {
    typed_data: Value,
    pub message_hash: Felt,
    pub caller: Felt,
    pub execute_after: u64,
    pub execute_before: u64,
    pub estimated_network_fee: Option<Felt>,
}

impl Quote {
    /// The rebuilt execution: what is signed and posted.
    pub fn typed_data(&self) -> &Value {
        &self.typed_data
    }

    pub fn live(&self, now: u64, minimum: u64) -> bool {
        now < (1 << 53)
            && self.execute_after < now
            && self.execute_before > now
            && self.execute_before - now >= minimum
    }
}

fn request(rpc_id: &str, method: &str, invoke: Value, action: Value) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(json!({
        "id": rpc_id,
        "jsonrpc": "2.0",
        "method": method,
        "params": {
            "parameters": { "fee_mode": { "mode": "sponsored" }, "version": "0x1" },
            "transaction": { "type": TRANSACTION_TYPE, "invoke": invoke, "apply_action": action },
        },
    }).to_string().into_bytes())
}

fn relay_call(call: &Call) -> Value {
    json!({
        "to": felt::canonical(&call.contract_address),
        "selector": felt::canonical(&kms::selector(&call.entrypoint)),
        "calldata": call.calldata.iter().map(felt::canonical).collect::<Vec<_>>(),
    })
}

pub fn quote_body(rpc_id: &str, account: Felt, pool: Felt, approval: &Call) -> Zeroizing<Vec<u8>> {
    request(
        rpc_id,
        "paymaster_buildTransaction",
        json!({ "user_address": felt::canonical(&account), "calls": [relay_call(approval)] }),
        json!({ "pool_address": felt::canonical(&pool) }),
    )
}

pub fn execute_body(
    rpc_id: &str,
    account: Felt,
    quote: &Quote,
    signature: &[Felt],
    call: &Call,
    proof: &Proof,
) -> Zeroizing<Vec<u8>> {
    request(
        rpc_id,
        "paymaster_executeTransaction",
        json!({
            "user_address": felt::canonical(&account),
            "typed_data": quote.typed_data,
            "signature": signature.iter().map(felt::canonical).collect::<Vec<_>>(),
        }),
        json!({
            "apply_actions_call": relay_call(call),
            "proof": proof.data,
            "proof_facts": proof.proof_facts.iter().map(felt::canonical).collect::<Vec<_>>(),
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    id: String,
    jsonrpc: String,
    #[serde(default, deserialize_with = "present")]
    result: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    error: Option<Value>,
}

fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn result(rpc_id: &str, status: u16, bytes: &[u8]) -> Option<Value> {
    if !(200..300).contains(&status) || bytes.len() > MAX_REPLY_BYTES {
        return None;
    }
    let envelope: Envelope = serde_json::from_slice(bytes).ok()?;
    if envelope.id != rpc_id || envelope.jsonrpc != "2.0" || envelope.error.is_some() {
        return None;
    }
    envelope.result
}

fn only(value: &Value, keys: &[&str]) -> Option<()> {
    value
        .as_object()?
        .keys()
        .all(|key| keys.contains(&key.as_str()))
        .then_some(())
}

pub(crate) fn wire_felt(value: &Value) -> Option<Felt> {
    if let Some(number) = value.as_u64().filter(|n| *n < (1 << 53)) {
        return Some(Felt::from(number));
    }
    let text = value.as_str()?;
    felt::parse(text).or_else(|| {
        let number = crate::send::u256::U256::from_decimal(text)?;
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&number.high.to_be_bytes());
        bytes[16..].copy_from_slice(&number.low.to_be_bytes());
        let value = Felt::from_bytes_be(&bytes);
        (value.to_bytes_be() == bytes).then_some(value)
    })
}

/// `bindPaymasterTypedData`: the paymaster's SNIP-9 execution, rebuilt from `calls` for this
/// account and chain, and accepted only when the supplied body hashes the same. The rebuild is
/// what is kept and signed.
pub(crate) fn authorization(
    supplied: &Value,
    account: Felt,
    network: NetworkId,
    calls: &[Call],
) -> Option<Quote> {
    only(supplied, &["types", "primaryType", "domain", "message"])?;
    if calls.is_empty() || supplied.get("primaryType")?.as_str()? != "OutsideExecution" {
        return None;
    }
    let supplied_domain = supplied.get("domain")?;
    let version = supplied_domain.get("version")?.as_str()?;
    let supplied_message = supplied.get("message")?;
    let v1 = match version {
        "1" => true,
        "2" => false,
        _ => return None,
    };
    let field =
        |v1_key, v2_key| wire_felt(supplied_message.get(if v1 { v1_key } else { v2_key })?);
    let caller = field("caller", "Caller")?;
    if caller == Felt::ZERO || Some(caller) == crate::encode_short_string("ANY_CALLER") {
        return None;
    }
    let nonce = field("nonce", "Nonce")?;
    let after = field("execute_after", "Execute After")?;
    let before = field("execute_before", "Execute Before")?;
    let parts = |call: &Call| {
        (
            felt::canonical(&call.contract_address),
            felt::canonical(&kms::selector(&call.entrypoint)),
            call.calldata
                .iter()
                .map(felt::canonical)
                .collect::<Vec<_>>(),
        )
    };
    let mut domain = json!({
        "name": OUTSIDE_EXECUTION_DOMAIN,
        "version": version,
        "chainId": felt::canonical(&network.chain_id()),
    });
    let (types, message) = if v1 {
        (
            TYPES_V1,
            json!({
                "caller": felt::canonical(&caller), "nonce": felt::canonical(&nonce),
                "execute_after": felt::canonical(&after), "execute_before": felt::canonical(&before),
                "calls_len": calls.len(),
                "calls": calls.iter().map(parts).map(|(to, selector, calldata)| json!({
                    "to": to, "selector": selector,
                    "calldata_len": calldata.len(), "calldata": calldata,
                })).collect::<Vec<_>>(),
            }),
        )
    } else {
        domain["revision"] = json!("1");
        (
            OUTSIDE_EXECUTION_TYPES_V2,
            json!({
                "Caller": felt::canonical(&caller), "Nonce": felt::canonical(&nonce),
                "Execute After": felt::canonical(&after), "Execute Before": felt::canonical(&before),
                "Calls": calls.iter().map(parts).map(|(to, selector, calldata)| json!({
                    "To": to, "Selector": selector, "Calldata": calldata,
                })).collect::<Vec<_>>(),
            }),
        )
    };
    let types: Value = serde_json::from_str(types).ok()?;
    let calls_field = if v1 { "calls" } else { "Calls" };
    let calldata_field = if v1 { "calldata" } else { "Calldata" };
    let supplied_calls = supplied_message.get(calls_field)?.as_array()?;
    if supplied.get("types")? != &types
        || supplied_calls.len() != calls.len()
        || supplied_calls.iter().zip(calls).any(|(supplied, call)| {
            supplied
                .get(calldata_field)
                .and_then(Value::as_array)
                .is_none_or(|calldata| calldata.len() != call.calldata.len())
        })
    {
        return None;
    }
    let typed_data = json!({
        "types": types, "primaryType": "OutsideExecution",
        "domain": domain, "message": message,
    });
    let message_hash = kms::typed_data_message_hash(&typed_data.to_string(), &account).ok()?;
    if kms::typed_data_message_hash(&supplied.to_string(), &account).ok()? != message_hash {
        return None;
    }
    Some(Quote {
        typed_data,
        message_hash,
        caller,
        execute_after: u64::try_from(after).ok()?,
        execute_before: u64::try_from(before).ok()?,
        estimated_network_fee: None,
    })
}

pub fn judge_quote(
    rpc_id: &str,
    status: u16,
    bytes: &[u8],
    account: Felt,
    network: NetworkId,
    approval: &Call,
) -> Option<Quote> {
    let result = result(rpc_id, status, bytes)?;
    only(&result, &["type", "parameters", "fee", "typed_data"])?;
    let parameters = result.get("parameters")?;
    let mode = parameters.get("fee_mode")?;
    only(parameters, &["fee_mode", "time_bounds", "version"])?;
    only(mode, &["mode", "tip"])?;
    if result.get("type")?.as_str()? != TRANSACTION_TYPE
        || parameters.get("version")?.as_str()? != "0x1"
        || !parameters.get("time_bounds").is_none_or(Value::is_null)
        || mode.get("mode")?.as_str()? != "sponsored"
        || !mode
            .get("tip")
            .is_none_or(|tip| tip.as_str() == Some("normal"))
    {
        return None;
    }
    let mut quote = authorization(
        result.get("typed_data")?,
        account,
        network,
        std::slice::from_ref(approval),
    )?;
    if let Some(fee) = result.get("fee") {
        only(
            fee,
            &[
                "estimated_fee_in_gas_token",
                "estimated_fee_in_strk",
                "gas_token_price_in_strk",
                "suggested_max_fee_in_gas_token",
                "suggested_max_fee_in_strk",
            ],
        )?;
        for (key, amount) in fee.as_object()? {
            let amount = felt::parse(amount.as_str()?)?;
            if key == "estimated_fee_in_strk" {
                quote.estimated_network_fee = Some(amount);
            }
        }
    }
    Some(quote)
}

/// The returned hash is a receipt hint. Other answers leave the journal unresolved.
pub fn judge_execute(rpc_id: &str, status: u16, bytes: &[u8]) -> Option<Felt> {
    felt::parse_non_zero(
        result(rpc_id, status, bytes)?
            .get("transaction_hash")?
            .as_str()?,
    )
}
