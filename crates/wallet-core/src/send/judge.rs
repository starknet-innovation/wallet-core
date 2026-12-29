//! Judges node replies for the send path. Every reply is untrusted: it must be JSON-RPC 2.0,
//! answer the id it was sent under, fit the size bound, and carry exactly the shape expected.
//! Node error text is read only to classify it (as the extension's `rpc-not-found.ts` does) and
//! is never returned.

use serde_json::Value;
use starknet_types_core::felt::Felt;

use super::fees::{FeeUnit, TransactionFee};
use super::node_rejection::node_rejection_reason;
use crate::felt;
use crate::js::felt::{canonical_felt, is_stark_field_element};
use crate::kms::NetworkId;
/// Longest reply the core parses: the one bound `rpc.rs` owns.
use crate::rpc::MAX_RESPONSE_BYTES;

#[cfg(test)]
#[path = "judge_write_tests.rs"]
mod write_tests;

/// `NOT_FOUND_FAILURE_THRESHOLD` in `tx-observation.ts`: the not-found reads that end a wait.
pub const NOT_FOUND_FAILURE_THRESHOLD: u32 = 3;

/// A transaction's chain status as the wallet reports it: the extension's `TxStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxStatus {
    Pending,
    Preconfirmed,
    Accepted,
    Rejected,
    Reverted,
}

/// A well-formed reply to the outstanding request.
pub enum Answer {
    Result(Value),
    /// A JSON-RPC error: its numeric code (if any), its lower-cased message and data text, and
    /// the node's own reason when its `message` names one of the node's limits
    /// (`node_rejection::node_rejection_reason`; never from `data`).
    Error {
        code: Option<i64>,
        text: String,
        reason: Option<String>,
    },
}

/// Parses a reply; `None` when it is oversized, malformed, or answers another request.
pub fn answer(body: &str, id: u64) -> Option<Answer> {
    answer_within(body, id, MAX_RESPONSE_BYTES)
}

/// [`answer`] for a request sent with a larger bound (`RpcRequest::max_response_bytes`).
pub fn answer_within(body: &str, id: u64, max_bytes: usize) -> Option<Answer> {
    if body.len() > max_bytes {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    if value.get("jsonrpc")?.as_str()? != "2.0" || value.get("id")?.as_u64()? != id {
        return None;
    }
    if let Some(error) = value.get("error") {
        let code = error.get("code").and_then(Value::as_i64);
        let message = error.get("message").and_then(Value::as_str).unwrap_or("");
        let data = error.get("data").map(Value::to_string).unwrap_or_default();
        return Some(Answer::Error {
            code,
            text: format!("{message} {data}").to_lowercase(),
            reason: node_rejection_reason(message),
        });
    }
    value.get("result").cloned().map(Answer::Result)
}

/// The reason a JSON-RPC error reply carries, if any; `None` for a result or no answer.
pub fn node_reason(answer: &Option<Answer>) -> Option<String> {
    match answer {
        Some(Answer::Error { reason, .. }) => reason.clone(),
        _ => None,
    }
}

/// A `starknet_chainId` reply.
#[derive(Debug, PartialEq, Eq)]
pub enum ChainAnswer {
    Match,
    Mismatch,
    Unreadable,
}

pub fn chain(answer: Option<Answer>, network: NetworkId) -> ChainAnswer {
    chain_spelled(answer, network, felt::parse)
}

/// [`chain`] with the caller's felt grammar: the multisig flows read the id as
/// `canonicalArgentMultisigFelt` does (any spelling `BigInt` takes).
pub(crate) fn chain_spelled(
    answer: Option<Answer>,
    network: NetworkId,
    parse: fn(&str) -> Option<Felt>,
) -> ChainAnswer {
    match answer {
        Some(Answer::Result(Value::String(text))) => match parse(&text) {
            Some(chain) if chain == network.chain_id() => ChainAnswer::Match,
            Some(_) => ChainAnswer::Mismatch,
            None => ChainAnswer::Unreadable,
        },
        _ => ChainAnswer::Unreadable,
    }
}

/// A `starknet_getClassHashAt` reply read for existence only: [`class_value`] without the class.
/// Stricter than `isCompatibleAccountDeployed`'s OpenZeppelin read (`anyClass`), which takes any
/// result as deployed: here only a non-zero felt is, a zero class is undeployed, and any other
/// result is unreadable (audit L6).
#[derive(Debug, PartialEq, Eq)]
pub enum ClassHashAnswer {
    Deployed,
    Undeployed,
    NodeError,
    Unreadable,
}

pub fn class_hash(answer: Option<Answer>) -> ClassHashAnswer {
    match class_value(answer) {
        ClassValue::Class(_) => ClassHashAnswer::Deployed,
        ClassValue::Undeployed => ClassHashAnswer::Undeployed,
        ClassValue::NodeError => ClassHashAnswer::NodeError,
        ClassValue::Unreadable => ClassHashAnswer::Unreadable,
    }
}

/// A block-pinned `starknet_getClassHashAt` reply as `isCompatibleAccountDeployed` reads it for a
/// Ready (Argent) account: the class matters, and a zero class hash reads as undeployed.
#[derive(Debug, PartialEq, Eq)]
pub enum ClassValue {
    Class(Felt),
    Undeployed,
    NodeError,
    Unreadable,
}

pub fn class_value(answer: Option<Answer>) -> ClassValue {
    match answer {
        Some(Answer::Result(Value::String(text))) => match felt::parse(&text) {
            Some(class) if class == Felt::ZERO => ClassValue::Undeployed,
            Some(class) => ClassValue::Class(class),
            None => ClassValue::Unreadable,
        },
        Some(Answer::Result(_)) | None => ClassValue::Unreadable,
        answer if contract_not_found(&answer) => ClassValue::Undeployed,
        Some(Answer::Error { .. }) => ClassValue::NodeError,
    }
}

/// `isBlockNotFoundError`: the pinned block is missing on this node (JSON-RPC 24, or the
/// message says so). A load-balanced sibling a block behind answers this; it is not chain state.
pub fn block_not_found(answer: &Option<Answer>) -> bool {
    match answer {
        Some(Answer::Error { code, text, .. }) => {
            *code == Some(24) || text.contains("block not found")
        }
        _ => false,
    }
}

/// `isContractNotFoundError`: JSON-RPC 20, or a message naming it in any case.
pub fn contract_not_found(answer: &Option<Answer>) -> bool {
    match answer {
        Some(Answer::Error { code, text, .. }) => {
            *code == Some(20) || text.contains("contract not found")
        }
        _ => false,
    }
}

/// A `starknet_blockHashAndNumber` reply (`acceptedBlockIdentifier`): the non-zero hash of the
/// latest accepted block. `Err(true)` for a JSON-RPC error, `Err(false)` for anything unusable.
pub fn accepted_block(answer: Option<Answer>) -> Result<Felt, bool> {
    match answer {
        Some(Answer::Result(result)) => result
            .get("block_hash")
            .and_then(Value::as_str)
            .and_then(felt::parse_non_zero)
            .ok_or(false),
        Some(Answer::Error { .. }) => Err(true),
        None => Err(false),
    }
}

/// A `starknet_call` reply to a one-felt view (`get_owner`, `get_owner_type`, `get_guardian`).
#[derive(Debug, PartialEq, Eq)]
pub enum CallAnswer {
    /// The felt when the result is exactly one felt; `None` for any other result, which the
    /// extension's `length !== 1` checks refuse.
    Value(Option<Felt>),
    NodeError,
    Unreadable,
}

pub fn single_felt(answer: Option<Answer>) -> CallAnswer {
    match answer {
        Some(Answer::Result(Value::Array(values))) => CallAnswer::Value(match values.as_slice() {
            [Value::String(text)] => felt::parse(text),
            _ => None,
        }),
        Some(Answer::Result(_)) => CallAnswer::Value(None),
        Some(Answer::Error { .. }) => CallAnswer::NodeError,
        None => CallAnswer::Unreadable,
    }
}

/// A `starknet_call` reply as all of its felts (Braavos's `get_signers`,
/// `get_deferred_remove_signers`). `Err(true)` for a JSON-RPC error, `Err(false)` for a missing
/// reply or any entry that is not a felt.
pub fn call_felts(answer: Option<Answer>) -> Result<Vec<Felt>, bool> {
    match answer {
        Some(Answer::Result(Value::Array(values))) => values
            .iter()
            .map(|value| value.as_str().and_then(felt::parse))
            .collect::<Option<Vec<_>>>()
            .ok_or(false),
        Some(Answer::Result(_)) | None => Err(false),
        Some(Answer::Error { .. }) => Err(true),
    }
}

/// A `starknet_blockNumber` reply: the number, `None` for an error or anything that is not a
/// non-negative integer.
pub fn block_number(answer: Option<Answer>) -> Option<u64> {
    match answer? {
        Answer::Result(result) => result.as_u64(),
        Answer::Error { .. } => None,
    }
}

/// A `starknet_getBlockWithTxHashes` reply's `timestamp`, with the same error split.
pub fn block_timestamp(answer: Option<Answer>) -> Result<u64, bool> {
    match answer {
        Some(Answer::Result(result)) => {
            result.get("timestamp").and_then(Value::as_u64).ok_or(false)
        }
        Some(Answer::Error { .. }) => Err(true),
        None => Err(false),
    }
}

/// A `starknet_getNonce` reply through `getNonceSafe`: a JSON-RPC error reads as 0 (how an
/// undeployed account answers), but only while the account-state read found it `deployed:
/// false`; once it was deployed an error is no nonce (audit L5), where starknet.js would sign at
/// 0. A missing or malformed reply is `None`: the core does not sign on a nonce it could not
/// read, which is stricter than starknet.js.
pub fn nonce(answer: Option<Answer>, deployed: bool) -> Option<Felt> {
    match answer? {
        Answer::Error { .. } if !deployed => Some(Felt::ZERO),
        answer => deployed_nonce(Some(answer)),
    }
}

/// A `starknet_getNonce` reply through `getNonceForAddress`, for a contract that must exist (the
/// privacy pool): a JSON-RPC error is no nonce, where `getNonceSafe` would read it as 0.
pub fn deployed_nonce(answer: Option<Answer>) -> Option<Felt> {
    match answer? {
        Answer::Result(Value::String(text)) => felt::parse(&text),
        _ => None,
    }
}

/// A `starknet_estimateFee` reply.
pub enum EstimateAnswer {
    Entries(Vec<Value>),
    NodeError,
    Unreadable,
}

pub fn estimate(answer: Option<Answer>) -> EstimateAnswer {
    match answer {
        Some(Answer::Result(Value::Array(entries))) => EstimateAnswer::Entries(entries),
        Some(Answer::Error { .. }) => EstimateAnswer::NodeError,
        _ => EstimateAnswer::Unreadable,
    }
}

/// DUPLICATE_TX: the node already holds a transaction with the signed hash.
const DUPLICATE_TX: i64 = 59;

/// A broadcast reply, judged against the hash the core signed (`matchingAcceptedRpcWriteHash`).
#[derive(Debug, PartialEq, Eq)]
pub enum WriteAnswer {
    Accepted,
    /// A well-formed hash that is not the signed one.
    Mismatch,
    /// No usable answer: the node may or may not have accepted the write. A JSON-RPC error
    /// without an integer `code` is one: only a node that answered gives a code, so the extension
    /// reads any other error as transport (`isTransportRpcError`, `runRpcBroadcast`). So is
    /// `DUPLICATE_TX` (59): only a status read says what became of the transaction the node holds.
    Indeterminate,
    /// A determinate JSON-RPC refusal.
    NodeError,
}

pub fn write(answer: Option<Answer>, signed: &Felt) -> WriteAnswer {
    match answer {
        Some(Answer::Result(result)) => {
            match result
                .get("transaction_hash")
                .and_then(Value::as_str)
                .and_then(felt::parse_non_zero)
            {
                Some(hash) if hash == *signed => WriteAnswer::Accepted,
                Some(_) => WriteAnswer::Mismatch,
                None => WriteAnswer::Indeterminate,
            }
        }
        Some(Answer::Error {
            code: None | Some(DUPLICATE_TX),
            ..
        }) => WriteAnswer::Indeterminate,
        Some(Answer::Error { .. }) => WriteAnswer::NodeError,
        None => WriteAnswer::Indeterminate,
    }
}

/// A broadcast the HTTP exchange settled before its body was read as JSON-RPC
/// (`boundedRpcResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteRefusal {
    /// HTTP 429 (`RpcRefusedError`): the endpoint turned the request away.
    RateLimited,
    /// The wallet gateway refused it before forwarding (`RpcGatewayRefusalError`): no node holds
    /// it. The code is one of the documented pre-forward codes.
    Gateway(String),
}

// A gateway code body is well under this; anything longer is not one.
const GATEWAY_BODY_LIMIT_BYTES: usize = 256;

/// `PRE_FORWARD_REFUSALS` and `messageFor`: the one status the gateway writes each pre-forward
/// code with, and the sentence shown for it. Every code but `transaction_rejected` is one of the
/// gasless lane's (`GaslessCode::from_gateway`, checked in the tests; `send` cannot import it).
fn pre_forward(code: &str) -> Option<(u16, &'static str)> {
    Some(match code {
        "transaction_rejected" => (
            400,
            "The network rejected this transaction. Nothing was submitted — review it again.",
        ),
        "invalid_screening_transaction" => (
            400,
            "The RPC endpoint refused this transaction. Nothing was submitted.",
        ),
        "address_not_allowed" => (
            403,
            "This account can't send through this RPC endpoint. Nothing was submitted.",
        ),
        "screening_denied" => (
            403,
            "This account can't send through this RPC endpoint for 24 hours. Nothing was submitted.",
        ),
        // Screening holds: the only 503s that stop before a node is asked.
        "screening_pending" => (
            503,
            "This account's check is still pending. Nothing was submitted — try again shortly.",
        ),
        "screening_unavailable" => (
            503,
            "This account could not be checked. Nothing was submitted — try again.",
        ),
        _ => return None,
    })
}

/// The sentence shown for a [`WriteRefusal::Gateway`] code (`messageFor`); never the body.
pub fn gateway_refusal_message(code: &str) -> Option<&'static str> {
    pre_forward(code).map(|(_, message)| message)
}

/// `gatewayBroadcastRefusal`, after the transport's 429 rule: a write's reply that is a refusal
/// whatever its body says. Only an endpoint on `gateway_hosts` (by `url.hostname` alone, `http`
/// or `https`, as `rpcEndpointClass` reads it) speaks for the gateway, and only with a body of
/// exactly `{"error":"<code>"}` (at most 256 bytes) whose code and status are a documented
/// pre-forward pair. Anything else, including a known code on another
/// status or from another endpoint, is `None` and is judged as JSON-RPC.
pub fn write_refusal(
    body: &str,
    status: u16,
    url: Option<&str>,
    gateway_hosts: &[&str],
) -> Option<WriteRefusal> {
    if status == 429 {
        return Some(WriteRefusal::RateLimited);
    }
    let host = crate::js::url::http_hostname(url?)?;
    if !gateway_hosts.contains(&host.as_str()) || body.len() > GATEWAY_BODY_LIMIT_BYTES {
        return None;
    }
    let body = crate::js::json::parse(body)?;
    let code = crate::rpc::gateway_error_code(&body)?;
    (pre_forward(code)?.0 == status).then(|| WriteRefusal::Gateway(code.into()))
}

/// One status observation, as `getTransactionStatuses` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Found {
        status: TxStatus,
        /// ACCEPTED_ON_L2 or ACCEPTED_ON_L1 finality, whatever the execution status: what
        /// starknet.js `waitForTransaction` waits for.
        accepted_finality: bool,
        finalized_on_l1: bool,
        /// The node returned a real finality (`RECEIVED`, `CANDIDATE` and on) or a revert: proof
        /// it held the hash. A synthesized pending answer is found but not seen.
        seen: bool,
    },
    NotFound,
    /// No usable answer; changes nothing.
    Unknown,
}

pub fn status(answer: Option<Answer>) -> Observation {
    match answer {
        Some(Answer::Result(result)) => {
            let finality = result
                .get("finality_status")
                .and_then(Value::as_str)
                .unwrap_or("");
            let reverted =
                result.get("execution_status").and_then(Value::as_str) == Some("REVERTED");
            let (status, seen) = match finality {
                _ if reverted => (TxStatus::Reverted, true),
                "ACCEPTED_ON_L1" | "ACCEPTED_ON_L2" => (TxStatus::Accepted, true),
                "PRE_CONFIRMED" => (TxStatus::Preconfirmed, true),
                "REJECTED" => (TxStatus::Rejected, true),
                "RECEIVED" | "CANDIDATE" => (TxStatus::Pending, true),
                _ => (TxStatus::Pending, false),
            };
            Observation::Found {
                status,
                accepted_finality: matches!(finality, "ACCEPTED_ON_L1" | "ACCEPTED_ON_L2"),
                finalized_on_l1: finality == "ACCEPTED_ON_L1",
                seen,
            }
        }
        Some(Answer::Error { code, text, .. }) => {
            if code == Some(29) || text.contains("transaction hash not found") {
                Observation::NotFound
            } else {
                Observation::Found {
                    status: TxStatus::Pending,
                    accepted_finality: false,
                    finalized_on_l1: false,
                    seen: false,
                }
            }
        }
        None => Observation::Unknown,
    }
}

/// `readReceiptFee`: the receipt's `actual_fee`, in RPC 0.7+'s `{ amount, unit }` shape only. A
/// bare felt carries no unit and is dropped rather than guessed; so is an amount that is not a
/// field element once canonical, or a unit other than `FRI` or `WEI`.
pub fn receipt_fee(answer: Option<&Answer>) -> Option<TransactionFee> {
    let Some(Answer::Result(Value::Object(receipt))) = answer else {
        return None;
    };
    let fee = receipt.get("actual_fee")?.as_object()?;
    let unit = FeeUnit::from_code(fee.get("unit")?.as_str()?)?;
    let amount = canonical_felt(fee.get("amount")?.as_str()?)?;
    is_stark_field_element(&amount).then_some(TransactionFee { amount, unit })
}

/// Whether a `starknet_getTransactionReceipt` reply carries a receipt.
pub fn receipt(answer: Option<Answer>) -> bool {
    matches!(answer, Some(Answer::Result(Value::Object(_))))
}

#[cfg(test)]
#[path = "judge_tests.rs"]
mod tests;
