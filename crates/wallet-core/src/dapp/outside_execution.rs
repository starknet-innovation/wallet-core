//! A dapp's SNIP-9 `OutsideExecution` sign request: the calls the signature authorizes, which the
//! site can submit later with no second prompt, get the invoke route's review (the extension's
//! `outside-execution-calls.ts` and background `outside-execution-review.ts`).
//!
//! The calls are read with the encoder the hash uses (`typed_data_scalars`) under the canonical
//! field types, so the address, selector and calldata reviewed are the felts the signature commits
//! to. The layout is keyed on the message shape (`calls` is v1, `Calls` is v2), never on
//! `domain.version`. Anything unreadable is malformed and refused, never signed unchecked.
//!
//! A call to the account itself is refused. A payee, or a grant's spender or operator, that
//! mimics a trusted address is refused at [`Stage::Sign`]; at [`Stage::Queue`] it rides on the
//! card as `address-poisoning`, so the answer does not tell the site which addresses the person
//! saved or paid.

use std::iter;

use super::error::WalletRpcError;
use super::sign_rows::SignBlock;
use super::typed_data::{describe_typed_data, CheckedTypedData, Revision};
use super::typed_data_scalars::{snip12_scalar, Encoded};
use crate::js::json::JsValue;
use crate::send::call_decode::decoded_entrypoints;
use crate::send::calls::Call;
use crate::send::invoke::{batch_flags, verify_calls_for_card};
use crate::send::multisig_review::refuse_poisoned;
use crate::send::review_flags::{ReviewContext, RiskFlag};
use crate::{felt, kms, Felt, NetworkId};

/// One of the two SNIP-9 message layouts starknet.js and the account contracts use.
struct Shape {
    calls: &'static str,
    to: &'static str,
    to_type: &'static str,
    selector: &'static str,
    selector_type: &'static str,
    calldata: &'static str,
    revision: Revision,
}

const V1: Shape = Shape {
    calls: "calls",
    to: "to",
    to_type: "felt",
    selector: "selector",
    selector_type: "felt",
    calldata: "calldata",
    revision: Revision::Zero,
};

const V2: Shape = Shape {
    calls: "Calls",
    to: "To",
    to_type: "ContractAddress",
    selector: "Selector",
    selector_type: "selector",
    calldata: "Calldata",
    revision: Revision::One,
};

/// `OUTSIDE_EXECUTION_DOMAIN`: the SNIP-9 domain name both revisions sign under. A message under
/// any other domain hashes differently from what the account checks, so its nonce says nothing.
pub const OUTSIDE_EXECUTION_DOMAIN: &str = "Account.execute_from_outside";

/// `OutsideExecutionTerms`: what one signed outside execution commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutsideExecutionTerms {
    pub call_count: usize,
    /// `ANY_CALLER` is the shortstring felt for "any relayer".
    pub caller: Felt,
    /// Unix seconds; `None` when the bound is past `Number.MAX_SAFE_INTEGER`, too large to be a
    /// real deadline.
    pub execute_before: Option<u64>,
    /// The felt the account marks used when the execution runs.
    pub nonce: Felt,
    /// [`Revision::Zero`] for the v1 layout (`calls`), [`Revision::One`] for v2 (`Calls`).
    pub revision: Revision,
}

/// Each term's field name and canonical type, per layout: nonce, caller, deadline.
const V1_TERMS: [(&str, &str); 3] = [
    ("nonce", "felt"),
    ("caller", "felt"),
    ("execute_before", "felt"),
];
const V2_TERMS: [(&str, &str); 3] = [
    ("Nonce", "felt"),
    ("Caller", "ContractAddress"),
    ("Execute Before", "u128"),
];

/// `outsideExecutionTerms`: the terms of a well-formed outside execution under the SNIP-9
/// domain, read with the hash's encoder, or `None` for any other message, a malformed one, or
/// one whose calls cannot be read exactly.
pub fn outside_execution_terms(value: &JsValue) -> Option<OutsideExecutionTerms> {
    let calls = outside_execution_calls(value).ok()??;
    let is_object = |value: &&JsValue| matches!(value, JsValue::Object(_));
    let domain = value.get("domain").filter(is_object)?;
    let message = value.get("message").filter(is_object)?;
    if domain.get("name").and_then(JsValue::as_str) != Some(OUTSIDE_EXECUTION_DOMAIN) {
        return None;
    }
    // `outside_execution_calls` settled the layout: exactly one of `calls` and `Calls` is a list.
    let (terms, shape) = match message.get(V1.calls) {
        Some(JsValue::Array(_)) => (V1_TERMS, &V1),
        _ => (V2_TERMS, &V2),
    };
    let [nonce, caller, before] =
        terms.map(|(name, ty)| felt_as(message.get(name)?, ty, shape.revision));
    let before = before?;
    Some(OutsideExecutionTerms {
        call_count: calls.len(),
        caller: caller?,
        execute_before: (before <= Felt::from(MAX_SAFE_INTEGER))
            .then(|| u64::try_from(before).ok())
            .flatten(),
        nonce: nonce?,
        revision: shape.revision,
    })
}

/// `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Names an `ANY_CALLER` caller on the card's caller row, which otherwise shows only the felt
/// (audit L11; the extension prints the felt alone). Leaves any other document as it is.
pub(super) fn name_any_caller(value: &JsValue, message: &mut SignBlock) {
    let Some(terms) = outside_execution_terms(value) else {
        return;
    };
    if terms.caller != Felt::from_bytes_be_slice(b"ANY_CALLER") {
        return;
    }
    let key = match terms.revision {
        Revision::Zero => V1_TERMS[1].0,
        Revision::One => V2_TERMS[1].0,
    };
    if let Some(row) = message.signed.iter_mut().find(|row| row.key == key) {
        row.value.push_str(" = ANY_CALLER: anyone may submit it");
    }
}

/// Where the review runs: when the card is queued, or again just before the key is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Queue,
    Sign,
}

/// `OutsideExecutionReview`: what the sign card shows for an outside execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutsideExecutionReview {
    /// The calls the signature authorizes, each selector the decoder knows named.
    pub calls: Vec<Call>,
    /// `verifyCalls(..).flags`, each line once; at [`Stage::Queue`] `address-poisoning` too.
    pub flags: Vec<RiskFlag>,
    /// The card's lines: `describe_typed_data`, then each call's decoded summary.
    pub summaries: Vec<String>,
}

/// The felt `value` hashes to as `ty`.
fn felt_as(value: &JsValue, ty: &str, revision: Revision) -> Option<Felt> {
    match snip12_scalar(value, ty, revision)? {
        Encoded::Felt(felt) => Some(felt),
        Encoded::ByteArray => None,
    }
}

/// `ENTRYPOINT_BY_SELECTOR`: the decoder's name for `selector`, else its hex spelling (an opaque
/// call: a gap here under-describes a call and never invents one).
fn entrypoint(selector: Felt) -> String {
    decoded_entrypoints()
        .find(|name| kms::selector(name) == selector)
        .map_or_else(|| felt::canonical(&selector), str::to_string)
}

fn read_call(value: &JsValue, shape: &Shape) -> Option<Call> {
    value.as_object()?;
    let calldata = value.get(shape.calldata)?.as_array()?;
    let to = felt_as(value.get(shape.to)?, shape.to_type, shape.revision)?;
    let selector = felt_as(
        value.get(shape.selector)?,
        shape.selector_type,
        shape.revision,
    )?;
    let calldata = calldata
        .iter()
        .map(|felt| felt_as(felt, "felt", shape.revision))
        .collect::<Option<_>>()?;
    Some(Call {
        contract_address: to,
        entrypoint: entrypoint(selector),
        calldata,
    })
}

/// `outsideExecutionCalls`: `Ok(None)` for typed data that is not an outside execution, the calls
/// for one, and INVALID_REQUEST_PAYLOAD (114) for one whose calls cannot be read exactly.
pub(super) fn outside_execution_calls(
    value: &JsValue,
) -> Result<Option<Vec<Call>>, WalletRpcError> {
    let is_outside = matches!(value, JsValue::Object(_))
        && value.get("primaryType").and_then(JsValue::as_str) == Some("OutsideExecution");
    if !is_outside {
        return Ok(None);
    }
    let malformed = WalletRpcError::invalid_request_payload;
    let message = value
        .get("message")
        .filter(|message| matches!(message, JsValue::Object(_)))
        .ok_or_else(malformed)?;
    let list = |shape: &Shape| message.get(shape.calls).and_then(JsValue::as_array);
    let (shape, calls) = match (list(&V1), list(&V2)) {
        (Some(calls), None) => (&V1, calls),
        (None, Some(calls)) => (&V2, calls),
        _ => return Err(malformed()),
    };
    calls
        .iter()
        .map(|call| read_call(call, shape))
        .collect::<Option<Vec<_>>>()
        .map(Some)
        .ok_or_else(malformed)
}

/// `reviewOutsideExecution` for `account` on `network`: `Ok(None)` for plain SNIP-12 typed data,
/// the review otherwise. `context` is the invoke route's (`Invoke::reviewed`'s): `trusted` holds
/// the person's contacts, other accounts, watched multisigs and paid recipients, `standing` the
/// allowance log (the extension reads it only at [`Stage::Queue`]; refusals never depend on it).
///
/// Refuses a malformed outside execution as INVALID_REQUEST_PAYLOAD (114), and a call to the
/// account itself, or at [`Stage::Sign`] a payee or grantee that mimics a trusted address, as
/// UNKNOWN_ERROR (163), the code the extension's sentences reach a page as. Run it when queuing
/// and again before signing: the trusted set can grow while the card is open.
pub fn review_outside_execution(
    typed: &CheckedTypedData,
    network: NetworkId,
    account: &Felt,
    context: &ReviewContext,
    stage: Stage,
) -> Result<Option<OutsideExecutionReview>, WalletRpcError> {
    let Some(calls) = outside_execution_calls(typed.value())? else {
        return Ok(None);
    };
    // `refuseOnAccountSelfCall`: felts compare by value, so no spelling slips past.
    if calls.iter().any(|call| call.contract_address == *account) {
        return Err(WalletRpcError::unknown_error());
    }
    // `refuseOnPoisonedRecipient` at signing: the batch review's own rule, so a lookalike payee,
    // or a grant's lookalike spender or operator, is refused here as on the invoke route.
    if stage == Stage::Sign
        && refuse_poisoned(account, &calls, &context.known, &[], context.trusted).is_err()
    {
        return Err(WalletRpcError::unknown_error());
    }
    let reviewed = verify_calls_for_card(network, account, &calls, context);
    let flags = batch_flags(&reviewed).into_iter().cloned().collect();
    let summaries = iter::once(describe_typed_data(typed.value()))
        .chain(reviewed.into_iter().map(|call| call.summary))
        .collect();
    Ok(Some(OutsideExecutionReview {
        calls,
        flags,
        summaries,
    }))
}

#[cfg(test)]
#[path = "outside_execution_tests.rs"]
mod tests;
