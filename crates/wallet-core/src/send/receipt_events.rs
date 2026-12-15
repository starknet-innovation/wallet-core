//! The events a succeeded transaction's receipt reports (`transaction-events.ts`
//! `readReceiptEvents`, behind `transaction-fee.ts` `readOwnReceipt`), so the activity log can see
//! what a gasless transaction actually moved (audit A21). Every field is untrusted node output:
//! this only checks the shape, and `activity::charged_fee` decides what an event proves.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::judge::Answer;
use crate::js::felt::{canonical_felt, is_stark_field_element, same_felt};
use crate::Felt;

/// The most events one receipt may carry (`MAX_RECEIPT_EVENTS`); a longer list is dropped whole.
pub const MAX_RECEIPT_EVENTS: usize = 1_000;

/// One event from a receipt (`ReceiptEvent`): the emitting contract as a canonical felt, and its
/// `keys` and `data` as the node spelled them, unparsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptEvent {
    pub data: Vec<String>,
    pub from_address: String,
    pub keys: Vec<String>,
}

fn strings(value: Option<&Value>) -> Option<Vec<String>> {
    value?
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_string))
        .collect()
}

fn event(value: &Value) -> Option<ReceiptEvent> {
    let from_address = canonical_felt(value.get("from_address")?.as_str()?)?;
    if !is_stark_field_element(&from_address) {
        return None;
    }
    Some(ReceiptEvent {
        data: strings(value.get("data"))?,
        from_address,
        keys: strings(value.get("keys"))?,
    })
}

/// The events of a `starknet_getTransactionReceipt` reply for `hash`, or `None` unless the
/// receipt names `hash` as its own, reports `SUCCEEDED` execution, and carries at most
/// [`MAX_RECEIPT_EVENTS`] events, every one well shaped. A reverted transaction's events are
/// not the ones its calls would have emitted, and a list with one bad event is dropped whole
/// rather than partly read.
pub fn receipt_events(answer: Option<&Answer>, hash: &Felt) -> Option<Vec<ReceiptEvent>> {
    let Some(Answer::Result(receipt)) = answer else {
        return None;
    };
    let own = receipt.get("transaction_hash")?.as_str()?;
    if !same_felt(own, &crate::felt::canonical(hash))
        || receipt.get("execution_status")?.as_str()? != "SUCCEEDED"
    {
        return None;
    }
    let events = receipt.get("events")?.as_array()?;
    if events.len() > MAX_RECEIPT_EVENTS {
        return None;
    }
    events.iter().map(event).collect()
}
