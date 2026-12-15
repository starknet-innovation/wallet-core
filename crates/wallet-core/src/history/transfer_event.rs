//! ERC-20 `Transfer` events, ported from `history/tx-history.ts`: the parties and amount of one
//! (`readTransferParties`), and the transfer relative to an account (`decodeTransferEvent`).

use super::activity::DecodedTransfer;
use crate::js::felt::{
    canonical_felt, is_stark_field_element, same_felt, same_felt_value, uint256_felts,
};
use crate::js::json::JsValue;
use crate::js::num::is_safe_integer;

/// `TRANSFER_EVENT_KEY = hash.getSelectorFromName("Transfer")`; checked by `kms::selector`
/// in the tests.
pub const TRANSFER_EVENT_KEY: &str =
    "0x99cd8bde557814842a3121e8ddfd433a539b8c9f14bf31ebf108d12e6196e9";

/// One `Transfer`'s sender and receiver (canonical felts) and its amount as `(low, high)` limbs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferParties {
    pub from: String,
    pub to: String,
    pub amount: (u128, u128),
}

/// `readTransferParties`: the parties and amount of a `Transfer` event's `keys` and `data`, in
/// the Cairo 1 layout (parties indexed in `keys`) or the legacy one (all in `data`). `None` when
/// a party is not a field element or the amount is not two limbs below 2^128. The event key is
/// the caller's to check; a zero amount is kept.
pub fn transfer_parties(keys: &[JsValue], data: &[JsValue]) -> Option<TransferParties> {
    let indexed = keys.len() >= 3;
    let (raw_from, raw_to) = if indexed {
        (keys.get(1), keys.get(2))
    } else {
        (data.first(), data.get(1))
    };
    let (low, high) = if indexed {
        (data.first(), data.get(1))
    } else {
        (data.get(2), data.get(3))
    };
    let amount = uint256_felts(low, high)?;
    let from = canonical_felt(raw_from?.as_str()?)?;
    let to = canonical_felt(raw_to?.as_str()?)?;
    (is_stark_field_element(&from) && is_stark_field_element(&to)).then_some(TransferParties {
        from,
        to,
        amount,
    })
}

/// `decodeTransferEvent(event, account)`.
pub fn decode_transfer_event(event: &JsValue, account: &str) -> Option<DecodedTransfer> {
    let keys = event.get("keys")?.as_array()?;
    let data = event.get("data")?.as_array()?;
    if !same_felt_value(keys.first(), TRANSFER_EVENT_KEY) {
        return None;
    }
    let TransferParties { from, to, amount } = transfer_parties(keys, data)?;
    // Audit #163: zero in either direction is planted (`transfer_from` of 0 needs no allowance).
    if amount == (0, 0) {
        return None;
    }
    let hash = canonical_felt(event.get("transaction_hash")?.as_str()?)?;
    let block = event
        .get("block_number")?
        .as_f64()
        .filter(|n| is_safe_integer(*n) && *n >= 0.0)?;
    let incoming = if same_felt(&from, account) {
        false
    } else if same_felt(&to, account) {
        true
    } else {
        return None;
    };
    Some(DecodedTransfer {
        amount_raw: crate::rpc::u256_to_decimal(amount.0, amount.1),
        block_number: block as u64,
        counterparty: if incoming { from } else { to },
        incoming,
        hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_key_is_starknet_keccak() {
        assert_eq!(
            crate::felt::canonical(&crate::selector("Transfer")),
            TRANSFER_EVENT_KEY
        );
    }
}
