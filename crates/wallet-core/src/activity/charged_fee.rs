//! What a confirmed gasless transaction actually charged (audit A21; the extension's
//! `gasless-charged-fee.ts`, `gasless-charged-activity.ts` and `activity.ts`'s `chargedFee`).
//!
//! A gasless row is recorded with the fee transfer the user signed, which is a cap: the
//! paymaster's forwarder pays the real fee on and sends the rest back in the same transaction. Once
//! a row this wallet submitted is accepted, its receipt's events (`send::receipt_events`) are read
//! once, and a proven charge replaces the row's `userFee.amount` and the fee in its summary,
//! together. The row is marked read (`chargedFeeRead`) whenever a receipt was found, proven or not;
//! a failed or missing read records nothing, so it is read again on a later pass.
//!
//! Fails closed: an unproven charge, a network without a forwarder, a fee token the wallet has no
//! decimals for, or a summary not exactly the one `gaslessFeeSummary` wrote for the signed fee all
//! leave the signed cap. The receipt's own fee (`feePaid`) is the relayer's and never lands on a
//! gasless row (`detail::wants_fee`), even when the slow pass backfills it for its charge, which
//! the extension does not hold to (its `knownExtensionBug`).

use super::detail::gasless_fee_summary;
use super::store::{parse_status, valid, ActivityLog, Entry};
use crate::felt;
use crate::history::activity_rules::{user_fee, user_fee_json};
use crate::history::transfer_event::{transfer_parties, TRANSFER_EVENT_KEY};
use crate::js::felt::{canonical_felt, same_felt};
use crate::js::json::JsValue;
use crate::send::invoke::clamp_activity_summary;
use crate::send::judge::TxStatus;
use crate::send::receipt_events::ReceiptEvent;
use crate::send::u256::U256;
use crate::Felt;

/// A charge a receipt proved (`ActivityOutcome.chargedFee`): the amount in the fee token's base
/// units, as decimal text, and the row's summary rewritten for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargedFee {
    pub amount: String,
    pub summary: String,
}

// What one event moves from `from` to `to` in `token`: zero unless it is that token's
// well-formed `Transfer` between exactly those two parties.
fn moved_between(event: &ReceiptEvent, token: &str, from: &str, to: &str) -> U256 {
    let texts = |list: &[String]| -> Vec<JsValue> {
        list.iter()
            .map(|text| JsValue::String(text.clone()))
            .collect()
    };
    let transfer = same_felt(&event.from_address, token)
        && event
            .keys
            .first()
            .is_some_and(|key| same_felt(key, TRANSFER_EVENT_KEY));
    match transfer_parties(&texts(&event.keys), &texts(&event.data)) {
        Some(parties)
            if transfer && same_felt(&parties.from, from) && same_felt(&parties.to, to) =>
        {
            U256 {
                low: parties.amount.0,
                high: parties.amount.1,
            }
        }
        _ => U256::ZERO,
    }
}

/// `chargedGaslessFee`: the charge in the gas token's base units, or `None` when the events do
/// not prove one. `cap` is the signed fee transfer's amount (decimal). A charge is proven only
/// when the gas token's own `Transfer`s show `account` sending `forwarder` exactly the cap, and
/// what the forwarder sent back leaves a positive amount no larger than it.
pub fn charged_gasless_fee(
    account: &str,
    cap: &str,
    events: &[ReceiptEvent],
    forwarder: &str,
    gas_token: &str,
) -> Option<U256> {
    // A total past 2^256 is above any cap, so it proves nothing either way.
    let total = |from: &str, to: &str| {
        events.iter().try_fold(U256::ZERO, |sum, event| {
            sum.checked_add(moved_between(event, gas_token, from, to))
        })
    };
    let cap = U256::from_decimal(cap)?;
    let paid = total(account, forwarder)?;
    if cap == U256::ZERO || paid != cap {
        return None;
    }
    let charged = paid.checked_sub(total(forwarder, account)?)?;
    (charged > U256::ZERO && charged <= cap).then_some(charged)
}

/// `chargedGaslessSummary`: the summary a gasless row gets when its fee is `charged`, or `None`
/// when `summary` is not exactly what `gaslessFeeSummary` wrote for the signed fee (`amount` base
/// units of `token` at `decimals`): a clamped, legacy or foreign summary is never rewritten.
pub fn charged_gasless_summary(
    summary: &str,
    amount: &str,
    decimals: u8,
    token: &str,
    charged: &U256,
) -> Option<String> {
    let signed = U256::from_decimal(amount)?;
    let base = summary.strip_suffix(&gasless_fee_summary("", &signed, decimals, token))?;
    (gasless_fee_summary(base, &signed, decimals, token) == summary)
        .then(|| gasless_fee_summary(base, charged, decimals, token))
}

/// `wantsChargedFee`: a gasless row this wallet submitted, at `status` accepted, whose receipt
/// has not been read for its charge yet.
pub fn wants_charged_fee(entry: &Entry, status: TxStatus) -> bool {
    entry.origin.as_deref() == Some("wallet")
        && entry.user_fee.is_some()
        && entry.charged_fee_read != Some(true)
        && status == TxStatus::Accepted
}

// `wants_charged_fee` at the row's stored status.
pub(super) fn wanted(entry: &Entry) -> bool {
    parse_status(&entry.status).is_some_and(|status| wants_charged_fee(entry, status))
}

/// `chargedFeeFor`: the charge `events` (the row's receipt) prove for a gasless row, with the
/// pinned `forwarder` of the row's network (`None` where it has none) and `decimals_of` the fee
/// token's address on that network (the wallet's own tokens).
pub fn charged_fee_for(
    entry: &Entry,
    events: &[ReceiptEvent],
    forwarder: Option<&str>,
    decimals_of: impl Fn(&str) -> Option<u8>,
) -> Option<ChargedFee> {
    let fee = user_fee(entry.user_fee.as_ref()?)?;
    let forwarder = forwarder?;
    // An account id is `<networkId>:<address>`; `store::valid` holds that shape.
    let account = canonical_felt(entry.account_id.get(entry.network_id.len() + 1..)?)?;
    let decimals = decimals_of(&fee.token_address)?;
    let charged =
        charged_gasless_fee(&account, &fee.amount, events, forwarder, &fee.token_address)?;
    let summary =
        charged_gasless_summary(&entry.summary, &fee.amount, decimals, &fee.token, &charged)?;
    Some(ChargedFee {
        amount: charged.to_decimal(),
        summary,
    })
}

/// `applyOutcome`'s `chargedFeeRead` and `chargedFee`: `read` marks the row read for good; a
/// charge lands only as a positive decimal no larger than the stored `userFee.amount`, with its
/// summary clamped, both together, and only when the row still validates.
pub fn merge_charged_fee(entry: &mut Entry, charged: Option<&ChargedFee>, read: bool) {
    if read {
        entry.charged_fee_read = Some(true);
    }
    let Some(charged) = charged else {
        return;
    };
    let Some(mut fee) = entry.user_fee.as_ref().and_then(user_fee) else {
        return;
    };
    let digits = charged.amount.as_bytes();
    let positive = digits.first().is_some_and(|d| (b'1'..=b'9').contains(d))
        && digits.iter().all(u8::is_ascii_digit);
    // Both are canonical decimals, so the longer is the larger.
    if !positive || (digits.len(), digits) > (fee.amount.len(), fee.amount.as_bytes()) {
        return;
    }
    let mut next = entry.clone();
    next.summary = clamp_activity_summary(&charged.summary);
    fee.amount = charged.amount.clone();
    next.user_fee = Some(user_fee_json(&fee));
    if valid(&next, &next.account_id) {
        *entry = next;
    }
}

impl ActivityLog<'_> {
    /// Whether a row for `hash` in the scope still wants its charged fee read.
    pub fn wants_charged_fee(&mut self, account_id: &str, hash: &Felt) -> bool {
        self.list(account_id)
            .iter()
            .any(|e| felt::parse(&e.hash).as_ref() == Some(hash) && wanted(e))
    }

    /// Records what the receipt `events` of `hash` prove on every row for it that wants its
    /// charged fee (`charged_fee_for`, then `merge_charged_fee`, marked read); returns whether
    /// any row changed and the file was written.
    pub fn record_charged_fee(
        &mut self,
        account_id: &str,
        hash: &Felt,
        events: &[ReceiptEvent],
        forwarder: Option<&str>,
        decimals_of: impl Fn(&str) -> Option<u8>,
    ) -> bool {
        let mut log = self.load_log();
        let Some(entries) = log.scopes.get_mut(account_id) else {
            return false;
        };
        let mut changed = false;
        for entry in entries
            .iter_mut()
            .filter(|e| felt::parse(&e.hash).as_ref() == Some(hash) && wanted(e))
        {
            let charged = charged_fee_for(entry, events, forwarder, &decimals_of);
            merge_charged_fee(entry, charged.as_ref(), true);
            changed = true;
        }
        changed && self.save_log(&log)
    }
}

#[cfg(test)]
#[path = "charged_fee_tests.rs"]
mod tests;
