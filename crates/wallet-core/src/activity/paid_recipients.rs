//! Recipients this wallet has itself paid (the extension's `walletPaidRecipients`, audit #163),
//! which widen the address-poisoning check beyond the address book: a lookalike of an unsaved
//! exchange deposit address is as dangerous as a lookalike of a saved contact.
//!
//! Trust boundary: only rows with `origin: "wallet"` count. The wallet writes that marker when it
//! broadcast the transaction itself; rows merged from chain history never carry it. Trusting a
//! chain-discovered counterparty would be worse than useless: a planted "Sent 0 to L" row would
//! make the lookalike L trusted and flag the genuine recipient. Legacy rows without the marker
//! contribute nothing. How many recipients to keep is the wallet's policy, passed in.

use super::store::Entry;
use super::ActivityLog;
use crate::felt;
use crate::js::felt::canonical_felt;
use crate::Felt;

/// The distinct counterparties of `network_id`'s wallet-origin rows in `entries`, newest first by
/// submission time, at most `cap`. Any kind counts (ERC20 and NFT sends, single-payment multisig
/// intents) since `origin` is writer-controlled. A row without a non-zero felt counterparty
/// (`canonicalFelt`, so any `BigInt` spelling) is skipped, never trusted.
pub fn wallet_paid_recipients(entries: &[Entry], network_id: &str, cap: usize) -> Vec<Felt> {
    let mut newest_first: Vec<&Entry> = entries
        .iter()
        .filter(|entry| entry.network_id == network_id && entry.origin.as_deref() == Some("wallet"))
        .collect();
    newest_first.sort_by_key(|entry| std::cmp::Reverse(entry.submitted_at));
    let mut paid: Vec<Felt> = Vec::new();
    for entry in newest_first {
        if paid.len() >= cap {
            break;
        }
        let address = entry
            .counterparty
            .as_deref()
            .and_then(canonical_felt)
            .and_then(|text| felt::parse_non_zero(&text));
        if let Some(address) = address.filter(|address| !paid.contains(address)) {
            paid.push(address);
        }
    }
    paid
}

impl ActivityLog<'_> {
    /// [`wallet_paid_recipients`] over every scope of the log. An unreadable log reads as empty
    /// (see `store`), so it contributes nothing.
    pub fn wallet_paid_recipients(&mut self, network_id: &str, cap: usize) -> Vec<Felt> {
        let entries: Vec<Entry> = self.load_log().scopes.into_values().flatten().collect();
        wallet_paid_recipients(&entries, network_id, cap)
    }
}

#[cfg(test)]
#[path = "paid_recipients_tests.rs"]
mod tests;
