//! The activity rows the extension writes for the wallet's own STRK20 operations:
//! `strk20-wallet-execution.ts` `activitySummary` and `otherParty`, over `strk20-activity.ts`.
//! The texts are exact, not paraphrased: the extension's pending-registration guard matches on
//! them, and a row reads the same on either app.

use wallet_core::activity::store::{kind_text, Entry};
use wallet_core::catalog::TokenInfo;
use wallet_core::history::activity::ActivityKind;
use wallet_core::js::felt::address_text;
use wallet_core::send::invoke::{activity_origin, ActivityAsset, Invoke};
use wallet_core::Felt;

use crate::{felt, NetworkId};

/// `STRK20_REGISTRATION_SUMMARY`: a registration's row, dapp-initiated ones included.
pub(super) const REGISTRATION: &str = "Activate private balances";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    /// A deposit; `activates` when it registers in the same transaction (a first shield).
    Shield {
        activates: bool,
    },
    PrivateSend,
    Unshield,
}

/// A dapp's private invoke (`strk20-approval-execution.ts`): the origin as `activityOrigin` cuts
/// it and the batch's action count. It names no amount, token or payee.
pub(super) fn private_invoke(origin: &str, actions: usize) -> String {
    let plural = if actions == 1 { "" } else { "s" };
    format!(
        "{} submitted a private transaction ({actions} action{plural})",
        activity_origin(origin)
    )
}

/// The pending row of a write a relay accepted: the wallet's own, its fee paid by the relay.
/// Its text and value come from the caller.
pub(super) fn relayed(account_id: &str, network: NetworkId, hash: &str, unix_ms: u64) -> Entry {
    Entry {
        account_id: account_id.to_owned(),
        hash: hash.to_owned(),
        network_id: network.catalog_id().into(),
        kind: kind_text(ActivityKind::Invoke).into(),
        status: "pending".into(),
        summary: String::new(),
        submitted_at: unix_ms,
        origin: Some("wallet".into()),
        fee_payer: Some("sponsor".into()),
        amount: None,
        counterparty: None,
        direction: None,
        failure_notice: None,
        relay: None,
        fee_paid: None,
        finalized_on_l1: None,
        not_found_count: None,
        seen_on_chain: None,
        submitted_price: None,
        token: None,
        token_address: None,
        user_fee: None,
    }
}

/// One operation's row: its text, the amount as the person entered it, the token, and the
/// other party when the operation pays someone other than the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Row {
    pub summary: String,
    pub amount: String,
    pub symbol: String,
    pub token_address: Felt,
    pub counterparty: Option<Felt>,
}

/// The row for `operation` of `amount` (the entered text) `token` from `own` to `recipient`.
/// A shield or unshield to someone else names them: "Unshield 5 STRK" beside a payment to a
/// friend reads as a move between the owner's own balances (Sherlock 201).
pub(super) fn row(
    operation: Operation,
    amount: &str,
    token: &TokenInfo,
    token_address: Felt,
    recipient: Felt,
    own: Felt,
) -> Row {
    let value = format!("{amount} {}", token.symbol);
    let counterparty = (recipient != own).then_some(recipient);
    let payee = counterparty
        .map(|payee| format!(" to {}", address_text(&felt::canonical(&payee))))
        .unwrap_or_default();
    let summary = match operation {
        Operation::PrivateSend => format!("Send {value} privately"),
        Operation::Shield { activates: true } => format!("{REGISTRATION} and shield {value}"),
        Operation::Shield { activates: false } => format!("Shield {value}{payee}"),
        Operation::Unshield => format!("Unshield {value}{payee}"),
    };
    Row {
        summary,
        amount: amount.to_owned(),
        symbol: token.symbol.clone(),
        token_address,
        counterparty,
    }
}

impl Row {
    /// Names this row on a reviewed batch the send plan will record.
    pub fn apply(&self, invoke: Invoke) -> Invoke {
        let invoke = invoke
            .with_activity_summary(&self.summary)
            .with_activity_asset(ActivityAsset {
                amount: Some(self.amount.clone()),
                symbol: self.symbol.clone(),
                token_address: self.token_address,
            });
        match self.counterparty {
            Some(payee) => invoke.with_activity_counterparty(payee),
            None => invoke,
        }
    }

    /// Fills a row recorded outside the send plan (a sponsored or relayed write), spelled as the
    /// plan spells its own.
    pub fn fill(self, entry: &mut Entry) {
        entry.summary = self.summary;
        entry.amount = Some(self.amount);
        entry.token = Some(self.symbol);
        entry.token_address = Some(felt::canonical(&self.token_address));
        entry.counterparty = self.counterparty.map(|payee| felt::canonical(&payee));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: Felt = Felt::from_hex_unchecked("0x123");
    const FRIEND: Felt = Felt::from_hex_unchecked("0xabc");
    const FRIEND_TEXT: &str = "0x0000000000000000000000000000000000000000000000000000000000000abc";

    fn strk() -> TokenInfo {
        crate::networks::info(crate::NetworkId::Mainnet)
            .tokens
            .iter()
            .find(|token| token.symbol == "STRK")
            .cloned()
            .expect("the bundled catalog lists STRK")
    }

    fn summary(operation: Operation, recipient: Felt) -> (String, Option<Felt>) {
        let row = row(operation, "5.0", &strk(), Felt::ONE, recipient, OWN);
        assert_eq!((row.amount.as_str(), row.symbol.as_str()), ("5.0", "STRK"));
        (row.summary, row.counterparty)
    }

    // Texts from `strk20-wallet-execution.ts` `activitySummary` (Bramble main, 2026-12-03).
    #[test]
    fn rows_read_as_the_extension_writes_them() {
        let shield = Operation::Shield { activates: false };
        let cases = [
            (shield, OWN, "Shield 5.0 STRK".to_owned(), None),
            (
                shield,
                FRIEND,
                format!("Shield 5.0 STRK to {FRIEND_TEXT}"),
                Some(FRIEND),
            ),
            (
                Operation::Shield { activates: true },
                OWN,
                "Activate private balances and shield 5.0 STRK".to_owned(),
                None,
            ),
            (
                Operation::Unshield,
                OWN,
                "Unshield 5.0 STRK".to_owned(),
                None,
            ),
            (
                Operation::Unshield,
                FRIEND,
                format!("Unshield 5.0 STRK to {FRIEND_TEXT}"),
                Some(FRIEND),
            ),
            (
                Operation::PrivateSend,
                FRIEND,
                "Send 5.0 STRK privately".to_owned(),
                Some(FRIEND),
            ),
        ];
        for (operation, recipient, text, counterparty) in cases {
            assert_eq!(summary(operation, recipient), (text, counterparty));
        }
    }

    // `strk20-approval-execution.ts`: "<activityOrigin(origin)> submitted a private transaction
    // (N action(s))".
    #[test]
    fn a_private_invoke_row_counts_its_actions() {
        let site = "https://app.example";
        assert_eq!(
            private_invoke(site, 1),
            "https://app.example submitted a private transaction (1 action)"
        );
        assert_eq!(
            private_invoke(site, 3),
            "https://app.example submitted a private transaction (3 actions)"
        );
    }

    #[test]
    fn a_first_shield_row_starts_with_the_registration_text() {
        let (text, _) = summary(Operation::Shield { activates: true }, OWN);
        assert!(text.starts_with(&format!("{REGISTRATION} and shield ")));
    }
}
