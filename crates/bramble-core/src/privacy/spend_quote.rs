//! The independent price reference and frozen relay review.

use std::collections::VecDeque;

use wallet_core::catalog::TokenInfo;
use wallet_core::portfolio::model::DisplayCurrency;
use wallet_core::portfolio::prices::{PriceBook, PriceOutcome, PricePlan, PriceRequest, PriceView};
use wallet_core::portfolio::wire::HttpOutcome;
use wallet_core::privacy::proof::ReviewedAction;
use wallet_core::send::calls::format_token_amount;
use wallet_core::send::proof_relay::FeeWithdrawal;
use wallet_core::send::u256::U256;
use wallet_core::Felt;

use super::spend_checks::Spend;
use super::spend_types::{Strk20SpendKind, Strk20SpendReview};
use crate::clock::ClockReading;
use crate::{felt, NetworkId, PORTFOLIO_POLICY};

pub(super) const REVIEW_MS: u64 = 300_000;
const CONVERSION_CEILING_MULTIPLIER: u64 = 2;

pub(super) struct Frozen {
    pub fee: FeeWithdrawal,
    pub pool_fee: u128,
    pub recipient_key: Option<Felt>,
    pub quoted_at: ClockReading,
}

impl Frozen {
    pub fn live(&self, now: &ClockReading) -> bool {
        now.elapsed_since(&self.quoted_at.boot_id, self.quoted_at.monotonic_ms)
            .is_some_and(|elapsed| elapsed < REVIEW_MS)
    }

    pub fn review(&self, account_id: &str, spend: &Spend, fee: &TokenInfo) -> Strk20SpendReview {
        Strk20SpendReview {
            account_id: account_id.to_owned(),
            kind: spend.kind,
            recipient: felt::canonical(&spend.recipient),
            token_address: felt::canonical(&spend.token_address),
            token_symbol: spend.token.symbol.clone(),
            amount: display(spend.amount, &spend.token),
            fee_recipient: felt::canonical(&self.fee.recipient),
            fee_token_address: felt::canonical(&self.fee.token),
            fee_symbol: fee.symbol.clone(),
            fee_amount: display(self.fee.amount, fee),
            withdrawal_is_public: spend.kind == Strk20SpendKind::Unshield,
            fee_reveals_sent_asset: spend.kind == Strk20SpendKind::PrivateSend
                && self.fee.token == spend.token_address
                && self.fee.amount != 0,
            expires_at_ms: self.quoted_at.monotonic_ms.saturating_add(REVIEW_MS),
        }
    }

    pub fn actions(&self, spend: &Spend) -> Vec<ReviewedAction> {
        let token = spend.token_address;
        let amount = Felt::from(spend.amount);
        let recipient = spend.recipient;
        let action = match spend.kind {
            Strk20SpendKind::PrivateSend => ReviewedAction::Transfer {
                token,
                recipient,
                amount,
            },
            Strk20SpendKind::Unshield => ReviewedAction::Withdraw {
                token,
                recipient,
                amount,
            },
        };
        vec![
            action,
            ReviewedAction::Withdraw {
                token: self.fee.token,
                recipient: self.fee.recipient,
                amount: Felt::from(self.fee.amount),
            },
        ]
    }
}

fn display(value: u128, token: &TokenInfo) -> String {
    format_token_amount(&U256::from_u128(value), token.decimals)
}

pub(super) struct PriceReads {
    book: PriceBook,
    addresses: Vec<String>,
    pub requests: VecDeque<PriceRequest>,
    pub outcomes: Vec<PriceOutcome>,
    started_ms: u64,
}

impl PriceReads {
    pub fn new(strk: &TokenInfo, preferred: &TokenInfo, now: u64) -> Option<Self> {
        let book = PriceBook::new(None, PORTFOLIO_POLICY);
        let addresses = vec![strk.address.clone(), preferred.address.clone()];
        let PricePlan::Fetch { requests } = book.plan(
            NetworkId::Mainnet,
            addresses.clone(),
            DisplayCurrency::Usd,
            now as f64,
            false,
        ) else {
            return None;
        };
        Some(Self {
            book,
            addresses,
            requests: requests.into(),
            outcomes: Vec::new(),
            started_ms: now,
        })
    }

    pub fn accept(&mut self, request: PriceRequest, status: u16, body: Vec<u8>) {
        if body.len() as u64 <= request.request.max_body_bytes {
            self.outcomes.push(PriceOutcome {
                address: request.address,
                outcome: HttpOutcome {
                    status,
                    body: Some(body),
                    timed_out: false,
                    retry_after: None,
                },
            });
        }
    }

    pub fn ceiling(mut self, strk: &TokenInfo, token: &TokenInfo, pool_fee: u128) -> Option<u128> {
        let snapshot = self.book.apply(
            NetworkId::Mainnet,
            self.addresses,
            DisplayCurrency::Usd,
            self.outcomes,
            self.started_ms as f64,
        );
        converted_ceiling(&snapshot, strk, token, pool_fee)
    }
}

fn converted_ceiling(
    snapshot: &PriceView,
    strk: &TokenInfo,
    token: &TokenInfo,
    pool_fee: u128,
) -> Option<u128> {
    if snapshot.stale || snapshot.as_of_ms.is_none() || strk.decimals > 36 || token.decimals > 36 {
        return None;
    }
    let scaled = |address: &str| {
        let price = (snapshot.price(address)? * 1_000_000.0).round();
        (price > 0.0 && price <= (1u64 << 53) as f64).then_some(price as u64)
    };
    let mut numerator = U256::product(pool_fee, u128::from(scaled(&strk.address)?));
    for _ in strk.decimals..token.decimals {
        numerator = numerator.checked_mul_small(10)?;
    }
    let (mut reference, _) = numerator.checked_div_rem_small(scaled(&token.address)?)?;
    for _ in token.decimals..strk.decimals {
        (reference, _) = reference.checked_div_rem_small(10)?;
    }
    let ceiling = reference.checked_mul_small(CONVERSION_CEILING_MULTIPLIER)?;
    (ceiling.high == 0 && ceiling.low > 0).then_some(ceiling.low)
}
