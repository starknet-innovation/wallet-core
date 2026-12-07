//! The public-state reads and policy for a private spend.

use std::collections::VecDeque;

use wallet_core::accounts::advisory::foreign_registration;
use wallet_core::catalog::TokenInfo;
use wallet_core::privacy::config::Route;
use wallet_core::privacy::types::{PrivacyRegistration, PrivacyState};
use wallet_core::send::calls::{
    parse_token_amount, transfer_flags, validate_recipient, ReviewFlag,
};
use wallet_core::send::judge::{self, ClassValue};
use wallet_core::send::plan_probe::GET_PUBLIC_KEY;
use wallet_core::send::proof_relay::FeeWithdrawal;
use wallet_core::send::{rpc_bodies, u256::U256};
use wallet_core::Felt;

use super::proof_steps::{Strk20ProofError, Strk20ProofPurpose};
use super::spend_spender::Spender;
use super::spend_types::{Strk20SpendError as Error, Strk20SpendKind};
use super::types::PrivacyError;
use crate::{felt, networks, NetworkId, WalletCore};

pub(super) struct Spend {
    pub kind: Strk20SpendKind,
    pub token_address: Felt,
    pub token: TokenInfo,
    pub amount: u128,
    /// The amount as the person entered it, for the activity row.
    pub entered: String,
    pub recipient: Felt,
    pub strk: Felt,
    pub sender_key: Felt,
}

pub(super) fn token(network: NetworkId, address: Felt) -> Result<TokenInfo, Error> {
    networks::info(network)
        .tokens
        .iter()
        .find(|token| felt::parse_non_zero(&token.address) == Some(address))
        .cloned()
        .or_else(|| {
            networks::registry()
                .tokens
                .iter()
                .find(|token| {
                    token.network_id == network.catalog_id()
                        && felt::parse_non_zero(&token.address) == Some(address)
                })
                .map(|token| TokenInfo {
                    address: felt::canonical(&address),
                    decimals: token.decimals,
                    name: token.name.clone(),
                    symbol: token.symbol.clone(),
                })
        })
        .ok_or(Error::UnknownToken)
}

impl Spend {
    pub fn new(
        core: &WalletCore,
        spender: &Spender,
        route: &Route,
        kind: Strk20SpendKind,
        token_address: &str,
        amount: &str,
        recipient: &str,
    ) -> Result<Self, Error> {
        let entered = wallet_core::js::num::js_trim(amount).to_owned();
        let recipient = validate_recipient(recipient)
            .filter(|recipient| *recipient != Felt::ZERO)
            .ok_or(Error::InvalidRecipient)?;
        let token_address = felt::parse_non_zero(token_address).ok_or(Error::UnknownToken)?;
        let token = token(spender.network(), token_address)?;
        let amount = parse_token_amount(amount, token.decimals)
            .map_err(|reason| Error::InvalidAmount { reason })?;
        if amount.high != 0 {
            return Err(Error::AmountOutsideRange);
        }
        let strk = wallet_core::portfolio::registry::strk_address(networks::all())
            .and_then(felt::parse_non_zero)
            .ok_or(Error::UnknownToken)?;
        let key = spender
            .viewing_key(
                core,
                &networks::info(spender.network()).chain_id,
                &felt::canonical(&route.pool),
            )
            .ok_or(PrivacyError::Locked)?;
        let sender_key = wallet_core::stark_public_key(&key)
            .ok()
            .and_then(|key| felt::parse_non_zero(&key))
            .ok_or(Strk20ProofError::RegistrationUnchecked)?;
        let spend = Self {
            kind,
            token_address,
            token,
            amount: amount.low,
            entered,
            recipient,
            strk,
            sender_key,
        };
        spend.check_recipient(core, spender)?;
        Ok(spend)
    }

    pub fn check_recipient(&self, core: &WalletCore, spender: &Spender) -> Result<(), Error> {
        let trusted = core
            .trusted_recipients(spender.network())
            .map_err(|error| Strk20ProofError::Send { error })?;
        if transfer_flags(&self.recipient, &spender.address(), &trusted, &[])
            .contains(&ReviewFlag::AddressPoisoning)
        {
            return Err(Error::PoisonedRecipient);
        }
        Ok(())
    }

    pub fn affordable(
        &self,
        network: NetworkId,
        state: &PrivacyState,
        fee: Option<FeeWithdrawal>,
    ) -> Result<u128, Error> {
        let short = |token: &TokenInfo| Error::InsufficientFunds {
            token_symbol: token.symbol.clone(),
        };
        if state.registration != PrivacyRegistration::Registered {
            return Err(Error::SenderUnregistered);
        }
        let balance = |address| {
            state
                .balances
                .iter()
                .find(|row| felt::parse_non_zero(&row.token_address) == Some(address))
                .and_then(|row| U256::from_decimal(&row.balance))
                .unwrap_or(U256::ZERO)
        };
        let mut required = U256::from_u128(self.amount);
        if let Some(fee) = fee {
            let amount = U256::from_u128(fee.amount);
            // Stricter than the extension, which compares the amount alone: the relay takes its
            // fee from the same private balance, so a proof without it would only be refused.
            if fee.token == self.token_address {
                required = required
                    .checked_add(amount)
                    .ok_or_else(|| short(&self.token))?;
            } else if balance(fee.token) < amount {
                return Err(short(&token(network, fee.token)?));
            }
        }
        if balance(self.token_address) < required {
            return Err(short(&self.token));
        }
        felt::parse(&state.pool_fee_fri)
            .and_then(|value| u128::try_from(value).ok())
            .ok_or_else(|| Strk20ProofError::ServiceUnavailable.into())
    }
}

#[derive(Clone, Copy)]
pub(super) enum PublicRead {
    Deployment,
    Sender(Option<u64>),
    Recipient(Option<u64>),
}

pub(super) fn public_reads(spend: &Spend, block: Option<u64>) -> VecDeque<PublicRead> {
    let mut reads = VecDeque::from([PublicRead::Deployment, PublicRead::Sender(None)]);
    if spend.kind == Strk20SpendKind::PrivateSend {
        reads.push_back(PublicRead::Recipient(None));
    }
    if block.is_some() {
        reads.push_back(PublicRead::Sender(block));
        if spend.kind == Strk20SpendKind::PrivateSend {
            reads.push_back(PublicRead::Recipient(block));
        }
    }
    reads
}

impl PublicRead {
    pub fn request(
        self,
        id: u64,
        spend: &Spend,
        sender: Felt,
        route: &Route,
    ) -> Result<(String, Strk20ProofPurpose), Error> {
        let (address, block) = match self {
            Self::Deployment => {
                return Ok((
                    rpc_bodies::class_hash_at(id, &sender),
                    Strk20ProofPurpose::Readiness,
                ))
            }
            Self::Sender(block) => (sender, block),
            Self::Recipient(block) => (spend.recipient, block),
        };
        let selector = felt::parse(GET_PUBLIC_KEY).ok_or(Strk20ProofError::Refused)?;
        let body = match block {
            Some(block) => {
                rpc_bodies::call_at_number(id, &route.pool, &selector, &[address], block)
            }
            None => rpc_bodies::call(id, &route.pool, &selector, &[address]),
        };
        Ok((body, Strk20ProofPurpose::Registration))
    }

    pub fn accept(
        self,
        id: u64,
        body: &str,
        sender_key: Felt,
        recipient_key: &mut Option<Felt>,
    ) -> Result<(), Error> {
        let answer = judge::answer(body, id);
        if matches!(self, Self::Deployment) {
            return match judge::class_value(answer) {
                ClassValue::Class(_) => Ok(()),
                ClassValue::Undeployed => Err(Error::AccountUndeployed),
                _ => Err(Strk20ProofError::ServiceUnavailable.into()),
            };
        }
        match (self, judge::call_felts(answer).as_deref()) {
            (Self::Sender(_), Ok([key])) if foreign_registration(key, &sender_key) => {
                Err(Strk20ProofError::OtherWallet.into())
            }
            (Self::Sender(_), Ok([key])) if *key == sender_key => Ok(()),
            (Self::Sender(_), Ok([_])) => Err(Error::SenderUnregistered),
            (Self::Sender(_), _) => Err(Strk20ProofError::RegistrationUnchecked.into()),
            (Self::Recipient(_), Ok([key]))
                if recipient_key.is_some_and(|expected| expected != *key) =>
            {
                Err(Error::ReviewChanged)
            }
            (Self::Recipient(_), Ok([key])) if *key == Felt::ZERO => {
                Err(Error::RecipientUnregistered)
            }
            (Self::Recipient(_), Ok([key])) => {
                *recipient_key = Some(*key);
                Ok(())
            }
            _ => Err(Strk20ProofError::ServiceUnavailable.into()),
        }
    }
}
