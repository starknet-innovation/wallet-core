//! Bramble's public balance and registration checks for a self-paid shield.

use std::collections::VecDeque;

use wallet_core::accounts::advisory::foreign_registration;
use wallet_core::catalog::TokenInfo;
use wallet_core::privacy::{self, config::Route, FeeAnswer};
use wallet_core::send::calls::{
    format_token_amount, parse_token_amount, transfer_flags, ReviewFlag,
};
use wallet_core::send::judge::{self, ClassHashAnswer};
use wallet_core::send::plan_probe::GET_PUBLIC_KEY;
use wallet_core::send::{rpc_bodies, u256::U256};
use wallet_core::{rpc, Felt};

use super::config;
use super::proof_steps::{Strk20ProofError as Refusal, Strk20ProofPurpose as Purpose};
use crate::send::wallet_ext::PlanAccount;
use crate::{felt, networks, WalletCore};

const READ_ID: u64 = 1 << 33;

pub(super) struct Shield {
    pub token: TokenInfo,
    pub token_address: Felt,
    pub strk: Felt,
    pub amount: Felt,
    pub raw: U256,
    /// The amount as the person entered it, for the activity row.
    pub entered: String,
    pub recipient: Felt,
    pub to_self: bool,
    pub own_key: Felt,
}

impl Shield {
    pub fn new(
        core: &WalletCore,
        acting: &PlanAccount,
        route: &Route,
        token: &str,
        amount: &str,
        recipient: Option<&str>,
    ) -> Result<Self, Refusal> {
        let entered = amount;
        let account = acting.account.address;
        let recipient = recipient
            .map(|value| {
                wallet_core::send::calls::validate_recipient(value)
                    .filter(|address| *address != Felt::ZERO)
                    .ok_or(Refusal::InvalidShieldRecipient)
            })
            .transpose()?
            .unwrap_or(account);
        let token_address = felt::parse_non_zero(token).ok_or(Refusal::UnknownShieldToken)?;
        let token = networks::info(acting.network)
            .tokens
            .iter()
            .find(|token| felt::parse_non_zero(&token.address) == Some(token_address))
            .ok_or(Refusal::UnknownShieldToken)?
            .clone();
        let raw = parse_token_amount(amount, token.decimals)
            .map_err(|reason| Refusal::InvalidShieldAmount { reason })?;
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&raw.high.to_be_bytes());
        bytes[16..].copy_from_slice(&raw.low.to_be_bytes());
        let amount = Felt::from_bytes_be(&bytes);
        if amount.to_bytes_be() != bytes {
            return Err(Refusal::ShieldAmountOutsideField);
        }
        let strk = wallet_core::portfolio::registry::strk_address(networks::all())
            .and_then(felt::parse_non_zero)
            .ok_or(Refusal::Refused)?;
        let key = core
            .plan_viewing_key(
                acting.generation,
                &acting.account_id,
                &networks::info(acting.network).chain_id,
                &felt::canonical(&route.pool),
            )
            .map_err(|_| super::types::PrivacyError::Locked)?;
        let own_key = wallet_core::stark_public_key(&key)
            .ok()
            .and_then(|key| felt::parse_non_zero(&key))
            .ok_or(Refusal::RegistrationUnchecked)?;
        let shield = Self {
            token,
            token_address,
            strk,
            amount,
            raw,
            entered: wallet_core::js::num::js_trim(entered).to_owned(),
            recipient,
            to_self: recipient == account,
            own_key,
        };
        shield.check_recipient(core, acting)?;
        Ok(shield)
    }

    pub fn check_recipient(&self, core: &WalletCore, acting: &PlanAccount) -> Result<(), Refusal> {
        let trusted = core
            .trusted_recipients(acting.network)
            .map_err(|_| Refusal::ServiceUnavailable)?;
        if transfer_flags(&self.recipient, &acting.account.address, &trusted, &[])
            .contains(&ReviewFlag::AddressPoisoning)
        {
            return Err(Refusal::PoisonedShieldRecipient);
        }
        Ok(())
    }

    pub fn amount_display(&self) -> String {
        format_token_amount(&self.raw, self.token.decimals)
    }

    pub fn strk_spend(&self, fee: u128) -> Result<U256, Refusal> {
        let deposit = if self.token_address == self.strk {
            self.raw
        } else {
            U256::ZERO
        };
        deposit
            .checked_add(U256::from_u128(fee))
            .ok_or(Refusal::InsufficientShieldBalance)
    }
}

#[derive(Clone, Copy)]
enum Read {
    Deployment,
    Registration,
    Recipient,
    Fee,
    TokenBalance,
    StrkBalance,
}

pub(super) struct CheckRequest {
    pub id: u64,
    pub body: String,
    pub purpose: Purpose,
}

#[derive(Clone, Copy)]
pub(super) struct CheckedShield {
    pub activate: bool,
    pub fee: u128,
    pub recipient_key: Option<Felt>,
    pub remaining_strk: U256,
}

pub(super) struct ShieldChecks {
    reads: VecDeque<Read>,
    id: u64,
    checked: CheckedShield,
    expected: Option<CheckedShield>,
    sponsored: bool,
}

impl ShieldChecks {
    pub fn new(shield: &Shield, expected: Option<CheckedShield>, first_id: u64) -> Self {
        let mut reads = VecDeque::from([Read::Deployment, Read::Registration]);
        if !shield.to_self {
            reads.push_back(Read::Recipient);
        }
        reads.push_back(Read::Fee);
        if shield.token_address != shield.strk {
            reads.push_back(Read::TokenBalance);
        }
        reads.push_back(Read::StrkBalance);
        Self {
            reads,
            id: READ_ID + first_id,
            checked: CheckedShield {
                activate: false,
                fee: 0,
                recipient_key: None,
                remaining_strk: U256::ZERO,
            },
            expected,
            sponsored: false,
        }
    }

    pub fn before_fee(&self) -> bool {
        matches!(self.reads.front(), Some(Read::Fee))
    }

    pub fn sponsor(&mut self, shield: &Shield) {
        self.sponsored = true;
        if shield.token_address != shield.strk {
            self.reads.retain(|read| !matches!(read, Read::StrkBalance));
        }
    }

    pub fn request(
        &self,
        shield: &Shield,
        acting: &PlanAccount,
        route: &Route,
    ) -> Result<Option<CheckRequest>, Refusal> {
        let Some(read) = self.reads.front() else {
            return Ok(None);
        };
        let id = self.id;
        let address = &acting.account.address;
        let (body, purpose) = match read {
            Read::Deployment => (
                rpc_bodies::class_hash_at(id, address),
                Purpose::ShieldDeployment,
            ),
            Read::Registration | Read::Recipient => {
                let subject = if matches!(read, Read::Recipient) {
                    &shield.recipient
                } else {
                    address
                };
                let selector = felt::parse(GET_PUBLIC_KEY).ok_or(Refusal::Refused)?;
                (
                    rpc_bodies::call(id, &route.pool, &selector, &[*subject]),
                    Purpose::Registration,
                )
            }
            Read::Fee => (
                privacy::pool_fee_request(id, &route.pool_address),
                Purpose::PoolFee,
            ),
            Read::TokenBalance | Read::StrkBalance => {
                let token = if matches!(read, Read::StrkBalance) {
                    shield.strk
                } else {
                    shield.token_address
                };
                let body = rpc::balance_of_request(
                    id,
                    &felt::canonical(&token),
                    &felt::canonical(address),
                )
                .map_err(|_| Refusal::Refused)?;
                (body, Purpose::ShieldBalance)
            }
        };
        Ok(Some(CheckRequest { id, body, purpose }))
    }

    pub fn accept(&mut self, shield: &Shield, id: u64, body: &str) -> Result<(), Refusal> {
        if id != self.id {
            return Err(super::types::PrivacyError::OutOfOrder.into());
        }
        let read = self
            .reads
            .pop_front()
            .ok_or(super::types::PrivacyError::OutOfOrder)?;
        match read {
            Read::Deployment => match judge::class_hash(judge::answer(body, id)) {
                ClassHashAnswer::Deployed => {}
                ClassHashAnswer::Undeployed => return Err(Refusal::ShieldAccountUndeployed),
                _ => return Err(Refusal::ServiceUnavailable),
            },
            Read::Registration => {
                let registered =
                    registration(body, id).map_err(|_| Refusal::RegistrationUnchecked)?;
                let activate = registered == Felt::ZERO;
                if self
                    .expected
                    .is_some_and(|expected| expected.activate != activate)
                {
                    return Err(Refusal::ShieldChanged);
                }
                if activate && !shield.to_self {
                    return Err(Refusal::ShieldSenderUnregistered);
                }
                if foreign_registration(&registered, &shield.own_key) {
                    return Err(Refusal::OtherWallet);
                }
                self.checked.activate = activate;
            }
            Read::Recipient => {
                let key = registration(body, id)?;
                if self
                    .expected
                    .is_some_and(|expected| expected.recipient_key != Some(key))
                {
                    return Err(Refusal::ShieldChanged);
                }
                if key == Felt::ZERO {
                    return Err(Refusal::ShieldRecipientUnregistered);
                }
                self.checked.recipient_key = Some(key);
            }
            Read::Fee => {
                self.checked.fee = match privacy::judge_pool_fee(
                    body,
                    id,
                    config::routing().limits.max_pool_fee,
                ) {
                    FeeAnswer::Fee(fee) => fee,
                    FeeAnswer::Retryable => return Err(Refusal::RateLimited),
                    FeeAnswer::Failed => return Err(Refusal::ServiceUnavailable),
                };
                if self
                    .expected
                    .is_some_and(|expected| expected.fee != self.checked.fee)
                {
                    return Err(Refusal::ShieldChanged);
                }
            }
            Read::TokenBalance => {
                if balance(body, id)? < shield.raw {
                    return Err(Refusal::InsufficientShieldBalance);
                }
            }
            Read::StrkBalance => {
                self.checked.remaining_strk = balance(body, id)?
                    .checked_sub(if self.sponsored {
                        shield.raw
                    } else {
                        shield.strk_spend(self.checked.fee)?
                    })
                    .ok_or(Refusal::InsufficientShieldBalance)?;
            }
        }
        self.id += 1;
        Ok(())
    }

    pub fn finish(self) -> CheckedShield {
        self.checked
    }
}

fn registration(body: &str, id: u64) -> Result<Felt, Refusal> {
    match judge::call_felts(judge::answer(body, id)).as_deref() {
        Ok([key]) => Ok(*key),
        _ => Err(Refusal::ServiceUnavailable),
    }
}

fn balance(body: &str, id: u64) -> Result<U256, Refusal> {
    rpc::parse_balance_of(body, id)
        .ok()
        .and_then(|value| U256::from_decimal(&value))
        .ok_or(Refusal::ServiceUnavailable)
}
