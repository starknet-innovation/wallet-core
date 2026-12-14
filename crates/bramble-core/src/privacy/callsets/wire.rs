//! Version 1 CallSet packages shared with the extension.

use serde::{Deserialize, Serialize};
use wallet_core::accounts::multisig::{normalize, signer_guid, ArgentMultisigConfig};
use wallet_core::privacy::{call_set::COMPILE_ACTIONS, held, proof::ReviewedAction};
use wallet_core::send::proof_relay::FeeWithdrawal;
use wallet_core::{stark_signature_is_valid, Felt, SecretFelt};

use super::{refused, CoreError, Record, Route};
use crate::account_names::{js_trim, utf16_len};
use crate::{felt, multisig_constants, strk20::MULTISIG_STRK20_REDACTED_FELT as MARKER};

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    pub kind: Strk20CallSetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, uniffi::Enum)]
#[serde(rename_all = "camelCase")]
pub enum Strk20CallSetKind {
    Register,
    Deposit,
    Transfer,
    Withdraw,
}

impl Request {
    /// A send or unshield, which the relay submits and whose CallSet carries its fee.
    pub(super) fn is_relayed(&self) -> bool {
        matches!(
            self.kind,
            Strk20CallSetKind::Transfer | Strk20CallSetKind::Withdraw
        )
    }

    pub(super) fn action(&self) -> Option<ReviewedAction> {
        if self.kind == Strk20CallSetKind::Register {
            return (self.token.is_none() && self.recipient.is_none() && self.amount.is_none())
                .then_some(ReviewedAction::Register);
        }
        let token = felt::parse_canonical_non_zero(self.token.as_deref()?)?;
        // The core writes decimal; the extension writes canonical hex (`0x` + `toString(16)`).
        let raw = self.amount.as_deref()?;
        let amount = match raw.strip_prefix("0x") {
            Some(hex) => u128::from_str_radix(hex, 16)
                .ok()
                .filter(|value| raw == format!("{value:#x}"))?,
            None => raw
                .parse::<u128>()
                .ok()
                .filter(|value| raw == value.to_string())?,
        };
        if amount == 0 {
            return None;
        }
        let amount = Felt::from(amount);
        let recipient = match &self.recipient {
            Some(text) => Some(felt::parse_canonical_non_zero(text)?),
            None => None,
        };
        Some(match self.kind {
            Strk20CallSetKind::Register => return None,
            Strk20CallSetKind::Deposit => ReviewedAction::Deposit {
                token,
                amount,
                recipient,
            },
            Strk20CallSetKind::Transfer => ReviewedAction::Transfer {
                token,
                amount,
                recipient: recipient?,
            },
            Strk20CallSetKind::Withdraw => ReviewedAction::Withdraw {
                token,
                amount,
                recipient: recipient?,
            },
        })
    }

    /// The extension's `multisigStrk20Summary`, which its merge compares verbatim.
    pub(super) fn summary(&self) -> String {
        match self.kind {
            Strk20CallSetKind::Register => "Register this multisig's private balance",
            Strk20CallSetKind::Deposit => "Deposit into this multisig's private balance",
            Strk20CallSetKind::Transfer => "Transfer from this multisig's private balance",
            Strk20CallSetKind::Withdraw => "Withdraw from this multisig's private balance",
        }
        .into()
    }
}

/// The extension's `isSummary`. A co-owner's text is kept as sent: its merge compares it.
fn is_summary(text: &str) -> bool {
    !text.is_empty() && utf16_len(text) <= 280 && js_trim(text) == text
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Call {
    pub contract_address: String,
    pub entrypoint: String,
    pub calldata: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Fragment {
    pub public_key: String,
    pub r: String,
    pub s: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum State {
    Collecting,
    Ready,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Authorization {
    pub(super) account_address: String,
    pub(crate) account_id: String,
    pub(super) calls: Vec<Call>,
    pub(super) chain_id: String,
    pub(super) fragments: Vec<Fragment>,
    pub(super) hash: String,
    pub(super) id: String,
    pub(super) request: Request,
    pub(super) signer_public_keys: Vec<String>,
    pub(super) state: State,
    pub(super) summary: String,
    pub(super) threshold: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Package<T> {
    pub version: u8,
    pub kind: String,
    pub authorization: T,
}

impl Authorization {
    pub(crate) fn parse(content: &str) -> Option<Self> {
        if content.len() > 30_000 {
            return None;
        }
        let package: Package<Self> = serde_json::from_str(content).ok()?;
        (package.version == 1 && package.kind == "call-set").then_some(package.authorization)
    }

    pub(super) fn config(&self) -> ArgentMultisigConfig {
        ArgentMultisigConfig {
            threshold: self.threshold,
            signer_public_keys: self.signer_public_keys.clone(),
        }
    }

    /// The reviewed action, and for a relayed send or unshield the relay's fee withdrawal that
    /// the CallSet also signs for (`proveRelay` compiles `actions + feeAction`).
    pub(super) fn review(
        &self,
        record: &Record,
        route: &Route,
        authority: &(u32, Vec<Felt>),
        key: &SecretFelt,
    ) -> Result<(ReviewedAction, Option<FeeWithdrawal>), CoreError> {
        let invalid = || refused("invalid STRK20 CallSet authorization");
        let account = felt::parse_canonical_non_zero(&record.address).ok_or_else(invalid)?;
        let chain = route.network.chain_id();
        let hash = felt::parse_canonical_non_zero(&self.hash).ok_or_else(invalid)?;
        let (config, guids) =
            normalize(&self.config(), multisig_constants::argent_multisig_class())?;
        let [call] = self.calls.as_slice() else {
            return Err(invalid());
        };
        let state = if self.fragments.len() == config.threshold as usize {
            State::Ready
        } else {
            State::Collecting
        };
        if self.account_address != record.address
            || self.account_id != record.id
            || self.chain_id != felt::canonical(&chain)
            || self.id != format!("{}:{}", record.id, self.hash)
            || *authority != (config.threshold, guids)
            || self.config() != config
            || self.fragments.len() > config.threshold as usize
            || self.state != state
            || call.contract_address != felt::canonical(&route.pool)
            || call.entrypoint != COMPILE_ACTIONS
            || call.calldata.len() > 256
            || !is_summary(&self.summary)
        {
            return Err(invalid());
        }
        self.verify_fragments(&hash).ok_or_else(invalid)?;
        let action = self.request.action().ok_or_else(invalid)?;
        let calldata = call
            .calldata
            .iter()
            .map(|item| felt::parse_canonical(item))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(invalid)?;
        let scope = held::CallSetScope {
            account,
            pool: route.pool,
            chain,
        };
        if self.request.is_relayed() {
            let fee = held::relay_call_set_fee(&scope, &calldata, key, &MARKER, &hash, &action)
                .ok_or_else(invalid)?;
            return Ok((action, Some(fee)));
        }
        if !held::matches_call_set(
            &scope,
            &calldata,
            key,
            &MARKER,
            &hash,
            std::slice::from_ref(&action),
        ) {
            return Err(invalid());
        }
        Ok((action, None))
    }

    /// The notes back to the multisig (`(token, amount)`), for a CallSet [`review`] accepted.
    ///
    /// [`review`]: Self::review
    pub(super) fn change(
        &self,
        record: &Record,
        route: &Route,
        key: &SecretFelt,
    ) -> Result<Vec<(Felt, Felt)>, CoreError> {
        let invalid = || refused("invalid STRK20 CallSet authorization");
        let [call] = self.calls.as_slice() else {
            return Err(invalid());
        };
        let calldata = call
            .calldata
            .iter()
            .map(|item| felt::parse_canonical(item))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(invalid)?;
        let scope = held::CallSetScope {
            account: felt::parse_canonical_non_zero(&record.address).ok_or_else(invalid)?,
            pool: route.pool,
            chain: route.network.chain_id(),
        };
        let hash = felt::parse_canonical_non_zero(&self.hash).ok_or_else(invalid)?;
        wallet_core::privacy::call_set::call_set_change(&scope, &calldata, key, &MARKER, &hash)
            .ok_or_else(invalid)
    }

    /// The extension's `isMultisigStrk20Authorization`: sound under its own signer set, whatever
    /// the chain holds now.
    pub(super) fn is_sound(&self, record: &Record, route: &Route, key: &SecretFelt) -> bool {
        normalize(&self.config(), multisig_constants::argent_multisig_class()).is_ok_and(
            |(config, guids)| {
                self.review(record, route, &(config.threshold, guids), key)
                    .is_ok()
            },
        )
    }

    fn verify_fragments(&self, hash: &Felt) -> Option<()> {
        let mut previous = Felt::ZERO;
        for fragment in &self.fragments {
            let key = felt::parse_canonical_non_zero(&fragment.public_key)?;
            let guid = signer_guid(&key).ok()?;
            if guid <= previous
                || !self.signer_public_keys.contains(&fragment.public_key)
                || !stark_signature_is_valid(
                    &key,
                    hash,
                    &felt::parse_canonical(&fragment.r)?,
                    &felt::parse_canonical(&fragment.s)?,
                )
            {
                return None;
            }
            previous = guid;
        }
        Some(())
    }

    pub(super) fn insert(&mut self, fragment: Fragment) {
        if self.state == State::Ready
            || self
                .fragments
                .iter()
                .any(|old| old.public_key == fragment.public_key)
        {
            return;
        }
        self.fragments.push(fragment);
        self.fragments.sort_by_key(|part| {
            self.signer_public_keys
                .iter()
                .position(|key| *key == part.public_key)
        });
        if self.fragments.len() == self.threshold as usize {
            self.state = State::Ready;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summaries_are_the_extensions_texts() {
        let summary = |kind| {
            Request {
                kind,
                token: None,
                recipient: None,
                amount: None,
            }
            .summary()
        };
        // call-review.ts `multisigStrk20Summary`: its merge refuses any other text.
        assert_eq!(
            summary(Strk20CallSetKind::Register),
            "Register this multisig's private balance"
        );
        assert_eq!(
            summary(Strk20CallSetKind::Deposit),
            "Deposit into this multisig's private balance"
        );
        assert_eq!(
            summary(Strk20CallSetKind::Transfer),
            "Transfer from this multisig's private balance"
        );
        assert_eq!(
            summary(Strk20CallSetKind::Withdraw),
            "Withdraw from this multisig's private balance"
        );
        assert!(is_summary("Shared by a co-owner"));
        for text in ["", " padded", &"x".repeat(281)] {
            assert!(!is_summary(text), "{text:?}");
        }
    }
}
