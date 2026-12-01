//! The second-round review and local proof handoff for SNIP-36 account intents.

use std::sync::Arc;

use wallet_core::privacy::proof::{CallAndProof, Proof};
use wallet_core::privacy::prover::proof_base_block;
use wallet_core::send::account_proof_effects;
use wallet_core::send::call_decode::APPROVE_SET;
use wallet_core::send::multisig_intent::SigningIntent;
use wallet_core::send::multisig_invoke::PreparedInvoke;
use wallet_core::send::proof_invoke::APPLY_ACTIONS;

use super::{maturity, proof_record, refused, route_for, Record, Route, Store};
use crate::account_store::VaultPayload;
use crate::{felt, networks, CoreError, WalletCore};

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MultisigPrivateReview {
    pub pool_address: String,
    pub proving_block: u64,
    pub registers: bool,
    pub token_address: Option<String>,
    pub amount: Option<String>,
}

impl MultisigPrivateReview {
    pub(crate) fn summary(&self) -> String {
        match (self.registers, self.token_address.is_some()) {
            (true, true) => "Register and shield into the multisig",
            (true, false) => "Register the multisig viewing key",
            (false, _) => "Shield into the multisig",
        }
        .into()
    }
}

fn invalid() -> CoreError {
    refused("invalid STRK20 account intent")
}

pub(crate) fn review(
    vault: &VaultPayload,
    record: &Record,
    prepared: &PreparedInvoke,
) -> Result<Option<MultisigPrivateReview>, CoreError> {
    if prepared.proof_facts.is_none() {
        return Ok(None);
    }
    let route = route_for(record)?;
    let account = felt::parse_canonical_non_zero(&record.address).ok_or_else(invalid)?;
    let key = super::super::multisig_key::callset_key(record, &route, vault)
        .ok_or_else(|| refused("multisig viewing key unavailable"))?;
    let key = felt::parse_canonical_non_zero(&wallet_core::stark_public_key(&key)?)
        .ok_or_else(invalid)?;
    let block = prepared
        .checked_proof_facts()
        .and_then(|facts| proof_base_block(&facts))
        .ok_or_else(invalid)?;
    let (apply, earlier) = prepared.calls.split_last().ok_or_else(invalid)?;
    if apply.entrypoint != APPLY_ACTIONS
        || felt::parse_canonical_non_zero(&apply.contract_address) != Some(route.pool)
    {
        return Err(invalid());
    }
    let calldata = apply
        .calldata
        .iter()
        .map(|value| felt::parse_canonical(value))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    let effects = account_proof_effects(&calldata, account, key).ok_or_else(invalid)?;
    let strk = wallet_core::portfolio::registry::strk_address(networks::all())
        .and_then(felt::parse_non_zero)
        .ok_or_else(invalid)?;
    let mut allowance = std::collections::BTreeMap::new();
    for call in earlier {
        let [spender, low, high] = call.calldata.as_slice() else {
            return Err(invalid());
        };
        let token = felt::parse_canonical_non_zero(&call.contract_address).ok_or_else(invalid)?;
        let amount = felt::parse_canonical(low)
            .and_then(|amount| u128::try_from(amount).ok())
            .filter(|amount| *amount != 0)
            .ok_or_else(invalid)?;
        if call.entrypoint != APPROVE_SET
            || felt::parse_canonical(spender) != Some(route.pool)
            || high != "0x0"
            || allowance.insert(token, amount).is_some()
        {
            return Err(invalid());
        }
    }
    let strk_total = allowance.remove(&strk).unwrap_or_default();
    let strk_deposit = match effects.deposit {
        Some(deposit) if deposit.token == strk => deposit.amount,
        Some(deposit) if allowance.remove(&deposit.token) == Some(deposit.amount) => 0,
        Some(_) => return Err(invalid()),
        None => 0,
    };
    let fee = strk_total.checked_sub(strk_deposit).ok_or_else(invalid)?;
    if !allowance.is_empty() || fee > crate::privacy::config::routing().limits.max_pool_fee {
        return Err(invalid());
    }
    Ok(Some(MultisigPrivateReview {
        pool_address: felt::canonical(&route.pool),
        proving_block: block,
        registers: effects.registers,
        token_address: effects
            .deposit
            .map(|deposit| felt::canonical(&deposit.token)),
        amount: effects.deposit.map(|deposit| deposit.amount.to_string()),
    }))
}

fn proof_at(wallet: &WalletCore, id: &str, route: &Route) -> Result<CallAndProof, CoreError> {
    let store = Store::load(wallet.data_dir())?;
    let row = store.get(id)?;
    let held = row
        .held
        .as_ref()
        .filter(|row| row.proved)
        .ok_or_else(|| refused("multisig proof is unavailable on this device"))?;
    proof_record::load(
        wallet.data_dir(),
        &row.authorization,
        route,
        held.proving_block,
    )?
    .ok_or_else(|| refused("multisig proof is unavailable on this device"))
}

pub(crate) fn matching_proof(
    wallet: &WalletCore,
    record: &Record,
    intent: &SigningIntent,
) -> Result<Option<Proof>, CoreError> {
    if intent.prepared.proof_facts.is_none() {
        return Ok(None);
    }
    let _file = maturity::lock_file();
    let route = route_for(record)?;
    let facts = intent.prepared.checked_proof_facts().ok_or_else(invalid)?;
    let call = intent.prepared.calls.last().ok_or_else(invalid)?;
    let store = Store::load(wallet.data_dir())?;
    for row in &store.rows {
        let Some(held) = row.held.as_ref().filter(|row| row.proved) else {
            continue;
        };
        if row.authorization.account_id != record.id
            || Some(held.proving_block) != proof_base_block(&facts)
        {
            continue;
        }
        if let Some(proved) = proof_record::load(
            wallet.data_dir(),
            &row.authorization,
            &route,
            held.proving_block,
        )? {
            if proved.proof.proof_facts == facts
                && proved
                    .call
                    .calldata
                    .iter()
                    .map(felt::canonical)
                    .eq(call.calldata.iter().cloned())
                && call.contract_address == felt::canonical(&route.pool)
                && call.entrypoint == APPLY_ACTIONS
            {
                return Ok(Some(proved.proof));
            }
        }
    }
    Err(refused("multisig proof is unavailable on this device"))
}

mod propose;
pub(crate) mod submit;
pub use propose::Strk20AccountProposal;
