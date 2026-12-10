//! Decodes the leading `Span<ServerAction>` of the pinned privacy pool ABI.
//! The remaining calldata is the screening option.

use std::collections::BTreeMap;

use super::maturity_store::MAX_RELAY_CLAIM_SLOTS;
use super::proof_invoke::SubmissionUnavailable;
use super::proof_relay::FeeWithdrawal;
use crate::{felt, poseidon_hash_many, Felt};

fn take<'a>(input: &mut &'a [Felt], count: usize) -> Option<&'a [Felt]> {
    let (head, tail) = input.split_at_checked(count)?;
    *input = tail;
    Some(head)
}

fn next(input: &mut &[Felt]) -> Option<Felt> {
    Some(*take(input, 1)?.first()?)
}

fn count(input: &mut &[Felt]) -> Option<usize> {
    usize::try_from(u64::try_from(next(input)?).ok()?).ok()
}

fn span<'a>(input: &mut &'a [Felt]) -> Option<&'a [Felt]> {
    let len = count(input)?;
    take(input, len)
}

const STORAGE_BOUND: Felt =
    Felt::from_hex_unchecked("0x07ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00");

#[derive(PartialEq, Eq)]
pub(crate) struct ProvedInvoke<'a> {
    pub computed: bool,
    pub contract: Felt,
    pub calldata: &'a [Felt],
}

struct ServerActions<'a> {
    slots: Vec<Felt>,
    withdrawals: Vec<FeeWithdrawal>,
    deposits: Vec<FeeWithdrawal>,
    deposit_events: Vec<FeeWithdrawal>,
    registrations: Vec<(Felt, Felt)>,
    invokes: Vec<ProvedInvoke<'a>>,
    open_notes: bool,
    screening: &'a [Felt],
}

fn actions(mut input: &[Felt]) -> Option<ServerActions<'_>> {
    let len = count(&mut input)?;
    if len == 0 || len > input.len() {
        return None;
    }
    let mut slots = BTreeMap::new();
    let mut withdrawals = Vec::new();
    let mut deposits = Vec::new();
    let mut deposit_events = Vec::new();
    let mut registrations = Vec::new();
    let mut invokes = Vec::new();
    let mut open_notes = false;
    for _ in 0..len {
        match count(&mut input)? {
            // WriteOnce(storage_address, Span<felt252>).
            0 => {
                let slot = next(&mut input)?;
                if slot == Felt::ZERO
                    || slot >= STORAGE_BOUND
                    || *span(&mut input)?.first()? == Felt::ZERO
                {
                    return None;
                }
                slots.insert(felt::canonical(&slot), slot);
                if slots.len() > MAX_RELAY_CLAIM_SLOTS {
                    return None;
                }
            }
            // Append, TransferFrom/To, and the fixed-width event variants.
            1 => {
                take(&mut input, 4)?;
            }
            kind @ (2 | 3 | 6) => {
                let [recipient, token, amount] = take(&mut input, 3)? else {
                    return None;
                };
                let amount = u128::try_from(*amount).ok()?;
                if *recipient == Felt::ZERO || *token == Felt::ZERO || amount == 0 {
                    return None;
                }
                let transfers = match kind {
                    2 => &mut deposits,
                    3 => &mut withdrawals,
                    _ => &mut deposit_events,
                };
                transfers.push(FeeWithdrawal {
                    token: *token,
                    recipient: *recipient,
                    amount,
                });
            }
            7 => {
                open_notes = true;
                take(&mut input, 3)?;
            }
            4 => {
                let [account, key, ..] = take(&mut input, 5)? else {
                    return None;
                };
                registrations.push((*account, *key));
            }
            5 => {
                take(&mut input, 6)?;
            }
            8 => {
                take(&mut input, 2)?;
            }
            9 => {
                take(&mut input, 1)?;
            }
            // Invoke and InvokeWithComputation (address, Span<felt252>).
            kind @ (10 | 11) => {
                invokes.push(ProvedInvoke {
                    computed: kind == 11,
                    contract: next(&mut input)?,
                    calldata: span(&mut input)?,
                });
            }
            _ => return None,
        }
    }
    (!slots.is_empty()).then(|| ServerActions {
        slots: slots.into_values().collect(),
        withdrawals,
        deposits,
        deposit_events,
        registrations,
        invokes,
        open_notes,
        screening: input,
    })
}

pub(crate) fn matches_invoke(calldata: &[Felt], expected: &ProvedInvoke<'_>) -> bool {
    actions(calldata)
        .is_some_and(|actions| actions.invokes.as_slice() == std::slice::from_ref(expected))
}

/// Ensures the pool call has only the reviewed public transfers. The CallSet signature binds
/// private actions before the prover runs. Public outputs can also be checked at handoff.
pub(super) fn spend_claim_slots(
    calldata: &[Felt],
    fee: FeeWithdrawal,
    unshield: Option<FeeWithdrawal>,
) -> Result<Vec<Felt>, SubmissionUnavailable> {
    relay_slots(calldata, fee, unshield, false)
}

pub(super) fn relay_slots(
    calldata: &[Felt],
    fee: FeeWithdrawal,
    withdrawals: impl IntoIterator<Item = FeeWithdrawal>,
    invokes: bool,
) -> Result<Vec<Felt>, SubmissionUnavailable> {
    let mut actions = actions(calldata).ok_or(SubmissionUnavailable)?;
    if actions.invokes.len() != usize::from(invokes)
        || (!invokes && actions.open_notes)
        || !actions.deposits.is_empty()
        || !actions.deposit_events.is_empty()
        || !actions.registrations.is_empty()
        || actions.screening != [Felt::ONE]
    {
        return Err(SubmissionUnavailable);
    }
    for expected in std::iter::once(fee).chain(withdrawals) {
        let position = actions
            .withdrawals
            .iter()
            .position(|&action| action == expected)
            .ok_or(SubmissionUnavailable)?;
        actions.withdrawals.swap_remove(position);
    }
    if !actions.withdrawals.is_empty() {
        return Err(SubmissionUnavailable);
    }
    Ok(actions.slots)
}

/// Validates the public deposit that the proof authorizes and obtains the recovery slots.
pub(super) fn deposit_claim_slots(
    calldata: &[Felt],
    expected: FeeWithdrawal,
    registration_key: Option<Felt>,
) -> Result<Vec<Felt>, SubmissionUnavailable> {
    let actions = actions(calldata).ok_or(SubmissionUnavailable)?;
    let registration = registration_key.map(|key| (expected.recipient, key));
    if !actions.invokes.is_empty()
        || actions.open_notes
        || actions.registrations.as_slice() != registration.as_slice()
        || actions
            .deposit_events
            .iter()
            .any(|event| *event != expected)
        || actions.deposit_events.len() > 1
        || !actions.withdrawals.is_empty()
        || actions.deposits != [expected]
        || actions.screening != [Felt::ONE]
    {
        return Err(SubmissionUnavailable);
    }
    Ok(actions.slots)
}

/// Public effects of an account proof, decoded from its signed pool calldata.
pub struct AccountProofEffects {
    pub registers: bool,
    pub deposit: Option<FeeWithdrawal>,
}

/// Accepts a registration or a single shield. Refuses withdrawals, external invokes, and
/// a registration for another account or another viewing key.
pub fn account_proof_effects(
    calldata: &[Felt],
    account: Felt,
    viewing_public_key: Felt,
) -> Option<AccountProofEffects> {
    let actions = actions(calldata)?;
    let registers = match actions.registrations.as_slice() {
        [] => false,
        [(owner, key)] if (*owner, *key) == (account, viewing_public_key) => true,
        _ => return None,
    };
    let deposit = match actions.deposits.as_slice() {
        [] if registers => None,
        [deposit] if deposit.recipient == account => Some(*deposit),
        _ => return None,
    };
    if !actions.withdrawals.is_empty()
        || !actions.invokes.is_empty()
        || actions.open_notes
        || actions.deposit_events.len() > 1
        || actions
            .deposit_events
            .iter()
            .any(|event| Some(*event) != deposit)
        || !matches!(actions.screening, [tag] if *tag == Felt::ONE)
            && !matches!(actions.screening, [tag, ..] if *tag == Felt::ZERO && actions.screening.len() == 4)
    {
        return None;
    }
    Some(AccountProofEffects { registers, deposit })
}

/// Binds the exact pool, selector and complete calldata without journaling the calldata.
pub(super) fn call_hash(pool: Felt, selector: Felt, calldata: &[Felt]) -> Felt {
    poseidon_hash_many([pool, selector, poseidon_hash_many(calldata.iter().copied())].into_iter())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_canonical_slots_and_ignores_the_screening_tail() {
        let data = [4u64, 0, 2, 1, 7, 9, 8, 0, 16, 1, 7, 0, 2, 1, 7, 1].map(Felt::from);
        assert_eq!(
            actions(&data).unwrap().slots,
            vec![Felt::from(16u64), Felt::TWO]
        );
        assert!(actions(&data[..13]).is_none());
        assert!(actions(&[Felt::ONE, Felt::ZERO, Felt::ZERO, Felt::ONE, Felt::ONE]).is_none());
    }
}
