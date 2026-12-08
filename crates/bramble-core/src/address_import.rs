//! Import by pasted address (`docs/PLAN.md` A15b; issue 398): Bramble's rules over
//! `wallet_core::accounts::owner_read`. About half of real Ready and Braavos accounts sit at an
//! address no derivation reproduces (a guardian, another salt, a rotated owner); the person says
//! where the account is and the wallet proves its phrase controls it before listing it.
//!
//! The proof is the extension's (`account-owner-proof.ts`, `address-import.ts`): two sources
//! (`networks::owner_sources`) must agree on the account's family, live class and owner key
//! (`verdict`), and that key must be one this phrase derives on the family's ladders within the
//! recovery scan's index bound (`find_owner_key`). The refusal texts are the extension's
//! `ADDRESS_IMPORT_REFUSALS`. Only public keys are derived here; nothing signs.

use wallet_core::accounts::owner_read::{same_reading, OwnerClass, OwnerReading};
use wallet_core::Felt;

use crate::account_catalog::{catalog, class_entry, AccountFamily, ARGENT_SIGNER_ARRAY};
use crate::account_store::{is_usable_account_index, VaultPayload};
use crate::clock::ClockReading;
use crate::kms::Ladder;
use crate::networks::NetworkId;
use crate::{felt, CoreError};

/// How long a finished lookup proves its account for a write. The extension re-reads the owner
/// inside the write (`verifyAddressSelections`); a sans-IO core cannot, so the host runs the
/// lookup again just before it imports, and the write accepts only a proof this recent.
pub(crate) const PROOF_FRESH_MS: u64 = 60_000;

/// A finished lookup's answer, held in the unlocked session (`recovery_scan::ScanState`) until a
/// write uses it, the scan is reset or the wallet locks.
#[derive(Debug, Clone)]
pub(crate) struct AddressProof {
    pub network: NetworkId,
    pub address: Felt,
    pub family: AccountFamily,
    pub ladder: Ladder,
    pub account_index: u32,
    /// `recordClassHash` of the live class.
    pub class_hash: Felt,
    pub at: ClockReading,
}

/// `verifyAddressSelections` for one pick by address, against the session's proofs: the newest
/// fresh proof of that address on `network` must name the pick's family (else "does not
/// control"), its class (else "changed"), and its coordinate (else "does not control"). No fresh
/// proof is "changed". `address` must already be canonical.
pub(crate) fn proved(
    proofs: &[AddressProof],
    now: &ClockReading,
    network: NetworkId,
    address: &Felt,
    pick: (AccountFamily, Ladder, u32, Option<&Felt>),
) -> Result<(), CoreError> {
    let (family, ladder, account_index, class_hash) = pick;
    let refuse = |reason: &str| {
        Err(CoreError::InvalidInput {
            reason: reason.into(),
        })
    };
    let fresh = proofs.iter().rev().find(|proof| {
        proof.network == network
            && proof.address == *address
            && now
                .elapsed_since(&proof.at.boot_id, proof.at.monotonic_ms)
                .is_some_and(|age| age <= PROOF_FRESH_MS)
    });
    let Some(proof) = fresh else {
        return refuse(refusal::STALE);
    };
    if proof.family != family {
        return refuse(refusal::NO_MATCH);
    }
    if class_hash != Some(&proof.class_hash) {
        return refuse(refusal::STALE);
    }
    if (proof.ladder, proof.account_index) != (ladder, account_index) {
        return refuse(refusal::NO_MATCH);
    }
    Ok(())
}

/// A pick's address: canonical and non-zero only (the extension's request reader refuses any
/// other spelling), never on an OpenZeppelin pick, which this wallet's scan finds itself.
pub(crate) fn pick_address(family: AccountFamily, text: &str) -> Option<Felt> {
    (family != AccountFamily::OpenZeppelin)
        .then(|| felt::parse_canonical_non_zero(text))
        .flatten()
}

/// `ADDRESS_IMPORT_REFUSALS`, the extension's texts, which the apps translate.
pub(crate) mod refusal {
    /// Bramble's own OpenZeppelin account, which "Find my accounts" recovers.
    pub const BRAMBLE_ACCOUNT: &str = "account is a bramble account";
    pub const INVALID: &str = "invalid account address to import";
    pub const NO_MATCH: &str = "recovery phrase does not control this account";
    pub const NON_STARK_OWNER: &str = "account signer not supported for import";
    pub const NOT_DEPLOYED: &str = "no account at this address on this network";
    /// The account changed between the lookup and the write, or the pick names another class.
    pub const STALE: &str = "wallet changed during the account check";
    pub const UNAVAILABLE: &str = "account lookup unavailable";
    /// The two SNF-operated sources answered differently about the account.
    pub const UNCONFIRMED: &str = "account lookup sources disagree";
    pub const UNSUPPORTED_CLASS: &str = "account class not supported for import";
}

/// `OwnerFound`: the account both sources agreed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnerFound {
    pub family: AccountFamily,
    /// The live class, canonical.
    pub class_hash: Felt,
    pub owner: Felt,
}

/// The table the owner reader serves (`accountClassEntry`): every Argent and Braavos class the
/// catalog lists, and Bramble's OpenZeppelin class as its own verdict.
pub(crate) fn owner_classes() -> Vec<OwnerClass> {
    catalog()
        .classes
        .iter()
        .map(|entry| OwnerClass {
            class_hash: entry.class_hash,
            family: entry.family,
            signer_array: entry.info.authorization_shape == ARGENT_SIGNER_ARRAY,
        })
        .collect()
}

/// `readOwner`'s decision over the two sources' readings (`None` where a source was
/// unreadable): an unreadable source is unavailable, a disagreement unconfirmed, and only an
/// agreed owner is found.
pub(crate) fn verdict(
    primary: Option<&OwnerReading>,
    witness: Option<&OwnerReading>,
) -> Result<OwnerFound, &'static str> {
    let (Some(primary), Some(witness)) = (primary, witness) else {
        return Err(refusal::UNAVAILABLE);
    };
    if !same_reading(primary, witness) {
        return Err(refusal::UNCONFIRMED);
    }
    match primary {
        OwnerReading::NotDeployed => Err(refusal::NOT_DEPLOYED),
        OwnerReading::BrambleAccount => Err(refusal::BRAMBLE_ACCOUNT),
        OwnerReading::UnsupportedClass => Err(refusal::UNSUPPORTED_CLASS),
        OwnerReading::NonStarkOwner { .. } => Err(refusal::NON_STARK_OWNER),
        OwnerReading::Owner {
            family,
            class_hash,
            owner,
        } => Ok(OwnerFound {
            family: *family,
            class_hash: *class_hash,
            owner: *owner,
        }),
    }
}

/// `recordClassHash`: the class the account's record keeps. A class the catalog lists as a
/// deployment class of the same family (every Argent release) stands as it is; a Braavos account
/// running an implementation it was never deployed at keeps the base class Braavos deploys from.
/// The record keeps the pasted address, so this class and salt never place or deploy it.
pub(crate) fn record_class_hash(found: &OwnerFound) -> Result<Felt, CoreError> {
    if class_entry(&found.class_hash)
        .is_some_and(|entry| entry.info.deployment && entry.family == found.family)
    {
        return Ok(found.class_hash);
    }
    catalog()
        .classes
        .iter()
        .find(|entry| {
            entry.family == AccountFamily::Braavos
                && entry.info.deployment
                && !entry.info.implementation
        })
        .map(|entry| entry.class_hash)
        .ok_or(CoreError::InvalidInput {
            reason: refusal::UNSUPPORTED_CLASS.into(),
        })
}

/// The ladders a family's keys walk (`LADDERS`): Argent on this wallet's own and on Ready's,
/// Braavos on its address axis.
fn ladders(family: AccountFamily) -> &'static [Ladder] {
    match family {
        AccountFamily::Argent => &[Ladder::Account, Ladder::ArgentX],
        AccountFamily::Braavos => &[Ladder::Address],
        AccountFamily::OpenZeppelin => &[],
    }
}

/// `findOwnerKey`: the first coordinate whose public key is `owner`, index by index with every
/// ladder of the family at each, below the scan's `max_scanned_indexes` and never the reserved
/// agent index. Public keys only.
pub(crate) fn find_owner_key(
    payload: &VaultPayload,
    family: AccountFamily,
    owner: &Felt,
) -> Result<Option<(Ladder, u32)>, CoreError> {
    for index in 0..catalog().limits.max_scanned_indexes {
        if !is_usable_account_index(index) {
            continue;
        }
        for ladder in ladders(family) {
            if payload.public_key(*ladder, index)? == *owner {
                return Ok(Some((*ladder, index)));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
#[path = "address_import_tests.rs"]
mod tests;
