//! Post-quantum accounts (P18): the scheme and mode ids the post-quantum account contract stores,
//! the shape of its keys, and a created account's constructor and address (the extension's
//! `@bramble/wallet-model/post-quantum` and `pqAccountDeployment`), and the public key Krusty
//! derives for each scheme. Public values only: the scheme key stays inside Krusty. Which class
//! each network runs is the wallet's choice.

use krusty_kms::pq_account;
use starknet_types_core::felt::Felt;

use crate::kms::calculate_contract_address;
use crate::scrub::scrubbed;
use crate::Error;

/// A signature scheme the contract verifies, by the id it stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PqScheme {
    /// SLH-DSA-BLAKE2s-128s, id 1.
    SlhDsa,
    /// Falcon-512, id 2.
    Falcon,
}

impl PqScheme {
    /// Both schemes, in id order: the order a scan reads them in.
    pub const ALL: [Self; 2] = [Self::SlhDsa, Self::Falcon];

    /// `isPqScheme`: the scheme an id names, if any.
    pub fn from_id(id: u64) -> Option<Self> {
        match id {
            1 => Some(Self::SlhDsa),
            2 => Some(Self::Falcon),
            _ => None,
        }
    }

    pub fn id(self) -> u8 {
        match self {
            Self::SlhDsa => 1,
            Self::Falcon => 2,
        }
    }

    /// `PQ_SCHEME_SHAPES[scheme].publicKeyFelts`.
    pub fn public_key_felts(self) -> usize {
        match self {
            Self::SlhDsa => 2,
            Self::Falcon => 29,
        }
    }
}

/// Whether the account needs the Stark signature as well, by the id the contract stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PqMode {
    /// Stark and post-quantum signatures, id 1; every created account starts here.
    Hybrid,
    /// The post-quantum signature only, id 2.
    PqOnly,
}

impl PqMode {
    /// `isPqMode`: the mode an id names, if any.
    pub fn from_id(id: u64) -> Option<Self> {
        match id {
            1 => Some(Self::Hybrid),
            2 => Some(Self::PqOnly),
            _ => None,
        }
    }

    pub fn id(self) -> u8 {
        match self {
            Self::Hybrid => 1,
            Self::PqOnly => 2,
        }
    }
}

/// `pqConstructorCalldata`: `(stark_key, scheme, mode, pq_key: Array<felt252>)`, the Stark key
/// zero in post-quantum-only mode. Refuses a key of the wrong length and a hybrid account
/// without a Stark key.
pub fn constructor_calldata(
    stark_key: &Felt,
    scheme: PqScheme,
    mode: PqMode,
    pq_key: &[Felt],
) -> Result<Vec<Felt>, Error> {
    if pq_key.len() != scheme.public_key_felts() {
        return Err(Error::invalid(
            "post-quantum public key has the wrong shape",
        ));
    }
    let stark = match mode {
        PqMode::Hybrid if *stark_key == Felt::ZERO => {
            return Err(Error::invalid("hybrid account needs a Stark public key"))
        }
        PqMode::Hybrid => *stark_key,
        PqMode::PqOnly => Felt::ZERO,
    };
    let mut calldata = vec![
        stark,
        Felt::from(scheme.id()),
        Felt::from(mode.id()),
        Felt::from(pq_key.len()),
    ];
    calldata.extend_from_slice(pq_key);
    Ok(calldata)
}

/// `pqAccountDeployment(..).contractAddress`: a created account's address under `class_hash`,
/// salted with the Stark key in both modes (deployer zero), so the phrase alone re-derives it.
pub fn account_address(
    stark_key: &Felt,
    scheme: PqScheme,
    mode: PqMode,
    pq_key: &[Felt],
    class_hash: &Felt,
) -> Result<Felt, Error> {
    if *stark_key == Felt::ZERO || *class_hash == Felt::ZERO {
        return Err(Error::invalid(
            "Invalid key or class for a protected account",
        ));
    }
    let calldata = constructor_calldata(stark_key, scheme, mode, pq_key)?;
    calculate_contract_address(stark_key, class_hash, &calldata, &Felt::ZERO)
}

/// The public key felts of `scheme`'s key for account `index` of the phrase, through Krusty
/// (`derivePqPublicKey`): what a created account's address commits to and what the contract
/// stores. Each scheme's key has its own SLIP-0021 path and shares nothing with the Stark key.
pub fn pq_public_key(
    mnemonic: &str,
    passphrase: Option<&str>,
    scheme: PqScheme,
    index: u32,
) -> Result<Vec<Felt>, Error> {
    let scheme = match scheme {
        PqScheme::SlhDsa => pq_account::PqScheme::SlhDsaBlake2s128s,
        PqScheme::Falcon => pq_account::PqScheme::Falcon512,
    };
    scrubbed(|| {
        pq_account::pq_public_key(mnemonic, passphrase, scheme, index)
            .map_err(|_| Error::kms("post-quantum public key"))
    })
}

#[cfg(test)]
#[path = "pq_tests.rs"]
mod tests;
