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

    /// `PQ_SCHEME_SHAPES[scheme].signatureFelts`, as Krusty signs it.
    pub fn signature_felts(self) -> usize {
        match self {
            Self::SlhDsa => pq_account::SLH_SIGNATURE_FELTS,
            Self::Falcon => pq_account::FALCON_SIGNATURE_FELTS,
        }
    }

    /// `PQ_VALIDATION_L2_GAS`, or `LEGACY_SEPOLIA_FALCON_VALIDATION_L2_GAS` for Falcon on
    /// `LEGACY_SEPOLIA_PQ_CLASS` (`withPqValidationGas`): the L2 gas `__validate__` spends on the
    /// signature, which an estimate with validation skipped leaves out. A floor added to the
    /// estimate's amount, never the fee itself.
    pub fn validation_l2_gas(self, legacy_class: bool) -> u128 {
        match self {
            Self::SlhDsa => 36_000_000,
            Self::Falcon if legacy_class => 54_000_000,
            Self::Falcon => 34_000_000,
        }
    }

    fn krusty(self) -> pq_account::PqScheme {
        match self {
            Self::SlhDsa => pq_account::PqScheme::SlhDsaBlake2s128s,
            Self::Falcon => pq_account::PqScheme::Falcon512,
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

/// A protected account's signer as the wallet recorded it (`PqSignerRef`, public data): what
/// each of its signatures carries after the Stark pair, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSigner {
    pub scheme: PqScheme,
    pub mode: PqMode,
    /// The key the contract stores, `scheme`'s length.
    pub public_key: Vec<Felt>,
    /// Whether the account may run `LEGACY_SEPOLIA_PQ_CLASS`, which keeps Falcon's higher
    /// validation floor.
    pub legacy_class: bool,
}

impl PqSigner {
    /// `withPqValidationGas`'s addition for this signer.
    pub fn validation_l2_gas(&self) -> u128 {
        self.scheme.validation_l2_gas(self.legacy_class)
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
    scrubbed(|| {
        pq_account::pq_public_key(mnemonic, passphrase, scheme.krusty(), index)
            .map_err(|_| Error::kms("post-quantum public key"))
    })
}

/// `scheme`'s signature of `hash` with account `index`'s key of the phrase, through Krusty
/// (`signPqHash`): the bare post-quantum felts, without the account's header. The key is derived,
/// used and wiped inside Krusty.
pub fn sign_pq_hash(
    mnemonic: &str,
    scheme: PqScheme,
    index: u32,
    hash: &Felt,
) -> Result<Vec<Felt>, Error> {
    scrubbed(|| {
        pq_account::sign_pq_hash(mnemonic, None, scheme.krusty(), index, hash)
            .map_err(|_| Error::kms("post-quantum signature"))
    })
}

/// Whether `signature` is `scheme`'s signature of `hash` under `public_key`, as the contract
/// verifies it (Krusty's `verify_pq_hash`). False for any malformed key or signature.
pub fn signature_is_valid(
    scheme: PqScheme,
    public_key: &[Felt],
    hash: &Felt,
    signature: &[Felt],
) -> bool {
    pq_account::verify_pq_hash(scheme.krusty(), public_key, hash, signature).unwrap_or(false)
}

/// `PQ_SIGNATURE_FORMAT_VERSION`, the first felt of every account signature.
pub const SIGNATURE_FORMAT_VERSION: Felt = Felt::ONE;

/// `composePqAccountSignature`: `[1, scheme, r, s, ...pq]` in hybrid mode, `[1, scheme, ...pq]`
/// in post-quantum-only mode. `stark` is required exactly in hybrid mode, and `pq` must be
/// `scheme`'s length.
pub fn account_signature(
    scheme: PqScheme,
    mode: PqMode,
    stark: Option<(Felt, Felt)>,
    pq: &[Felt],
) -> Result<Vec<Felt>, Error> {
    if pq.len() != scheme.signature_felts() {
        return Err(Error::invalid("post-quantum signature has the wrong shape"));
    }
    let mut signature = vec![SIGNATURE_FORMAT_VERSION, Felt::from(scheme.id())];
    match (mode, stark) {
        (PqMode::Hybrid, Some((r, s))) => signature.extend([r, s]),
        (PqMode::PqOnly, None) => {}
        (PqMode::Hybrid, None) => {
            return Err(Error::invalid("hybrid account needs a Stark signature"))
        }
        (PqMode::PqOnly, Some(_)) => {
            return Err(Error::invalid(
                "post-quantum-only account takes no Stark signature",
            ))
        }
    }
    signature.extend_from_slice(pq);
    Ok(signature)
}

#[cfg(test)]
#[path = "pq_tests.rs"]
mod tests;
