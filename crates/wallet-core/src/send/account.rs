//! The acting account a plan signs for: its address, key, deployment and how it authorises a
//! transaction (`Authorization`, the extension's `authorizationShape`).

use super::sign::Deployment;
use crate::accounts::pq::PqSigner;
use crate::kms::NetworkId;
use crate::Felt;

/// One Argent class the wallet knows, from its catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgentClass {
    pub class_hash: Felt,
    /// Diagnostic label, e.g. "argent 0.3.1", named by `AccountClassUnsupported`.
    pub label: String,
    /// Whether its authorization is the signer array this wallet produces.
    pub signer_array: bool,
}

/// How the account authorises a transaction (`authorizationShape` in the extension's
/// `account-families.ts`), with the catalog data its account-state reads check against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    /// OpenZeppelin: a bare `[r, s]`; estimates skip validation.
    StarkPair,
    /// OpenZeppelin under quantum protection (P18): `[1, scheme, (r, s)?, ...pq]`
    /// (`plan_submit::sign_renewing`); estimates skip validation and add the signer's floor.
    PostQuantum(PqSigner),
    /// Ready (Argent 0.4): one `Signer::Starknet` in a signer array, `[1, 0, public_key, r, s]`;
    /// estimates validate a query signature of the same shape, and the account's class and signer
    /// are read at one accepted block before anything is estimated or signed. A deployed account
    /// must run one of `classes` whose authorization is the signer array.
    ArgentSignerArray { classes: Vec<ArgentClass> },
    /// Braavos: a bare `[r, s]`, but the account's class (one of `signing_classes`) and signers
    /// are read at one accepted block first, and its deployment carries the extended
    /// authorization installing `implementation`.
    Braavos {
        signing_classes: Vec<Felt>,
        implementation: Felt,
    },
    /// Argent Multisig 0.2. One member, `Account::public_key`, signs as `[1, 0, public_key, r, s]`
    /// (`serializeArgentMultisigDeploySignature`), and the estimate validates a query signature
    /// of that shape over `query_signer`, the first signer in GUID order (`argentQueryAccount`).
    /// Its deployment (`send::multisig_deploy`) reads the class at `latest`: deployed means
    /// running exactly `class_hash`, and any other class is refused. An invoke
    /// (`submitArgentMultisigDappInvoke`) is one member's signature, so it is only ever signed
    /// once the class, a threshold of exactly 1 and the member's GUID among the signers are read
    /// at one accepted block (`plan_probe_multisig`), at review and again before signing; it
    /// never deploys the account. `signer_guids` is the stored signer set, which the chain's must
    /// equal for an invoke (`freshSignerConfig`); empty, an invoke always refuses.
    ArgentMultisig {
        class_hash: Felt,
        query_signer: Felt,
        signer_guids: Vec<Felt>,
    },
}

/// The acting account, as the wallet stored it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub network: NetworkId,
    pub address: Felt,
    pub public_key: Felt,
    pub authorization: Authorization,
    /// The DEPLOY_ACCOUNT the address commits to (`Plan::new` drops it unless
    /// `Deployment::address` reproduces the address), or
    /// `None` when the wallet does not deploy the account's class: such an account can send once
    /// deployed, but is never deployed from here.
    pub deployment: Option<Deployment>,
}

impl Account {
    pub(crate) fn is_argent(&self) -> bool {
        matches!(self.authorization, Authorization::ArgentSignerArray { .. })
    }

    pub(crate) fn is_braavos(&self) -> bool {
        matches!(self.authorization, Authorization::Braavos { .. })
    }

    pub(crate) fn is_multisig(&self) -> bool {
        matches!(self.authorization, Authorization::ArgentMultisig { .. })
    }

    /// The L2 gas an estimate with validation skipped leaves out: a protected account's floor.
    pub(crate) fn validation_l2_gas(&self) -> u128 {
        match &self.authorization {
            Authorization::PostQuantum(signer) => signer.validation_l2_gas(),
            _ => 0,
        }
    }

    /// The signature an estimate carries: none for OpenZeppelin and Braavos (validation
    /// skipped), the extension's `argentQueryAccount` shape `(r, s) = (1, 1)` for Ready, and for
    /// a multisig's deployment over its first signer in GUID order.
    pub(crate) fn query_signature(&self) -> Vec<Felt> {
        match &self.authorization {
            Authorization::ArgentMultisig { query_signer, .. } => {
                vec![Felt::ONE, Felt::ZERO, *query_signer, Felt::ONE, Felt::ONE]
            }
            _ if self.is_argent() => self.signature(Felt::ONE, Felt::ONE),
            _ => Vec::new(),
        }
    }

    /// `serializeAccountSignature` for this account's family (a multisig's deployment:
    /// `serializeArgentMultisigDeploySignature`, the same one-signer array).
    pub fn signature(&self, r: Felt, s: Felt) -> Vec<Felt> {
        if self.is_argent() || self.is_multisig() {
            // One signer, `Signer::Starknet` (variant 0), its public key, then `(r, s)`.
            vec![Felt::ONE, Felt::ZERO, self.public_key, r, s]
        } else {
            vec![r, s]
        }
    }
}
