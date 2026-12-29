//! The account-state reads a plan makes before it estimates or signs, as the extension's
//! `isCompatibleAccountDeployed` makes them:
//!
//! - OpenZeppelin: `starknet_getClassHashAt` at `latest`; any class means deployed.
//! - Argent multisig deployment: the class at `latest`, which must be exactly the pinned class;
//!   any other is refused. A multisig invoke reads the same class at one accepted block, then
//!   its threshold and signer GUIDs at that block (`plan_probe_multisig`).
//! - Ready (Argent): the latest accepted block (`starknet_blockHashAndNumber`), then the class
//!   at that block. A deployed account must run a class whose authorization this wallet
//!   produces (`requireAuthorizableArgentClass`: Argent 0.4.0's signer array), and, at the same
//!   block, report this wallet's key as a Starknet-signer owner and no guardian
//!   (`requireCompatibleArgentSigner`). An account that fails any check is never signed for.
//! - Braavos: the same accepted block, then the class at that block, which must be an
//!   implementation this wallet signs for (`requireBraavosSigningClass`), then `get_signers`:
//!   this wallet's key must be the first Stark signer, and any 2FA signer must have a requested
//!   removal that expired before the block's timestamp (`requireCompatibleBraavosSigner`).
//!
//! Each read carries the `Probe` it belongs to, and `probed` hands the outcome to that step of
//! the review or submit path.
//!
//! The selectors and `braavos_signers` are public for a wallet's other reads of the same
//! account state (the recovery advisory, `accounts::advisory`), so the signer-list grammar is
//! written once.

use crate::Felt;

use super::fees::Bounds;
use super::judge::{self, Answer, CallAnswer, ClassValue};
use super::plan::{ArgentClass, Authorization, Expect, Kind, Plan};
use super::rpc_bodies;
use super::types::{RpcPurpose, SendFailure, SendFailureCode as Code, SendStep};

/// `get_owner`, `get_owner_type` and `get_guardian` (`starknet_keccak` of each name).
pub const GET_OWNER: &str = "0x3ee0bfaf5b124501fef19bbd1312e71f6966d186c42eeb91d1bff729b91d1d4";
pub const GET_OWNER_TYPE: &str = "0xae4c53adcf230c976273bd2a636233f06e97b1d4a68208d3d10a80d2f8a0a4";
pub const GET_GUARDIAN: &str = "0x24fd89f2d8a7798e705aa5361f39154ca43e03721c05188285138f16018955d";
/// Braavos's `get_signers` and `get_deferred_remove_signers`.
pub const GET_SIGNERS: &str = "0x2b8faca80de28f81027b46c4f3cb534c44616e721ae9f1e96539c6b54a1d932";
pub const GET_DEFERRED_REMOVE_SIGNERS: &str =
    "0x3f4c3fd98c1f85cfe943da13a3e1970248bf364130b9590071520aa2ec61e93";
/// A privacy pool's `get_public_key(address)`: the viewing key registered for an account (read
/// by the recovery advisory, `accounts::advisory`).
pub const GET_PUBLIC_KEY: &str =
    "0x1a35984e05126dbecb7c3bb9929e7dd9106d460c59b1633739a5c733a5fb13b";

/// `atAcceptedBlock`: three attempts, then the miss fails closed.
const PIN_ATTEMPTS: u8 = 3;

/// Which step of the plan an account-state read belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// The review's deployment check (`getDeploymentStatus` / the invoke estimate's).
    Review,
    /// Ready only: `estimateAccountDeploymentFee` re-reads the account before estimating.
    ReviewDeploy,
    /// The confirmation's check (`submitInvokeTransaction` / `submitAccountDeployment`).
    Submit,
    /// `ensureAccountDeployed`, just before the automatic deployment.
    Deploy(Bounds),
    /// `requireLiveAuthorizableClass`, before a typed-data signature (`Kind::Authorize`).
    Authorize,
}

/// What an account-state read concluded.
pub(crate) enum Outcome {
    Deployed,
    Undeployed,
    /// Deployed, but not an account this wallet may sign for.
    Refused(SendFailure),
    NodeError,
    Unreadable,
}

pub(super) fn refused(code: Code, detail: Option<String>) -> Outcome {
    Outcome::Refused(SendFailure {
        code,
        hash: None,
        detail,
    })
}

/// A selector constant as a felt. Panics on text that is not a felt: it is for the constants
/// above and a wallet's own, never for input.
#[expect(
    clippy::expect_used,
    reason = "only ever called with selector constants"
)]
pub fn selector(hex: &str) -> Felt {
    Felt::from_hex(hex).expect("selector constant is a felt")
}

/// `requireAuthorizableArgentClass`: the live class must be a known Argent class whose
/// authorization is the signer array this wallet produces.
pub(super) fn authorizable(classes: &[ArgentClass], class_hash: &Felt) -> Result<(), Outcome> {
    match classes.iter().find(|class| class.class_hash == *class_hash) {
        Some(class) if class.signer_array => Ok(()),
        Some(class) => Err(refused(
            Code::AccountClassUnsupported,
            Some(class.label.clone()),
        )),
        None => Err(refused(Code::AccountClassUnrecognised, None)),
    }
}

/// `parseBraavosSigners`: `get_signers` serialises three felt arrays, `[stark_len, ...stark,
/// secp256r1_len, ...secp256r1, webauthn_len, ...webauthn]`. Returns the first Stark signer and
/// whether any strong (2FA) signer exists; `None` when a length overruns the result.
pub fn braavos_signers(result: &[Felt]) -> Option<(Option<Felt>, bool)> {
    let mut lists = Vec::with_capacity(3);
    let mut offset = 0;
    for _ in 0..3 {
        let length = usize::try_from(
            result
                .get(offset)
                .copied()
                .unwrap_or(Felt::ZERO)
                .to_biguint(),
        )
        .ok()?;
        let values =
            result.get(offset + 1..length.checked_add(1).and_then(|n| offset.checked_add(n))?)?;
        lists.push(values);
        offset += 1 + length;
    }
    Some((
        lists[0].first().copied(),
        lists[1].len() + lists[2].len() > 0,
    ))
}

impl Plan {
    /// Starts the account-state reads for `probe`.
    pub(crate) fn probe(&mut self, probe: Probe) -> SendStep {
        self.work.pin_attempts = 0;
        let address = self.account.address;
        if !self.pinned() {
            return self.rpc(
                Expect::Class(probe),
                RpcPurpose::ClassHashAt,
                false,
                |_, id| rpc_bodies::class_hash_at(id, &address),
            );
        }
        self.rpc(
            Expect::Block(probe),
            RpcPurpose::AcceptedBlock,
            false,
            |_, id| rpc_bodies::block_hash_and_number(id),
        )
    }

    /// Whether the account-state reads are pinned to one accepted block: Ready, Braavos, and a
    /// multisig's invoke (its deployment reads the class at `latest`).
    fn pinned(&self) -> bool {
        self.account.is_argent()
            || self.account.is_braavos()
            || (self.account.is_multisig() && self.is_invoke())
    }

    pub(super) fn signer_read(&mut self, expect: Expect, name: &str) -> SendStep {
        let (address, block, selector) = (self.account.address, self.work.block, selector(name));
        self.rpc(expect, RpcPurpose::AccountSigner, false, |_, id| {
            rpc_bodies::call_at_block(id, &address, &selector, &block)
        })
    }

    /// A pinned read that missed the block starts the decision again, up to `PIN_ATTEMPTS`.
    /// The pin request itself is not retried here: a failure of `starknet_blockHashAndNumber`
    /// is a node error, not a sibling that has not seen a hash we already chose.
    fn repin_on_block_miss(
        &mut self,
        expect: &Expect,
        answer: &Option<Answer>,
    ) -> Option<SendStep> {
        let probe = match expect {
            Expect::Class(probe) if self.pinned() => *probe,
            Expect::Owner(probe)
            | Expect::MultisigThreshold(probe)
            | Expect::MultisigSigners(probe)
            | Expect::OwnerType(probe)
            | Expect::Guardian(probe)
            | Expect::Signers(probe)
            | Expect::DeferredRemoval(probe)
            | Expect::BlockTime(probe) => *probe,
            Expect::Recovery(probe, read) if read.pinned() => *probe,
            _ => return None,
        };
        if !judge::block_not_found(answer) {
            return None;
        }
        self.work.pin_attempts = self.work.pin_attempts.saturating_add(1);
        if self.work.pin_attempts >= PIN_ATTEMPTS {
            return None;
        }
        self.work.owner = None;
        self.work.expire_at = Felt::ZERO;
        Some(self.rpc(
            Expect::Block(probe),
            RpcPurpose::AcceptedBlock,
            false,
            |_, id| rpc_bodies::block_hash_and_number(id),
        ))
    }

    pub(crate) fn on_probe_reply(&mut self, expect: Expect, answer: Option<Answer>) -> SendStep {
        if let Some(step) = self.repin_on_block_miss(&expect, &answer) {
            return step;
        }
        match expect {
            Expect::Block(probe) => match judge::accepted_block(answer) {
                Ok(block) => {
                    self.work.block = block;
                    let address = self.account.address;
                    self.rpc(
                        Expect::Class(probe),
                        RpcPurpose::ClassHashAt,
                        false,
                        |_, id| rpc_bodies::class_hash_at_block(id, &address, &block),
                    )
                }
                Err(true) => self.probed(probe, Outcome::NodeError),
                Err(false) => self.probed(probe, Outcome::Unreadable),
            },
            Expect::Class(probe) if self.account.is_multisig() => {
                let outcome = self.multisig_class(judge::class_value(answer));
                self.multisig_classed(probe, outcome)
            }
            Expect::MultisigThreshold(probe) => self.multisig_threshold(probe, answer),
            Expect::MultisigSigners(probe) => self.multisig_signers(probe, answer),
            Expect::Class(probe) if !self.account.is_argent() && !self.account.is_braavos() => {
                // OpenZeppelin. The extension takes any result as deployed (`anyClass`); here the
                // class must be a non-zero felt and, when the wallet deploys the account, the
                // class it deploys (audit L6).
                let outcome = match judge::class_value(answer) {
                    ClassValue::Class(class) => match &self.account.deployment {
                        Some(deployment) if deployment.class_hash != class => {
                            refused(Code::AccountClassUnrecognised, None)
                        }
                        _ => Outcome::Deployed,
                    },
                    ClassValue::Undeployed => Outcome::Undeployed,
                    ClassValue::NodeError => Outcome::NodeError,
                    ClassValue::Unreadable => Outcome::Unreadable,
                };
                self.probed(probe, outcome)
            }
            Expect::Class(probe) => match judge::class_value(answer) {
                // The standalone deployment only needs to know it has nothing to deploy.
                ClassValue::Class(_)
                    if probe == Probe::Review && matches!(self.kind, Kind::Deployment) =>
                {
                    self.probed(probe, Outcome::Deployed)
                }
                ClassValue::Class(class) => match &self.account.authorization {
                    Authorization::Braavos {
                        signing_classes, ..
                    } => {
                        if signing_classes.contains(&class) {
                            self.signer_read(Expect::Signers(probe), GET_SIGNERS)
                        } else {
                            self.probed(probe, refused(Code::BraavosClassUnrecognised, None))
                        }
                    }
                    Authorization::ArgentSignerArray { classes } => {
                        match authorizable(classes, &class) {
                            Ok(()) => self.signer_read(Expect::Owner(probe), GET_OWNER),
                            Err(outcome) => self.probed(probe, outcome),
                        }
                    }
                    // OpenZeppelin (protected or not) and a multisig read their class at
                    // `latest`, in the arms above.
                    Authorization::StarkPair
                    | Authorization::PostQuantum(_)
                    | Authorization::ArgentMultisig { .. } => self.fail(Code::NodeError, None),
                },
                ClassValue::Undeployed => self.probed(probe, Outcome::Undeployed),
                ClassValue::NodeError => self.probed(probe, Outcome::NodeError),
                ClassValue::Unreadable => self.probed(probe, Outcome::Unreadable),
            },
            Expect::Owner(probe) => {
                self.work.owner = Some(judge::single_felt(answer));
                self.signer_read(Expect::OwnerType(probe), GET_OWNER_TYPE)
            }
            Expect::OwnerType(probe) => {
                let owner = self.work.owner.take().unwrap_or(CallAnswer::Unreadable);
                let owner_type = judge::single_felt(answer);
                match (owner, owner_type) {
                    (CallAnswer::NodeError, _) => self.probed(probe, Outcome::NodeError),
                    (CallAnswer::Unreadable, _) => self.probed(probe, Outcome::Unreadable),
                    (_, CallAnswer::NodeError) => self.probed(probe, Outcome::NodeError),
                    (_, CallAnswer::Unreadable) => self.probed(probe, Outcome::Unreadable),
                    (CallAnswer::Value(owner), _) if owner != Some(self.account.public_key) => {
                        self.probed(probe, refused(Code::AccountOwnerMismatch, None))
                    }
                    (_, CallAnswer::Value(kind)) if kind != Some(Felt::ZERO) => {
                        self.probed(probe, refused(Code::AccountOwnerTypeUnsupported, None))
                    }
                    _ => self.signer_read(Expect::Guardian(probe), GET_GUARDIAN),
                }
            }
            Expect::Guardian(probe) => {
                let outcome = match judge::single_felt(answer) {
                    CallAnswer::Value(Some(guardian)) if guardian == Felt::ZERO => {
                        Outcome::Deployed
                    }
                    CallAnswer::Value(_) => refused(Code::AccountGuardianUnsupported, None),
                    CallAnswer::NodeError => Outcome::NodeError,
                    CallAnswer::Unreadable => Outcome::Unreadable,
                };
                self.probed(probe, outcome)
            }
            Expect::Signers(probe) => match judge::call_felts(answer) {
                Ok(result) => match braavos_signers(&result) {
                    Some((first, _)) if first != Some(self.account.public_key) => {
                        self.probed(probe, refused(Code::BraavosOwnerMismatch, None))
                    }
                    Some((_, false)) => self.probed(probe, Outcome::Deployed),
                    Some((_, true)) => self
                        .signer_read(Expect::DeferredRemoval(probe), GET_DEFERRED_REMOVE_SIGNERS),
                    // A length that overruns the result. An RPC error took the `Err` arm above.
                    None => self.probed(probe, refused(Code::BraavosSignerListMalformed, None)),
                },
                Err(node) => self.probed(probe, Self::read_failed(node)),
            },
            // A 2FA signer counts as removed only once its requested removal has expired by the
            // block's own timestamp; no request at all leaves it active.
            Expect::DeferredRemoval(probe) => match judge::call_felts(answer) {
                Ok(result) => match result.first().copied().unwrap_or(Felt::ZERO) {
                    expire_at if expire_at == Felt::ZERO => {
                        self.probed(probe, refused(Code::BraavosStrongSigner, None))
                    }
                    expire_at => {
                        self.work.expire_at = expire_at;
                        let block = self.work.block;
                        self.rpc(
                            Expect::BlockTime(probe),
                            RpcPurpose::AccountSigner,
                            false,
                            |_, id| rpc_bodies::block_at(id, &block),
                        )
                    }
                },
                Err(node) => self.probed(probe, Self::read_failed(node)),
            },
            Expect::BlockTime(probe) => match judge::block_timestamp(answer) {
                Ok(timestamp) if Felt::from(timestamp) > self.work.expire_at => {
                    self.probed(probe, Outcome::Deployed)
                }
                Ok(_) => self.probed(probe, refused(Code::BraavosStrongSigner, None)),
                Err(node) => self.probed(probe, Self::read_failed(node)),
            },
            Expect::Recovery(probe, read) => self.on_recovery_read(probe, read, answer),
            _ => self.fail(Code::NodeError, None),
        }
    }

    /// A multisig's `isCompatibleAccountDeployed`: deployed only when running exactly its pinned
    /// class, refused on any other. The review refuses too, where the extension's
    /// `getDeploymentStatus` reports any class as already deployed: an account this wallet cannot
    /// drive is named as that, not as nothing to deploy.
    fn multisig_class(&self, class: ClassValue) -> Outcome {
        let Authorization::ArgentMultisig { class_hash, .. } = self.account.authorization else {
            return Outcome::Unreadable;
        };
        match class {
            ClassValue::Class(class) if class == class_hash => Outcome::Deployed,
            ClassValue::Class(_) => refused(Code::AccountClassUnrecognised, None),
            ClassValue::Undeployed => Outcome::Undeployed,
            ClassValue::NodeError => Outcome::NodeError,
            ClassValue::Unreadable => Outcome::Unreadable,
        }
    }

    pub(super) fn read_failed(node: bool) -> Outcome {
        if node {
            Outcome::NodeError
        } else {
            Outcome::Unreadable
        }
    }

    /// Hands a finished account-state read to the step it belongs to; a recovery's first to
    /// its own reads (`plan_probe_recovery`).
    pub(super) fn probed(&mut self, probe: Probe, outcome: Outcome) -> SendStep {
        match self.recovery() {
            Some(step) => self.recovery_probed(probe, step, outcome),
            None => self.dispatch(probe, outcome),
        }
    }

    /// Hands an account-state outcome to the step it belongs to.
    pub(super) fn dispatch(&mut self, probe: Probe, outcome: Outcome) -> SendStep {
        match probe {
            Probe::Review => self.review_probed(outcome),
            Probe::ReviewDeploy => self.review_deploy_probed(outcome),
            Probe::Submit => self.submit_probed(outcome),
            Probe::Deploy(bounds) => self.deploy_probed(outcome, bounds),
            Probe::Authorize => self.authorize_probed(outcome),
        }
    }

    /// Ends the plan with an account refusal.
    pub(crate) fn refuse(&mut self, failure: SendFailure) -> SendStep {
        let step = self.fail(failure.code, None);
        match step {
            SendStep::Failed { failure: mut out } => {
                out.detail = failure.detail;
                SendStep::Failed { failure: out }
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_are_starknet_keccak() {
        for (name, expected) in [
            ("get_owner", GET_OWNER),
            ("get_owner_type", GET_OWNER_TYPE),
            ("get_guardian", GET_GUARDIAN),
            ("get_signers", GET_SIGNERS),
            ("get_deferred_remove_signers", GET_DEFERRED_REMOVE_SIGNERS),
        ] {
            assert_eq!(crate::kms::selector(name), selector(expected), "{name}");
        }
    }

    #[test]
    fn get_public_key_is_starknet_keccak() {
        assert_eq!(
            crate::kms::selector("get_public_key"),
            selector(GET_PUBLIC_KEY)
        );
    }

    #[test]
    fn only_the_signer_array_class_is_authorizable() {
        let class = |hash: u32, label: &str, signer_array| ArgentClass {
            class_hash: Felt::from(hash),
            label: label.into(),
            signer_array,
        };
        let classes = [
            class(0x40, "argent 0.4.0", true),
            class(0x31, "argent 0.3.1", false),
        ];
        assert!(authorizable(&classes, &Felt::from(0x40u32)).is_ok());
        let Err(Outcome::Refused(failure)) = authorizable(&classes, &Felt::from(0x31u32)) else {
            panic!("argent 0.3.1 accepted");
        };
        assert_eq!(failure.code, Code::AccountClassUnsupported);
        assert_eq!(failure.detail.as_deref(), Some("argent 0.3.1"));
        for foreign in [Felt::from(0x1234u32), Felt::ZERO] {
            assert!(matches!(
                authorizable(&classes, &foreign),
                Err(Outcome::Refused(SendFailure {
                    code: Code::AccountClassUnrecognised,
                    ..
                }))
            ));
        }
    }

    #[test]
    fn braavos_signer_lists_parse_like_the_extension() {
        let f = |values: &[u64]| values.iter().map(|v| Felt::from(*v)).collect::<Vec<_>>();
        assert_eq!(
            braavos_signers(&f(&[1, 9, 0, 0])),
            Some((Some(Felt::from(9u8)), false))
        );
        assert_eq!(
            braavos_signers(&f(&[1, 9, 4, 1, 2, 3, 4, 0])),
            Some((Some(Felt::from(9u8)), true))
        );
        assert_eq!(
            braavos_signers(&f(&[1, 9, 0, 1, 5])),
            Some((Some(Felt::from(9u8)), true))
        );
        assert_eq!(braavos_signers(&f(&[0, 0, 0])), Some((None, false)));
        // A length that overruns the result is malformed, as is a missing list.
        assert_eq!(braavos_signers(&f(&[2, 9, 0, 0])), None);
        assert_eq!(braavos_signers(&f(&[1, 9])), None);
        // A length near usize::MAX (from a hostile node) is malformed, never an overflow.
        assert_eq!(braavos_signers(&f(&[u64::MAX, 9])), None);
    }
}
