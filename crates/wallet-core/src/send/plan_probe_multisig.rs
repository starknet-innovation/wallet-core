//! The account-state reads of an Argent multisig invoke (`submitArgentMultisigDappInvoke`): one
//! member's signature authorises it only while the multisig's threshold is 1 and its signers are
//! exactly the stored ones, that member among them. Both are read at the block the class was read at, after the class proved
//! to be the pinned release, at review and again before signing; anything else refuses
//! (`MultisigAuthorityChanged`) or fails the read, and nothing is signed.
//!
//! The extension reads the stored configuration against the chain before it submits
//! (`freshSignerConfig`); reading here, inside the plan, puts the check at the same block as the
//! class and right before the signature.

use crate::accounts::multisig::signer_guid;
use crate::accounts::multisig_read::{GET_SIGNER_GUIDS, GET_THRESHOLD};
use crate::Felt;

use super::judge::{self, Answer, CallAnswer};
use super::plan::{Expect, Plan};
use super::plan_probe::{refused, Outcome, Probe};
use super::types::{Authorization, SendFailureCode as Code, SendStep};

/// `get_signer_guids`' `[n, guid…]`, or `None` when the length does not match the result.
fn guids(result: &[Felt]) -> Option<&[Felt]> {
    let (count, guids) = result.split_first()?;
    (usize::try_from(count.to_biguint()).ok()? == guids.len()).then_some(guids)
}

/// `sameArgentSignerGuids` on a set: the chain's GUID order carries no authority.
fn same_set(a: &[Felt], b: &[Felt]) -> bool {
    let sorted = |s: &[Felt]| {
        let mut v = s.to_vec();
        v.sort();
        v
    };
    sorted(a) == sorted(b)
}

impl Plan {
    /// The class read concluded. A deployment hands it on as before; an invoke reads the
    /// threshold next, and an undeployed multisig is never deployed by one.
    pub(super) fn multisig_classed(&mut self, probe: Probe, outcome: Outcome) -> SendStep {
        if !self.is_invoke() {
            return self.probed(probe, outcome);
        }
        match outcome {
            Outcome::Deployed => self.signer_read(Expect::MultisigThreshold(probe), GET_THRESHOLD),
            Outcome::Undeployed => self.probed(probe, refused(Code::AccountNotDeployable, None)),
            other => self.probed(probe, other),
        }
    }

    /// `get_threshold`: exactly 1, or one signature does not authorise the invoke.
    pub(super) fn multisig_threshold(&mut self, probe: Probe, answer: Option<Answer>) -> SendStep {
        match judge::single_felt(answer) {
            CallAnswer::Value(Some(threshold)) if threshold == Felt::ONE => {
                self.signer_read(Expect::MultisigSigners(probe), GET_SIGNER_GUIDS)
            }
            CallAnswer::Value(Some(_)) => self.changed(probe),
            CallAnswer::Value(None) | CallAnswer::Unreadable => {
                self.probed(probe, Outcome::Unreadable)
            }
            CallAnswer::NodeError => self.probed(probe, Outcome::NodeError),
        }
    }

    /// `get_signer_guids`: exactly the stored set (`matchesArgentPublicConfig`), the signing
    /// member's GUID among them.
    pub(super) fn multisig_signers(&mut self, probe: Probe, answer: Option<Answer>) -> SendStep {
        let Authorization::ArgentMultisig { signer_guids, .. } = &self.account.authorization else {
            return self.probed(probe, Outcome::Unreadable);
        };
        let outcome = match judge::call_felts(answer) {
            Ok(result) => match (guids(&result), signer_guid(&self.account.public_key)) {
                (Some(chain), Ok(member))
                    if same_set(chain, signer_guids) && chain.contains(&member) =>
                {
                    Outcome::Deployed
                }
                (Some(_), Ok(_)) => return self.changed(probe),
                _ => Outcome::Unreadable,
            },
            Err(node) => Self::read_failed(node),
        };
        self.probed(probe, outcome)
    }

    fn changed(&mut self, probe: Probe) -> SendStep {
        self.work.multisig_changed = true;
        self.probed(probe, refused(Code::MultisigAuthorityChanged, None))
    }

    /// Whether the plan ended because the chain no longer lets one member sign for the multisig
    /// (`MultisigAuthorityChanged`): the extension tells a site "This multisig changed since this
    /// request was reviewed." there, where any other refusal before signing is the person's.
    pub fn multisig_changed(&self) -> bool {
        self.work.multisig_changed && self.is_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_guids_parse_only_with_a_matching_length() {
        let f = |values: &[u64]| values.iter().map(|v| Felt::from(*v)).collect::<Vec<_>>();
        assert_eq!(guids(&f(&[2, 7, 9])), Some(&f(&[7, 9])[..]));
        assert_eq!(guids(&f(&[0])), Some(&[][..]));
        assert_eq!(guids(&f(&[3, 7, 9])), None);
        assert_eq!(guids(&f(&[1, 7, 9])), None);
        assert_eq!(guids(&[]), None);
    }

    #[test]
    fn signer_sets_match_whatever_their_order() {
        let f = |values: &[u64]| values.iter().map(|v| Felt::from(*v)).collect::<Vec<_>>();
        assert!(same_set(&f(&[7, 9]), &f(&[9, 7])));
        assert!(!same_set(&f(&[7, 9]), &f(&[7])));
        assert!(!same_set(&f(&[7]), &f(&[7, 7])));
        assert!(!same_set(&f(&[]), &f(&[7])));
    }

    #[test]
    fn selectors_are_starknet_keccak() {
        assert_eq!(
            crate::kms::selector("get_threshold"),
            super::super::plan_probe::selector(GET_THRESHOLD)
        );
        assert_eq!(
            crate::kms::selector("get_signer_guids"),
            super::super::plan_probe::selector(GET_SIGNER_GUIDS)
        );
    }
}
