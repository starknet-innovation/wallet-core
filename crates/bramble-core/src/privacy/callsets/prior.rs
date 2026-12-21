//! The typed refusals for an earlier private (STRK20) write in a multisig's scope, so the apps
//! offer "Unlock anyway" exactly when it can help.

use wallet_core::send::maturity::MaturityRecord;

use super::refused;
use crate::CoreError;

const UNRESOLVED: &str = "an earlier private transaction is unresolved or the proof expired";

/// `CoreError::Strk20PriorWriteInFlight`: a live claim holds the scope; unlock would refuse too.
pub(super) fn prior_in_flight(reason: &str) -> CoreError {
    CoreError::Strk20PriorWriteInFlight {
        reason: reason.into(),
    }
}

/// Refuses a journal that blocks a proof from `proving_block`. Only a `submitting` record is one
/// "Unlock anyway" clears, so only it is `Strk20PriorWriteUnresolved`. An accepted write whose
/// block is unread, or at or after the proving block, keeps the untyped refusal: unlock leaves
/// it, and a new proof (or a refresh that reads its block) is what clears it.
pub(super) fn check_prior(
    prior: Option<&MaturityRecord>,
    proving_block: u64,
) -> Result<(), CoreError> {
    match prior {
        None => Ok(()),
        Some(
            MaturityRecord::Released { accepted_block }
            | MaturityRecord::Submitted {
                accepted_block: Some(accepted_block),
                ..
            },
        ) if *accepted_block < proving_block => Ok(()),
        Some(MaturityRecord::Submitting(_)) => Err(CoreError::Strk20PriorWriteUnresolved {
            reason: UNRESOLVED.into(),
        }),
        Some(_) => Err(refused(UNRESOLVED)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_core::Felt;

    fn submitted(accepted_block: Option<u64>) -> MaturityRecord {
        MaturityRecord::Submitted {
            transaction_hash: Felt::ONE,
            accepted_block,
        }
    }

    #[test]
    fn an_accepted_write_unlock_cannot_clear_is_not_offered_unlock() {
        assert!(check_prior(None, 10).is_ok());
        assert!(check_prior(Some(&submitted(Some(9))), 10).is_ok());
        assert!(check_prior(Some(&MaturityRecord::Released { accepted_block: 9 }), 10).is_ok());
        for blocking in [
            submitted(None),
            submitted(Some(10)),
            MaturityRecord::Released { accepted_block: 10 },
        ] {
            let refusal = check_prior(Some(&blocking), 10);
            assert!(
                matches!(&refusal, Err(CoreError::InvalidInput { reason }) if reason == UNRESOLVED),
                "{blocking:?}: {refusal:?}"
            );
        }
    }
}
