//! A one-shot relay request and its durable maturity guard.

use zeroize::Zeroizing;

use super::super::calls::Call;
use super::super::maturity::{
    Claim, LiveClaim, MaturityHost, MaturityRecord, MaturityRefusal, MaturityScope,
};
use super::super::maturity_store::MaturityStore;
use super::super::proof_invoke::Proof;
use super::super::proof_relay_slots::{call_hash, spend_claim_slots};
use super::{execute_body, FeeWithdrawal};
use crate::{envelope, selector, Felt};

pub struct RelaySpend<'a> {
    pub call: &'a Call,
    pub proof: &'a Proof,
    pub fee: FeeWithdrawal,
    pub unshield: Option<FeeWithdrawal>,
}

pub struct PendingRelay {
    scope: MaturityScope,
    attempt: Felt,
    _claim: LiveClaim,
}

impl PendingRelay {
    /// The wallet holds the journal lock for this entire call. Returning the request hands off
    /// the write. Dropping this object releases the in-process claim and leaves the journal intact.
    pub fn begin(
        host: &MaturityHost<'_>,
        scope: &MaturityScope,
        claim: LiveClaim,
        id: u64,
        spend: RelaySpend<'_>,
    ) -> Result<(Self, Zeroizing<Vec<u8>>), MaturityRefusal> {
        if !claim.is_for(scope) {
            return Err(MaturityRefusal::Unresolved);
        }
        let RelaySpend {
            call,
            proof,
            fee,
            unshield,
        } = spend;
        if !matches!(call.calldata.split_last(), Some((screening, actions))
            if *screening == Felt::ONE && proof.output.get(1..) == Some(actions))
        {
            return Err(MaturityRefusal::ServiceUnavailable);
        }
        let body = execute_body(id, &scope.pool, &fee.token, call, proof)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        let slots = spend_claim_slots(&call.calldata, fee, unshield)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        let random = envelope::random::<16>().map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        let attempt = Felt::from(u128::from_be_bytes(random));
        let record = MaturityRecord::Submitting(Claim::Relay {
            attempt,
            call_hash: call_hash(scope.pool, selector(&call.entrypoint), &call.calldata),
            slots,
            transaction_hash: None,
        });
        let written = MaturityStore::new(host.storage)
            .mutate(
                scope,
                |current| !matches!(current, Some(MaturityRecord::Submitting(_))),
                Some(&record),
            )
            .map_err(|error| error.refusal())?;
        if !written {
            return Err(MaturityRefusal::Unresolved);
        }
        Ok((
            Self {
                scope: scope.clone(),
                attempt,
                _claim: claim,
            },
            body,
        ))
    }

    /// Keeps the original slots after the relay reports a hash. The hash can feed activity
    /// observation. Settlement requires correlated chain evidence or an explicit user override.
    pub fn record_hash(self, host: &MaturityHost<'_>, hash: Felt) -> bool {
        let store = MaturityStore::new(host.storage);
        let Ok(Some(MaturityRecord::Submitting(Claim::Relay {
            attempt,
            call_hash,
            slots,
            transaction_hash: None,
        }))) = store.read(&self.scope)
        else {
            return false;
        };
        if attempt != self.attempt || hash == Felt::ZERO {
            return false;
        }
        let next = MaturityRecord::Submitting(Claim::Relay {
            attempt,
            call_hash,
            slots,
            transaction_hash: Some(hash),
        });
        store.mutate(
            &self.scope,
            |current| {
                matches!(current, Some(MaturityRecord::Submitting(Claim::Relay {
                attempt: stored, transaction_hash: None, ..
            })) if *stored == attempt)
            },
            Some(&next),
        ) == Ok(true)
    }
}
