//! A one-shot relay request and its durable maturity guard.

use zeroize::Zeroizing;

use super::super::calls::Call;
use super::super::maturity::{
    Claim, LiveClaim, MaturityHost, MaturityRecord, MaturityRefusal, MaturityScope,
};
use super::super::maturity_store::MaturityStore;
use super::super::proof_invoke::{check_shape, Proof};
use super::super::proof_relay_slots::{
    call_hash, deposit_claim_slots, relay_slots, spend_claim_slots,
};
use super::{execute_body, execute_body_with_invoke, FeeWithdrawal, SignedInvoke};
use crate::{envelope, selector, Felt};

pub struct RelaySpend<'a> {
    pub call: &'a Call,
    pub proof: &'a Proof,
    pub fee: FeeWithdrawal,
    pub unshield: Option<FeeWithdrawal>,
    /// The signed public approvals of a typed-data relay, posted with the proof.
    pub invoke: Option<&'a SignedInvoke>,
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
        let RelaySpend {
            call,
            proof,
            fee,
            unshield,
            invoke,
        } = spend;
        Self::match_output(call, proof)?;
        let body = execute_body_with_invoke(id, &scope.pool, &fee.token, call, proof, invoke)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        let slots = spend_claim_slots(&call.calldata, fee, unshield)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        Ok((Self::journal(host, scope, claim, call, slots)?, body))
    }

    /// Journals a single invoke whose payload the proof preparation bound to its signed actions.
    pub fn begin_invoke(
        host: &MaturityHost<'_>,
        scope: &MaturityScope,
        claim: LiveClaim,
        id: u64,
        (call, proof): (&Call, &Proof),
        fee: FeeWithdrawal,
        withdrawals: &[FeeWithdrawal],
    ) -> Result<(Self, Zeroizing<Vec<u8>>), MaturityRefusal> {
        Self::match_output(call, proof)?;
        let slots = relay_slots(&call.calldata, fee, withdrawals.iter().copied(), true)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        let body = execute_body(id, &scope.pool, &fee.token, call, proof)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        Ok((Self::journal(host, scope, claim, call, slots)?, body))
    }

    /// Records a sponsored deposit before its signed request leaves the wallet.
    pub fn begin_deposit(
        host: &MaturityHost<'_>,
        scope: &MaturityScope,
        claim: LiveClaim,
        call: &Call,
        proof: &Proof,
        deposit: FeeWithdrawal,
        registration_key: Option<Felt>,
    ) -> Result<Self, MaturityRefusal> {
        check_shape(&scope.pool, std::slice::from_ref(call), proof)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        Self::match_output(call, proof)?;
        let slots = deposit_claim_slots(&call.calldata, deposit, registration_key)
            .map_err(|_| MaturityRefusal::ServiceUnavailable)?;
        Self::journal(host, scope, claim, call, slots)
    }

    fn match_output(call: &Call, proof: &Proof) -> Result<(), MaturityRefusal> {
        if !matches!(call.calldata.split_last(), Some((screening, actions))
            if *screening == Felt::ONE && proof.output.get(1..) == Some(actions))
        {
            return Err(MaturityRefusal::ServiceUnavailable);
        }
        Ok(())
    }

    fn journal(
        host: &MaturityHost<'_>,
        scope: &MaturityScope,
        claim: LiveClaim,
        call: &Call,
        slots: Vec<Felt>,
    ) -> Result<Self, MaturityRefusal> {
        if !claim.is_for(scope) {
            return Err(MaturityRefusal::Unresolved);
        }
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
        Ok(Self {
            scope: scope.clone(),
            attempt,
            _claim: claim,
        })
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
