//! The extension's `submitPreparedArgentMultisigInvokeV3`: broadcasts a frozen multisig
//! transaction with its threshold signature (`multisig_invoke_plan` holds the shared grammar and
//! the proposal). The write is judged as the single-signer plan's is: HTTP 429 and the wallet
//! gateway's coded pre-forward refusal (`judge::write_refusal`, audit A3) prove nothing was sent;
//! every other answer is read as JSON-RPC.

use starknet_types_core::felt::Felt;

use super::judge::{self, Answer, WriteAnswer, WriteRefusal};
use super::multisig_intent::{IntentState, SigningIntent};
use super::multisig_invoke::{signature_felts, MultisigInvokeError};
use super::multisig_invoke_plan::{
    chain_matches, request, take_reply, Expect, MultisigFailure, MultisigStep, Stage,
};
use super::proof_invoke::Proof;
use super::rpc_bodies::{self, InvokeTx};
use super::types::{RpcPurpose, SendError, StepReply};
use crate::accounts::multisig::{ArgentMultisigClass, ArgentMultisigConfig};
use crate::kms::NetworkId;
use crate::{felt, rpc};

/// `isArgentMultisigFeeExpiredMessage`, over the judged error text (already lower-cased).
fn fee_expired(text: &str) -> bool {
    let normalized: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    normalized.contains("lowerthantheactualgasprice")
        && ["maxl1gasprice", "maxl1datagasprice", "maxl2gasprice"]
            .iter()
            .any(|label| normalized.contains(label))
}

/// `submitPreparedArgentMultisigInvokeV3`: broadcasts the exact frozen fields with a complete
/// threshold signature. No nonce read, estimate, rebuild or signing.
pub struct SubmitPlan {
    network: NetworkId,
    sender: Felt,
    calldata: Vec<Felt>,
    nonce: Felt,
    bounds: super::fees::Bounds,
    hash: Felt,
    signature: Vec<Felt>,
    proof: Option<Proof>,
    gateway_hosts: &'static [&'static str],
    next_id: u64,
    stage: Stage,
}

impl SubmitPlan {
    /// Re-validates the intent's prepared transaction (its calldata and hash recomputed),
    /// serialises exactly `config.threshold` member signatures in GUID order, and then requires
    /// what the extension's `resolveSubmission` reads from its store: a ready, stale or submitted
    /// intent that [`SigningIntent::is_valid`] accepts, so every signature is verified over the
    /// hash and the count is the snapshot's threshold. `gateway_hosts` are the wallet gateway's
    /// hosts, the only ones whose coded refusal counts (`send::plan::Policy::gateway_hosts`).
    pub fn new(
        intent: &SigningIntent,
        config: &ArgentMultisigConfig,
        class: &ArgentMultisigClass,
        max_summary_length: usize,
        gateway_hosts: &'static [&'static str],
    ) -> Result<Self, MultisigInvokeError> {
        Self::with_optional_proof(
            intent,
            config,
            class,
            max_summary_length,
            gateway_hosts,
            None,
        )
    }

    /// Prepares a submission with locally available proof bytes that match the signed facts.
    pub fn with_proof(
        intent: &SigningIntent,
        config: &ArgentMultisigConfig,
        class: &ArgentMultisigClass,
        max_summary_length: usize,
        gateway_hosts: &'static [&'static str],
        proof: Proof,
    ) -> Result<Self, MultisigInvokeError> {
        Self::with_optional_proof(
            intent,
            config,
            class,
            max_summary_length,
            gateway_hosts,
            Some(proof),
        )
    }

    fn with_optional_proof(
        intent: &SigningIntent,
        config: &ArgentMultisigConfig,
        class: &ArgentMultisigClass,
        max_summary_length: usize,
        gateway_hosts: &'static [&'static str],
        proof: Option<Proof>,
    ) -> Result<Self, MultisigInvokeError> {
        let prepared = &intent.prepared;
        let facts = prepared
            .checked_proof_facts()
            .ok_or(MultisigInvokeError::InvalidPrepared)?;
        match &proof {
            None if facts.is_empty() => {}
            Some(proof)
                if !facts.is_empty() && facts == proof.proof_facts && !proof.data.is_empty() => {}
            _ => return Err(MultisigInvokeError::InvalidPrepared),
        }
        let (network, sender, calldata, nonce, bounds) = prepared
            .checked()
            .ok_or(MultisigInvokeError::InvalidPrepared)?;
        let signature = signature_felts(&intent.signatures, config, class)?;
        let submittable = matches!(
            intent.state,
            IntentState::Ready | IntentState::Stale | IntentState::Submitted
        );
        if !submittable || !intent.is_valid(class, max_summary_length) {
            return Err(MultisigInvokeError::InvalidIntent);
        }
        let hash =
            felt::parse(&prepared.transaction_hash).ok_or(MultisigInvokeError::InvalidPrepared)?;
        Ok(Self {
            network,
            sender,
            calldata,
            nonce,
            bounds,
            hash,
            signature,
            proof,
            gateway_hosts,
            next_id: 0,
            stage: Stage::Fresh,
        })
    }

    /// Feeds the last reply (`Start` first). `authorized` is asked once, after the chain is
    /// proven and before the write leaves; false ends the plan with `Locked`. Reply to the write
    /// with its HTTP `status` and the `url` it was POSTed to, or no refusal is ever seen.
    pub fn advance(
        &mut self,
        reply: StepReply,
        authorized: &dyn Fn() -> bool,
    ) -> Result<MultisigStep, SendError> {
        if let Some(step) = self.refused_write(&reply) {
            self.stage = Stage::Closed;
            return Ok(step);
        }
        let step = match take_reply(&mut self.stage, reply)? {
            None => {
                self.next_id += 1;
                let body = rpc::chain_id_request(self.next_id);
                request(
                    &mut self.stage,
                    self.next_id,
                    Expect::Chain,
                    body,
                    RpcPurpose::ChainId,
                )
            }
            Some((Expect::Chain, answer)) => match chain_matches(answer, self.network) {
                Err(failure) => MultisigStep::Failed(failure),
                Ok(()) if !authorized() => MultisigStep::Failed(MultisigFailure::Locked),
                Ok(()) => self.write(),
            },
            Some((_, answer)) => self.judge_write(answer),
        };
        Ok(step)
    }

    /// Estimates the signed calls before a proof-bearing write, without validating a query
    /// signature over a hash that was frozen for submission.
    pub fn proof_fee_request(&self, id: u64) -> Option<String> {
        let proof = self.proof.as_ref()?;
        let tx = InvokeTx {
            sender: &self.sender,
            calldata: &self.calldata,
            nonce: &self.nonce,
            bounds: None,
            signature: &self.signature,
            proof: Some(proof),
        };
        Some(rpc_bodies::estimate(id, Some(&tx), None, true))
    }

    fn write(&mut self) -> MultisigStep {
        self.next_id += 1;
        let tx = InvokeTx {
            sender: &self.sender,
            calldata: &self.calldata,
            nonce: &self.nonce,
            bounds: Some(&self.bounds),
            signature: &self.signature,
            proof: self.proof.as_ref(),
        };
        let body = rpc_bodies::add_invoke(self.next_id, &tx);
        request(
            &mut self.stage,
            self.next_id,
            Expect::Write,
            body,
            RpcPurpose::AddInvoke,
        )
    }

    /// The write's reply when its HTTP status settles it (`judge::write_refusal`): HTTP 429 is
    /// the node's refusal (`NodeError`: `withRpcWrite` turns its `RpcRefusedError` into a plain failure), and the
    /// gateway's coded refusal reached no node. `None` for any other reply.
    fn refused_write(&self, reply: &StepReply) -> Option<MultisigStep> {
        let Stage::Awaiting {
            id,
            expect: Expect::Write,
        } = self.stage
        else {
            return None;
        };
        let StepReply::Rpc {
            id: got,
            body,
            status: Some(status),
            url,
            ..
        } = reply
        else {
            return None;
        };
        if *got != id {
            return None;
        }
        Some(
            match judge::write_refusal(body, *status, url.as_deref(), self.gateway_hosts)? {
                WriteRefusal::RateLimited => MultisigStep::Failed(MultisigFailure::NodeError),
                WriteRefusal::Gateway(code) => MultisigStep::GatewayRefused { code },
            },
        )
    }

    fn judge_write(&self, answer: Option<Answer>) -> MultisigStep {
        // Only a coded refusal can be a fee expiry: a code-less error is transport to the
        // extension (`runRpcBroadcast`), so its text never reaches the fee check.
        if let Some(Answer::Error {
            code: Some(_),
            text,
            ..
        }) = &answer
        {
            if fee_expired(text) {
                return MultisigStep::Failed(MultisigFailure::FeeExpired);
            }
        }
        MultisigStep::Failed(match judge::write(answer, &self.hash) {
            WriteAnswer::Accepted => {
                return MultisigStep::Submitted {
                    hash: felt::canonical(&self.hash),
                }
            }
            WriteAnswer::Mismatch => MultisigFailure::HashMismatch,
            WriteAnswer::Indeterminate => MultisigFailure::SubmissionIndeterminate,
            WriteAnswer::NodeError => MultisigFailure::NodeError,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::fee_expired;

    #[test]
    fn fee_expiry_is_the_price_floor_refusal_only() {
        assert!(fee_expired(
            "validation failure max l1 data gas price (1) is lower than the actual gas price: 2"
        ));
        assert!(fee_expired(
            "max l2 gas price lower than the actual gas price"
        ));
        assert!(!fee_expired("max fee is lower than the actual gas price"));
        assert!(!fee_expired("invalid transaction nonce"));
    }
}
