//! Whether a stored proof can still be used: the chain tip, then the pool's proof window
//! (`readMultisigStrk20Window`, `strk20ProofSubmittable`). Shared by submit and refresh.

use wallet_core::privacy::{proof_validity_request, within_proof_window};
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::Felt;

use super::super::proof_host::public_rpc;
use super::super::proof_steps::{Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use super::super::types::PrivacyReply;

const RPC_TIMEOUT_MS: u64 = 20_000;

pub(super) struct Request {
    pub id: u64,
    pub deadline: u64,
}

/// Transport ids, unique within one session.
pub(super) struct Ids(pub u64);

impl Ids {
    pub fn next(&mut self, now: u64, timeout: u64) -> Request {
        self.0 += 1;
        Request {
            id: self.0,
            deadline: now.saturating_add(timeout),
        }
    }
}

pub(super) enum Window {
    Start,
    Tip(Request),
    Validity(u64, Request),
}

pub(super) enum Read {
    Ask(Window, Box<Strk20ProofStep>),
    Fresh,
    Expired,
}

impl Window {
    pub fn advance(
        self,
        reply: &PrivacyReply,
        (now, ids): (u64, &mut Ids),
        pool: &Felt,
        proving_block: u64,
    ) -> Result<Read, Strk20ProofError> {
        let body = |request: &Request| match reply {
            PrivacyReply::Rpc { id, body, .. } if *id == request.id && now < request.deadline => {
                Ok(body.as_str())
            }
            _ => Err(Strk20ProofError::ServiceUnavailable),
        };
        match self {
            Self::Start if matches!(reply, PrivacyReply::Start { .. }) => {
                let tip = ids.next(now, RPC_TIMEOUT_MS);
                let body = rpc_bodies::block_number(tip.id);
                let step = public_rpc(tip.id, body, Strk20ProofPurpose::BlockNumber, tip.deadline);
                Ok(Read::Ask(Self::Tip(tip), Box::new(step)))
            }
            Self::Tip(tip) => {
                let next_block = judge::block_number(judge::answer(body(&tip)?, tip.id))
                    .and_then(|tip| tip.checked_add(1))
                    .ok_or(Strk20ProofError::ServiceUnavailable)?;
                let read = ids.next(now, RPC_TIMEOUT_MS);
                let body = proof_validity_request(read.id, pool);
                let step = public_rpc(
                    read.id,
                    body,
                    Strk20ProofPurpose::ProofValidity,
                    read.deadline,
                );
                Ok(Read::Ask(Self::Validity(next_block, read), Box::new(step)))
            }
            Self::Validity(next_block, read) => {
                match judge::single_felt(judge::answer(body(&read)?, read.id)) {
                    judge::CallAnswer::Value(Some(validity))
                        if within_proof_window(proving_block, next_block, &validity) =>
                    {
                        Ok(Read::Fresh)
                    }
                    judge::CallAnswer::Value(Some(_)) => Ok(Read::Expired),
                    _ => Err(Strk20ProofError::ServiceUnavailable),
                }
            }
            Self::Start => Err(Strk20ProofError::Refused),
        }
    }
}
