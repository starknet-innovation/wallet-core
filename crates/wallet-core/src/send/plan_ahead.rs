//! Reading ahead: the reads a plan will most likely ask for next, for the host to post beside the
//! step it holds, so a send waits for one round trip where it waited for several.
//!
//! The plan itself stays serial. `advance_with` holds the replies for that one call, and each is
//! used only when the plan, having judged everything before it, asks for exactly that request;
//! it then goes through the same gate as a reply to a `SendStep::Rpc`. So replies are judged in
//! the recorded wire order, the first failure still wins, and a wrong guess costs one request. A
//! read whose POST failed is left out by the host and asked for again as an ordinary step.
//!
//! Only reads are offered, and `Plan::rpc` never takes the nonce an invoke is signed with from
//! here: that one is read after the estimate, on its own.

use crate::rpc::{Request, Response};
use crate::Felt;

use super::plan::{Expect, Kind, Plan, PlanHost, Stage};
use super::plan_probe::{selector, Probe, GET_GUARDIAN, GET_OWNER, GET_OWNER_TYPE, GET_SIGNERS};
use super::rpc_bodies;
use super::types::{Authorization, SendError, SendStep, StepReply};
use crate::accounts::multisig_read::{GET_SIGNER_GUIDS, GET_THRESHOLD};

/// A read offered to the host, and its reply once `advance_with` brought one.
pub(crate) struct Ahead {
    pub(super) id: u64,
    pub(super) body: String,
    pub(super) reply: Option<String>,
}

type Body = Box<dyn Fn(u64) -> String>;

impl Plan {
    /// The reads to post beside the outstanding `SendStep::Rpc`, to the same endpoint; empty when
    /// there is nothing to read ahead. Replies go to `advance_with`, together with that step's.
    ///
    /// Before the review has proved the chain only the accepted block is offered, so no account
    /// address reaches an endpoint that may be on another chain. At submit the endpoint is the
    /// one the review proved and already read this account from.
    pub fn read_ahead(&mut self) -> Vec<Request> {
        let expect = match &self.stage {
            Stage::Awaiting { expect, .. } => *expect,
            _ => return Vec::new(),
        };
        let bodies = self.bodies_ahead(expect);
        self.work.ahead = bodies
            .into_iter()
            .map(|body| {
                self.work.next_id += 1;
                let id = self.work.next_id;
                Ahead {
                    id,
                    body: body(id),
                    reply: None,
                }
            })
            .collect();
        self.work
            .ahead
            .iter()
            .map(|read| Request::new(read.id, read.body.clone()))
            .collect()
    }

    /// `advance`, with the replies to `read_ahead`'s requests that arrived in full. A reply to a
    /// request the last `read_ahead` did not offer, or a second one, closes the plan.
    pub fn advance_with(
        &mut self,
        host: &dyn PlanHost,
        reply: StepReply,
        reads: Vec<Response>,
    ) -> Result<SendStep, SendError> {
        for read in reads {
            let offered = (self.work.ahead.iter_mut())
                .find(|ahead| ahead.id == read.id && ahead.reply.is_none());
            let Some(ahead) = offered else {
                self.close();
                return Err(SendError::OutOfOrder);
            };
            ahead.reply = Some(read.body);
        }
        self.advance(host, reply)
    }

    /// The offered read whose request is `body`, when its reply is here.
    pub(super) fn found_ahead(&self, body: impl Fn(&Self, u64) -> String) -> Option<u64> {
        (self.work.ahead.iter())
            .find(|read| read.reply.is_some() && body(self, read.id) == read.body)
            .map(|read| read.id)
    }

    /// The reply already here for the step the plan just asked for, taken so it is used once.
    pub(super) fn take_ahead(&mut self, result: &Result<SendStep, SendError>) -> Option<StepReply> {
        let Ok(SendStep::Rpc { id, .. }) = result else {
            return None;
        };
        let at = self.work.ahead.iter().position(|read| read.id == *id)?;
        let body = self.work.ahead.swap_remove(at).reply?;
        Some(StepReply::rpc(*id, body, self.work.now_ms))
    }

    fn bodies_ahead(&self, expect: Expect) -> Vec<Body> {
        let address = self.account.address;
        let nonce = || -> Body { Box::new(move |id| rpc_bodies::nonce(id, &address)) };
        match expect {
            Expect::ReviewChain | Expect::SubmitChain if self.pinned() => {
                vec![Box::new(rpc_bodies::block_hash_and_number)]
            }
            Expect::SubmitChain => vec![
                Box::new(move |id| rpc_bodies::class_hash_at(id, &address)),
                nonce(),
            ],
            Expect::Class(probe) => {
                // These two run for an account just seen undeployed: it has no signer to read.
                let undeployed = matches!(probe, Probe::ReviewDeploy | Probe::Deploy(_));
                let mut bodies = if self.pinned() && !undeployed {
                    self.signer_bodies()
                } else {
                    Vec::new()
                };
                // A recovery reads its escape before any nonce, and a typed-data check reads none.
                if self.recovery().is_none() && !matches!(self.kind, Kind::Authorize) {
                    bodies.push(nonce());
                }
                bodies
            }
            _ => Vec::new(),
        }
    }

    /// The signer reads that follow the class, at the block it is read at.
    fn signer_bodies(&self) -> Vec<Body> {
        let names: &[&str] = match self.account.authorization {
            Authorization::ArgentSignerArray { .. } => &[GET_OWNER, GET_OWNER_TYPE, GET_GUARDIAN],
            Authorization::Braavos { .. } => &[GET_SIGNERS],
            Authorization::ArgentMultisig { .. } => &[GET_THRESHOLD, GET_SIGNER_GUIDS],
            Authorization::StarkPair => &[],
        };
        let (address, block): (Felt, Felt) = (self.account.address, self.work.block);
        names
            .iter()
            .map(|name| -> Body {
                let name = selector(name);
                Box::new(move |id| rpc_bodies::call_at_block(id, &address, &name, &block))
            })
            .collect()
    }
}
