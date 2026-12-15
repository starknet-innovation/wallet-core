//! The approved shadow commitment disclosure: chain check, registration check, incoming walk,
//! then the scope record and the commitment.

use wallet_core::privacy::discovery::Walked;
use wallet_core::privacy::incoming::INCOMING_PATH;
use wallet_core::privacy::shadow_reads::{scope_commitment, ShadowCommitmentRead};
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::{rpc, Felt, SecretFelt};
use zeroize::Zeroizing;

use super::config;
use super::proof_host::{public_rpc, RPC_TIMEOUT_MS};
use super::proof_open::account_scope;
use super::proof_steps::{Strk20ProofPurpose, Strk20ProofStep};
use super::shadow::{active_anonymizer, record_scope};
use super::types::PrivacyReply;
use crate::send::wallet_ext::PlanAccount;
use crate::strk20::{shadow_dapp_name, MAINNET_ANONYMIZER};
use crate::{felt, WalletCore};

pub(crate) struct CommitmentRead {
    acting: PlanAccount,
    route: config::Route,
    label: String,
    nonce: Option<Felt>,
    scope: Felt,
    phase: Phase,
    id: u64,
    deadline: u64,
}

enum Phase {
    Start,
    Chain,
    Registration,
    Incoming(Box<ShadowCommitmentRead>),
    Done,
}

pub(crate) enum CommitmentStep {
    Request(Box<Strk20ProofStep>),
    Shared(Felt),
}

impl CommitmentRead {
    pub(crate) fn new(
        core: &WalletCore,
        account_id: &str,
        origin: &str,
        label: String,
        nonce: Option<Felt>,
    ) -> Option<Self> {
        let (acting, route, _) = account_scope(core, account_id).ok()?;
        active_anonymizer(acting.network)?;
        let scope = shadow_dapp_name(origin, &label)?;
        Some(Self {
            acting,
            route,
            label,
            nonce,
            scope,
            phase: Phase::Start,
            id: 0,
            deadline: 0,
        })
    }

    fn key(&self, core: &WalletCore, origin: &str) -> Option<SecretFelt> {
        core.plan_viewing_key_bound(
            self.acting.generation,
            &self.acting.account_id,
            &felt::canonical(&self.acting.network.chain_id()),
            &felt::canonical(&self.route.pool),
            Some(origin),
        )
        .ok()
    }

    pub(crate) fn advance(
        &mut self,
        core: &WalletCore,
        origin: &str,
        reply: PrivacyReply,
    ) -> Option<CommitmentStep> {
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        let now = core.now().monotonic_ms;
        // Own the buffer even when the reply is stale or is for the wrong phase.
        let (reply, http) = match reply {
            PrivacyReply::Http {
                id, status, body, ..
            } => (None, Some((id, status, Zeroizing::new(body)))),
            other => (Some(other), None),
        };
        let step = match (phase, reply, http) {
            (Phase::Start, Some(PrivacyReply::Start { .. }), _) => {
                self.id += 1;
                self.deadline = now.saturating_add(RPC_TIMEOUT_MS);
                self.phase = Phase::Chain;
                public_rpc(
                    self.id,
                    rpc::chain_id_request(self.id),
                    Strk20ProofPurpose::ChainId,
                    self.deadline,
                )
            }
            (Phase::Chain, Some(PrivacyReply::Rpc { id, body, .. }), _)
                if id == self.id
                    && now < self.deadline
                    && matches!(
                        rpc::verify_chain_id(&body, id, self.acting.network),
                        Ok(true)
                    ) =>
            {
                self.id += 1;
                self.deadline = now.saturating_add(RPC_TIMEOUT_MS);
                self.phase = Phase::Registration;
                let body = rpc_bodies::call(
                    self.id,
                    &self.route.pool,
                    &wallet_core::selector("get_public_key"),
                    &[self.acting.account.address],
                );
                public_rpc(
                    self.id,
                    body,
                    Strk20ProofPurpose::Registration,
                    self.deadline,
                )
            }
            (Phase::Registration, Some(PrivacyReply::Rpc { id, body, .. }), _)
                if id == self.id && now < self.deadline =>
            {
                let key = self.key(core, origin)?;
                let own = wallet_core::stark_public_key(&key)
                    .ok()
                    .and_then(|key| felt::parse_non_zero(&key))?;
                if !matches!(judge::single_felt(judge::answer(&body, id)), judge::CallAnswer::Value(Some(key)) if key == own)
                {
                    return None;
                }
                self.deadline = now.saturating_add(config::routing().limits.discovery_budget_ms);
                let walk = ShadowCommitmentRead::new(
                    self.route.pool,
                    self.acting.account.address,
                    config::routing().limits.discovered_notes,
                );
                self.incoming(walk, &key)
            }
            (Phase::Incoming(walk), _, Some((id, status, body)))
                if id == self.id && now < self.deadline =>
            {
                let key = self.key(core, origin)?;
                match walk.on_reply(status, &body).ok()? {
                    Walked::More(walk) => self.incoming(walk, &key),
                    Walked::Done(()) => {
                        let commitment = scope_commitment(
                            &self.acting.account.address,
                            &key,
                            &MAINNET_ANONYMIZER,
                            &self.scope,
                            self.nonce.as_ref(),
                        );
                        record_scope(
                            core,
                            &self.acting,
                            self.route.pool,
                            Some(origin),
                            origin,
                            &self.label,
                            self.nonce,
                        )
                        .ok()?;
                        return Some(CommitmentStep::Shared(commitment));
                    }
                }
            }
            _ => return None,
        };
        Some(CommitmentStep::Request(Box::new(step)))
    }

    fn incoming(&mut self, walk: ShadowCommitmentRead, key: &SecretFelt) -> Strk20ProofStep {
        let body = walk.body(key).to_vec();
        self.id += 1;
        self.phase = Phase::Incoming(Box::new(walk));
        Strk20ProofStep::Post {
            id: self.id,
            url: format!("{}{}", self.route.discovery_url, INCOMING_PATH),
            body,
            purpose: Strk20ProofPurpose::IncomingState,
            deadline_ms: self.deadline,
            max_response_bytes: wallet_core::privacy::MAX_RESPONSE_BYTES as u64,
        }
    }
}
