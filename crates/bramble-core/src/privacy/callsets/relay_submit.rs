//! A multisig's proved private send or unshield, relayed once (the extension's relay `submit`
//! after `proveRelay`): the proof window is checked, the write journaled under the scope's live
//! claim, then handed to the paymaster with the fee every co-signer signed for.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::privacy::proof::{CallAndProof, ReviewedAction};
use wallet_core::privacy::{proof_validity_request, within_proof_window};
use wallet_core::send::judge;
use wallet_core::send::maturity::{LiveClaim, MaturityRecord, MaturityScope};
use wallet_core::send::maturity_store::{release_pending_write, MaturityStore};
use wallet_core::send::proof_relay::{self, FeeWithdrawal, PendingRelay, RelaySpend};
use wallet_core::send::rpc_bodies;

use zeroize::Zeroize;

use super::super::proof_host::public_rpc;
use super::super::proof_steps::{Strk20ProofError, Strk20ProofPurpose};
use super::super::spend::settle_relay;
use super::super::spend_types::{
    Strk20SpendError as Error, Strk20SpendKind, Strk20SpendStep as Step,
};
use super::super::types::{PrivacyError, PrivacyReply};
use super::{config, live_authority, maturity, proof_record, refused, route_for, CoreError, Store};
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::{felt, NetworkId, WalletCore};

const RPC_TIMEOUT_MS: u64 = 20_000;

struct Request {
    id: u64,
    deadline: u64,
}

/// What the relay is handed once the window holds.
struct Ready {
    claim: LiveClaim,
    proof: CallAndProof,
    proving_block: u64,
    fee: FeeWithdrawal,
    unshield: Option<FeeWithdrawal>,
}

enum Stage {
    Start(Box<Ready>),
    Tip(Box<Ready>, Request),
    Validity(Box<Ready>, u64, Request),
    Execute(PendingRelay, Request),
    Closed,
}

#[derive(uniffi::Object)]
pub struct Strk20RelaySubmission {
    core: Weak<WalletCore>,
    generation: u64,
    id: String,
    account_id: String,
    network: NetworkId,
    kind: Strk20SpendKind,
    scope: MaturityScope,
    url: String,
    unix_ms: u64,
    maturity: maturity::MaturityAccess,
    stage: Mutex<(Stage, u64)>,
}

#[uniffi::export]
impl WalletCore {
    /// Relays this wallet's proved multisig send or unshield. Refused while an earlier private
    /// write of the multisig is unresolved, or once the relay accepted this proof. The Unix time
    /// is only for the activity row.
    pub fn submit_multisig_strk20_relay(
        self: Arc<Self>,
        id: String,
        read: Arc<MultisigAuthorityRead>,
        unix_ms: u64,
    ) -> Result<Arc<Strk20RelaySubmission>, CoreError> {
        let _file = maturity::lock_file();
        let generation = self.lock_epoch.load(Ordering::SeqCst);
        self.with_session(false, |session| {
            let store = Store::load(self.data_dir())?;
            let row = store.get(&id)?;
            let auth = &row.authorization;
            let held = row
                .held
                .as_ref()
                .filter(|held| held.proved && !held.submitted && auth.request.is_relayed())
                .ok_or_else(|| refused("STRK20 CallSet has no proof to submit"))?;
            let record = self.multisig_record(&auth.account_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(&self, &read, &record)?;
            let key = super::super::multisig_key::callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            let (action, fee) = auth.review(&record, &route, &authority, &key)?;
            let fee = fee
                .filter(|fee| held.plan.as_ref().and_then(|plan| plan.fee()) == Some(*fee))
                .ok_or_else(|| refused("STRK20 CallSet fee differs from the held quote"))?;
            let (kind, unshield) = match action {
                ReviewedAction::Transfer { .. } => (Strk20SpendKind::PrivateSend, None),
                ReviewedAction::Withdraw {
                    token,
                    recipient,
                    amount,
                } => {
                    let amount = u128::try_from(amount).map_err(|_| refused("invalid amount"))?;
                    let withdrawal = FeeWithdrawal {
                        token,
                        amount,
                        recipient,
                    };
                    (Strk20SpendKind::Unshield, Some(withdrawal))
                }
                _ => return Err(refused("invalid STRK20 action")),
            };
            let proof = proof_record::load(self.data_dir(), auth, &route, held.proving_block)?
                .ok_or_else(|| crate::files::storage("STRK20 CallSet proof record unreadable"))?;
            let paymaster = config::paymaster_for(route.network)
                .ok_or_else(|| refused("STRK20 relay unavailable"))?;
            let address = felt::parse_canonical_non_zero(&record.address)
                .ok_or_else(|| refused("invalid multisig address"))?;
            let scope = MaturityScope::of(route.network, &address, route.pool)
                .ok_or_else(|| refused("invalid STRK20 scope"))?;
            let maturity = maturity::MaturityAccess::new(&self);
            let claim = claim_prior(&maturity, &scope, held.proving_block)?;
            Ok(Arc::new(Strk20RelaySubmission {
                core: Arc::downgrade(&self),
                generation,
                id: id.clone(),
                account_id: record.id,
                network: route.network,
                kind,
                scope,
                url: paymaster.url,
                unix_ms,
                maturity,
                stage: Mutex::new((
                    Stage::Start(Box::new(Ready {
                        claim,
                        proof,
                        proving_block: held.proving_block,
                        fee,
                        unshield,
                    })),
                    1 << 40,
                )),
            }))
        })
    }

    /// As `unlock_strk20_pending_write`, for a multisig: call only after the person confirms an
    /// earlier private transaction may still land. A live preparation or relay refuses it.
    pub fn unlock_multisig_strk20_pending_write(
        &self,
        multisig_id: String,
    ) -> Result<bool, CoreError> {
        let _file = maturity::lock_file();
        self.with_session(false, |_| {
            let record = self.multisig_record(&multisig_id)?;
            let route = route_for(&record)?;
            let scope = felt::parse_canonical_non_zero(&record.address)
                .and_then(|address| MaturityScope::of(route.network, &address, route.pool))
                .ok_or_else(|| refused("invalid STRK20 scope"))?;
            let access = maturity::MaturityAccess::new(self);
            let host = access.host();
            release_pending_write(host.storage, host.live, &scope)
                .map_err(|_| refused("an earlier private transaction is still being sent"))
        })
    }
}

/// The scope's live claim, once no earlier write can still land after the proving block.
fn claim_prior(
    maturity: &maturity::MaturityAccess,
    scope: &MaturityScope,
    proving_block: u64,
) -> Result<LiveClaim, CoreError> {
    let unresolved =
        || refused("an earlier private transaction is unresolved or the proof expired");
    let host = maturity.host();
    let claim = host.live.claim(scope).ok_or_else(unresolved)?;
    let prior = MaturityStore::new(host.storage)
        .read(scope)
        .map_err(|_| crate::files::storage("read STRK20 maturity journal"))?;
    match prior {
        None => Ok(claim),
        Some(
            MaturityRecord::Released { accepted_block }
            | MaturityRecord::Submitted {
                accepted_block: Some(accepted_block),
                ..
            },
        ) if accepted_block < proving_block => Ok(claim),
        _ => Err(unresolved()),
    }
}

#[uniffi::export]
impl Strk20RelaySubmission {
    /// Start with `PrivacyReply::Start`, then return the reply to each requested step. After
    /// `RelayExecute`, every reply settles the attempt: no matching success is `OutcomeUnknown`.
    pub fn advance(&self, mut reply: PrivacyReply) -> Result<Step, Error> {
        let _file = maturity::lock_file();
        let mut guard = self
            .stage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (stage, next_id) = &mut *guard;
        let stage = std::mem::replace(stage, Stage::Closed);
        let core = self.core.upgrade();
        let result = match stage {
            Stage::Execute(relay, request) => Ok((
                Stage::Closed,
                self.settle(core.as_deref(), relay, request, &mut reply),
            )),
            Stage::Closed => Err(PrivacyError::PlanClosed.into()),
            stage => match core
                .as_deref()
                .filter(|core| core.session_generation() == Some(self.generation))
            {
                Some(core) => self.step(core, stage, next_id, &reply),
                None => Err(PrivacyError::Locked.into()),
            },
        };
        if let PrivacyReply::Http { body, .. } = &mut reply {
            body.zeroize();
        }
        let (next, step) = result?;
        guard.0 = next;
        Ok(step)
    }
}

impl Strk20RelaySubmission {
    fn step(
        &self,
        core: &WalletCore,
        stage: Stage,
        next_id: &mut u64,
        reply: &PrivacyReply,
    ) -> Result<(Stage, Step), Error> {
        let now = core.now().monotonic_ms;
        let mut request = |timeout: u64| {
            *next_id += 1;
            Request {
                id: *next_id,
                deadline: now.saturating_add(timeout),
            }
        };
        let body = |request: &Request| match reply {
            PrivacyReply::Rpc { id, body, .. } if *id == request.id && now < request.deadline => {
                Ok(body.as_str())
            }
            _ => Err(Error::from(Strk20ProofError::ServiceUnavailable)),
        };
        match stage {
            Stage::Start(ready) if matches!(reply, PrivacyReply::Start { .. }) => {
                let tip = request(RPC_TIMEOUT_MS);
                let step = rpc(
                    &tip,
                    rpc_bodies::block_number(tip.id),
                    Strk20ProofPurpose::BlockNumber,
                );
                Ok((Stage::Tip(ready, tip), step))
            }
            Stage::Tip(ready, tip) => {
                let next_block = judge::block_number(judge::answer(body(&tip)?, tip.id))
                    .and_then(|tip| tip.checked_add(1))
                    .ok_or(Strk20ProofError::ServiceUnavailable)?;
                let read = request(RPC_TIMEOUT_MS);
                let step = rpc(
                    &read,
                    proof_validity_request(read.id, &self.scope.pool),
                    Strk20ProofPurpose::ProofValidity,
                );
                Ok((Stage::Validity(ready, next_block, read), step))
            }
            Stage::Validity(ready, next_block, read) => {
                let validity = match judge::single_felt(judge::answer(body(&read)?, read.id)) {
                    judge::CallAnswer::Value(Some(validity)) => validity,
                    _ => return Err(Strk20ProofError::ServiceUnavailable.into()),
                };
                if !within_proof_window(ready.proving_block, next_block, &validity) {
                    // No write was journaled, so the proof can never be used: forget it.
                    Store::load(core.data_dir())
                        .and_then(|mut store| store.forget_proved(core.data_dir(), &self.id))
                        .map_err(|_| Strk20ProofError::Refused)?;
                    return Err(Error::ProofExpired);
                }
                self.dispatch(core, *ready, request(proof_relay::TIMEOUT_MS))
            }
            _ => Err(PrivacyError::OutOfOrder.into()),
        }
    }

    fn dispatch(
        &self,
        core: &WalletCore,
        ready: Ready,
        request: Request,
    ) -> Result<(Stage, Step), Error> {
        let Ready {
            claim,
            proof,
            fee,
            unshield,
            ..
        } = ready;
        // The session is held through the journal write and handoff, as a single signer's.
        let (relay, body) = core
            .with_session(false, |_| {
                if core.lock_epoch.load(Ordering::SeqCst) != self.generation {
                    return Err(CoreError::Locked);
                }
                Ok(PendingRelay::begin(
                    &self.maturity.host(),
                    &self.scope,
                    claim,
                    request.id,
                    RelaySpend {
                        call: &proof.call,
                        proof: &proof.proof,
                        fee,
                        unshield,
                    },
                ))
            })
            .map_err(|_| PrivacyError::Locked)?
            .map_err(Strk20ProofError::from)?;
        let step = Step::RelayExecute {
            id: request.id,
            url: self.url.clone(),
            body: body.to_vec(),
            deadline_ms: request.deadline,
            max_response_bytes: proof_relay::MAX_REPLY_BYTES as u64,
        };
        Ok((Stage::Execute(relay, request), step))
    }

    fn settle(
        &self,
        core: Option<&WalletCore>,
        relay: PendingRelay,
        request: Request,
        reply: &mut PrivacyReply,
    ) -> Step {
        let answer = match reply {
            PrivacyReply::Http {
                id, status, body, ..
            } if *id == request.id => Some((*id, *status, &body[..])),
            _ => None,
        };
        let step = settle_relay(
            core,
            &self.maturity.host(),
            relay,
            answer,
            (&self.account_id, self.network, self.kind, self.unix_ms),
        );
        if let (Step::Submitted { .. }, Some(core)) = (&step, core) {
            // The journal already holds the hash; this flag only changes the card.
            let _ = Store::load(core.data_dir())
                .and_then(|mut store| store.mark_submitted(core.data_dir(), &self.id));
        }
        step
    }
}

fn rpc(request: &Request, body: String, purpose: Strk20ProofPurpose) -> Step {
    Step::Proof {
        step: public_rpc(request.id, body, purpose, request.deadline),
    }
}
