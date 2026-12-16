//! A multisig's proved private send or unshield, relayed once (the extension's relay `submit`
//! after `proveRelay`): the proof window is checked, the write journaled under the scope's live
//! claim, then handed to the paymaster with the fee every co-signer signed for.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::privacy::proof::{CallAndProof, ReviewedAction};
use wallet_core::send::maturity::{LiveClaim, MaturityRecord, MaturityRefusal, MaturityScope};
use wallet_core::send::maturity_store::{release_pending_write, MaturityStore};
use wallet_core::send::proof_relay::{self, FeeWithdrawal, PendingRelay, RelaySpend};
use zeroize::Zeroize;

use super::super::proof_steps::Strk20ProofError;
use super::super::spend::settle_relay;
use super::super::spend_types::{
    Strk20SpendError as Error, Strk20SpendKind, Strk20SpendStep as Step,
};
use super::super::types::{PrivacyError, PrivacyReply};
use super::window::{Ids, Read, Request, Window};
use super::{
    config, live_authority, maturity, prior_in_flight, prior_unresolved, proof_record, refused,
    route_for, CoreError, Store,
};
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::{felt, NetworkId, WalletCore};

/// What the relay is handed once the window holds.
struct Ready {
    claim: LiveClaim,
    proof: CallAndProof,
    proving_block: u64,
    fee: FeeWithdrawal,
    unshield: Option<FeeWithdrawal>,
}

enum Stage {
    Window(Box<Ready>, Window),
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
    stage: Mutex<(Stage, Ids)>,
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
        let now_reading = self.now();
        let _file = maturity::lock_file();
        let generation = self.lock_epoch.load(Ordering::SeqCst);
        self.with_session(false, |session| {
            let store = Store::load(self.data_dir())?;
            let row = store.get(&id)?;
            let auth = &row.authorization;
            self.require_strk20(auth.request.kind.into())?;
            let held = row
                .held
                .as_ref()
                .filter(|held| held.proved && !held.submitted && auth.request.is_relayed())
                .ok_or_else(|| refused("STRK20 CallSet has no proof to submit"))?;
            let record = self.multisig_record(&auth.account_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(&self, &read, &record, &now_reading)?;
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
                    Stage::Window(
                        Box::new(Ready {
                            claim,
                            proof,
                            proving_block: held.proving_block,
                            fee,
                            unshield,
                        }),
                        Window::Start,
                    ),
                    Ids(1 << 40),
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
            // Only a held live claim is a write in flight; a journal that cannot be cleared keeps
            // the untyped refusal (and its text).
            const SENDING: &str = "an earlier private transaction is still being sent";
            let typed = |refusal| match refusal {
                MaturityRefusal::Unresolved => prior_in_flight(SENDING),
                _ => refused(SENDING),
            };
            release_pending_write(host.storage, host.live, &scope).map_err(typed)
        })
    }
}

/// The scope's live claim, once no earlier write can still land after the proving block. A held
/// claim is a write in flight; a journal that blocks is one the person may unlock.
fn claim_prior(
    maturity: &maturity::MaturityAccess,
    scope: &MaturityScope,
    proving_block: u64,
) -> Result<LiveClaim, CoreError> {
    const UNRESOLVED: &str = "an earlier private transaction is unresolved or the proof expired";
    let unresolved = || prior_unresolved(UNRESOLVED);
    let host = maturity.host();
    let claim = host
        .live
        .claim(scope)
        .ok_or_else(|| prior_in_flight(UNRESOLVED))?;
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
        let (stage, ids) = &mut *guard;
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
                Some(core) => self.step(core, stage, ids, &reply),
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
        ids: &mut Ids,
        reply: &PrivacyReply,
    ) -> Result<(Stage, Step), Error> {
        let now = core.now().monotonic_ms;
        let Stage::Window(ready, window) = stage else {
            return Err(PrivacyError::OutOfOrder.into());
        };
        match window.advance(reply, (now, ids), &self.scope.pool, ready.proving_block)? {
            Read::Ask(window, step) => {
                Ok((Stage::Window(ready, window), Step::Proof { step: *step }))
            }
            Read::Expired => {
                // No write was journaled, so the proof can never be used: forget it.
                Store::load(core.data_dir())
                    .and_then(|mut store| store.forget_proved(core.data_dir(), &self.id))
                    .map_err(|_| Strk20ProofError::Refused)?;
                Err(Error::ProofExpired)
            }
            Read::Fresh => self.dispatch(core, *ready, ids.next(now, proof_relay::TIMEOUT_MS)),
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
                        invoke: None,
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
            (&self.account_id, self.network, self.unix_ms),
            |entry| {
                entry.summary = match self.kind {
                    Strk20SpendKind::PrivateSend => "Private send",
                    Strk20SpendKind::Unshield => "Unshield",
                }
                .into();
            },
        );
        if let (Step::Submitted { .. }, Some(core)) = (&step, core) {
            // The journal already holds the hash; this flag only changes the card.
            let _ = Store::load(core.data_dir())
                .and_then(|mut store| store.mark_submitted(core.data_dir(), &self.id));
        }
        step
    }
}
