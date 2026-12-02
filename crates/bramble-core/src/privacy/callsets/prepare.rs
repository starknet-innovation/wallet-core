//! First-round registration using the existing maturity and proof preparation.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::accounts::multisig::{normalize, ArgentMultisigConfig};
use wallet_core::privacy::job::ProofHost;
use wallet_core::privacy::plan::PrivacyHost;
use wallet_core::privacy::prepare::{PrepareHost, PrepareStep, ProofPreparation};
use wallet_core::privacy::proof::{ProofSigner, ReviewedAction};
use wallet_core::privacy::readiness::HistoricalState;
use wallet_core::send::maturity::{MaturityHost, MaturityScope};
use wallet_core::send::types::SignRefusal;
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::{rpc, selector, Felt, SecretFelt, StarkSignature};
use zeroize::Zeroize;

use super::super::maturity::MaturityAccess;
use super::super::proof_host::{proof_preparation, proof_request, public_rpc, RPC_TIMEOUT_MS};
use super::super::proof_steps::{Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use super::super::types::{PrivacyError, PrivacyReply};
use super::store::Continuation;
use super::wire::{Call, Request, State, Strk20CallSetKind};
use super::{
    card, live_authority, maturity, refused, route_for, Authorization, CoreError,
    MultisigAuthorityRead, Record, Route, Store, WalletCore,
};
use crate::strk20::MULTISIG_STRK20_REDACTED_FELT as MARKER;
use crate::{felt, multisig_constants};

const CHAIN: u64 = 0;
const REGISTRATION: u64 = 1 << 32;

enum Stage {
    Start,
    Chain(u64),
    Registration(u64),
    Preparing,
}

struct Running {
    stage: Stage,
    preparation: ProofPreparation,
}

#[derive(uniffi::Object)]
pub struct Strk20CallSetPreparation {
    wallet: Weak<WalletCore>,
    generation: u64,
    record: Record,
    route: Route,
    config: ArgentMultisigConfig,
    authority: (u32, Vec<Felt>),
    maturity: MaturityAccess,
    running: Mutex<Option<Running>>,
}

struct Host<'a> {
    plan: &'a Strk20CallSetPreparation,
    wallet: &'a WalletCore,
}

impl PrivacyHost for Host<'_> {
    fn viewing_key(&self, chain: &str, pool: &str) -> Option<SecretFelt> {
        if felt::parse_non_zero(chain) != Some(self.plan.route.network.chain_id())
            || felt::parse_non_zero(pool) != Some(self.plan.route.pool)
        {
            return None;
        }
        self.wallet
            .with_session(false, |session| {
                if self.wallet.lock_epoch.load(Ordering::SeqCst) != self.plan.generation {
                    return Err(CoreError::Locked);
                }
                Ok(super::super::multisig_key::callset_key(
                    &self.plan.record,
                    &self.plan.route,
                    &session.payload,
                ))
            })
            .ok()
            .flatten()
    }
}

impl ProofHost for Host<'_> {
    fn recipient_key(&self, _: &Felt) -> Option<Felt> {
        None
    }

    fn sign(&self, _: &Felt) -> Result<StarkSignature, SignRefusal> {
        Err(SignRefusal::Failed)
    }

    fn authorization(&self, _: &Felt) -> Result<Option<Vec<Felt>>, SignRefusal> {
        Ok(None)
    }
}

impl PrepareHost for Host<'_> {
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(self.plan.maturity.host())
    }
}

#[uniffi::export]
impl WalletCore {
    /// Compiles a multisig registration into a durable first-round authorization for review.
    pub fn prepare_multisig_strk20_registration(
        self: Arc<Self>,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<Strk20CallSetPreparation>, CoreError> {
        let _file = maturity::lock_file();
        self.with_session(false, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(&self, &read, &record)?;
            let class = multisig_constants::argent_multisig_class();
            let snapshot = wallet_core::send::multisig_intent::ConfigSnapshot::new(
                class,
                authority.0,
                &authority.1,
            );
            let public = wallet_core::send::multisig_import::held_config(&record, &snapshot, class)
                .ok_or_else(|| refused("multisig signer configuration unavailable"))?;
            let (config, _) = normalize(
                &ArgentMultisigConfig {
                    threshold: public.threshold,
                    signer_public_keys: public.signer_public_keys,
                },
                class,
            )?;
            super::super::multisig_key::callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            super::require_shared_key(
                self.data_dir(),
                &session.payload,
                &record,
                route.network,
                &config.signer_public_keys,
            )?;
            let account = felt::parse_canonical_non_zero(&record.address)
                .ok_or_else(|| refused("invalid multisig address"))?;
            let scope = MaturityScope::of(route.network, &account, route.pool)
                .ok_or_else(|| refused("invalid STRK20 scope"))?;
            let maturity = MaturityAccess::new(&self);
            let claim = maturity
                .host()
                .live
                .claim(&scope)
                .ok_or_else(|| refused("an earlier private transaction is still unresolved"))?;
            let preparation = proof_preparation(
                account,
                ProofSigner::Multisig {
                    config: config.clone(),
                    class: class.clone(),
                },
                &route,
                vec![ReviewedAction::Register],
                HistoricalState::Registration,
                claim,
            )
            .map_err(|_| refused("STRK20 CallSet preparation unavailable"))?;
            Ok(Arc::new(Strk20CallSetPreparation {
                wallet: Arc::downgrade(&self),
                generation: self.lock_epoch.load(Ordering::SeqCst),
                record,
                route,
                config,
                authority,
                maturity,
                running: Mutex::new(Some(Running {
                    stage: Stage::Start,
                    preparation,
                })),
            }))
        })
    }
}

#[uniffi::export]
impl Strk20CallSetPreparation {
    /// Drives the registration proof up to the CallSet approval. `Held` is durable.
    pub fn advance(&self, mut reply: PrivacyReply) -> Result<Strk20ProofStep, Strk20ProofError> {
        let _file = maturity::lock_file();
        let mut slot = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = (|| {
            let mut running = slot.take().ok_or(PrivacyError::PlanClosed)?;
            let wallet = self
                .wallet
                .upgrade()
                .filter(|wallet| wallet.session_generation() == Some(self.generation))
                .ok_or(PrivacyError::Locked)?;
            let now = wallet.now().monotonic_ms;
            let host = Host {
                plan: self,
                wallet: &wallet,
            };
            let step = self.step(&mut running, &host, &mut reply, now)?;
            if !matches!(step, Strk20ProofStep::Held { .. }) {
                *slot = Some(running);
            }
            Ok(step)
        })();
        if let PrivacyReply::Http { body, .. } = &mut reply {
            body.zeroize();
        }
        result
    }

    /// Drops the preparation and its live claim.
    pub fn cancel(&self) {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}

impl Strk20CallSetPreparation {
    fn step(
        &self,
        running: &mut Running,
        host: &Host<'_>,
        reply: &mut PrivacyReply,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let deadline = now.saturating_add(RPC_TIMEOUT_MS);
        let step = match (&running.stage, &*reply) {
            (Stage::Start, PrivacyReply::Start { .. }) => {
                running.stage = Stage::Chain(deadline);
                return Ok(public_rpc(
                    CHAIN,
                    rpc::chain_id_request(CHAIN),
                    Strk20ProofPurpose::ChainId,
                    deadline,
                ));
            }
            (
                Stage::Chain(expires),
                PrivacyReply::Rpc {
                    id: CHAIN, body, ..
                },
            ) if now < *expires => match rpc::verify_chain_id(body, CHAIN, self.route.network) {
                Ok(true) => running
                    .preparation
                    .advance(host, PrivacyReply::Start { now_ms: now }),
                Ok(false) => return Err(Strk20ProofError::WrongChain),
                Err(_) => return Err(Strk20ProofError::ServiceUnavailable),
            },
            (
                Stage::Registration(expires),
                PrivacyReply::Rpc {
                    id: REGISTRATION,
                    body,
                    ..
                },
            ) if now < *expires => {
                match judge::call_felts(judge::answer(body, REGISTRATION)).as_deref() {
                    Ok([result]) if *result == Felt::ZERO => running.preparation.gate_passed(host),
                    Ok([_]) => return Err(Strk20ProofError::AlreadyRegistered),
                    _ => return Err(Strk20ProofError::ServiceUnavailable),
                }
            }
            (Stage::Preparing, _) => {
                let mut current = std::mem::replace(reply, PrivacyReply::Start { now_ms: now });
                match &mut current {
                    PrivacyReply::Start { now_ms }
                    | PrivacyReply::WaitElapsed { now_ms }
                    | PrivacyReply::Http { now_ms, .. }
                    | PrivacyReply::Rpc { now_ms, .. }
                    | PrivacyReply::TransportFailure { now_ms, .. } => *now_ms = now,
                }
                running.preparation.advance(host, current)
            }
            _ => return Err(PrivacyError::OutOfOrder.into()),
        }
        .map_err(PrivacyError::from)?;
        match step {
            PrepareStep::Gate => {
                running.stage = Stage::Registration(deadline);
                let account = felt::parse_canonical_non_zero(&self.record.address)
                    .ok_or(Strk20ProofError::Refused)?;
                let body = rpc_bodies::call(
                    REGISTRATION,
                    &self.route.pool,
                    &selector("get_public_key"),
                    &[account],
                );
                Ok(public_rpc(
                    REGISTRATION,
                    body,
                    Strk20ProofPurpose::Registration,
                    deadline,
                ))
            }
            PrepareStep::Request(request) => {
                running.stage = Stage::Preparing;
                proof_request(
                    request,
                    now,
                    running.preparation.deadline_ms().unwrap_or(u64::MAX),
                )
            }
            // The preparation, and its scope claim, outlive this write (`advance` drops it after).
            PrepareStep::Held { held } => self.persist(host.wallet, &held),
            PrepareStep::Failed { refusal } => Err(refusal.into()),
            _ => Err(Strk20ProofError::Refused),
        }
    }

    fn persist(
        &self,
        wallet: &WalletCore,
        held: &wallet_core::privacy::held::HeldProof,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let redacted = held.redact(&MARKER).ok_or(Strk20ProofError::Refused)?;
        let hash = felt::canonical(&redacted.digest);
        let request = Request {
            kind: Strk20CallSetKind::Register,
            recipient: None,
            amount: None,
            token: None,
        };
        let auth = Authorization {
            id: format!("{}:{hash}", self.record.id),
            account_id: self.record.id.clone(),
            account_address: self.record.address.clone(),
            chain_id: felt::canonical(&self.route.network.chain_id()),
            calls: vec![Call {
                contract_address: felt::canonical(&self.route.pool),
                entrypoint: wallet_core::privacy::call_set::COMPILE_ACTIONS.into(),
                calldata: redacted.calldata.iter().map(felt::canonical).collect(),
            }],
            hash,
            fragments: Vec::new(),
            summary: request.summary(),
            request,
            signer_public_keys: self.config.signer_public_keys.clone(),
            threshold: self.config.threshold,
            state: State::Collecting,
        };
        wallet
            .with_session(false, |session| {
                if wallet.lock_epoch.load(Ordering::SeqCst) != self.generation {
                    return Err(CoreError::Locked);
                }
                let record = wallet.multisig_record(&self.record.id)?;
                let key =
                    super::super::multisig_key::callset_key(&record, &self.route, &session.payload)
                        .ok_or_else(|| refused("multisig viewing key unavailable"))?;
                auth.review(&record, &self.route, &self.authority, &key)?;
                let mut store = Store::load(wallet.data_dir())?;
                let id = auth.id.clone();
                let continuation = Continuation {
                    proving_block: redacted.proving_block,
                    pool_nonce: felt::canonical(&redacted.nonce),
                };
                if !store.upsert(wallet.data_dir(), auth, Some(continuation), |row| {
                    row.is_sound(&record, &self.route, &key)
                })? {
                    return Err(refused("STRK20 CallSet authorization conflict"));
                }
                let review = card(store.get(&id)?, &record, &self.route, &self.authority, &key)?;
                Ok(Strk20ProofStep::Held { review })
            })
            .map_err(|error| match error {
                CoreError::Locked => PrivacyError::Locked.into(),
                _ => Strk20ProofError::Refused,
            })
    }
}
