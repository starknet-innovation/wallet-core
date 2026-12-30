//! First-round registration using the existing maturity and proof preparation.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use wallet_core::accounts::advisory::foreign_registration;
use wallet_core::accounts::multisig::ArgentMultisigConfig;
use wallet_core::privacy::held::RedactedHeldProof;
use wallet_core::privacy::invocation::{pool_nonce, pool_nonce_request};
use wallet_core::privacy::job::ProofHost;
use wallet_core::privacy::plan::PrivacyHost;
use wallet_core::privacy::prepare::{PrepareHost, PrepareStep, Prepared, ProofPreparation};
use wallet_core::privacy::proof::ProofSigner;
use wallet_core::privacy::readiness::HistoricalState;
use wallet_core::send::maturity::{MaturityHost, MaturityScope};
use wallet_core::send::proof_relay::FeeWithdrawal;
use wallet_core::send::types::SignRefusal;
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::{rpc, selector, Felt, SecretFelt, StarkSignature};
use zeroize::Zeroize;

use super::super::maturity::MaturityAccess;
use super::super::proof_host::{proof_preparation, proof_request, public_rpc, RPC_TIMEOUT_MS};
use super::super::proof_steps::{Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use super::super::types::{PrivacyError, PrivacyReply};
use super::store::{Continuation, HeldFee};
use super::wire::{Call, Request, State, Strk20CallSetKind};
use super::{
    card, maturity, prior_in_flight, refused, Authorization, CoreError, Record, Route, Store,
    WalletCore,
};
use crate::privacy::private_invoke::set_time;
use crate::strk20::MULTISIG_STRK20_REDACTED_FELT as MARKER;
use crate::{felt, multisig_constants};

mod open;

const CHAIN: u64 = 0;
const REGISTRATION: u64 = 1 << 32;
const RESUME_NONCE: u64 = REGISTRATION + 1;

enum Stage {
    Start,
    Chain(u64),
    Registration(u64),
    ResumeNonce(u64),
    Recovered,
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
    request: Request,
    relay: Option<RelayTerms>,
    authority: (u32, Vec<Felt>),
    maturity: MaturityAccess,
    resume: Option<Resume>,
    running: Mutex<Option<Running>>,
}

struct Resume {
    held: RedactedHeldProof,
    aggregate: Vec<Felt>,
}

/// A relayed send or unshield's frozen terms: the quoted fee the CallSet compiles with, and the
/// recipient's registered key a private send's note is encrypted to (unread on resume, when the
/// calldata is already compiled).
pub(crate) struct RelayTerms {
    pub(crate) fee: FeeWithdrawal,
    pub(crate) recipient_key: Option<Felt>,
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
    fn recipient_key(&self, recipient: &Felt) -> Option<Felt> {
        let relay = self.plan.relay.as_ref()?;
        // A spend's change goes back to the multisig, under its own registered key.
        if felt::parse_canonical_non_zero(&self.plan.record.address) == Some(*recipient) {
            let chain = felt::canonical(&self.plan.route.network.chain_id());
            let key = self.viewing_key(&chain, &self.plan.route.pool_address)?;
            return wallet_core::stark_public_key(&key)
                .ok()
                .and_then(|key| felt::parse_canonical_non_zero(&key));
        }
        let named = self.plan.request.recipient.as_deref();
        (named.and_then(felt::parse_canonical_non_zero) == Some(*recipient))
            .then_some(relay.recipient_key)
            .flatten()
    }

    fn sign(&self, _: &Felt) -> Result<StarkSignature, SignRefusal> {
        Err(SignRefusal::Failed)
    }

    fn authorization(&self, digest: &Felt) -> Result<Option<Vec<Felt>>, SignRefusal> {
        match &self.plan.resume {
            Some(resume) if resume.held.digest == *digest => Ok(Some(resume.aggregate.clone())),
            Some(_) => Err(SignRefusal::Failed),
            None => Ok(None),
        }
    }
}

impl PrepareHost for Host<'_> {
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(self.plan.maturity.host())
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
            let step = self.step(&mut running, &host, &mut reply, now);
            if matches!(step, Err(Strk20ProofError::HeldProofExpired)) {
                self.drop_stale(&wallet)?;
            }
            let step = step?;
            if !matches!(
                step,
                Strk20ProofStep::Held { .. } | Strk20ProofStep::CallSetProved { .. }
            ) {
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
    fn registration_checked(
        &self,
        host: &Host<'_>,
        registered: Felt,
    ) -> Result<(), Strk20ProofError> {
        let register = self.request.kind == Strk20CallSetKind::Register;
        if registered == Felt::ZERO {
            return if register {
                Ok(())
            } else {
                Err(Strk20ProofError::ShieldSenderUnregistered)
            };
        }
        let chain = felt::canonical(&self.route.network.chain_id());
        let key = host
            .viewing_key(&chain, &self.route.pool_address)
            .ok_or(PrivacyError::Locked)?;
        let expected = wallet_core::stark_public_key(&key)
            .ok()
            .and_then(|key| felt::parse_canonical_non_zero(&key))
            .ok_or(Strk20ProofError::RegistrationUnchecked)?;
        if foreign_registration(&registered, &expected) {
            return Err(Strk20ProofError::OtherWallet);
        }
        if register {
            return Err(Strk20ProofError::AlreadyRegistered);
        }
        Ok(())
    }

    fn step(
        &self,
        running: &mut Running,
        host: &Host<'_>,
        reply: &mut PrivacyReply,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let deadline = now.saturating_add(RPC_TIMEOUT_MS);
        let step = match (&running.stage, &*reply) {
            (Stage::Recovered, PrivacyReply::Start { .. }) => {
                let resume = self.resume.as_ref().ok_or(Strk20ProofError::Refused)?;
                return Ok(self.proved_step(&resume.held));
            }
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
                    Ok([result]) => {
                        self.registration_checked(host, *result)?;
                        if self.resume.is_some() {
                            running.stage = Stage::ResumeNonce(deadline);
                            return Ok(public_rpc(
                                RESUME_NONCE,
                                pool_nonce_request(RESUME_NONCE, &self.route.pool),
                                Strk20ProofPurpose::PoolNonce,
                                deadline,
                            ));
                        }
                        running.preparation.gate_passed(host)
                    }
                    _ => return Err(Strk20ProofError::RegistrationUnchecked),
                }
            }
            (
                Stage::ResumeNonce(expires),
                PrivacyReply::Rpc {
                    id: RESUME_NONCE,
                    body,
                    ..
                },
            ) if now < *expires => {
                let expected = self
                    .resume
                    .as_ref()
                    .ok_or(Strk20ProofError::Refused)?
                    .held
                    .nonce;
                match pool_nonce(body, RESUME_NONCE) {
                    Some(nonce) if nonce == expected => running.preparation.gate_passed(host),
                    Some(_) => return Err(Strk20ProofError::HeldProofExpired),
                    None => return Err(Strk20ProofError::ServiceUnavailable),
                }
            }
            (Stage::Preparing, _) => {
                let mut current = std::mem::replace(reply, PrivacyReply::Start { now_ms: now });
                set_time(&mut current, now);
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
            PrepareStep::Proved(prepared) => self.persist_proved(host.wallet, prepared),
            PrepareStep::Expired => Err(Strk20ProofError::HeldProofExpired),
            PrepareStep::Failed { refusal } => Err(refusal.into()),
            _ => Err(Strk20ProofError::Refused),
        }
    }

    fn proved_step(&self, held: &RedactedHeldProof) -> Strk20ProofStep {
        Strk20ProofStep::CallSetProved {
            id: format!("{}:{}", self.record.id, felt::canonical(&held.digest)),
            proving_block: held.proving_block,
        }
    }

    fn persist_proved(
        &self,
        wallet: &WalletCore,
        prepared: Prepared,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let resume = self.resume.as_ref().ok_or(Strk20ProofError::Refused)?;
        let held = &resume.held;
        if prepared.proving_block != held.proving_block {
            return Err(Strk20ProofError::Refused);
        }
        let id = format!("{}:{}", self.record.id, felt::canonical(&held.digest));
        wallet
            .with_session(false, |session| {
                if wallet.lock_epoch.load(Ordering::SeqCst) != self.generation {
                    return Err(CoreError::Locked);
                }
                let record = wallet.multisig_record(&self.record.id)?;
                let key =
                    super::super::multisig_key::callset_key(&record, &self.route, &session.payload)
                        .ok_or_else(|| refused("multisig viewing key unavailable"))?;
                let mut store = Store::load(wallet.data_dir())?;
                // A co-owner can reimport the same digest after discard, without the
                // local continuation that owns the proof file. Check before writing it.
                let row = store.get(&id)?;
                let auth = &row.authorization;
                if auth.state != State::Ready
                    || !row.held.as_ref().is_some_and(|current| {
                        current.proving_block == held.proving_block
                            && current.pool_nonce == felt::canonical(&held.nonce)
                    })
                {
                    return Err(refused("STRK20 CallSet preparation changed"));
                }
                let (_, fee) = auth.review(&record, &self.route, &self.authority, &key)?;
                if fee != self.relay.as_ref().map(|relay| relay.fee) {
                    return Err(refused("STRK20 CallSet fee differs from the held quote"));
                }
                super::proof_record::save(
                    wallet.data_dir(),
                    auth,
                    &self.route,
                    held.proving_block,
                    prepared.proof,
                )?;
                store.mark_proved(wallet.data_dir(), &id)?;
                Ok(self.proved_step(held))
            })
            .map_err(|error| match error {
                CoreError::Locked => PrivacyError::Locked.into(),
                _ => Strk20ProofError::Refused,
            })
    }

    fn persist(
        &self,
        wallet: &WalletCore,
        held: &wallet_core::privacy::held::HeldProof,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let redacted = held.redact(&MARKER).ok_or(Strk20ProofError::Refused)?;
        let hash = felt::canonical(&redacted.digest);
        let request = self.request.clone();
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
                let (_, fee) = auth.review(&record, &self.route, &self.authority, &key)?;
                if fee != self.relay.as_ref().map(|relay| relay.fee) {
                    return Err(refused(
                        "STRK20 CallSet fee differs from the reviewed quote",
                    ));
                }
                let mut store = Store::load(wallet.data_dir())?;
                let id = auth.id.clone();
                let continuation = Continuation {
                    proving_block: redacted.proving_block,
                    pool_nonce: felt::canonical(&redacted.nonce),
                    proved: false,
                    plan: fee.as_ref().map(HeldFee::of),
                    submitted: false,
                    intent: None,
                };
                if !store.upsert(wallet.data_dir(), auth, Some(continuation), |row| {
                    row.is_sound(&record, &self.route, &key)
                })? {
                    return Err(refused("STRK20 CallSet authorization conflict"));
                }
                let review = card(
                    &session.payload,
                    store.get(&id)?,
                    &record,
                    &self.route,
                    &self.authority,
                    &key,
                )?;
                Ok(Strk20ProofStep::Held { review })
            })
            .map_err(|error| match error {
                CoreError::Locked => PrivacyError::Locked.into(),
                _ => Strk20ProofError::Refused,
            })
    }
}
