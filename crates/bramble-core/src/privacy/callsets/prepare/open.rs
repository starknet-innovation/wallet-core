//! Open a fresh or resumed CallSet proof under one scoped live claim.

use super::*;
use wallet_core::accounts::multisig::normalize;
use wallet_core::privacy::proof::ReviewedAction;
use wallet_core::send::multisig_intent::ConfigSnapshot;
use wallet_core::send::multisig_invoke::{signature_felts, MultisigSignature};

use crate::multisig_rpc::MultisigAuthorityRead;
use crate::privacy::callsets::proof_record;
use crate::privacy::callsets::{live_authority, route_for};
use crate::privacy::multisig_key::callset_key;

impl Strk20CallSetPreparation {
    fn open(
        wallet: &Arc<WalletCore>,
        record: Record,
        route: Route,
        config: ArgentMultisigConfig,
        authority: (u32, Vec<Felt>),
        (request, relay): (Request, Option<RelayTerms>),
        resume: Option<(Resume, bool)>,
    ) -> Result<Arc<Self>, CoreError> {
        if relay.is_some() != request.is_relayed() {
            return Err(refused("invalid STRK20 action"));
        }
        let account = felt::parse_canonical_non_zero(&record.address)
            .ok_or_else(|| refused("invalid multisig address"))?;
        let scope = MaturityScope::of(route.network, &account, route.pool)
            .ok_or_else(|| refused("invalid STRK20 scope"))?;
        let maturity = MaturityAccess::new(wallet);
        let claim =
            maturity.host().live.claim(&scope).ok_or_else(|| {
                prior_in_flight("an earlier private transaction is still unresolved")
            })?;
        let action = request
            .action()
            .ok_or_else(|| refused("invalid STRK20 action"))?;
        // A spend waits on the account, as the single-signer spend does; a shield on its deposit.
        let historical = if request.kind == Strk20CallSetKind::Deposit {
            HistoricalState::Deposits
        } else {
            HistoricalState::Registration
        };
        let mut actions = vec![action];
        if let Some(relay) = &relay {
            actions.push(ReviewedAction::Withdraw {
                token: relay.fee.token,
                recipient: relay.fee.recipient,
                amount: Felt::from(relay.fee.amount),
            });
        }
        let preparation = proof_preparation(
            account,
            ProofSigner::Multisig {
                config: config.clone(),
                class: multisig_constants::argent_multisig_class().clone(),
            },
            &route,
            actions,
            historical,
            claim,
        )
        .map_err(|_| refused("STRK20 CallSet preparation unavailable"))?;
        let (preparation, resume, recovered) = match resume {
            Some((resume, recovered)) => (
                preparation.resumed(resume.held.clone(), MARKER),
                Some(resume),
                recovered,
            ),
            None => (preparation, None, false),
        };
        Ok(Arc::new(Self {
            wallet: Arc::downgrade(wallet),
            generation: wallet.lock_epoch.load(Ordering::SeqCst),
            record,
            route,
            config,
            request,
            relay,
            authority,
            resume,
            maturity,
            running: Mutex::new(Some(Running {
                stage: if recovered {
                    Stage::Recovered
                } else {
                    Stage::Start
                },
                preparation,
            })),
        }))
    }

    /// The extension's `droppedAsStale`: a resumed request the pool can no longer accept is
    /// dropped, so the registration is compiled and signed again.
    pub(super) fn drop_stale(&self, wallet: &WalletCore) -> Result<(), Strk20ProofError> {
        let resume = self.resume.as_ref().ok_or(Strk20ProofError::Refused)?;
        let id = format!(
            "{}:{}",
            self.record.id,
            felt::canonical(&resume.held.digest)
        );
        Store::load(wallet.data_dir())
            .and_then(|mut store| store.drop_held(wallet.data_dir(), &id))
            .map_err(|_| Strk20ProofError::Refused)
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
        self.open_multisig_callset(
            multisig_id,
            read,
            Request {
                kind: Strk20CallSetKind::Register,
                token: None,
                recipient: None,
                amount: None,
            },
            None,
        )
    }

    /// Prepares a self-shield into a private balance already activated for this multisig.
    pub fn prepare_multisig_strk20_shield(
        self: Arc<Self>,
        multisig_id: String,
        token_address: String,
        amount: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<Strk20CallSetPreparation>, CoreError> {
        let record = self.multisig_record(&multisig_id)?;
        let route = route_for(&record)?;
        let address =
            felt::parse_non_zero(&token_address).ok_or_else(|| refused("unknown shield token"))?;
        let canonical = felt::canonical(&address);
        let token = crate::networks::info(route.network)
            .tokens
            .iter()
            .find(|token| wallet_core::js::felt::same_felt(&token.address, &canonical))
            .ok_or_else(|| refused("unknown shield token"))?;
        let raw = wallet_core::send::calls::parse_token_amount(&amount, token.decimals)
            .ok()
            .filter(|amount| amount.high == 0)
            .ok_or_else(|| refused("invalid shield amount"))?;
        self.open_multisig_callset(
            multisig_id,
            read,
            Request {
                kind: Strk20CallSetKind::Deposit,
                token: Some(canonical),
                recipient: None,
                amount: Some(raw.low.to_string()),
            },
            None,
        )
    }

    /// Resumes exactly this wallet's held request once its verified fragments reach the threshold.
    pub fn resume_multisig_strk20_callset(
        self: Arc<Self>,
        id: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<Strk20CallSetPreparation>, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        self.with_session(false, |session| {
            let mut store = Store::load(self.data_dir())?;
            let row = store.get(&id)?;
            let auth = &row.authorization;
            self.require_strk20(auth.request.kind.into())?;
            let continuation = row.held.as_ref().ok_or_else(|| {
                refused("STRK20 CallSet is not held on this device; prepare it again")
            })?;
            let account_action = matches!(
                auth.request.kind,
                Strk20CallSetKind::Register | Strk20CallSetKind::Deposit
            ) && auth.request.recipient.is_none();
            if auth.state != State::Ready || !(account_action || auth.request.is_relayed()) {
                return Err(refused("STRK20 CallSet is not ready"));
            }
            let record = self.multisig_record(&auth.account_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(&self, &read, &record, &now_reading)?;
            let key = callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            // `droppedAsStale`: signed for a signer set or threshold the multisig no longer has.
            let class = multisig_constants::argent_multisig_class();
            let (signed_by, guids) = normalize(&auth.config(), class)?;
            if authority != (signed_by.threshold, guids) {
                let block = continuation.proving_block;
                if proof_record::load(self.data_dir(), auth, &route, block)?.is_none() {
                    store.drop_held(self.data_dir(), &id)?;
                }
                return Err(refused(
                    "multisig signers changed; prepare the CallSet again",
                ));
            }
            let (_, fee) = auth.review(&record, &route, &authority, &key)?;
            // `findResumableStrk20Request`: a relayed action resumes only with the fee plan it was
            // compiled with, and an account action never with one.
            let held_fee = match &continuation.plan {
                Some(plan) => Some(plan.fee().ok_or_else(unreadable)?),
                None => None,
            };
            if held_fee != fee {
                return Err(refused("STRK20 CallSet fee differs from the held quote"));
            }
            let relay = fee.map(|fee| RelayTerms {
                fee,
                recipient_key: None,
            });
            let config = auth.config();
            let resume = Resume {
                held: RedactedHeldProof {
                    digest: felt::parse_canonical_non_zero(&auth.hash).ok_or_else(unreadable)?,
                    nonce: felt::parse_canonical(&continuation.pool_nonce)
                        .ok_or_else(unreadable)?,
                    proving_block: continuation.proving_block,
                    calldata: auth
                        .calls
                        .first()
                        .ok_or_else(unreadable)?
                        .calldata
                        .iter()
                        .map(|value| felt::parse_canonical(value))
                        .collect::<Option<Vec<_>>>()
                        .ok_or_else(unreadable)?,
                },
                aggregate: signature_felts(
                    &auth
                        .fragments
                        .iter()
                        .map(|fragment| MultisigSignature {
                            public_key: fragment.public_key.clone(),
                            r: fragment.r.clone(),
                            s: fragment.s.clone(),
                        })
                        .collect::<Vec<_>>(),
                    &config,
                    multisig_constants::argent_multisig_class(),
                )
                .map_err(|_| refused("STRK20 CallSet aggregate invalid"))?,
            };
            let recovered =
                proof_record::load(self.data_dir(), auth, &route, resume.held.proving_block)?
                    .is_some();
            if !recovered && continuation.proved {
                return Err(unreadable());
            }
            let plan = Strk20CallSetPreparation::open(
                &self,
                record,
                route,
                config,
                authority,
                (auth.request.clone(), relay),
                Some((resume, recovered)),
            )?;
            if recovered {
                store.mark_proved(self.data_dir(), &id)?;
            }
            Ok(plan)
        })
    }
}

impl WalletCore {
    /// A reviewed private send or unshield (kind, token, amount, recipient) as a CallSet,
    /// compiled with the frozen relay fee.
    pub(crate) fn open_multisig_relay(
        self: &Arc<Self>,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
        (kind, token, amount, recipient): (Strk20CallSetKind, Felt, u128, Felt),
        relay: RelayTerms,
    ) -> Result<Arc<Strk20CallSetPreparation>, CoreError> {
        let request = Request {
            kind,
            token: Some(felt::canonical(&token)),
            recipient: Some(felt::canonical(&recipient)),
            amount: Some(amount.to_string()),
        };
        if !request.is_relayed() {
            return Err(refused("invalid STRK20 action"));
        }
        self.open_multisig_callset(multisig_id, read, request, Some(relay))
    }

    fn open_multisig_callset(
        self: &Arc<Self>,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
        request: Request,
        relay: Option<RelayTerms>,
    ) -> Result<Arc<Strk20CallSetPreparation>, CoreError> {
        self.require_strk20(request.kind.into())?;
        let now_reading = self.now();
        let _file = maturity::lock_file();
        self.with_session(false, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(self, &read, &record, &now_reading)?;
            let class = multisig_constants::argent_multisig_class();
            let snapshot = ConfigSnapshot::new(class, authority.0, &authority.1);
            let public = wallet_core::send::multisig_import::held_config(&record, &snapshot, class)
                .ok_or_else(|| refused("multisig signer configuration unavailable"))?;
            let (config, _) = normalize(
                &ArgentMultisigConfig {
                    threshold: public.threshold,
                    signer_public_keys: public.signer_public_keys,
                },
                class,
            )?;
            callset_key(&record, &route, &session.payload)
                .ok_or_else(|| refused("multisig viewing key unavailable"))?;
            // `soleKeyCopy` gates registering and depositing only.
            if matches!(
                request.kind,
                Strk20CallSetKind::Register | Strk20CallSetKind::Deposit
            ) {
                super::super::require_shared_key(
                    self.data_dir(),
                    &session.payload,
                    &record,
                    route.network,
                    &config.signer_public_keys,
                )?;
            }
            Strk20CallSetPreparation::open(
                self,
                record,
                route,
                config,
                authority,
                (request, relay),
                None,
            )
        })
    }
}

fn unreadable() -> CoreError {
    crate::files::storage("STRK20 CallSet continuation unreadable")
}
