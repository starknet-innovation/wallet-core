//! The wallet-bound signer and common proof preparation and transport.

use std::sync::Weak;

use wallet_core::privacy;
use wallet_core::privacy::config::Route;
use wallet_core::privacy::job::{ProofHost, ProofInputs, ProofPurpose, ProofStep};
use wallet_core::privacy::plan::PrivacyHost;
use wallet_core::privacy::prepare::{PrepareHost, PrepareInputs, ProofPreparation};
use wallet_core::privacy::proof::{ProofLimits, ProofSigner, ReviewedAction};
use wallet_core::privacy::readiness::HistoricalState;
use wallet_core::send::maturity::{LiveClaim, MaturityHost};
use wallet_core::send::types::SignRefusal;
use wallet_core::{rpc, Felt, SecretFelt, StarkSignature};

use super::config;
use super::maturity::MaturityAccess;
use super::proof_steps::{Strk20ProofError, Strk20ProofPurpose, Strk20ProofStep};
use crate::send::wallet_ext::PlanAccount;
use crate::strk20::{MAINNET_PROVER, STRK20_MATURITY, STRK20_PROVER_RETRY};
use crate::{networks, CoreError, WalletCore};

pub(super) const RPC_TIMEOUT_MS: u64 = 30_000;

pub(super) struct WalletProofHost<'a> {
    pub core: &'a Weak<WalletCore>,
    pub acting: &'a PlanAccount,
    pub maturity: &'a MaturityAccess,
    pub dapp_origin: Option<&'a str>,
    pub keys: Vec<(Felt, Felt)>,
}

impl PrivacyHost for WalletProofHost<'_> {
    fn viewing_key(&self, chain_id: &str, pool_address: &str) -> Option<SecretFelt> {
        self.core
            .upgrade()?
            .plan_viewing_key_bound(
                self.acting.generation,
                &self.acting.account_id,
                chain_id,
                pool_address,
                self.dapp_origin,
            )
            .ok()
    }
}

impl ProofHost for WalletProofHost<'_> {
    fn recipient_key(&self, recipient: &Felt) -> Option<Felt> {
        self.keys
            .iter()
            .find_map(|(address, key)| (address == recipient).then_some(*key))
    }

    fn sign(&self, hash: &Felt) -> Result<StarkSignature, SignRefusal> {
        self.core
            .upgrade()
            .ok_or(SignRefusal::Locked)?
            .plan_sign_bound(
                self.acting.generation,
                &self.acting.account_id,
                hash,
                false,
                self.dapp_origin,
            )
            .map_err(|error| match error {
                CoreError::Locked | CoreError::NoWallet => SignRefusal::Locked,
                _ => SignRefusal::Failed,
            })
    }
}

impl PrepareHost for WalletProofHost<'_> {
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(self.maturity.host())
    }
}

pub(super) fn proof_request(
    request: ProofStep,
    now: u64,
    deadline: u64,
) -> Result<Strk20ProofStep, Strk20ProofError> {
    match request {
        ProofStep::Post {
            id,
            url,
            body,
            purpose,
        } => {
            let timeout = if purpose == ProofPurpose::Prove {
                STRK20_PROVER_RETRY.request_timeout_ms
            } else {
                config::routing().limits.discovery_budget_ms
            };
            Ok(Strk20ProofStep::Post {
                id,
                url,
                body: body.to_vec(),
                purpose: purpose.into(),
                deadline_ms: deadline.min(now.saturating_add(timeout)),
                max_response_bytes: privacy::MAX_RESPONSE_BYTES as u64,
            })
        }
        ProofStep::Rpc { id, body, purpose } => Ok(public_rpc(
            id,
            body,
            purpose.into(),
            deadline.min(now.saturating_add(RPC_TIMEOUT_MS)),
        )),
        ProofStep::Wait { delay_ms } => Ok(Strk20ProofStep::Wait { delay_ms }),
        _ => Err(Strk20ProofError::Refused),
    }
}

pub(super) fn public_rpc(
    id: u64,
    body: String,
    purpose: Strk20ProofPurpose,
    deadline_ms: u64,
) -> Strk20ProofStep {
    // Spend reviews, shadow commitments and proof preparations start their
    // own reads with a chain check outside the exported balance plan.
    if matches!(purpose, Strk20ProofPurpose::ChainId) {
        config::start_read();
    }
    Strk20ProofStep::Rpc {
        id,
        body,
        purpose,
        deadline_ms,
        max_response_bytes: rpc::MAX_RESPONSE_BYTES as u64,
    }
}

pub(super) fn preparation(
    acting: &PlanAccount,
    route: &Route,
    actions: Vec<ReviewedAction>,
    historical: HistoricalState,
    claim: LiveClaim,
) -> Result<ProofPreparation, Strk20ProofError> {
    proof_preparation(
        acting.account.address,
        ProofSigner::Key(acting.account.public_key),
        route,
        actions,
        historical,
        claim,
    )
}

pub(super) fn proof_preparation(
    account: Felt,
    signer: ProofSigner,
    route: &Route,
    actions: Vec<ReviewedAction>,
    historical: HistoricalState,
    claim: LiveClaim,
) -> Result<ProofPreparation, Strk20ProofError> {
    let limits = &config::routing().limits;
    let anonymizer = actions
        .iter()
        .any(|action| matches!(action, ReviewedAction::ShadowInvoke { .. }))
        .then_some(crate::strk20::MAINNET_ANONYMIZER)
        .filter(|_| route.network == crate::NetworkId::Mainnet);
    let inputs = PrepareInputs {
        job: ProofInputs {
            account,
            signer,
            actions,
            proving_block: 0,
            route: route.clone(),
            prover_url: MAINNET_PROVER.into(),
            anonymizer,
            limits: ProofLimits::CEILING,
            max_notes: limits.discovered_notes,
            retry: STRK20_PROVER_RETRY,
        },
        maturity: STRK20_MATURITY,
        proof_request_ms: 120_000,
        proving_ms: 180_000,
        rounds: limits.max_service_attempts,
        historical: Some(historical),
        simulate: false,
    };
    Ok(ProofPreparation::new(
        networks::info(route.network),
        inputs,
        Some(claim),
    )?)
}
