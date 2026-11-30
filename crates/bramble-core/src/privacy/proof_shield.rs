//! Shield preflight and the repeated gate at the selected proving block.

use std::sync::Arc;

use wallet_core::privacy::job::ProofHost;
use wallet_core::privacy::plan::PrivacyHost;
use wallet_core::privacy::prepare::PrepareHost;
use wallet_core::send::maturity::MaturityHost;
use wallet_core::send::types::SignRefusal;
use wallet_core::{Felt, SecretFelt, StarkSignature};
use zeroize::Zeroize;

use super::{
    preparation, public_rpc, HistoricalState, PrivacyError, PrivacyReply, ReviewedAction,
    ShieldChecks, Stage, State, Strk20ProofError, Strk20ProofSession, Strk20ProofStep, WalletCore,
    RPC_TIMEOUT_MS,
};
use crate::CoreError;

impl Strk20ProofSession {
    pub(super) fn check_shield(
        &self,
        state: &mut State,
        core: &Arc<WalletCore>,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let shield = self.shield.as_ref().ok_or(Strk20ProofError::Refused)?;
        shield.check_recipient(core, &self.acting)?;
        let checks = Box::new(ShieldChecks::new(
            shield,
            state.checked,
            state.shield_read_id,
        ));
        state.shield_read_id += 8;
        self.next_shield(state, core, checks, now)
    }

    pub(super) fn shield_reply(
        &self,
        state: &mut State,
        core: &Arc<WalletCore>,
        mut reply: PrivacyReply,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let Stage::Shield {
            mut checks,
            deadline,
        } = std::mem::replace(&mut state.stage, Stage::Closed)
        else {
            return Err(PrivacyError::OutOfOrder.into());
        };
        let shield = self.shield.as_ref().ok_or(Strk20ProofError::Refused)?;
        match &mut reply {
            PrivacyReply::Rpc { id, body, .. } if now < deadline => {
                checks.accept(shield, *id, body)?
            }
            PrivacyReply::Rpc { .. } | PrivacyReply::TransportFailure { .. } => {
                return Err(Strk20ProofError::ServiceUnavailable)
            }
            PrivacyReply::Http { body, .. } => {
                body.zeroize();
                return Err(PrivacyError::OutOfOrder.into());
            }
            _ => return Err(PrivacyError::OutOfOrder.into()),
        }
        self.next_shield(state, core, checks, now)
    }

    fn next_shield(
        &self,
        state: &mut State,
        core: &Arc<WalletCore>,
        checks: Box<ShieldChecks>,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let shield = self.shield.as_ref().ok_or(Strk20ProofError::Refused)?;
        if let Some(request) = checks.request(shield, &self.acting, &self.route)? {
            let deadline = now.saturating_add(RPC_TIMEOUT_MS);
            state.stage = Stage::Shield { checks, deadline };
            return Ok(public_rpc(
                request.id,
                request.body,
                request.purpose,
                deadline,
            ));
        }
        let checked = checks.finish();
        state.checked = Some(checked);
        let host = WalletProofHost::new(self, checked.recipient_key);
        let next = if let Some(preparation) = &mut state.preparation {
            preparation.gate_passed(&host)
        } else {
            let mut actions = Vec::with_capacity(2);
            if checked.activate {
                actions.push(ReviewedAction::Register);
            }
            actions.push(ReviewedAction::Deposit {
                token: shield.token_address,
                amount: shield.amount,
                recipient: (!shield.to_self).then_some(shield.recipient),
            });
            let historical = if checked.activate {
                HistoricalState::FirstShield
            } else {
                HistoricalState::Deposits
            };
            let claim = state.claim.take().ok_or(Strk20ProofError::Refused)?;
            let mut prep = preparation(&self.acting, &self.route, actions, historical, claim)?;
            let next = prep.advance(&host, PrivacyReply::Start { now_ms: now });
            state.preparation = Some(prep);
            next
        }
        .map_err(PrivacyError::from)?;
        if !self.current(core) {
            return Err(PrivacyError::Locked.into());
        }
        self.next(state, core, next, now)
    }
}

pub(super) struct WalletProofHost<'a> {
    session: &'a Strk20ProofSession,
    recipient_key: Option<Felt>,
}

impl<'a> WalletProofHost<'a> {
    pub(super) fn new(session: &'a Strk20ProofSession, recipient_key: Option<Felt>) -> Self {
        Self {
            session,
            recipient_key,
        }
    }
}

impl PrivacyHost for WalletProofHost<'_> {
    fn viewing_key(&self, chain_id: &str, pool_address: &str) -> Option<SecretFelt> {
        self.session
            .core
            .upgrade()?
            .plan_viewing_key(
                self.session.acting.generation,
                &self.session.acting.account_id,
                chain_id,
                pool_address,
            )
            .ok()
    }
}

impl ProofHost for WalletProofHost<'_> {
    fn recipient_key(&self, recipient: &Felt) -> Option<Felt> {
        let shield = self.session.shield.as_ref()?;
        if *recipient == self.session.acting.account.address {
            Some(shield.own_key)
        } else if *recipient == shield.recipient {
            self.recipient_key
        } else {
            None
        }
    }

    fn sign(&self, hash: &Felt) -> Result<StarkSignature, SignRefusal> {
        self.session
            .core
            .upgrade()
            .ok_or(SignRefusal::Locked)?
            .plan_sign(
                self.session.acting.generation,
                &self.session.acting.account_id,
                hash,
                false,
            )
            .map_err(|error| match error {
                CoreError::Locked | CoreError::NoWallet => SignRefusal::Locked,
                _ => SignRefusal::Failed,
            })
    }
}

impl PrepareHost for WalletProofHost<'_> {
    fn maturity(&self) -> Option<MaturityHost<'_>> {
        Some(self.session.maturity.host())
    }
}
