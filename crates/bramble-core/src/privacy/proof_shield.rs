//! Shield preflight and the repeated gate at the selected proving block.

use std::sync::Arc;

use wallet_core::gasless::sponsored_shield;
use wallet_core::send::{calls::erc20_approve, proof_relay};
use zeroize::Zeroize;

use super::super::sponsored_shield::{Offer, QUOTE_ID, SPONSOR_RPC_ID, SPONSOR_URL};

use super::{
    preparation, public_rpc, HistoricalState, PrivacyError, PrivacyReply, ReviewedAction,
    ShieldChecks, Stage, State, Strk20ProofError, Strk20ProofSession, Strk20ProofStep, WalletCore,
    RPC_TIMEOUT_MS,
};

impl Strk20ProofSession {
    pub(super) fn check_shield(
        &self,
        state: &mut State,
        core: &Arc<WalletCore>,
        now: u64,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let shield = self.shield.as_ref().ok_or(Strk20ProofError::Refused)?;
        shield.check_recipient(core, &self.acting)?;
        let mut checks = Box::new(ShieldChecks::new(
            shield,
            state.checked,
            state.shield_read_id,
        ));
        if state.sponsorship.is_some() {
            checks.sponsor(shield);
        }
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

    pub(super) fn sponsor_reply(
        &self,
        state: &mut State,
        core: &Arc<WalletCore>,
        reply: PrivacyReply,
        now: u64,
        unix_ms: Option<u64>,
    ) -> Result<Strk20ProofStep, Strk20ProofError> {
        let Stage::SponsorQuote {
            mut checks,
            deadline,
        } = std::mem::replace(&mut state.stage, Stage::Closed)
        else {
            return Err(PrivacyError::OutOfOrder.into());
        };
        let shield = self.shield.as_ref().ok_or(Strk20ProofError::Refused)?;
        match reply {
            PrivacyReply::Http {
                id, status, body, ..
            } => {
                let body = zeroize::Zeroizing::new(body);
                if id != QUOTE_ID {
                    return Err(PrivacyError::OutOfOrder.into());
                }
                if let Some(unix_ms) = unix_ms.filter(|_| now < deadline) {
                    state.sponsorship = sponsored_shield::judge_quote(
                        SPONSOR_RPC_ID,
                        status,
                        &body,
                        self.acting.account.address,
                        self.acting.network,
                        &erc20_approve(shield.token_address, self.route.pool, shield.raw),
                    )
                    .filter(|quote| quote.live(unix_ms / 1_000, 30))
                    .map(|quote| Offer {
                        quote,
                        unix_ms,
                        observed_ms: now,
                    });
                }
            }
            PrivacyReply::TransportFailure { id: QUOTE_ID, .. } => {}
            _ => return Err(PrivacyError::OutOfOrder.into()),
        }
        if state.sponsorship.is_some() {
            checks.sponsor(shield);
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
        if shield.to_self && !state.sponsor_asked && checks.before_fee() {
            state.sponsor_asked = true;
            let deadline_ms = now.saturating_add(proof_relay::TIMEOUT_MS);
            state.stage = Stage::SponsorQuote {
                checks,
                deadline: deadline_ms,
            };
            let body = sponsored_shield::quote_body(
                SPONSOR_RPC_ID,
                self.acting.account.address,
                self.route.pool,
                &erc20_approve(shield.token_address, self.route.pool, shield.raw),
            );
            return Ok(Strk20ProofStep::Post {
                id: QUOTE_ID,
                url: SPONSOR_URL.into(),
                body: body.to_vec(),
                purpose: super::Strk20ProofPurpose::SponsorQuote,
                deadline_ms,
                max_response_bytes: proof_relay::MAX_REPLY_BYTES as u64,
            });
        }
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
        let host = self.host(Some(checked));
        let next = if let Some(preparation) = &mut state.preparation {
            preparation.gate_passed(&host)
        } else {
            // A first shield registers too, so it needs `can_register` as well as `can_shield`.
            if checked.activate && !core.strk20_allows(crate::privacy::Strk20Write::Register) {
                return Err(Strk20ProofError::Refused);
            }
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
