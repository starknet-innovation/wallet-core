//! The approved invoke's proof and durable relay boundary.

use std::sync::atomic::Ordering;

use super::super::proof_host::preparation;
use super::{
    felt, proof_relay, Arc, ClockReading, FeeWithdrawal, Felt, InvokeStep, PendingRelay, Prepared,
    PrivacyReply, PrivateInvoke, Stage, WalletCore,
};
use crate::dapp_multisig::still_granted;
use crate::privacy::shadow::record_scope;
use crate::wallet_accounts::signing_record;
use crate::CoreError;
use wallet_core::privacy::proof::ReviewedAction;
use wallet_core::privacy::readiness::HistoricalState;

impl PrivateInvoke {
    pub(super) fn start_proof(
        &mut self,
        core: &Arc<WalletCore>,
        origin: &str,
        now: u64,
        fee: FeeWithdrawal,
    ) -> Option<InvokeStep> {
        self.current_policy(core)?;
        let claim = self.maturity.host().live.claim(&self.scope)?;
        let key = core
            .plan_viewing_key_bound(
                self.acting.generation,
                &self.acting.account_id,
                &felt::canonical(&self.acting.network.chain_id()),
                &felt::canonical(&self.route.pool),
                self.site(origin),
            )
            .ok()?;
        let own = wallet_core::stark_public_key(&key)
            .ok()
            .and_then(|key| felt::parse_non_zero(&key))?;
        self.keys.insert(self.acting.account.address, own);
        let mut actions = self.actions.clone();
        actions.push(ReviewedAction::Withdraw {
            token: fee.token,
            recipient: fee.recipient,
            amount: Felt::from(fee.amount),
        });
        let mut prep = preparation(
            &self.acting,
            &self.route,
            actions,
            HistoricalState::Registration,
            claim,
        )
        .ok()?
        .require_relay_invoke_binding();
        let weak = Arc::downgrade(core);
        let step = prep
            .advance(
                &self.host(&weak, origin),
                PrivacyReply::Start { now_ms: now },
            )
            .ok()?;
        self.prep = Some(prep);
        self.proof_step(core, origin, now, step)
    }

    pub(super) fn dispatch(
        &mut self,
        core: &WalletCore,
        origin: &str,
        now: &ClockReading,
        prepared: &mut Prepared,
    ) -> Option<InvokeStep> {
        self.current_policy(core)?;
        let fee = self.live_terms(now)?.fee;
        let claim = prepared.claim.take()?;
        if let Some((label, nonce)) = &self.request.shadow {
            record_scope(
                core,
                &self.acting,
                self.scope.pool,
                self.site(origin),
                origin,
                label,
                Some(*nonce),
            )
            .ok()?;
        }
        let request = self.next(now.monotonic_ms, proof_relay::TIMEOUT_MS);
        let (relay, body) = core
            .with_session(false, |session| {
                let signer = signing_record(&session.payload, &self.acting.account_id)
                    .ok()
                    .and_then(|record| felt::parse_non_zero(&record.public_key));
                if core.lock_epoch.load(Ordering::SeqCst) != self.acting.generation
                    || signer != Some(self.acting.account.public_key)
                    || !still_granted(
                        core.data_dir(),
                        session,
                        &self.acting.account_id,
                        self.site(origin),
                    )
                {
                    return Err(CoreError::Locked);
                }
                Ok(PendingRelay::begin_invoke(
                    &self.maturity.host(),
                    &self.scope,
                    claim,
                    request.id,
                    (&prepared.proof.call, &prepared.proof.proof),
                    fee,
                    &self.withdrawals,
                ))
            })
            .ok()?
            .ok()?;
        let step = InvokeStep::Execute(request.relay(&self.paymaster.url, &body));
        self.stage = Stage::Execute(request, relay);
        Some(step)
    }
}
