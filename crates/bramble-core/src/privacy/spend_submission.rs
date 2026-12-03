//! Release a single relay write under the same live claim as the proof preparation.

use wallet_core::activity::store::{kind_text, Entry};
use wallet_core::history::activity::ActivityKind;
use wallet_core::privacy::{self, FeeAnswer};
use wallet_core::send::maturity::MaturityHost;
use wallet_core::send::{judge, rpc_bodies};
use wallet_core::Felt;

use super::config;
use super::{
    felt, proof_relay, public_rpc, ClockReading, CoreError, Error, Ordering, PendingRelay,
    Prepared, PrivacyError, Request, Stage, State, Step, Strk20ProofError, Strk20ProofPurpose,
    Strk20SpendKind, Strk20SpendSession, TimedReply, WalletCore, RPC_TIMEOUT_MS,
};
use crate::activity::with_log;
use crate::privacy::activity::{self, Operation};
use crate::wallet_accounts::signing_record;
use crate::NetworkId;

#[derive(Clone, Copy)]
pub(super) enum RelayRead {
    Fee,
    ProofValidity,
    Tip(Felt),
}

pub(super) struct RelayCheck {
    prepared: Prepared,
    read: RelayRead,
    request: Request,
}

impl Strk20SpendSession {
    pub(super) fn check_relay(
        &self,
        state: &mut State,
        now: &ClockReading,
        prepared: Prepared,
        read: RelayRead,
    ) -> Step {
        let request = state.request(now.monotonic_ms, RPC_TIMEOUT_MS);
        let id = request.id;
        let (body, purpose) = match read {
            RelayRead::Fee => (
                privacy::pool_fee_request(id, &self.route.pool_address),
                Strk20ProofPurpose::PoolFee,
            ),
            RelayRead::ProofValidity => (
                privacy::proof_validity_request(id, &self.scope.pool),
                Strk20ProofPurpose::ProofValidity,
            ),
            RelayRead::Tip(_) => (
                rpc_bodies::block_number(id),
                Strk20ProofPurpose::BlockNumber,
            ),
        };
        let deadline = request.deadline;
        state.stage = Stage::RelayCheck(Box::new(RelayCheck {
            prepared,
            read,
            request,
        }));
        Step::Proof {
            step: public_rpc(id, body, purpose, deadline),
        }
    }

    pub(super) fn check_relay_reply(
        &self,
        state: &mut State,
        core: &WalletCore,
        now: &ClockReading,
        check: RelayCheck,
        reply: TimedReply,
    ) -> Result<Step, Error> {
        let RelayCheck {
            prepared,
            read,
            request,
        } = check;
        let terms = state
            .frozen
            .as_ref()
            .filter(|terms| terms.live(now))
            .ok_or(Error::ReviewChanged)?;
        let body = reply.rpc(&request, now.monotonic_ms)?;
        let next = match read {
            RelayRead::Fee => match privacy::judge_pool_fee(
                body,
                request.id,
                config::routing().limits.max_pool_fee,
            ) {
                FeeAnswer::Fee(fee) if fee == terms.pool_fee => RelayRead::ProofValidity,
                FeeAnswer::Fee(_) => return Err(Error::ReviewChanged),
                FeeAnswer::Retryable => return Err(Strk20ProofError::RateLimited.into()),
                FeeAnswer::Failed => return Err(Strk20ProofError::ServiceUnavailable.into()),
            },
            RelayRead::ProofValidity => match judge::single_felt(judge::answer(body, request.id)) {
                judge::CallAnswer::Value(Some(validity)) => RelayRead::Tip(validity),
                _ => return Err(Strk20ProofError::ServiceUnavailable.into()),
            },
            RelayRead::Tip(validity) => {
                let next_block = judge::block_number(judge::answer(body, request.id))
                    .and_then(|tip| tip.checked_add(1))
                    .ok_or(Strk20ProofError::ServiceUnavailable)?;
                if !privacy::within_proof_window(prepared.proving_block, next_block, &validity) {
                    return Err(Error::ProofExpired);
                }
                return self.dispatch(state, core, now, prepared);
            }
        };
        Ok(self.check_relay(state, now, prepared, next))
    }

    fn dispatch(
        &self,
        state: &mut State,
        core: &WalletCore,
        now: &ClockReading,
        mut prepared: Prepared,
    ) -> Result<Step, Error> {
        let frozen = state
            .frozen
            .as_ref()
            .filter(|terms| terms.live(now))
            .ok_or(Error::ReviewChanged)?;
        let fee = frozen.fee;
        let unshield =
            (self.spend.kind == Strk20SpendKind::Unshield).then_some(proof_relay::FeeWithdrawal {
                token: self.spend.token_address,
                amount: self.spend.amount,
                recipient: self.spend.recipient,
            });
        let acting = self.spender.account()?;
        let claim = prepared.claim.take().ok_or(Strk20ProofError::Refused)?;
        let request = state.request(now.monotonic_ms, proof_relay::TIMEOUT_MS);
        // The maturity lock is held by advance. Hold the vault session through the durable
        // write and handoff, so lock, record removal, and handoff have a single ordering.
        let (relay, body) = core
            .with_session(false, |session| {
                let current_signer = signing_record(&session.payload, &acting.account_id)
                    .ok()
                    .and_then(|record| felt::parse_non_zero(&record.public_key));
                if core.lock_epoch.load(Ordering::SeqCst) != acting.generation
                    || current_signer != Some(acting.account.public_key)
                {
                    return Err(CoreError::Locked);
                }
                Ok(PendingRelay::begin(
                    &self.maturity.host(),
                    &self.scope,
                    claim,
                    request.id,
                    proof_relay::RelaySpend {
                        call: &prepared.proof.call,
                        proof: &prepared.proof.proof,
                        fee,
                        unshield,
                    },
                ))
            })
            .map_err(|_| PrivacyError::Locked)?
            .map_err(Strk20ProofError::from)?;
        let step = Step::RelayExecute {
            id: request.id,
            url: self.paymaster.url.clone(),
            body: body.to_vec(),
            deadline_ms: request.deadline,
            max_response_bytes: proof_relay::MAX_REPLY_BYTES as u64,
        };
        state.frozen = None;
        state.preparation = None;
        state.stage = Stage::Execute { relay, request };
        Ok(step)
    }

    pub(super) fn settle(
        &self,
        core: Option<&WalletCore>,
        relay: PendingRelay,
        request: Request,
        mut reply: TimedReply,
        unix_ms: u64,
    ) -> Step {
        // Once handed off, a matching success is usable even when it arrives after the
        // host's deadline. A timeout report or cancellation still consumes the attempt.
        let answer = reply.http_by_id(request.id);
        settle_relay(
            core,
            &self.maturity.host(),
            relay,
            answer
                .as_ref()
                .map(|(status, body)| (request.id, *status, &body[..])),
            (self.spender.account_id(), self.spender.network(), unix_ms),
            |entry| {
                let operation = match self.spend.kind {
                    Strk20SpendKind::PrivateSend => Operation::PrivateSend,
                    Strk20SpendKind::Unshield => Operation::Unshield,
                };
                activity::row(
                    operation,
                    &self.spend.entered,
                    &self.spend.token,
                    self.spend.token_address,
                    self.spend.recipient,
                    self.spender.address(),
                )
                .fill(entry);
            },
        )
    }
}

/// A relay's answer to a handed-off write: the reported hash joins the journal, then a pending
/// activity row for (account, network, Unix time), named by `row`. No matching success is an
/// unknown outcome, and the journal stays.
pub(in crate::privacy) fn settle_relay(
    core: Option<&WalletCore>,
    host: &MaturityHost<'_>,
    relay: PendingRelay,
    answer: Option<(u64, u16, &[u8])>,
    (account_id, network, unix_ms): (&str, NetworkId, u64),
    row: impl FnOnce(&mut Entry),
) -> Step {
    let Some(hash) =
        answer.and_then(|(id, status, body)| proof_relay::judge_execute(id, status, body))
    else {
        return Step::OutcomeUnknown;
    };
    let transaction_hash = felt::canonical(&hash);
    let relay_recorded = relay.record_hash(host, hash);
    if let Some(core) = core.filter(|_| relay_recorded) {
        let mut entry = Entry {
            account_id: account_id.to_owned(),
            hash: transaction_hash.clone(),
            network_id: network.catalog_id().into(),
            kind: kind_text(ActivityKind::Invoke).into(),
            status: "pending".into(),
            summary: String::new(),
            submitted_at: unix_ms,
            origin: Some("wallet".into()),
            fee_payer: Some("sponsor".into()),
            amount: None,
            counterparty: None,
            direction: None,
            failure_notice: None,
            relay: None,
            fee_paid: None,
            finalized_on_l1: None,
            not_found_count: None,
            submitted_price: None,
            token: None,
            token_address: None,
            user_fee: None,
        };
        row(&mut entry);
        with_log(&core.data_dir, |log| log.record(entry));
    }
    Step::Submitted { transaction_hash }
}
