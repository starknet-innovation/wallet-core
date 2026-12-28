//! The send plan's session, signing and activity adapters.

use wallet_core::allowances::calls::{record_changes, AllowanceChange};
use wallet_core::gasless::sponsored_pending::PendingAccount;
use wallet_core::send::fees::TransactionFee;
use wallet_core::send::judge::{Observation, TxStatus};
use wallet_core::send::plan::{PendingRecord, PendingRow, PlanHost, SignRefusal};
use wallet_core::send::receipt_events::ReceiptEvent;
use wallet_core::{Felt, StarkSignature};

use std::sync::atomic::Ordering;

use super::TransferPlan;
use crate::activity::with_log;
use crate::allowances::with_allowance_log;
use crate::privacy::maturity::MaturityAccess;
use crate::{felt, CoreError};

/// The wallet behind the plan. Every call re-reads the wallet through the weak reference; a
/// dropped wallet is a moved session.
impl PlanHost for TransferPlan {
    fn maturity(&self) -> Option<wallet_core::send::maturity::MaturityHost<'_>> {
        self.maturity.as_ref().map(MaturityAccess::host)
    }

    /// `guardDeployments`: an earlier sponsored attempt's hold on this account (audit A17).
    fn deployment_held(&self) -> bool {
        let Some(core) = self.core.upgrade() else {
            return false;
        };
        let address = self
            .account_id
            .split_once(':')
            .and_then(|(_, a)| felt::parse(a));
        address.is_some_and(|address| {
            let account = PendingAccount {
                network: self.network,
                address,
            };
            crate::sponsored_deploy::held(&core, &account)
        })
    }

    fn session_current(&self) -> bool {
        let Some(core) = self.core.upgrade() else {
            return false;
        };
        let Some(origin) = self.dapp_origin.as_deref() else {
            return core.session_generation() == Some(self.generation);
        };
        core.with_session(false, |session| {
            if core.lock_epoch.load(Ordering::SeqCst) != self.generation {
                return Ok(false);
            }
            let granted = crate::dapp_multisig::still_granted(
                core.data_dir(),
                session,
                &self.account_id,
                Some(origin),
            );
            if !granted {
                self.grant_lost.store(true, Ordering::SeqCst);
            }
            Ok(granted)
        })
        .unwrap_or(false)
    }

    /// `plan_sign_scoped` checks the generation under the session mutex on every call, so a lock after
    /// Confirm refuses the deployment, the invoke after a deployment wait, and Braavos's review
    /// estimate alike, not only Confirm.
    /// A protected account's plan (P18) asks for its composite's Stark half here.
    fn sign(&self, hash: &Felt, renew: bool) -> Result<StarkSignature, SignRefusal> {
        let core = self.core.upgrade().ok_or(SignRefusal::Locked)?;
        let origin = self.dapp_origin.as_deref();
        match &self.pq {
            Some(signer) => core.plan_sign_protected(
                self.generation,
                &self.account_id,
                signer,
                hash,
                renew,
                origin,
            ),
            None => core.plan_sign_scoped(
                self.generation,
                &self.signer_id,
                &self.account_id,
                hash,
                renew,
                origin,
            ),
        }
        .map_err(|error| self.refusal(error))
    }

    fn sign_pq(&self, hash: &Felt, renew: bool) -> Result<Vec<Felt>, SignRefusal> {
        let core = self.core.upgrade().ok_or(SignRefusal::Locked)?;
        let signer = self.pq.as_ref().ok_or(SignRefusal::Failed)?;
        let origin = self.dapp_origin.as_deref();
        core.plan_sign_pq(
            self.generation,
            &self.account_id,
            signer,
            hash,
            renew,
            origin,
        )
        .map_err(|error| self.refusal(error))
    }

    /// Best effort, as the extension's `recordSubmittedActivity`: a storage failure never blocks
    /// or rewrites a send. A batch's allowance changes wait for `record_allowances`.
    fn record_pending(&self, record: PendingRecord) -> PendingRow {
        self.core.upgrade().map_or(PendingRow::Unsaved, |core| {
            self.record_row(&core, record, None, None)
        })
    }

    /// The gateway refused the write this plan's row was created for, before any node saw it: no
    /// row, as the extension keeps none.
    fn drop_pending(&self, hash: &Felt) {
        if let Some(core) = self.core.upgrade() {
            with_log(&core.data_dir, |log| log.forget(&self.account_id, hash));
        }
    }

    /// The extension's `recordApproveAllowances`, for a write that may be on chain: the log is
    /// what keeps a residual grant listed and revokable.
    fn record_allowances(&self, hash: &Felt, changes: &[AllowanceChange]) {
        if let Some(core) = self.core.upgrade() {
            let hash = felt::canonical(hash);
            with_allowance_log(&core.data_dir, |log| {
                record_changes(log, changes, &hash, &self.ranking)
            });
        }
    }

    fn wants_fee(&self, hash: &Felt) -> bool {
        self.core.upgrade().is_some_and(|core| {
            with_log(&core.data_dir, |log| log.wants_fee(&self.account_id, hash))
        })
    }

    fn record_fee(&self, hash: &Felt, fee: &TransactionFee) {
        if let Some(core) = self.core.upgrade() {
            with_log(&core.data_dir, |log| {
                log.record_fee(&self.account_id, hash, fee)
            });
        }
    }

    fn wants_charged_fee(&self, hash: &Felt) -> bool {
        self.core.upgrade().is_some_and(|core| {
            with_log(&core.data_dir, |log| {
                log.wants_charged_fee(&self.account_id, hash)
            })
        })
    }

    /// `chargedGaslessFees` for one row, against the network's pinned forwarder and the wallet's
    /// own tokens' decimals.
    fn record_charged_fee(&self, hash: &Felt, events: &[ReceiptEvent]) {
        if let Some(core) = self.core.upgrade() {
            let forwarder = crate::gasless::route_forwarder(self.network);
            with_log(&core.data_dir, |log| {
                log.record_charged_fee(
                    &self.account_id,
                    hash,
                    events,
                    forwarder.as_deref(),
                    |address| crate::gasless::known_token_decimals(self.network, address),
                )
            });
        }
    }

    fn observe(&self, hash: &Felt, observation: Observation) -> Option<TxStatus> {
        let core = self.core.upgrade()?;
        with_log(&core.data_dir, |log| {
            log.observe(&self.account_id, hash, observation)
        })
    }

    fn explorer_url(&self, hash: &str) -> Option<String> {
        crate::history::explorer::explorer_transaction_url(self.network, hash.into())
    }
}

impl TransferPlan {
    /// Why a signature was refused. A site's grant gone under the signature's own hold refuses as
    /// `Locked`; `session_current` tells it apart and records it for the page's answer.
    fn refusal(&self, error: CoreError) -> SignRefusal {
        match error {
            CoreError::Locked | CoreError::NoWallet => {
                let _ = self.session_current();
                SignRefusal::Locked
            }
            _ => SignRefusal::Failed,
        }
    }

    /// Whether a session check found the site's grant gone (`for_site`, `for_multisig`).
    pub(crate) fn grant_lost(&self) -> bool {
        self.grant_lost.load(Ordering::SeqCst)
    }
}
