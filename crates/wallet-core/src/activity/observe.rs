//! Reconcile a transaction's legs and report the transition only after it is saved.

use super::observation;
use super::store::{
    monotonic, parse_status, status_text, ActivityLog, Entry, NOT_FOUND_FAILURE_THRESHOLD,
};
use crate::felt;
use crate::send::judge::{Observation, TxStatus};
use crate::{Error, Felt};

impl ActivityLog<'_> {
    /// Folds the observation into every matching transaction leg. Returns the first leg's
    /// status, `Ok(None)` for no match, or an error if the update could not be saved.
    pub fn try_observe(
        &mut self,
        account_id: &str,
        hash: &Felt,
        observation: Observation,
    ) -> Result<Option<TxStatus>, Error> {
        let mut log = self.load_log();
        let Some(entries) = log.scopes.get_mut(account_id) else {
            return Ok(None);
        };
        let mut first = None;
        for entry in entries
            .iter_mut()
            .filter(|e| e.relay.is_none() && felt::parse(&e.hash).as_ref() == Some(hash))
        {
            if let Some(status) = observe_entry(entry, observation) {
                first.get_or_insert_with(|| (entry.hash.clone(), status));
            }
        }
        let Some((stored_hash, status)) = first else {
            return Ok(None);
        };
        // Byte trimming must keep the row whose status we return, including its hash spelling.
        if observation != Observation::Unknown
            && !self.save_keeping(&log, Some((account_id, &stored_hash)))
        {
            return Err(Error::storage("save activity observation"));
        }
        Ok(Some(status))
    }
}

enum ObservationState {
    Watching { status: TxStatus, misses: u32 },
    Terminal(TxStatus),
}

// One entry's share of `observe`; `None` when its stored status does not parse.
fn observe_entry(entry: &mut Entry, observation: Observation) -> Option<TxStatus> {
    let status = parse_status(&entry.status)?;
    let finalized = entry.finalized_on_l1.unwrap_or(false);
    let state = if observation::tier(status, finalized).is_some() {
        ObservationState::Watching {
            status,
            misses: entry.not_found_count.unwrap_or(0),
        }
    } else {
        ObservationState::Terminal(status)
    };
    let next = match (state, observation) {
        (ObservationState::Terminal(status), _)
        | (ObservationState::Watching { status, .. }, Observation::Unknown) => return Some(status),
        (ObservationState::Watching { status, misses }, Observation::NotFound) => {
            let misses = misses.saturating_add(1);
            entry.not_found_count = Some(misses);
            // A never-seen hash is as likely a lagging node as a drop, and an accepted one's
            // not-found is a node behind: neither is declared gone (audit #247, Sherlock 212).
            let seen = entry.seen_on_chain == Some(true)
                || matches!(status, TxStatus::Preconfirmed | TxStatus::Accepted);
            if misses >= NOT_FOUND_FAILURE_THRESHOLD && seen && status != TxStatus::Accepted {
                TxStatus::Rejected
            } else {
                status
            }
        }
        (
            ObservationState::Watching {
                status: current, ..
            },
            Observation::Found {
                status,
                finalized_on_l1,
                seen,
                ..
            },
        ) => {
            entry.not_found_count = Some(0);
            if seen {
                entry.seen_on_chain = Some(true);
            }
            entry.finalized_on_l1 = Some(finalized || finalized_on_l1);
            monotonic(current, status)
        }
    };
    // `owesNotice`: the journey moved on from an accepted or preconfirmed answer, so a later
    // failure interrupts the person, once.
    if entry.failure_notice.is_none()
        && matches!(status, TxStatus::Accepted | TxStatus::Preconfirmed)
        && matches!(next, TxStatus::Rejected | TxStatus::Reverted)
    {
        entry.failure_notice = Some("pending".into());
    }
    entry.status = status_text(next).into();
    Some(next)
}
