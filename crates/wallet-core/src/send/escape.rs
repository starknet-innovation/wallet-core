//! A Ready (Argent) account's guardian escape and a Braavos account's 2FA-removal delay, as the
//! extension's `argent-escape-state.ts` and `braavos-recovery.ts` read them: the selectors of the
//! account views, the account's own defaults, and the parse of each answer. Pure: no key, no I/O.
//! Every unrecognised answer fails closed.
//!
//! In `send` so that `accounts` (the Home verdict, `accounts::signability`) reads it one-way, as
//! it reads `plan_probe`'s selectors.

use crate::Felt;

/// `get_guardian_backup`, `get_escape_and_status`, `get_escape_security_period`,
/// `get_last_owner_trigger_escape_attempt` and `get_last_owner_escape_attempt` (Argent 0.4), and
/// Braavos's `get_execution_time_delay` (`starknet_keccak` of each name).
pub const GET_GUARDIAN_BACKUP: &str =
    "0x2ad0f031c5480fdb7c7a0a026c56d2281dcc7359b88bd9053a8cf10048d44c4";
pub const GET_ESCAPE_AND_STATUS: &str =
    "0x3ce4edd1dfe90e117a8b46482ea1d41700d9d00c1dccbce6a8e2f812c1882e4";
pub const GET_ESCAPE_SECURITY_PERIOD: &str =
    "0x210a7cd39e0347cff327912ed18cf7aef2e6faef12d0d698a9bffaea330ca7c";
pub const GET_LAST_OWNER_TRIGGER_ESCAPE_ATTEMPT: &str =
    "0x1ed1374e6f96752002e010305d9c4859c73eab38b69a92bcaa2894cbe654218";
pub const GET_LAST_OWNER_ESCAPE_ATTEMPT: &str =
    "0x398e7edbd9725a08731d69c2d8ff339e1344034ea3eedf08cf6472d060f5e36";
pub const GET_EXECUTION_TIME_DELAY: &str =
    "0x3968a75e84a7516e60c5d9ce223fb0669b314df7769a4030cb7d5163c1d6d8e";

/// `DEFAULT_ESCAPE_SECURITY_PERIOD_SECONDS`: seven days, used only when the account answers 0.
pub const DEFAULT_ESCAPE_SECURITY_PERIOD: u64 = 604_800;
/// `TIME_BETWEEN_TWO_ESCAPES`: one escape attempt of a kind per 12 hours.
pub const ESCAPE_ATTEMPT_INTERVAL: u64 = 43_200;
/// `DEFAULT_BRAAVOS_RECOVERY_DELAY_SECONDS` (`ACCOUNT_DEFAULT_ETD_SEC`): four days, used only when
/// the account answers 0.
pub const DEFAULT_BRAAVOS_DELAY: u64 = 345_600;

/// `ArgentRecoveryStatus`: where a guardian escape stands, by the account's own clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscapeStatus {
    None,
    Pending,
    Ready,
    Expired,
}

/// `PendingEscapeChange["kind"]`: a live escape that starting a removal would cancel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingChangeKind {
    /// A key replacement the guardian approved.
    OwnerEscape,
    /// A guardian escape to a new guardian, which this flow never completes.
    GuardianChange,
}

/// `PendingEscapeChange`: that escape, identified by its `ready_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingChange {
    pub kind: PendingChangeKind,
    pub ready_at: u64,
}

/// Whether the account also has a backup guardian, as far as the chain answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianBackup {
    Absent,
    Present,
    /// The read failed or answered nothing: never read as absent.
    Unknown,
}

/// `ArgentRecoveryState` without its backup (read beside it, [`guardian_backup`]): a removal's
/// window (`expires_at = ready_at + security_period`), or a pending change with status `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscapeState {
    pub status: EscapeStatus,
    pub ready_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub pending_change: Option<PendingChange>,
    pub security_period: u64,
}

/// Why an escape answer was refused; `Display` is the extension's sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EscapeError {
    #[error("The account reported an unrecognised escape status")]
    Status,
    #[error("The account reported an unrecognised escape type")]
    Type,
    #[error("The account reported an unrecognised escape")]
    Escape,
}

/// A felt the extension reads with `Number(..)`, as seconds; `None` past `u64`, which no clock
/// reaches (the extension would read it imprecisely; here it fails closed).
pub fn seconds(value: &Felt) -> Option<u64> {
    u64::try_from(value.to_biguint()).ok()
}

/// `feltOrZero`: a missing felt reads as zero.
fn felt_or_zero(felts: &[Felt], index: usize) -> Felt {
    felts.get(index).copied().unwrap_or(Felt::ZERO)
}

/// `readEscapeState` over `get_escape_and_status`'s felts (`[ready_at, type, new_signer Option..,
/// status]`) and `get_escape_security_period`'s.
pub fn escape_state(escape: &[Felt], period: &[Felt]) -> Result<EscapeState, EscapeError> {
    let period_felt = felt_or_zero(period, 0);
    let security_period = if period_felt == Felt::ZERO {
        DEFAULT_ESCAPE_SECURITY_PERIOD
    } else {
        seconds(&period_felt).ok_or(EscapeError::Status)?
    };
    let ready_at = felt_or_zero(escape, 0);
    let escape_type = felt_or_zero(escape, 1);
    let last = escape
        .len()
        .checked_sub(1)
        .map_or(Felt::ZERO, |i| escape[i]);
    let status = match u8::try_from(last.to_biguint()) {
        Ok(0) => EscapeStatus::None,
        Ok(1) => EscapeStatus::Pending,
        Ok(2) => EscapeStatus::Ready,
        Ok(3) => EscapeStatus::Expired,
        _ => return Err(EscapeError::Status),
    };
    let none = EscapeState {
        status: EscapeStatus::None,
        ready_at: None,
        expires_at: None,
        pending_change: None,
        security_period,
    };
    if ready_at == Felt::ZERO || status == EscapeStatus::None {
        return Ok(none);
    }
    let ready_at = seconds(&ready_at).ok_or(EscapeError::Escape)?;
    if let Some(kind) = pending_change_kind(&escape_type, escape)? {
        // Not a removal this flow can show or complete: a live one is cancelled by starting a
        // removal, an expired one is inert.
        let live = matches!(status, EscapeStatus::Pending | EscapeStatus::Ready);
        return Ok(EscapeState {
            pending_change: live.then_some(PendingChange { kind, ready_at }),
            ..none
        });
    }
    Ok(EscapeState {
        status,
        ready_at: Some(ready_at),
        expires_at: Some(
            ready_at
                .checked_add(security_period)
                .ok_or(EscapeError::Escape)?,
        ),
        pending_change: None,
        security_period,
    })
}

/// `pendingChangeOf`: type 2 is an owner escape; type 1 is a removal (new signer `None`, the
/// variant felt 1 alone) or a guardian change (`Some`, variant 0 and two felts); else refused.
fn pending_change_kind(
    escape_type: &Felt,
    escape: &[Felt],
) -> Result<Option<PendingChangeKind>, EscapeError> {
    if *escape_type == Felt::TWO {
        return Ok(Some(PendingChangeKind::OwnerEscape));
    }
    if *escape_type != Felt::ONE {
        return Err(EscapeError::Type);
    }
    match (escape.get(2), escape.len()) {
        (Some(variant), 4) if *variant == Felt::ONE => Ok(None),
        (Some(variant), 6) if *variant == Felt::ZERO => Ok(Some(PendingChangeKind::GuardianChange)),
        _ => Err(EscapeError::Escape),
    }
}

/// `readGuardianBackup`: zero is absent, anything else present; no answer (or none read) is
/// `Unknown`, never absent.
pub fn guardian_backup(felts: Option<&[Felt]>) -> GuardianBackup {
    match felts.and_then(<[Felt]>::first) {
        Some(value) if *value == Felt::ZERO => GuardianBackup::Absent,
        Some(_) => GuardianBackup::Present,
        None => GuardianBackup::Unknown,
    }
}

/// `readDelaySeconds`: `get_execution_time_delay`'s first felt (missing reads as 0), 0 being the
/// default; `None` past `u64`.
pub fn braavos_delay(felts: &[Felt]) -> Option<u64> {
    match felt_or_zero(felts, 0) {
        delay if delay == Felt::ZERO => Some(DEFAULT_BRAAVOS_DELAY),
        delay => seconds(&delay),
    }
}

#[cfg(test)]
#[path = "escape_tests.rs"]
mod tests;
