use super::*;

fn felts(values: &[u64]) -> Vec<Felt> {
    values.iter().map(|v| Felt::from(*v)).collect()
}

#[test]
fn selectors_are_starknet_keccak() {
    for (name, expected) in [
        ("get_guardian_backup", GET_GUARDIAN_BACKUP),
        ("get_escape_and_status", GET_ESCAPE_AND_STATUS),
        ("get_escape_security_period", GET_ESCAPE_SECURITY_PERIOD),
        (
            "get_last_owner_trigger_escape_attempt",
            GET_LAST_OWNER_TRIGGER_ESCAPE_ATTEMPT,
        ),
        (
            "get_last_owner_escape_attempt",
            GET_LAST_OWNER_ESCAPE_ATTEMPT,
        ),
        ("get_execution_time_delay", GET_EXECUTION_TIME_DELAY),
    ] {
        assert_eq!(
            crate::kms::selector(name),
            super::super::plan_probe::selector(expected),
            "{name}"
        );
    }
}

#[test]
fn a_removal_carries_its_window_and_a_change_is_pending_only_while_live() {
    let state = escape_state(&felts(&[100, 1, 1, 2]), &felts(&[50])).ok();
    assert_eq!(
        state,
        Some(EscapeState {
            status: EscapeStatus::Ready,
            ready_at: Some(100),
            expires_at: Some(150),
            pending_change: None,
            security_period: 50,
        })
    );
    let owner = escape_state(&felts(&[100, 2, 0, 9, 1, 1]), &[]).ok();
    assert_eq!(
        owner.and_then(|s| s.pending_change),
        Some(PendingChange {
            kind: PendingChangeKind::OwnerEscape,
            ready_at: 100
        })
    );
    assert_eq!(
        owner.map(|s| s.security_period),
        Some(DEFAULT_ESCAPE_SECURITY_PERIOD)
    );
    let expired_change = escape_state(&felts(&[100, 1, 0, 9, 0, 3]), &[]).ok();
    assert_eq!(
        expired_change.map(|s| (s.status, s.pending_change)),
        Some((EscapeStatus::None, None))
    );
}

#[test]
fn an_unrecognised_answer_fails_closed() {
    assert_eq!(
        escape_state(&felts(&[100, 1, 1, 4]), &[]),
        Err(EscapeError::Status)
    );
    assert_eq!(
        escape_state(&felts(&[100, 3, 1, 1]), &[]),
        Err(EscapeError::Type)
    );
    assert_eq!(
        escape_state(&felts(&[100, 1, 1, 0, 1]), &[]),
        Err(EscapeError::Escape)
    );
    assert_eq!(
        escape_state(&felts(&[100, 1, 0, 1]), &[]),
        Err(EscapeError::Escape)
    );
    // A zero ready_at or no status is none, whatever the type.
    assert_eq!(
        escape_state(&felts(&[0, 9, 1, 1]), &[]).map(|s| s.status),
        Ok(EscapeStatus::None)
    );
    assert_eq!(
        escape_state(&[], &[]).map(|s| s.status),
        Ok(EscapeStatus::None)
    );
}

#[test]
fn backup_and_delay_read_as_the_extension_reads_them() {
    assert_eq!(guardian_backup(Some(&felts(&[0]))), GuardianBackup::Absent);
    assert_eq!(guardian_backup(Some(&felts(&[7]))), GuardianBackup::Present);
    assert_eq!(guardian_backup(Some(&[])), GuardianBackup::Unknown);
    assert_eq!(guardian_backup(None), GuardianBackup::Unknown);
    assert_eq!(braavos_delay(&[]), Some(DEFAULT_BRAAVOS_DELAY));
    assert_eq!(braavos_delay(&felts(&[60])), Some(60));
}
