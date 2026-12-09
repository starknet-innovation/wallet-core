//! `extension-account-recovery.jsonl` (audit A14): its `escape` block through
//! `send::escape`, and its `signability` block through `accounts::signability::SignabilityRead`
//! (and once through `WalletCore::account_signability`), each request answered with the reply
//! the extension's node gave the same method and entry point.
//!
//! Where the requests differ, by design: the core reads the class once where the extension reads
//! it twice (its deployment check, then the probe's own), reads a restriction's views one at a
//! time where it reads them at once and stops at the first that fails, and reuses the
//! restriction's `get_deferred_remove_signers` where `getBraavosRecoveryState` reads it again.
//! The verdicts are the extension's.

use bramble_core::catalogs::accounts::{catalog, send_authorization, AccountFamily};
use serde_json::{json, Value};
use starknet_wallet_core::accounts::signability::{
    ReadOnlyReason, RecoveryStage, RecoveryState, Signability, SignabilityRead,
};
use starknet_wallet_core::send::escape::{
    escape_state, guardian_backup, EscapeStatus, GuardianBackup, PendingChangeKind,
};
use starknet_wallet_core::send::plan::Account;
use starknet_wallet_core::{felt, Felt, NetworkId};

pub(crate) fn lines(block: &str) -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/extension-account-recovery.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["block"] == block)
        .collect()
}

fn felts(value: &Value) -> Option<Vec<Felt>> {
    value
        .as_array()?
        .iter()
        .map(|v| felt::parse(v.as_str()?))
        .collect()
}

#[test]
fn the_escape_block_reads_as_the_extension_reads_it() {
    let cases = lines("escape");
    assert_eq!(cases.len(), 19);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let escape = felts(&case["get_escape_and_status"]).unwrap();
        let period = felts(&case["get_escape_security_period"]).unwrap();
        let backup = guardian_backup(felts(&case["get_guardian_backup"]).as_deref());
        match escape_state(&escape, &period) {
            Err(error) => assert_eq!(error.to_string(), case["error"], "{name}"),
            Ok(state) => {
                let expected = &case["state"];
                let status = match state.status {
                    EscapeStatus::None => "none",
                    EscapeStatus::Pending => "pending",
                    EscapeStatus::Ready => "ready",
                    EscapeStatus::Expired => "expired",
                };
                let change = state.pending_change.map(|change| {
                    json!({
                        "kind": match change.kind {
                            PendingChangeKind::OwnerEscape => "owner-escape",
                            PendingChangeKind::GuardianChange => "guardian-change",
                        },
                        "readyAt": change.ready_at,
                    })
                });
                let backup = match backup {
                    GuardianBackup::Absent => "absent",
                    GuardianBackup::Present => "present",
                    GuardianBackup::Unknown => "unknown",
                };
                let got = json!({
                    "expiresAt": state.expires_at,
                    "guardianBackup": backup,
                    "pendingChange": change,
                    "readyAt": state.ready_at,
                    "securityPeriodSeconds": state.security_period,
                    "status": status,
                });
                assert_eq!(&got, expected, "{name}");
            }
        }
    }
}

/// The send account the extension's record names, with Bramble's catalog.
pub(crate) fn account(record: &Value) -> (Account, bool) {
    let family = match record["accountContractType"].as_str().unwrap() {
        "argent" => AccountFamily::Argent,
        "braavos" => AccountFamily::Braavos,
        _ => AccountFamily::OpenZeppelin,
    };
    let class = felt::parse(record["classHash"].as_str().unwrap()).unwrap();
    let account = Account {
        network: NetworkId::Sepolia,
        address: felt::parse(record["address"].as_str().unwrap()).unwrap(),
        public_key: felt::parse(record["publicKeyX"].as_str().unwrap()).unwrap(),
        authorization: send_authorization(family),
        deployment: None,
    };
    (account, class == catalog().braavos_deployment)
}

pub(crate) fn selector_of(params: &Value) -> Option<Felt> {
    felt::parse(params["request"]["entry_point_selector"].as_str()?)
}

/// The fixture's reply to the request `body` asks for: the same method and entry point. `None`
/// when the case names that request's fetch as failed.
fn reply_for(case: &Value, body: &str) -> Option<Value> {
    let request: Value = serde_json::from_str(body).unwrap();
    let method = request["method"].as_str().unwrap();
    let selector = selector_of(&request["params"]);
    let transport = case["transport"].as_array().cloned().unwrap_or_default();
    let named =
        |name: &str| name == method || selector == Some(starknet_wallet_core::kms::selector(name));
    if transport.iter().any(|t| named(t.as_str().unwrap())) {
        return None;
    }
    let exchange = case["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["method"] == method && selector_of(&e["params"]) == selector)
        .unwrap_or_else(|| panic!("{}: the extension made no {method}", case["name"]));
    let mut reply = exchange["reply"].clone();
    reply["jsonrpc"] = json!("2.0");
    reply["id"] = request["id"].clone();
    Some(reply)
}

/// Drives `read` to its verdict over the case's replies.
fn drive(
    case: &Value,
    next: &mut dyn FnMut() -> Option<(u64, String)>,
    accept: &mut dyn FnMut(u64, Option<String>),
) {
    for _ in 0..32 {
        let Some((id, body)) = next() else { return };
        accept(id, reply_for(case, &body).map(|reply| reply.to_string()));
    }
    panic!("{}: the read did not end", case["name"]);
}

fn expected(case: &Value) -> Signability {
    let response = &case["response"];
    let reason = response["reason"].as_str().map(|reason| match reason {
        "undeployed" => ReadOnlyReason::Undeployed,
        "braavos" => ReadOnlyReason::Braavos,
        "guardian" => ReadOnlyReason::Guardian,
        "strong-signer" => ReadOnlyReason::StrongSigner,
        "owner-changed" => ReadOnlyReason::OwnerChanged,
        "owner-type" => ReadOnlyReason::OwnerType,
        "release" => ReadOnlyReason::Release,
        other => panic!("reason {other}"),
    });
    let recovery = response.get("recovery").map(|r| RecoveryState {
        delay_seconds: r["delaySeconds"].as_u64().unwrap(),
        expires_at: r["expiresAt"].as_u64(),
        pending_until: r["pendingUntil"].as_u64(),
        stage: r["stage"].as_str().map(|stage| match stage {
            "backup-guardian" => RecoveryStage::BackupGuardian,
            "backup-unknown" => RecoveryStage::BackupUnknown,
            "pending" => RecoveryStage::Pending,
            "ready" => RecoveryStage::Ready,
            "expired" => RecoveryStage::Expired,
            "owner-escape" => RecoveryStage::OwnerEscape,
            "guardian-change" => RecoveryStage::GuardianChange,
            other => panic!("stage {other}"),
        }),
    });
    Signability {
        read_only: response["readOnly"].as_bool().unwrap(),
        reason,
        recovery,
    }
}

#[test]
fn the_signability_block_gives_the_extensions_verdicts() {
    let cases = lines("signability");
    assert_eq!(cases.len(), 29);
    for case in cases {
        let (account, deployable) = account(&case["account"]);
        let mut read = SignabilityRead::new(&account, deployable);
        let cell = std::cell::RefCell::new(&mut read);
        drive(
            &case,
            &mut || {
                cell.borrow_mut()
                    .next_request()
                    .map(|request| (request.id, request.body))
            },
            &mut |id, reply| match reply {
                Some(body) => cell.borrow_mut().accept_response(id, &body).unwrap(),
                None => cell.borrow_mut().transport_failed(id),
            },
        );
        assert_eq!(read.verdict(), Some(expected(&case)), "{}", case["name"]);
    }
}

#[cfg(feature = "testing")]
mod export {
    use super::*;
    use crate::common::{own, pending, selection};
    use bramble_core::{AccountSignabilityRead, NetworkId, ReadOnlyReason as Reason};

    fn finish(case: &Value, read: &AccountSignabilityRead) -> Option<bramble_core::Signability> {
        for _ in 0..32 {
            let Some(request) = read.next_request() else {
                return read.verdict();
            };
            match reply_for(case, &request.body) {
                Some(reply) => read.accept_response(request.id, reply.to_string()).unwrap(),
                None => read.transport_failed(request.id),
            }
        }
        None
    }

    /// `account_signability` reads a vault account as the extension reads the same record.
    #[test]
    fn a_vault_account_reads_through_the_wallet() {
        let (_dir, _clock, core) = pending();
        let braavos = felt::canonical(&catalog().braavos_deployment);
        core.restore_recovered_accounts(
            NetworkId::Sepolia,
            vec![
                // `deriveAccount`'s Ready account 0 is on this wallet's own ladder.
                own(AccountFamily::Argent, 0, None),
                selection(AccountFamily::Braavos, 0, Some(&braavos)),
            ],
        )
        .unwrap();
        let cases = lines("signability");
        let pick = |name: &str| cases.iter().find(|c| c["name"] == name).unwrap();
        for (name, reason) in [
            ("a removal ready to complete", Reason::Guardian),
            ("a removal pending", Reason::StrongSigner),
            ("an undeployed Braavos account", Reason::Undeployed),
        ] {
            let case = pick(name);
            let address = felt::parse(case["account"]["address"].as_str().unwrap()).unwrap();
            let id = core
                .account_records(NetworkId::Sepolia)
                .unwrap()
                .into_iter()
                .find(|a| felt::parse(&a.address) == Some(address))
                .unwrap_or_else(|| panic!("{name}: no vault account at the fixture's address"))
                .id;
            let read = core.account_signability(id).unwrap();
            let verdict = finish(case, &read).unwrap();
            assert_eq!(verdict.reason, Some(reason), "{name}");
            assert_eq!(verdict, expected(case), "{name}");
        }
    }
}
