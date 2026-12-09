//! The read's pool-key step (`resolvePrivacyContext` → `strk20RegistrationBlock`): another
//! wallet's key ends the read before any key-bearing body; zero and this wallet's key continue.

use super::*;
use crate::catalog::testing::networks;
use crate::felt;
use crate::privacy::config::testing::{limits, mainnet};
use crate::privacy::types::PrivacyPurpose;

const VIEWING_KEY: Felt = Felt::from_hex_unchecked("0x1234abcd");
const ADDRESS: Felt = Felt::from_hex_unchecked("0xabc");

struct Host;

impl PrivacyHost for Host {
    fn viewing_key(&self, _: &str, _: &str) -> Option<SecretFelt> {
        Some(SecretFelt::new(VIEWING_KEY))
    }
}

fn own_key() -> String {
    crate::stark_public_key(&SecretFelt::new(VIEWING_KEY)).unwrap()
}

fn plan() -> PrivacyReadPlan {
    let network = networks().remove(0);
    PrivacyReadPlan::new(&network, "acct".into(), ADDRESS, mainnet(false), limits()).unwrap()
}

fn rpc(id: u64, result: &str) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
        now_ms: 0,
    }
}

/// Drives the chain read and returns the pool-key request.
fn pool_key_step(plan: &mut PrivacyReadPlan) -> (u64, String) {
    let PrivacyStep::Rpc { id, .. } = plan
        .advance(&Host, PrivacyReply::Start { now_ms: 0 })
        .unwrap()
    else {
        panic!("expected the chain read");
    };
    match plan
        .advance(&Host, rpc(id, r#""0x534e5f4d41494e""#))
        .unwrap()
    {
        PrivacyStep::Rpc {
            id,
            body,
            purpose: PrivacyPurpose::PoolKey,
        } => (id, body),
        other => panic!("expected the pool-key read, got {other:?}"),
    }
}

#[test]
fn another_wallets_key_ends_the_read_before_any_service_request() {
    let mut plan = plan();
    let (id, body) = pool_key_step(&mut plan);
    assert!(body.contains(crate::send::plan_probe::GET_PUBLIC_KEY));
    assert!(body.contains(&felt::canonical(&ADDRESS)));
    assert!(body.contains(&felt::canonical(&mainnet(false).pool)));
    assert!(!body.contains(&felt::canonical(&VIEWING_KEY)));
    assert_eq!(
        plan.advance(&Host, rpc(id, r#"["0x999"]"#)).unwrap(),
        PrivacyStep::Failed {
            failure: PrivacyFailure::OtherWallet
        }
    );
    // Final: the plan is closed, so no preflight or discovery can follow.
    assert_eq!(
        plan.advance(&Host, PrivacyReply::Start { now_ms: 0 }),
        Err(PrivacyError::PlanClosed)
    );
}

#[test]
fn a_zero_or_own_key_continues_to_the_preflight() {
    for registered in ["0x0".to_owned(), own_key()] {
        let mut plan = plan();
        let (id, _) = pool_key_step(&mut plan);
        let step = plan
            .advance(&Host, rpc(id, &format!(r#"["{registered}"]"#)))
            .unwrap();
        assert!(
            matches!(
                step,
                PrivacyStep::Post {
                    purpose: PrivacyPurpose::PreflightCheck,
                    ..
                }
            ),
            "{registered}: {step:?}"
        );
    }
}

#[test]
fn an_unreadable_key_is_retried_then_unchecked() {
    let mut plan = plan();
    let (mut id, _) = pool_key_step(&mut plan);
    for delay_ms in [1_000, 2_000] {
        assert_eq!(
            plan.advance(&Host, rpc(id, r#""not a list""#)).unwrap(),
            PrivacyStep::Wait { delay_ms }
        );
        let PrivacyStep::Rpc {
            id: next,
            purpose: PrivacyPurpose::PoolKey,
            ..
        } = plan
            .advance(&Host, PrivacyReply::WaitElapsed { now_ms: 0 })
            .unwrap()
        else {
            panic!("expected the pool-key read again");
        };
        id = next;
    }
    assert_eq!(
        plan.advance(&Host, PrivacyReply::TransportFailure { id, now_ms: 0 })
            .unwrap(),
        PrivacyStep::Failed {
            failure: PrivacyFailure::RegistrationUnchecked
        }
    );
}

#[test]
fn a_token_list_replaces_the_catalogs_only_when_the_extension_would_read_it() {
    let token = |address: &str| TokenInfo {
        address: address.into(),
        decimals: 6,
        name: "T".into(),
        symbol: "T".into(),
    };
    let plan = plan()
        .with_tokens(vec![token("0x1"), token("0xa")])
        .unwrap();
    assert_eq!(plan.tokens.len(), 2);
    for bad in [vec![token("0x0")], vec![token("0x1"), token("0x01")]] {
        assert!(matches!(
            self::plan().with_tokens(bad),
            Err(PrivacyError::NotConfigured)
        ));
    }
}
