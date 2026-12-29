//! The read's pool-key step (`resolvePrivacyContext` → `strk20RegistrationBlock`): another
//! wallet's key ends the read before any key-bearing body; zero and this wallet's key continue.

use std::cell::Cell;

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

/// A host that remembers a matched pool key, as `bramble-core`'s `WalletCore` does.
#[derive(Default)]
struct Remembering(Cell<Option<Felt>>);

impl PrivacyHost for Remembering {
    fn viewing_key(&self, _: &str, _: &str) -> Option<SecretFelt> {
        Some(SecretFelt::new(VIEWING_KEY))
    }
    fn remembered_pool_key(&self, _: &str, _: &str, address: &Felt) -> Option<Felt> {
        self.0.get().filter(|_| *address == ADDRESS)
    }
    fn remember_pool_key(&self, _: &str, _: &str, _: &Felt, key: Felt) {
        self.0.set(Some(key));
    }
}

fn rpc(id: u64, result: &str) -> PrivacyReply {
    PrivacyReply::Rpc {
        id,
        body: format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
        now_ms: 0,
    }
}

/// Starts a read and answers the chain id: the step that follows it.
fn after_chain(plan: &mut PrivacyReadPlan, host: &dyn PrivacyHost) -> PrivacyStep {
    let PrivacyStep::Rpc { id, .. } = plan
        .advance(host, PrivacyReply::Start { now_ms: 0 })
        .unwrap()
    else {
        panic!("expected the chain read");
    };
    plan.advance(host, rpc(id, r#""0x534e5f4d41494e""#))
        .unwrap()
}

/// Drives the chain read and returns the pool-key request.
fn pool_key_step(plan: &mut PrivacyReadPlan) -> (u64, String) {
    match after_chain(plan, &Host) {
        PrivacyStep::Rpc {
            id,
            body,
            purpose: PrivacyPurpose::PoolKey,
        } => (id, body),
        other => panic!("expected the pool-key read, got {other:?}"),
    }
}

fn is_preflight(step: &PrivacyStep) -> bool {
    matches!(
        step,
        PrivacyStep::Post {
            purpose: PrivacyPurpose::PreflightCheck,
            ..
        }
    )
}

/// Answers the pool-key read of a fresh plan with `registered`.
fn read_with(host: &Remembering, registered: &str) -> PrivacyStep {
    let mut plan = plan();
    let PrivacyStep::Rpc {
        id,
        purpose: PrivacyPurpose::PoolKey,
        ..
    } = after_chain(&mut plan, host)
    else {
        panic!("expected the pool-key read");
    };
    plan.advance(host, rpc(id, &format!(r#"["{registered}"]"#)))
        .unwrap()
}

#[test]
fn a_remembered_own_key_skips_the_next_reads_pool_key_fetch() {
    let host = Remembering::default();
    assert!(is_preflight(&read_with(&host, &own_key())));
    assert_eq!(host.0.get(), felt::parse(&own_key()));
    // The next read goes from the chain id straight to the preflight.
    assert!(is_preflight(&after_chain(&mut plan(), &host)));
}

#[test]
fn another_wallets_or_a_zero_key_is_not_remembered() {
    let host = Remembering::default();
    assert_eq!(
        read_with(&host, "0x999"),
        PrivacyStep::Failed {
            failure: PrivacyFailure::OtherWallet
        }
    );
    assert!(is_preflight(&read_with(&host, "0x0")));
    assert_eq!(host.0.get(), None);
    // A remembered key that no longer matches the wallet's own is still refused.
    host.0.set(Some(Felt::from(0x999_u64)));
    assert_eq!(
        after_chain(&mut plan(), &host),
        PrivacyStep::Failed {
            failure: PrivacyFailure::OtherWallet
        }
    );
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
        assert!(is_preflight(&step), "{registered}: {step:?}");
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

fn unregistered_preflight(plan: &mut PrivacyReadPlan) -> PrivacyStep {
    let (id, _) = pool_key_step(plan);
    let PrivacyStep::Post { id, .. } = plan.advance(&Host, rpc(id, r#"["0x0"]"#)).unwrap() else {
        panic!("expected preflight");
    };
    plan.advance(
        &Host,
        PrivacyReply::Http {
            id,
            status: 200,
            body: br#"{"sender_registered":false}"#.to_vec(),
            now_ms: 0,
        },
    )
    .unwrap()
}

#[test]
fn disclosure_before_start_skips_the_pool_fee() {
    let mut plan = plan().for_disclosure(vec!["0x1".into()]).unwrap();
    assert_eq!(
        unregistered_preflight(&mut plan),
        PrivacyStep::Failed {
            failure: PrivacyFailure::NotConfigured,
        }
    );
    assert!(matches!(
        plan.for_disclosure(vec![]),
        Err(PrivacyError::PlanClosed)
    ));
}

#[test]
fn disclosure_cannot_take_over_an_outstanding_pool_fee() {
    let mut plan = plan();
    assert!(matches!(
        unregistered_preflight(&mut plan),
        PrivacyStep::Rpc {
            purpose: PrivacyPurpose::PoolFee,
            ..
        }
    ));
    assert!(matches!(
        plan.for_disclosure(vec!["0x1".into()]),
        Err(PrivacyError::OutOfOrder)
    ));
}

#[test]
fn disclosure_cannot_inherit_a_pool_fee_retry() {
    let mut plan = plan();
    let PrivacyStep::Rpc {
        id,
        purpose: PrivacyPurpose::PoolFee,
        ..
    } = unregistered_preflight(&mut plan)
    else {
        panic!("expected pool fee");
    };
    let reply = PrivacyReply::Rpc {
        id,
        body: format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32005,"message":"Rate limit exceeded"}}}}"#
        ),
        now_ms: 0,
    };
    assert!(matches!(
        plan.advance(&Host, reply).unwrap(),
        PrivacyStep::Wait { .. }
    ));
    assert!(matches!(
        plan.for_disclosure(vec![]),
        Err(PrivacyError::OutOfOrder)
    ));
}
