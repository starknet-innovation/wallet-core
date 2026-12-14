//! The sweep's read and batch against the extension's recorded `wallet.strk20PrepareShadowSweep`
//! runs (`tests/fixtures/extension-strk20-shadow-ops.jsonl`, every `kind: "sweep"` line), on the
//! fixture's own account and viewing key: each request is the recorded one (felts compared as
//! numbers), the refusals are the handler's, the batch is the one the quote was asked for, and
//! bound to the origin it is the one submitted on Confirm. `tests/strk20_shadow_sweep_parity.rs`
//! drives the same lines end to end through a wallet (review, scopes, relay, activity).

use serde_json::{json, Value};
use wallet_core::privacy::proof::{CollectPolicy, ReviewedAction};
use wallet_core::privacy::shadow_reads::scope_commitment;
use wallet_core::rpc::Response;
use wallet_core::{encode_short_string, SecretFelt};

use super::batch::BREAKS_BATCH_RULE;
use super::*;
use crate::privacy::shadow_balances::{shadow_target, ShadowBalanceRead, Strk20ShadowBalances};
use crate::strk20::shadow_dapp_name;
use crate::vault_wire::ShadowScope;

const FIXTURE: &str = include_str!("../../tests/fixtures/extension-strk20-shadow-ops.jsonl");

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn canonical(value: &mut Value) {
    match value {
        Value::String(s) if s.starts_with("0x") => {
            if let Some(f) = felt::parse(s) {
                *s = felt::canonical(&f);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(canonical),
        Value::Object(map) => map.values_mut().for_each(canonical),
        _ => {}
    }
}

/// A batch as the extension spells a `Strk20Action[]`, `dapp_name` as given.
fn spelled(request: &InvokeRequest, dapp_name: &str) -> Value {
    let actions: Vec<Value> = request
        .actions
        .iter()
        .map(|action| match action {
            ReviewedAction::OpenTransfer { token, recipient } => json!({
                "amount": "OPEN", "recipient": felt::canonical(recipient),
                "token": felt::canonical(token), "type": "transfer",
            }),
            ReviewedAction::ShadowInvoke {
                nonce,
                calls,
                collect: CollectPolicy::All,
                ..
            } if calls.is_empty() => json!({
                "calls": [], "collect_policy": {"type": "all"}, "dapp_name": dapp_name,
                "nonce": felt::canonical(nonce), "type": "shadow_account_invoke",
            }),
            other => panic!("not a sweep action: {other:?}"),
        })
        .collect();
    Value::Array(actions)
}

fn token_of(value: &Value) -> TokenConfig {
    TokenConfig {
        id: text(&value["id"]).into(),
        network: NetworkId::Mainnet,
        address: text(&value["address"]).into(),
        symbol: text(&value["symbol"]).into(),
        name: text(&value["symbol"]).into(),
        decimals: 18,
    }
}

/// Replays one line up to the quote; returns how many exchanges it matched.
fn replay(header: &Value, case: &Value) -> usize {
    let id = text(&case["id"]);
    let message = &case["message"];
    let (origin, label) = (text(&message["origin"]), text(&message["label"]));
    let nonce = crate::dapp::strk20_batch::strk20_felt(text(&message["nonce"])).unwrap();
    let expected = &case["response"];
    let exchanges = case["rpc"].as_array().unwrap();
    let refused = |error: &str| {
        assert_eq!(expected, &json!({ "error": error }), "{id}");
        assert!(case["submitted"].as_array().unwrap().is_empty(), "{id}");
    };
    let records: Vec<ShadowScope> = serde_json::from_value(case["scopes"].clone()).unwrap();
    let anonymizer = felt::parse(text(&header["anonymizer"])).unwrap();
    let tokens: Vec<TokenConfig> = case["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(token_of)
        .collect();
    let target = match shadow_target(&records, origin, label, Some(&anonymizer), Some(&[nonce])) {
        Ok(target) => target,
        Err(error) => {
            refused(error);
            assert!(exchanges.is_empty(), "{id}");
            return 0;
        }
    };
    let key = SecretFelt::new(felt::parse(text(&header["viewingKey"])).unwrap());
    let owner = felt::parse(text(&header["account"]["address"])).unwrap();
    let scope = shadow_dapp_name(origin, label).unwrap();
    let partial = scope_commitment(&owner, &key, &anonymizer, &scope, None);
    let mut read = ShadowBalanceRead::new(anonymizer, partial, target, tokens.clone()).unwrap();
    let mut step = read.start();
    let mut at = 0;
    while let Strk20ShadowBalanceStep::Read { requests, .. } = &step {
        let mut responses = Vec::new();
        for (request, exchange) in requests.iter().zip(&exchanges[at..]) {
            let mut ours: Value = serde_json::from_str(&request.body).unwrap();
            let mut theirs: Value = serde_json::from_str(text(&exchange["body"])).unwrap();
            canonical(&mut ours);
            canonical(&mut theirs);
            assert_eq!(ours, theirs, "{id}: request {at}");
            responses.push(Response {
                id: request.id,
                body: text(&exchange["reply"]).into(),
            });
        }
        at += requests.len();
        step = read.answer(&responses);
    }
    assert_eq!(at, exchanges.len(), "{id}: every recorded request was sent");
    let Strk20ShadowBalanceStep::Done { balances } = step else {
        panic!("{id}: the read finished");
    };
    let held = held(&balances, nonce, &tokens);
    if held.is_empty() {
        refused(HOLDS_NO_TRACKED_TOKEN);
        return at;
    }
    let addresses: Vec<Felt> = held
        .iter()
        .map(|t| felt::parse(&t.address).unwrap())
        .collect();
    let request = match sweep_request(owner, &addresses, label, nonce) {
        Ok(request) => request,
        Err(error) => {
            refused(error);
            assert!(case["quoted"].as_array().unwrap().is_empty(), "{id}");
            return at;
        }
    };
    let mut quoted = case["quoted"][0].clone();
    canonical(&mut quoted);
    assert_eq!(spelled(&request, label), quoted, "{id}: quoted batch");
    // Bound to the verified origin, as Confirm submits it: `dapp_name` is the scope's felt.
    let bound = request.bound_actions(origin).unwrap();
    let name = text(&header["dappName"]);
    assert!(bound.iter().any(|action| matches!(action,
        ReviewedAction::ShadowInvoke { dapp_name, .. }
            if Some(*dapp_name) == encode_short_string(name))));
    if let Some(submitted) = case["submitted"].as_array().unwrap().first() {
        let mut submitted = submitted.clone();
        canonical(&mut submitted);
        assert_eq!(spelled(&request, name), submitted, "{id}: submitted batch");
        assert_eq!(
            expected["strk20Preparation"]["kind"], "shadow-sweep",
            "{id}"
        );
        let settles = &expected["strk20Preparation"]["summaryTexts"][2]["facts"]["tokens"];
        let symbols: Vec<&str> = held.iter().map(|t| t.symbol.as_str()).collect();
        assert_eq!(settles, &json!(symbols.join(", ")), "{id}");
    } else {
        // Quoted, then refused before any review: the relay fee the private balance cannot pay.
        refused(INSUFFICIENT_PRIVATE_BALANCE);
    }
    at
}

#[test]
fn every_recorded_sweep_reads_and_batches_as_the_extension() {
    let lines: Vec<Value> = FIXTURE
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let header = &lines[0];
    assert_eq!(header["kind"], "header");
    let sweeps: Vec<&Value> = lines.iter().filter(|l| l["kind"] == "sweep").collect();
    assert_eq!(sweeps.len(), 8);
    let exchanged: usize = sweeps.iter().map(|case| replay(header, case)).sum();
    assert_eq!(exchanged, 16);
}

const OWNER: Felt = Felt::from_hex_unchecked("0xabc");

#[test]
fn the_batch_is_one_open_transfer_per_token_then_a_call_less_invoke() {
    let request = sweep_request(OWNER, &[Felt::ONE, Felt::TWO], "Market", Felt::THREE).unwrap();
    assert_eq!(request.shadow, Some(("Market".into(), Felt::THREE)));
    assert_eq!(
        spelled(&request, "Market"),
        json!([
            {"amount": "OPEN", "recipient": "0xabc", "token": "0x1", "type": "transfer"},
            {"amount": "OPEN", "recipient": "0xabc", "token": "0x2", "type": "transfer"},
            {"calls": [], "collect_policy": {"type": "all"}, "dapp_name": "Market",
                "nonce": "0x3", "type": "shadow_account_invoke"},
        ])
    );
    // The placeholder name is bound only from the origin.
    let bound = request.bound_actions("https://example.com").unwrap();
    let name = shadow_dapp_name("https://example.com", "Market").unwrap();
    assert!(
        matches!(bound.last(), Some(ReviewedAction::ShadowInvoke { dapp_name, .. }) if *dapp_name == name)
    );
}

#[test]
fn a_batch_the_site_rules_refuse_is_refused() {
    let twice = sweep_request(OWNER, &[Felt::ONE, Felt::ONE], "Market", Felt::ONE);
    assert_eq!(twice.err(), Some(BREAKS_BATCH_RULE));
    let unlistable = sweep_request(OWNER, &[Felt::ONE], "Market", Felt::from(u64::MAX));
    assert_eq!(unlistable.err(), Some(BREAKS_BATCH_RULE));
}

#[test]
fn held_tokens_are_the_swept_nonces_tracked_balances_in_order() {
    use crate::privacy::shadow_balances::{Strk20ShadowAccountBalance, Strk20ShadowAccountEntry};
    let token = |id: &str| TokenConfig {
        id: id.into(),
        network: NetworkId::Mainnet,
        address: "0x1".into(),
        symbol: id.to_uppercase(),
        name: id.into(),
        decimals: 18,
    };
    let balance = |id: &str| Strk20ShadowAccountBalance {
        token_id: id.into(),
        symbol: id.to_uppercase(),
        balance: "0x1".into(),
        formatted: "0".into(),
    };
    let entry = |nonce: &str, held: &[&str]| Strk20ShadowAccountEntry {
        nonce: nonce.into(),
        address: "0x5".into(),
        deployed: false,
        recorded: true,
        balances: held.iter().map(|id| balance(id)).collect(),
    };
    let balances = Strk20ShadowBalances {
        accounts: vec![
            entry("0x1", &["eth"]),
            entry("0x2", &["strk", "eth", "gone"]),
        ],
        unlisted: vec![],
    };
    let tokens = [token("strk"), token("eth")];
    let ids = |nonce| -> Vec<String> {
        held(&balances, nonce, &tokens)
            .into_iter()
            .map(|t| t.id)
            .collect()
    };
    assert_eq!(ids(Felt::TWO), ["strk", "eth"]);
    assert_eq!(ids(Felt::ONE), ["eth"]);
    assert!(ids(Felt::THREE).is_empty());
}
