//! The balance read against the extension's recorded `wallet.strk20ShadowAccountBalances` runs
//! (`tests/fixtures/extension-strk20-shadow-ops.jsonl`, every `kind: "read"` line): each request
//! the core emits is the recorded one (same id, same JSON, felts compared as numbers since the
//! extension sends a token's address zero-padded), in the recorded order and batching, and the
//! view or error is the handler's answer. Then the windows, the u64 bounds, the batch size, the
//! throttling retry and the shared-address quirk on hand-made replies.

use serde_json::{json, Value};
use wallet_core::privacy::shadow_reads::scope_commitment;
use wallet_core::rpc::Response;
use wallet_core::{Felt, SecretFelt};

use super::*;
use crate::networks::NetworkId;
use crate::strk20::{shadow_account_scope, shadow_dapp_name};
use crate::vault_rules::is_wallet_origin;

const FIXTURE: &str = include_str!("../../tests/fixtures/extension-strk20-shadow-ops.jsonl");
const STRK: &str = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const ETH: &str = "0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";

fn lines() -> Vec<Value> {
    FIXTURE
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn token(id: &str, symbol: &str, address: &str) -> TokenConfig {
    TokenConfig {
        id: id.into(),
        network: NetworkId::Mainnet,
        address: address.into(),
        symbol: symbol.into(),
        name: symbol.into(),
        decimals: 18,
    }
}

/// Every `0x` string as its canonical felt, so a padded address equals its canonical spelling.
fn felts_canonical(value: &mut Value) {
    match value {
        Value::String(s) if s.starts_with("0x") => {
            if let Some(f) = felt::parse(s) {
                *s = felt::canonical(&f);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(felts_canonical),
        Value::Object(map) => map.values_mut().for_each(felts_canonical),
        _ => {}
    }
}

/// The handler's answer for a finished read, in the extension's shape.
fn answer_json(step: &Strk20ShadowBalanceStep) -> Value {
    match step {
        Strk20ShadowBalanceStep::Done { balances } => {
            let accounts: Vec<Value> = balances
                .accounts
                .iter()
                .map(|a| {
                    let held: Vec<Value> = a
                        .balances
                        .iter()
                        .map(|b| {
                            json!({"balance": b.balance, "formatted": b.formatted,
                                "symbol": b.symbol, "tokenId": b.token_id})
                        })
                        .collect();
                    json!({"address": a.address, "deployed": a.deployed, "nonce": a.nonce,
                        "balances": held, "recorded": a.recorded})
                })
                .collect();
            json!({"ok": true, "strk20ShadowAccountBalances":
                {"accounts": accounts, "unlisted": balances.unlisted}})
        }
        Strk20ShadowBalanceStep::Failed { error } => json!({ "error": error }),
        Strk20ShadowBalanceStep::Read { .. } => panic!("not finished"),
    }
}

/// Replays one recorded read; returns how many exchanges it matched.
fn replay(header: &Value, case: &Value) -> usize {
    let id = text(&case["id"]);
    let message = &case["message"];
    let (origin, label) = (text(&message["origin"]), text(&message["label"]));
    let expected = &case["response"];
    let exchanges = case["rpc"].as_array().unwrap();
    if message.as_object().unwrap().len() != 3 || !is_wallet_origin(origin) {
        // The typed call cannot carry an extra key; an origin it refuses is refused first.
        assert_eq!(expected, &json!({ "error": INVALID_REQUEST }), "{id}");
        assert!(exchanges.is_empty(), "{id}");
        return 0;
    }
    let records: Vec<ShadowScope> = serde_json::from_value(case["scopes"].clone()).unwrap();
    let anonymizer = felt::parse(text(&header["anonymizer"])).unwrap();
    let tokens: Vec<TokenConfig> = header["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| token(text(&t["id"]), text(&t["symbol"]), text(&t["address"])))
        .collect();
    let target = match shadow_target(&records, origin, label, Some(&anonymizer), None) {
        Ok(target) => target,
        Err(error) => {
            assert_eq!(expected, &json!({ "error": error }), "{id}");
            assert!(exchanges.is_empty(), "{id}");
            return 0;
        }
    };
    assert_eq!(
        shadow_account_scope(origin, label),
        text(&header["dappName"])
    );
    let key = SecretFelt::new(felt::parse(text(&header["viewingKey"])).unwrap());
    let user = felt::parse(text(&header["account"]["address"])).unwrap();
    let scope = shadow_dapp_name(origin, label).unwrap();
    let partial = scope_commitment(&user, &key, &anonymizer, &scope, None);
    let mut read = ShadowBalanceRead::new(anonymizer, partial, target, tokens).unwrap();
    let mut step = read.start();
    let mut at = 0;
    while let Strk20ShadowBalanceStep::Read { requests, delay_ms } = &step {
        assert_eq!(*delay_ms, 0, "{id}: no pause was recorded");
        let batch = &exchanges[at..at + requests.len()];
        let mut responses = Vec::new();
        for (request, exchange) in requests.iter().zip(batch) {
            let mut ours: Value = serde_json::from_str(&request.body).unwrap();
            let mut theirs: Value = serde_json::from_str(text(&exchange["body"])).unwrap();
            felts_canonical(&mut ours);
            felts_canonical(&mut theirs);
            assert_eq!(ours, theirs, "{id}: request {at}");
            assert_eq!(theirs["id"], json!(request.id), "{id}: id");
            responses.push(Response {
                id: request.id,
                body: text(&exchange["reply"]).into(),
            });
        }
        at += requests.len();
        step = read.answer(&responses);
    }
    assert_eq!(at, exchanges.len(), "{id}: every recorded request was sent");
    assert_eq!(&answer_json(&step), expected, "{id}");
    assert!(case["pauses"].as_array().unwrap().is_empty(), "{id}");
    at
}

#[test]
fn every_recorded_read_is_the_extensions() {
    let lines = lines();
    let header = &lines[0];
    assert_eq!(header["kind"], "header");
    let reads: Vec<&Value> = lines.iter().filter(|l| l["kind"] == "read").collect();
    assert_eq!(reads.len(), 19);
    let exchanged: usize = reads.iter().map(|case| replay(header, case)).sum();
    // Every request the extension sent, across the cases that reach the node.
    assert_eq!(exchanged, 288);
}

fn scope(nonces: &[&str], anonymizer: &str) -> ShadowScope {
    ShadowScope {
        account_id: "SN_MAIN:0xabc".into(),
        anonymizer: anonymizer.into(),
        chain_id: "0x534e5f4d41494e".into(),
        label: "Market".into(),
        nonces: nonces.iter().map(|n| (*n).into()).collect(),
        origin: "https://example.com".into(),
        pool_address: "0x1".into(),
    }
}

fn target_of(nonces: &[&str], sweep: Option<&[Felt]>) -> Result<ShadowTarget, &'static str> {
    let records = [scope(nonces, "0xa")];
    shadow_target(
        &records,
        "https://example.com",
        "Market",
        Some(&Felt::from(10u8)),
        sweep,
    )
}

fn windows(target: &ShadowTarget) -> Vec<(u64, u64)> {
    nonce_windows(&target.wanted, &SHADOW_SCAN_LIMITS).unwrap()
}

#[test]
fn the_windows_cover_recorded_nonces_and_the_scan() {
    let target = target_of(&["0x1", "0x28", "0x400"], None).unwrap();
    assert_eq!(windows(&target), [(0, 16), (0x28, 0x29), (0x400, 0x401)]);
    let target = target_of(&["0x10", "0x11"], None).unwrap();
    assert_eq!(windows(&target), [(0, 18)]);
    // The body's trailing argument is 0.
    let mut read = ShadowBalanceRead::new(Felt::TWO, Felt::THREE, target, vec![]).unwrap();
    let Strk20ShadowBalanceStep::Read { requests, .. } = read.start() else {
        panic!("a window read");
    };
    let body: Value = serde_json::from_str(&requests[0].body).unwrap();
    assert_eq!(
        body["params"]["request"]["calldata"],
        json!(["0x3", "0x0", "0x12", "0x0"])
    );
}

#[test]
fn nonces_from_u64_max_are_unlisted() {
    let max = format!("{:#x}", u64::MAX);
    let last = format!("{:#x}", u64::MAX - 1);
    let target = target_of(&[&last, &max, "0x10000000000000000"], None).unwrap();
    assert_eq!(target.unlisted, [max.clone(), "0x10000000000000000".into()]);
    assert_eq!(windows(&target), [(0, 16), (u64::MAX - 1, u64::MAX)]);
    // A sweep of a recorded unlistable nonce reads nothing.
    let sweep = [felt::parse(&max).unwrap()];
    let target = target_of(&[&max], Some(&sweep)).unwrap();
    assert!(target.wanted.is_empty());
    let mut read = ShadowBalanceRead::new(Felt::TWO, Felt::THREE, target, vec![]).unwrap();
    assert!(matches!(
        read.start(),
        Strk20ShadowBalanceStep::Done { balances } if balances.accounts.is_empty()
    ));
}

#[test]
fn a_sweep_reads_only_a_recorded_or_scan_nonce() {
    let three = [Felt::THREE];
    assert_eq!(target_of(&["0x1"], Some(&three)).unwrap().wanted, three);
    let sixteen = [Felt::from(16u8)];
    assert_eq!(target_of(&["0x1"], Some(&sixteen)), Err(SCOPE_NOT_RECORDED));
    assert!(target_of(&["0x10"], Some(&sixteen)).is_ok());
}

#[test]
fn a_scope_is_found_only_under_the_configured_anonymizer() {
    let records = [scope(&["0x1"], "0xb"), scope(&["0x2"], "0xa")];
    let ten = Felt::from(10u8);
    let found = shadow_target(&records, "https://example.com", "Market", Some(&ten), None);
    assert_eq!(found.unwrap().recorded, [Felt::TWO]);
    let other = shadow_target(
        &records[..1],
        "https://example.com",
        "Market",
        Some(&ten),
        None,
    );
    assert_eq!(other, Err(ANONYMIZER_CHANGED));
    let none = shadow_target(&records, "https://example.com", "Market", None, None);
    assert_eq!(none, Err(ANONYMIZER_CHANGED));
    let other_label = shadow_target(&records, "https://example.com", "Other", Some(&ten), None);
    assert_eq!(other_label, Err(SCOPE_NOT_RECORDED));
}

fn reply(id: u64, result: Value) -> Response {
    Response {
        id,
        body: json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
    }
}

/// A read of nonce 1 alone (a sweep's), past its one window.
fn one_account(tokens: Vec<TokenConfig>) -> (ShadowBalanceRead, Strk20ShadowBalanceStep) {
    let target = target_of(&["0x1"], Some(&[Felt::ONE])).unwrap();
    let mut read = ShadowBalanceRead::new(Felt::TWO, Felt::THREE, target, tokens).unwrap();
    read.start();
    let step = read.answer(&[reply(1, json!(["0x1", "0x1", "0x5ad0", "0x0"]))]);
    (read, step)
}

fn ids(step: &Strk20ShadowBalanceStep) -> Vec<u64> {
    match step {
        Strk20ShadowBalanceStep::Read { requests, .. } => requests.iter().map(|r| r.id).collect(),
        other => panic!("expected a read, got {other:?}"),
    }
}

#[test]
fn balances_are_read_four_at_a_time() {
    let tokens = (1..=5)
        .map(|i| token(&format!("t{i}"), "T", &format!("{i:#x}")))
        .collect();
    let (mut read, step) = one_account(tokens);
    assert_eq!(ids(&step), [1, 2, 3, 4]);
    let zero = |id| reply(id, json!(["0x0", "0x0"]));
    let step = read.answer(&[zero(1), zero(2), zero(3), zero(4)]);
    assert_eq!(ids(&step), [5]);
    let step = read.answer(&[reply(5, json!(["0x7", "0x0"]))]);
    let Strk20ShadowBalanceStep::Done { balances } = step else {
        panic!("done");
    };
    assert_eq!(balances.accounts[0].balances.len(), 1);
    assert_eq!(balances.accounts[0].balances[0].token_id, "t5");
}

#[test]
fn tokens_sharing_an_address_are_listed_separately() {
    let tokens = vec![
        token("strk", "STRK", STRK),
        token("custom:strk-twin", "STRK2", STRK),
        token("eth", "ETH", ETH),
    ];
    let (mut read, step) = one_account(tokens);
    assert_eq!(ids(&step), [1, 2, 3]);
    let step = read.answer(&[
        reply(1, json!(["0x5", "0x0"])),
        reply(2, json!(["0x5", "0x0"])),
        reply(3, json!(["0x0", "0x0"])),
    ]);
    let Strk20ShadowBalanceStep::Done { balances } = step else {
        panic!("done");
    };
    let held: Vec<_> = balances.accounts[0]
        .balances
        .iter()
        .map(|b| &b.symbol)
        .collect();
    assert_eq!(held, ["STRK", "STRK2"]);
}

#[test]
fn one_failed_token_fails_the_read() {
    let tokens = vec![token("strk", "STRK", STRK), token("eth", "ETH", ETH)];
    let (mut read, _) = one_account(tokens.clone());
    let failed = read.answer(&[reply(1, json!(["0x5", "0x0"]))]);
    assert_eq!(
        answer_json(&failed),
        json!({ "error": BALANCES_UNAVAILABLE })
    );
    let (mut read, _) = one_account(tokens);
    let limb = format!("{:#x}", u128::MAX);
    let failed = read.answer(&[
        reply(1, json!([limb, "0x1"])),
        reply(2, json!(["0x0", "0x100000000000000000000000000000000"])),
    ]);
    assert_eq!(answer_json(&failed), json!({ "error": INVALID_BALANCE }));
}

#[test]
fn a_throttled_window_is_retried_twice_then_fails() {
    let target = target_of(&["0x1"], Some(&[Felt::ONE])).unwrap();
    let mut read = ShadowBalanceRead::new(Felt::TWO, Felt::THREE, target, vec![]).unwrap();
    let Strk20ShadowBalanceStep::Read {
        requests: first, ..
    } = read.start()
    else {
        panic!("a window read");
    };
    let throttled = Response {
        id: 1,
        body: r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"limit"}}"#.into(),
    };
    for delay in [1_000, 2_000] {
        match read.answer(std::slice::from_ref(&throttled)) {
            Strk20ShadowBalanceStep::Read { requests, delay_ms } => {
                assert_eq!((requests, delay_ms), (first.clone(), delay));
            }
            other => panic!("expected a retry, got {other:?}"),
        }
    }
    let failed = read.answer(&[throttled]);
    assert_eq!(
        answer_json(&failed),
        json!({ "error": "strk20 services unavailable: could not list shadow accounts (the node did not answer get_shadow_accounts)" })
    );
    // No reply at all (a failed POST) is the same refusal, without a retry.
    let target = target_of(&["0x1"], Some(&[Felt::ONE])).unwrap();
    let mut read = ShadowBalanceRead::new(Felt::TWO, Felt::THREE, target, vec![]).unwrap();
    read.start();
    assert_eq!(answer_json(&read.answer(&[])), answer_json(&failed));
}
