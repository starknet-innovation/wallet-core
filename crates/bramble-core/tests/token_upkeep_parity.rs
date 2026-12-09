//! Removing a token and remembering it (audit A11a), against what the extension's own code
//! produced (`fixtures/extension-tokens-upkeep.jsonl`, `bun run mobile:parity`). The `remove`
//! block drives `wallet.removeToken`, `upsertToken` and `setTokenHidden` over a stored document
//! and records the document after each step; `removedQuery` is `wasTokenRemoved`; `stored` is
//! whether a document's `removedTokens` loads. The `held` block is `readAccountPortfolio` with a
//! probe due, replayed as mobile reads it: the candidates' balances in a read of their own
//! (`balance_requests`, `discovery_judge`), then `track_held`; `probe` steps `curatedProbe` on an
//! injected clock, and `heldRegistry` is the curated registry. `privateRead` is
//! `privateReadTokens` (`private_read_tokens`); `privateHeld` is `trackPrivatelyHeldTokens`
//! (`privately_held`, then `track_held`) over a discovered list (audit A11c). Its `-1` and `1.5`
//! balances cannot come from the core's private totals (non-negative integers); the filter is
//! the extension's `BigInt` anyway, so they replay as there (`1.5` refused, the `SyntaxError`).
//!
//! Read with three departures, each deliberate: mobile has no devnet, so devnet rows are dropped
//! from every document; a removal also drops the id from `dappTokenIds`; and a document the
//! extension refuses ("Invalid stored preferences") reads here as the defaults, as every
//! unreadable `preferences.json` does.

use crate::portfolio_support::catalogs;
use bramble_core::PORTFOLIO_POLICY;
use serde_json::{json, Value};
use starknet_wallet_core::js::felt::same_felt;
use starknet_wallet_core::portfolio::held_tokens::{private_read_tokens, privately_held};
use starknet_wallet_core::portfolio::model::network_from_code;
use starknet_wallet_core::portfolio::registry::{is_token_config, token_spam_reasons};
use starknet_wallet_core::portfolio::token_meta::{
    balance_requests, discovery_judge, DiscoveryOutcome,
};
use starknet_wallet_core::portfolio::tokens::known_tokens;
use starknet_wallet_core::portfolio::tokens::{with_token_id, TokenPreferences};
use starknet_wallet_core::portfolio::wire::RpcReply;
use starknet_wallet_core::{Error, NetworkId};

fn lines(block: &str) -> Vec<Value> {
    include_str!("fixtures/extension-tokens-upkeep.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["block"] == block)
        .collect()
}

fn network(code: &Value) -> NetworkId {
    network_from_code(code.as_str().unwrap()).unwrap()
}

fn without_devnet(tokens: &Value) -> Value {
    let kept = tokens.as_array().unwrap().iter();
    kept.filter(|t| t["networkId"] != "SN_DEVNET")
        .cloned()
        .collect()
}

/// The extension's preferences as a stored `preferences.json` under Bramble's schema.
fn document(prefs: &Value) -> String {
    let mut doc = json!({ "schema": PORTFOLIO_POLICY.schema, "displayCurrency": "usd",
                          "explorerFallback": {}, "hiddenTokens": [], "tokens": [] });
    for (key, value) in prefs.as_object().unwrap() {
        doc[key] = value.clone();
    }
    doc["tokens"] = without_devnet(&doc["tokens"]);
    doc.to_string()
}

fn load(prefs: &Value) -> TokenPreferences<'static> {
    TokenPreferences::new(Some(document(prefs)), catalogs(), PORTFOLIO_POLICY)
}

/// The fields the fixture records, read back from what the core would write.
fn stored(prefs: &TokenPreferences) -> Value {
    let doc: Value = serde_json::from_str(&prefs.persisted().unwrap()).unwrap();
    let mut out = json!({ "tokens": doc["tokens"], "hiddenTokens": doc["hiddenTokens"],
                          "dappTokenIds": doc.get("dappTokenIds").cloned().unwrap_or(json!([])) });
    if let Some(removed) = doc.get("removedTokens") {
        out["removedTokens"] = removed.clone();
    }
    out
}

/// The fixture's document as the core keeps it: no devnet, and `dappTokenIds` naming only
/// tracked tokens (the departure on removal).
fn expected(after: &Value) -> Value {
    let tokens = without_devnet(&after["tokens"]);
    let tracked = |id: &Value| tokens.as_array().unwrap().iter().any(|t| t["id"] == *id);
    let dapp: Vec<Value> = after["dappTokenIds"]
        .as_array()
        .map(|ids| ids.iter().filter(|id| tracked(id)).cloned().collect())
        .unwrap_or_default();
    let mut out = json!({ "tokens": tokens, "dappTokenIds": dapp,
                          "hiddenTokens": after.get("hiddenTokens").cloned().unwrap_or(json!([])) });
    if let Some(removed) = after.get("removedTokens") {
        out["removedTokens"] = removed.clone();
    }
    out
}

fn outcome(result: Result<(), Error>) -> Value {
    match result {
        Ok(()) => json!("ok"),
        Err(Error::InvalidInput { reason }) => json!({ "error": reason }),
        Err(other) => panic!("unexpected {other}"),
    }
}

#[test]
fn removals_replay_the_extensions_documents() {
    for case in lines("remove") {
        let name = &case["name"];
        let mut prefs = load(&case["before"]);
        assert_eq!(stored(&prefs), expected(&case["before"]), "{name} before");
        for step in case["steps"].as_array().unwrap() {
            let id = || step["tokenId"].as_str().unwrap().to_string();
            let out = match step["op"].as_str().unwrap() {
                "remove" | "removeDirect" => outcome(prefs.remove(id())),
                "hide" => outcome(prefs.set_hidden(id(), step["hidden"].as_bool().unwrap())),
                "add" => {
                    let t = &step["token"];
                    let token = with_token_id(
                        network(&t["networkId"]),
                        t["address"].as_str().unwrap(),
                        t["symbol"].as_str().unwrap(),
                        t["name"].as_str().unwrap(),
                        t["decimals"].as_u64().unwrap() as u8,
                    );
                    match step["source"].as_str().unwrap() {
                        "user" => outcome(prefs.add(token).map(|_| ())),
                        _ => outcome(prefs.add_from_dapp(token).map(|_| ())),
                    }
                }
                op => panic!("{name}: unknown op {op}"),
            };
            // The extension's message handler refuses a malformed id before the store does;
            // mobile has no handler, so the store's own refusal answers.
            let want = match &step["out"]["error"] {
                e if e == "invalid remove token request" => json!({ "error": "Invalid token" }),
                _ => step["out"].clone(),
            };
            assert_eq!(out, want, "{name}");
            assert_eq!(stored(&prefs), expected(&step["after"]), "{name}");
        }
    }
}

#[test]
fn was_removed_matches_any_spelling_of_the_address() {
    for case in lines("removedQuery") {
        let prefs = load(&json!({ "removedTokens": case["removedTokens"] }));
        for query in case["queries"].as_array().unwrap() {
            let address = query["address"].as_str().unwrap();
            let answer = prefs.was_removed(network(&query["networkId"]), address);
            assert_eq!(json!(answer), query["out"], "{query}");
        }
    }
}

#[test]
fn a_stored_removed_list_loads_only_when_well_formed() {
    for case in lines("stored") {
        let prefs = load(&json!({ "removedTokens": case["removedTokens"] }));
        let kept = stored(&prefs).get("removedTokens").cloned();
        if case["out"] == "ok" {
            assert_eq!(kept.as_ref(), Some(&case["removedTokens"]), "{case}");
        } else {
            // Refused there; read as the defaults here, which carry no removals.
            assert_eq!(kept, None, "{case}");
        }
    }
}

fn ids<'a>(
    tokens: impl IntoIterator<Item = &'a starknet_wallet_core::portfolio::model::TokenConfig>,
) -> Vec<Value> {
    tokens.into_iter().map(|t| json!(t.id)).collect()
}

fn strings(value: &Value) -> Vec<String> {
    let items = value.as_array().unwrap().iter();
    items.map(|v| v.as_str().unwrap().to_string()).collect()
}

/// A `balanceOf` reply carrying `balance` (base-10, as the extension's stub answered).
fn balance_reply(id: u64, balance: &str) -> RpcReply {
    let low = balance.parse::<u128>().unwrap();
    let body = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":["0x{low:x}","0x0"]}}"#);
    RpcReply {
        id,
        status: 200,
        body: Some(body),
    }
}

#[test]
fn held_curated_tokens_are_tracked_as_the_extension_tracks_them() {
    for case in lines("held") {
        let name = &case["name"];
        let net = network(&case["networkId"]);
        let mut prefs = load(&case["before"]);
        let candidates = prefs.discovery_candidates(net);
        assert_eq!(json!(ids(&candidates)), case["candidates"], "{name}");
        let held = match case.get("balances") {
            // The extension's one read is the tracked tokens, then the candidates.
            Some(balances) => {
                let tracked: Vec<_> = prefs.tracked(net).into_iter().map(|t| t.token).collect();
                let requested = [ids(&tracked), ids(&candidates)].concat();
                assert_eq!(json!(requested), case["requested"], "{name}");
                let account = "0x1234".to_string();
                let requests = balance_requests(1, account, candidates.clone()).unwrap();
                assert_eq!(requests.len(), candidates.len(), "{name}");
                let replies = candidates.iter().enumerate().map(|(i, t)| {
                    let address = &t.address;
                    let balance = balances.as_object().unwrap().iter();
                    let found = balance.clone().find(|(a, _)| same_felt(a, address));
                    let value = found.map_or("0", |(_, b)| b.as_str().unwrap());
                    balance_reply(1 + i as u64, value)
                });
                match discovery_judge(1, candidates.clone(), replies.collect()) {
                    DiscoveryOutcome::Found { tokens } => {
                        tokens.into_iter().map(|b| b.token.address).collect()
                    }
                    other => panic!("{name}: {other:?}"),
                }
            }
            None => strings(&case["held"]),
        };
        let want = strings(&case["held"]);
        assert_eq!(held.len(), want.len(), "{name}");
        assert!(
            held.iter().zip(&want).all(|(a, b)| same_felt(a, b)),
            "{name}"
        );
        let added = prefs.track_held(net, &held);
        assert_eq!(json!(ids(&added)), case["added"], "{name}");
        assert_eq!(stored(&prefs), expected(&case["after"]), "{name}");
    }
}

// The probe is the mobile export's (`TokenPreferences::curated_probe_due`).
#[cfg(feature = "testing")]
#[test]
fn the_probe_steps_as_the_extensions() {
    for case in lines("probe") {
        // Through the export, which holds Bramble's `HELD_TOKEN_PROBE`.
        let probe = bramble_core::TokenPreferences::new(None);
        for step in case["steps"].as_array().unwrap() {
            let scope = step["scope"].as_str().unwrap();
            let now = step["now"].as_u64().unwrap();
            let due = probe.curated_probe_due(scope.into(), now, step["forced"].as_bool().unwrap());
            assert_eq!(json!(due), step["due"], "{}: {step}", case["name"]);
            if step["ran"] == true {
                probe.curated_probe_ran(scope.into(), now);
            }
        }
    }
}

#[test]
fn the_curated_registry_is_the_extensions() {
    for case in lines("heldRegistry") {
        let net = network(&case["networkId"]);
        let known = known_tokens(catalogs().registry, net);
        let want = case["tokens"].as_array().unwrap();
        assert_eq!(known.len(), want.len());
        for (token, row) in known.iter().zip(want) {
            assert_eq!(json!(token.id), row["id"]);
            // The record the extension builds is the registry entry itself.
            let record = json!({ "address": token.address, "decimals": token.decimals,
                                 "name": token.name, "networkId": row["record"]["networkId"],
                                 "symbol": token.symbol });
            assert!(is_token_config(token) && row["record"] == record, "{row}");
            let spam = !token_spam_reasons(catalogs().registry, token.clone()).is_empty();
            assert_eq!(json!(spam), row["spam"], "{row}");
        }
    }
}

#[test]
fn the_private_read_covers_tracked_then_curated_tokens_as_the_extensions() {
    let configs = |value: &Value| -> Vec<_> {
        let addresses = strings(value);
        let config = |a: &String| with_token_id(NetworkId::Mainnet, a, "T", "Token", 18);
        addresses.iter().map(config).collect()
    };
    for case in lines("privateRead") {
        let limit = case["limit"].as_u64().unwrap() as usize;
        let read = private_read_tokens(
            &configs(&case["tracked"]),
            &configs(&case["curated"]),
            limit,
        );
        let read: Vec<String> = read.into_iter().map(|t| t.address).collect();
        assert_eq!(read, strings(&case["out"]), "limit {limit}");
    }
}

#[test]
fn privately_held_curated_tokens_are_tracked_as_the_extension_tracks_them() {
    for case in lines("privateHeld") {
        let name = &case["name"];
        let net = NetworkId::Mainnet;
        let mut prefs = load(&case["before"]);
        let curated = prefs.discovery_candidates(net);
        let discovered: Vec<(&str, &str)> = case["discovered"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["token"].as_str().unwrap(), e["balance"].as_str().unwrap()))
            .collect();
        let Some(held) = privately_held(&curated, discovered) else {
            assert_eq!(case["out"], json!({ "error": "SyntaxError" }), "{name}");
            assert_eq!(stored(&prefs), expected(&case["after"]), "{name}");
            continue;
        };
        prefs.track_held(net, &held);
        let tracked: Vec<_> = prefs.tracked(net).into_iter().map(|t| t.token).collect();
        assert_eq!(json!(ids(&tracked)), case["out"], "{name}");
        assert_eq!(stored(&prefs), expected(&case["after"]), "{name}");
    }
}
