//! Removing a token and remembering it (audit A11a), against what the extension's own code
//! produced (`fixtures/extension-tokens-upkeep.jsonl`, `bun run mobile:parity`). The `remove`
//! block drives `wallet.removeToken`, `upsertToken` and `setTokenHidden` over a stored document
//! and records the document after each step; `removedQuery` is `wasTokenRemoved`; `stored` is
//! whether a document's `removedTokens` loads.
//!
//! Read with three departures, each deliberate: mobile has no devnet, so devnet rows are dropped
//! from every document; a removal also drops the id from `dappTokenIds`; and a document the
//! extension refuses ("Invalid stored preferences") reads here as the defaults, as every
//! unreadable `preferences.json` does.

use crate::portfolio_support::catalogs;
use bramble_core::PORTFOLIO_POLICY;
use serde_json::{json, Value};
use starknet_wallet_core::portfolio::model::network_from_code;
use starknet_wallet_core::portfolio::tokens::{with_token_id, TokenPreferences};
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
