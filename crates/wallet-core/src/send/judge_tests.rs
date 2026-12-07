//! `write_refusal` against the extension's `rpc-broadcast-refusal.test.ts`: each documented
//! pre-forward pair from the gateway's own host is a refusal with its sentence; every near miss
//! is judged as JSON-RPC (outcome unknown for these bodies).

use super::*;

const GATEWAY: &str = "https://wallet.nodes.starknet.org/rpc/mainnet/v0_10";
const HOSTS: &[&str] = &["wallet.nodes.starknet.org"];

fn body(code: &str) -> String {
    format!(r#"{{"error":"{code}"}}"#)
}

fn refusal(body: &str, status: u16, url: &str) -> Option<WriteRefusal> {
    write_refusal(body, status, Some(url), HOSTS)
}

#[test]
fn each_documented_pair_from_the_gateway_is_a_refusal_with_its_sentence() {
    for (code, status, message) in [
        (
            "transaction_rejected",
            400,
            "The network rejected this transaction. Nothing was submitted — review it again.",
        ),
        (
            "invalid_screening_transaction",
            400,
            "The RPC endpoint refused this transaction. Nothing was submitted.",
        ),
        (
            "address_not_allowed",
            403,
            "This account can't send through this RPC endpoint. Nothing was submitted.",
        ),
        (
            "screening_denied",
            403,
            "This account can't send through this RPC endpoint for 24 hours. Nothing was submitted.",
        ),
        (
            "screening_pending",
            503,
            "This account's check is still pending. Nothing was submitted — try again shortly.",
        ),
        (
            "screening_unavailable",
            503,
            "This account could not be checked. Nothing was submitted — try again.",
        ),
    ] {
        assert_eq!(
            refusal(&body(code), status, GATEWAY),
            Some(WriteRefusal::Gateway(code.into())),
            "{code}"
        );
        assert_eq!(gateway_refusal_message(code), Some(message), "{code}");
    }
    // `JSON.parse` reads whitespace around the one key.
    assert_eq!(
        refusal(r#" { "error" : "screening_denied" } "#, 403, GATEWAY),
        Some(WriteRefusal::Gateway("screening_denied".into()))
    );
}

#[test]
fn anything_short_of_an_exact_gateway_code_stays_unknown() {
    let long = format!(r#"{{"error":"{}"}}"#, "a".repeat(300));
    for (text, status) in [
        (body("transaction_rejected"), 502),
        (body("address_not_allowed"), 504),
        (body("upstream_unavailable"), 503),
        (body("screening_denied"), 500),
        (body("screening_pending"), 200),
        // An undocumented code, and a gasless-only one.
        (body("quota_exhausted"), 400),
        (body("gasless_disabled"), 403),
        (body("timeout"), 408),
        // A documented code on a status the gateway does not use for it.
        (body("address_not_allowed"), 503),
        (body("screening_pending"), 403),
        (body("transaction_rejected"), 403),
        (body("screening_unavailable"), 400),
        (r#"{"error":"Address Not Allowed"}"#.into(), 403),
        (r#"{"error":"address-not-allowed"}"#.into(), 403),
        (
            r#"{"error":"address_not_allowed","detail":"x"}"#.into(),
            403,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"error":"address_not_allowed"}"#.into(),
            403,
        ),
        (r#"{"error":{"code":403}}"#.into(), 403),
        (r#"["address_not_allowed"]"#.into(), 403),
        ("address_not_allowed".into(), 403),
        ("<html>Forbidden</html>".into(), 403),
        (String::new(), 400),
        (long, 400),
    ] {
        assert_eq!(refusal(&text, status, GATEWAY), None, "{text} at {status}");
    }
    // A known pair padded past 256 bytes is not one either.
    let padded = format!(r#"{{"error":"screening_denied"{}}}"#, " ".repeat(240));
    assert_eq!(refusal(&padded, 403, GATEWAY), None);
}

/// `rpcEndpointClass` reads the hostname alone, so the scheme does not matter.
#[test]
fn the_gateway_is_its_host_whatever_the_scheme() {
    for url in [
        "http://wallet.nodes.starknet.org/rpc/mainnet/v0_10",
        "HTTPS://WALLET.nodes.starknet.org:8443/rpc",
    ] {
        assert_eq!(
            refusal(&body("screening_pending"), 503, url),
            Some(WriteRefusal::Gateway("screening_pending".into())),
            "{url}"
        );
    }
    assert_eq!(
        refusal(
            &body("screening_pending"),
            503,
            "ws://wallet.nodes.starknet.org/rpc"
        ),
        None
    );
}

#[test]
fn the_same_coded_answer_from_any_other_endpoint_stays_unknown() {
    for url in [
        "https://starknet-mainnet.public.blastapi.io/rpc/v0_10",
        "https://api.cartridge.gg/x/starknet/mainnet",
        "https://rpc.nodes.starknet.org/mainnet",
        "https://wallet.nodes.starknet.org.evil.example/rpc",
        "not a url",
    ] {
        assert_eq!(refusal(&body("screening_pending"), 503, url), None, "{url}");
    }
    // An endpoint the host did not name, or a wallet with no gateway, is never the gateway.
    assert_eq!(
        write_refusal(&body("screening_pending"), 503, None, HOSTS),
        None
    );
    assert_eq!(
        write_refusal(&body("screening_pending"), 503, Some(GATEWAY), &[]),
        None
    );
}

#[test]
fn http_429_is_a_refusal_from_any_endpoint() {
    for url in [Some(GATEWAY), Some("https://rpc.example/key"), None] {
        assert_eq!(
            write_refusal("", 429, url, HOSTS),
            Some(WriteRefusal::RateLimited)
        );
    }
}

/// `rpc-gateway-refusal.ts`'s `GATEWAY_SCREENING_CODES`, which the gasless lane builds on.
#[test]
fn the_gasless_lane_and_the_rpc_lane_name_the_same_screening_codes() {
    use crate::gasless::GaslessCode;
    for code in [
        "invalid_screening_transaction",
        "address_not_allowed",
        "screening_denied",
        "screening_pending",
        "screening_unavailable",
    ] {
        assert!(gateway_refusal_message(code).is_some(), "{code}");
        assert!(GaslessCode::from_gateway(code).is_some(), "{code}");
    }
    assert_eq!(GaslessCode::from_gateway("transaction_rejected"), None);
}
