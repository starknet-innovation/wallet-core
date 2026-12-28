//! [`write`]: a JSON-RPC error is a refusal only with an integer `code` (`isTransportRpcError`)
//! other than DUPLICATE_TX.

use super::{answer, write, WriteAnswer};
use starknet_types_core::felt::Felt;

fn written(error: &str) -> WriteAnswer {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"error":{error}}}"#);
    write(answer(&body, 1), &Felt::ONE)
}

#[test]
fn a_write_error_is_a_refusal_only_with_a_numeric_code() {
    for refusal in [
        r#"{"code":55,"message":"Account validation failed"}"#,
        r#"{"code":0,"message":"x"}"#,
        r#"{"code":-32603,"message":"x"}"#,
    ] {
        assert_eq!(written(refusal), WriteAnswer::NodeError, "{refusal}");
    }
    for lost in [
        r#"{"message":"upstream timed out"}"#,
        r#"{"code":"20","message":"x"}"#,
        r#"{"code":null,"message":"x"}"#,
        // A JavaScript number, so the extension would refuse it; the core reads only an integer
        // code and keeps the write open, the side that never forgets a write that may have gone.
        r#"{"code":20.0,"message":"x"}"#,
        r#""upstream timed out""#,
    ] {
        assert_eq!(written(lost), WriteAnswer::Indeterminate, "{lost}");
    }
}

#[test]
fn only_the_duplicate_code_leaves_a_coded_error_open() {
    // The node already holds a transaction with the signed hash: not a refusal of it.
    assert_eq!(
        written(r#"{"code":59,"message":"A transaction with the same hash already exists"}"#),
        WriteAnswer::Indeterminate
    );
    for code in [-32_603, -32_005, 0, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62] {
        // The code decides, never the text.
        let error = format!(r#"{{"code":{code},"message":"same hash already exists"}}"#);
        assert_eq!(written(&error), WriteAnswer::NodeError, "{code}");
    }
}
