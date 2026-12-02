//! The extension's `signer-account.test.ts` cases against a canned node, plus the pinned-block
//! and refusal edges of `getMultisigSignerAccount`.

use serde_json::{json, Value};

use super::*;

const SEPOLIA: &str = "0x534e5f5345504f4c4941";
const OZ: &str = "0x1d1777db36cdd06dd62cfde77b1b6ae06412af95d57a13dc40ac77b8a702381";
const ARGENT: &str = "0x36078334509b514626504edc9fb252328d1a240e4e948bef8d0c08dff45927f";

fn classes() -> SignerClasses {
    SignerClasses {
        open_zeppelin: Felt::from_hex(OZ).unwrap(),
        argent: Felt::from_hex(ARGENT).unwrap(),
    }
}

fn block() -> Value {
    json!({ "block_hash": "0xabc", "block_number": 1 })
}

/// Sends `reply` (a `result` or an `error` object) to the pending request; returns its body.
fn answer(read: &mut SignerAccountRead, reply: Value) -> (Value, Result<(), Error>) {
    let request = read.next_request().unwrap();
    let mut body = json!({ "jsonrpc": "2.0", "id": request.id });
    body.as_object_mut()
        .unwrap()
        .extend(reply.as_object().unwrap().clone());
    let result = read.accept_response(request.id, &body.to_string());
    (serde_json::from_str(&request.body).unwrap(), result)
}

fn ok(read: &mut SignerAccountRead, result: Value) -> Value {
    let (sent, outcome) = answer(read, json!({ "result": result }));
    outcome.unwrap();
    sent
}

fn refused(outcome: Result<(), Error>) -> String {
    match outcome {
        Err(Error::InvalidInput { reason }) => reason,
        other => panic!("{other:?}"),
    }
}

/// A read of `0x123` past its chain id and pin.
fn pinned() -> SignerAccountRead {
    let mut read = SignerAccountRead::new(NetworkId::Sepolia, "0x123", classes()).unwrap();
    ok(&mut read, json!(SEPOLIA));
    let sent = ok(&mut read, block());
    assert_eq!(sent["method"], "starknet_blockHashAndNumber");
    read
}

#[test]
fn resolves_pinned_open_zeppelin_and_argent_stark_owners() {
    let mut read = pinned();
    let sent = ok(&mut read, json!(OZ));
    assert_eq!(sent["method"], "starknet_getClassHashAt");
    assert_eq!(sent["params"]["block_id"]["block_hash"], "0xabc");
    let sent = ok(&mut read, json!(["0x456"]));
    assert_eq!(sent["params"]["block_id"]["block_hash"], "0xabc");
    assert_eq!(
        sent["params"]["request"]["entry_point_selector"],
        felt::canonical(&selector("get_public_key"))
    );
    assert!(read.finished() && read.next_request().is_none());
    assert_eq!(
        read.signer(),
        Some(SignerAccount {
            family: AccountFamily::OpenZeppelin,
            address: "0x123".into(),
            public_key: "0x456".into(),
        })
    );

    let mut read = pinned();
    ok(&mut read, json!(ARGENT));
    let owner = ok(&mut read, json!(["0x456"]));
    let owner_type = ok(&mut read, json!(["0x0"]));
    for (sent, entrypoint) in [(owner, "get_owner"), (owner_type, "get_owner_type")] {
        assert_eq!(sent["params"]["block_id"]["block_hash"], "0xabc");
        assert_eq!(
            sent["params"]["request"]["entry_point_selector"],
            felt::canonical(&selector(entrypoint))
        );
    }
    let signer = read.signer().unwrap();
    assert_eq!(
        (signer.family, signer.public_key.as_str()),
        (AccountFamily::Argent, "0x456")
    );
}

#[test]
fn fails_closed_for_undeployed_unknown_and_non_stark_accounts() {
    for not_found in [
        json!({ "error": { "code": 20, "message": "x" } }),
        json!({ "error": { "code": -32603, "message": "Contract not found" } }),
    ] {
        let mut read = pinned();
        let (_, outcome) = answer(&mut read, not_found);
        assert_eq!(refused(outcome), NOT_DEPLOYED);
        assert!(read.finished() && read.signer().is_none());
    }
    let mut read = pinned();
    let (_, outcome) = answer(&mut read, json!({ "result": "0x789" }));
    assert_eq!(refused(outcome), UNSUPPORTED_CLASS);

    let mut read = pinned();
    ok(&mut read, json!(ARGENT));
    ok(&mut read, json!(["0x456"]));
    let (_, outcome) = answer(&mut read, json!({ "result": ["0x1"] }));
    assert_eq!(refused(outcome), NOT_STARK_OWNER);
    // The owner type is judged before the owner, as `argentOwnerAt` does.
    let mut read = pinned();
    ok(&mut read, json!(ARGENT));
    ok(&mut read, json!([]));
    let (_, outcome) = answer(&mut read, json!({ "result": [] }));
    assert_eq!(refused(outcome), NOT_STARK_OWNER);
}

#[test]
fn malformed_answers_are_refused_with_the_extensions_sentences() {
    let class = |result: Value| {
        let mut read = pinned();
        refused(answer(&mut read, json!({ "result": result })).1)
    };
    assert_eq!(class(json!("0xABC")), INVALID_CLASS);
    assert_eq!(class(json!(7)), INVALID_CLASS);

    let key = |result: Value| {
        let mut read = pinned();
        ok(&mut read, json!(OZ));
        refused(answer(&mut read, json!({ "result": result })).1)
    };
    assert_eq!(
        key(json!(["0x1", "0x2"])),
        "Invalid OpenZeppelin signer public key response"
    );
    assert_eq!(
        key(json!(["0x0"])),
        "Invalid OpenZeppelin signer public key"
    );
    let mut read = pinned();
    ok(&mut read, json!(ARGENT));
    ok(&mut read, json!(["0x0"]));
    assert_eq!(
        refused(answer(&mut read, json!({ "result": ["0x0"] })).1),
        "Invalid Argent signer public key"
    );

    // `canonicalFelt` reads any spelling `BigInt` does, so a padded or decimal key is the key.
    let mut read = pinned();
    ok(&mut read, json!(OZ));
    ok(&mut read, json!(["1110"]));
    assert_eq!(read.signer().unwrap().public_key, "0x456");

    let mut read = SignerAccountRead::new(NetworkId::Sepolia, "0x123", classes()).unwrap();
    ok(&mut read, json!(SEPOLIA));
    let (_, outcome) = answer(&mut read, json!({ "result": { "block_hash": "0x0" } }));
    assert_eq!(refused(outcome), INVALID_BLOCK);
}

#[test]
fn a_pin_the_node_does_not_know_is_re_pinned_at_most_three_times() {
    let missing = json!({ "error": { "code": 24, "message": "Block not found" } });
    let mut read = pinned();
    answer(&mut read, missing.clone()).1.unwrap();
    assert_eq!(
        ok(&mut read, block())["method"],
        "starknet_blockHashAndNumber"
    );
    ok(&mut read, json!(OZ));
    answer(&mut read, missing.clone()).1.unwrap();
    ok(&mut read, block());
    answer(&mut read, missing).1.unwrap();
    assert!(
        read.finished() && read.signer().is_none(),
        "the node's error stands"
    );
}

#[test]
fn the_address_wrong_chains_and_failures_settle_without_a_signer() {
    for address in ["0x0", "", "zz"] {
        assert!(matches!(
            SignerAccountRead::new(NetworkId::Sepolia, address, classes()),
            Err(Error::InvalidInput { reason }) if reason == INVALID_ADDRESS
        ));
    }
    let padded = SignerAccountRead::new(NetworkId::Sepolia, "0x0123", classes()).unwrap();
    assert_eq!(padded.address, Felt::from(0x123u64));

    let mut wrong = SignerAccountRead::new(NetworkId::Mainnet, "0x123", classes()).unwrap();
    ok(&mut wrong, json!(SEPOLIA));
    assert!(wrong.finished() && wrong.signer().is_none());

    let mut read = pinned();
    let (_, outcome) = answer(
        &mut read,
        json!({ "error": { "code": 63, "message": "x" } }),
    );
    outcome.unwrap();
    assert!(read.finished() && read.signer().is_none());

    let mut read = pinned();
    let request = read.next_request().unwrap();
    assert!(read.accept_response(request.id + 1, "{}").is_err());
    assert!(!read.finished());
    read.transport_failed(request.id);
    assert!(read.finished() && read.signer().is_none());
}
