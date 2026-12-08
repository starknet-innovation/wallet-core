//! The read's sequencing; the extension's answers are replayed in bramble-core's
//! `address_import_parity.rs` (`extension-address-import.jsonl`, its `read` block).

use serde_json::{json, Value};

use super::*;

const MAINNET_CHAIN: &str = "0x534e5f4d41494e";

fn read() -> OwnerRead {
    let classes = vec![OwnerClass {
        class_hash: Felt::from(0x10_u64),
        family: AccountFamily::Argent,
        signer_array: false,
    }];
    OwnerRead::new(
        NetworkId::Mainnet,
        Felt::from(0x123_u64),
        classes,
        Felt::from(0x20_u64),
    )
}

fn answer(read: &mut OwnerRead, reply: Value) -> Value {
    let request = read.next_request().unwrap();
    let sent: Value = serde_json::from_str(&request.body).unwrap();
    let mut body = json!({"jsonrpc": "2.0", "id": request.id});
    body.as_object_mut()
        .unwrap()
        .extend(reply.as_object().unwrap().clone());
    read.accept_response(request.id, &body.to_string()).unwrap();
    sent
}

#[test]
fn a_reply_to_another_request_is_refused() {
    let mut read = read();
    let request = read.next_request().unwrap();
    assert!(read.accept_response(request.id + 1, "{}").is_err());
    assert_eq!(read.next_request().unwrap().id, request.id, "still pending");
}

#[test]
fn an_empty_body_is_unreadable() {
    let mut read = read();
    let request = read.next_request().unwrap();
    read.accept_response(request.id, "").unwrap();
    assert_eq!(read.outcome(), Some(None));
    assert!(read.next_request().is_none());
}

#[test]
fn every_read_is_at_the_pinned_block_and_a_miss_re_pins() {
    let mut read = read();
    answer(&mut read, json!({"result": MAINNET_CHAIN}));
    answer(
        &mut read,
        json!({"result": {"block_hash": "0x0ab", "block_number": 1}}),
    );
    let class = answer(
        &mut read,
        json!({"error": {"code": 24, "message": "Block not found"}}),
    );
    assert_eq!(class["params"]["block_id"]["block_hash"], "0xab");
    answer(
        &mut read,
        json!({"result": {"block_hash": "0xcd", "block_number": 2}}),
    );
    answer(&mut read, json!({"result": "0x10"}));
    let owner = answer(&mut read, json!({"result": ["0x77"]}));
    assert_eq!(owner["params"]["block_id"]["block_hash"], "0xcd");
    assert_eq!(
        read.outcome(),
        Some(Some(&OwnerReading::Owner {
            family: AccountFamily::Argent,
            class_hash: Felt::from(0x10_u64),
            owner: Felt::from(0x77_u64),
        }))
    );
}

#[test]
fn the_callers_own_class_is_its_own_verdict() {
    let mut read = read();
    answer(&mut read, json!({"result": MAINNET_CHAIN}));
    answer(
        &mut read,
        json!({"result": {"block_hash": "0xab", "block_number": 1}}),
    );
    answer(&mut read, json!({"result": "0x20"}));
    assert_eq!(read.outcome(), Some(Some(&OwnerReading::BrambleAccount)));
}
