//! `ClassDeclaredRead` with Bramble's own compiled class hash pin, against Argent's published
//! Multisig 0.2 CASM (wallet-core's fixture, byte-identical to the release): the read Bramble
//! exports is declared only because its pin hashes that CASM, so the pin bramble-core passes and
//! the one wallet-core's test checks cannot drift apart.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use bramble_core::{ClassDeclaredRead, NetworkId};
use serde_json::{json, Value};

fn casm() -> Value {
    let path = format!(
        "{}/../wallet-core/tests/fixtures/argent-multisig-0.2.0.casm",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn reply(read: &ClassDeclaredRead, result: Value) -> Result<(), bramble_core::CoreError> {
    let request = read.next_request().unwrap();
    assert!(request.max_response_bytes >= 4 * 1024 * 1024, "a CASM fits");
    let body = json!({ "jsonrpc": "2.0", "id": request.id, "result": result }).to_string();
    read.accept_response(request.id, body)
}

#[test]
fn bramble_cores_pin_hashes_the_published_casm() {
    let read = ClassDeclaredRead::new(NetworkId::Sepolia);
    reply(&read, json!("0x534e5f5345504f4c4941")).unwrap();
    reply(&read, json!({ "abi": "[]" })).unwrap();
    reply(&read, casm()).unwrap();
    assert_eq!(read.declared(), Some(true));

    let mut tampered = casm();
    tampered["bytecode"][0] = json!("0x1");
    let read = ClassDeclaredRead::new(NetworkId::Sepolia);
    reply(&read, json!("0x534e5f5345504f4c4941")).unwrap();
    reply(&read, json!({ "abi": "[]" })).unwrap();
    let refusal = reply(&read, tampered).unwrap_err();
    assert!(
        refusal
            .to_string()
            .contains("Declared Argent multisig class does not match the stable pin"),
        "{refusal}"
    );
    assert_eq!(read.declared(), None);
}
