//! `WalletCore::verify_account_class` (`wallet.verifyClassHash`): the vault record's own address
//! and class reach the read, and its verdict comes back as the extension's. The verdicts
//! themselves are `wallet_core::accounts::class_verify`'s suite.
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::send_support;

use bramble_core::{ClassVerification, CoreError, NetworkId, RpcReply, ScanStep};
use send_support::*;
use serde_json::{json, Value};

fn answer(core: &bramble_core::WalletCore, id: &str, result: &str) -> ClassVerification {
    let read = core.verify_account_class(id.into()).unwrap();
    let call = read.next_calls().remove(0);
    let body: Value = serde_json::from_str(&call.body).unwrap();
    assert_eq!(body["method"], "starknet_getClassHashAt");
    assert_eq!(
        canon(body["params"]["contract_address"].as_str().unwrap()),
        canon(ACCOUNT_0)
    );
    let reply = RpcReply {
        id: call.id,
        status: 200,
        body: Some(reply_body(call.id, &json!({ "result": result }))),
    };
    assert_eq!(read.accept(reply), ScanStep::Continue);
    read.finish().unwrap()
}

#[test]
fn checks_the_records_own_class() {
    let (_dir, core) = wallet();
    let id = oz_id(&core, NetworkId::Sepolia, 0);
    assert_eq!(
        answer(&core, &id, CLASS_HASH),
        ClassVerification::Verified {
            on_chain_class_hash: CLASS_HASH.into()
        }
    );
    // An account upgraded in place reads as a mismatch, as in the extension.
    let other = "0x2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3";
    assert!(matches!(
        answer(&core, &id, other),
        ClassVerification::Mismatch { ref on_chain_class_hash, .. } if on_chain_class_hash == other
    ));
}

#[test]
fn refuses_an_unknown_account_and_a_locked_wallet() {
    let (_dir, core) = wallet();
    assert!(matches!(
        core.verify_account_class("SN_SEPOLIA:0x1".into()),
        Err(CoreError::InvalidInput { .. })
    ));
    let id = oz_id(&core, NetworkId::Sepolia, 0);
    core.lock();
    assert!(matches!(
        core.verify_account_class(id),
        Err(CoreError::Locked)
    ));
}
