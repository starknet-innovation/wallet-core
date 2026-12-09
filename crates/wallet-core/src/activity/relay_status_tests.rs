//! The read's own edges; its order, blocks and verdicts against the extension are
//! `bramble-core`'s `relay_status_parity` (`extension-relay-signatures.jsonl`'s `refresh` block).

use super::*;
use crate::activity::relay_signatures::RelayRevision;

fn row(checked_at: Option<u64>) -> RelaySignature {
    RelaySignature {
        account_id: "SN_SEPOLIA:0x1".into(),
        call_count: 1,
        checkable: true,
        checked_at,
        execute_before: None,
        message_hash: "0xa".into(),
        network_id: "SN_SEPOLIA".into(),
        nonce: "0x7".into(),
        origin: "https://app.example".into(),
        revision: RelayRevision::V2,
        signed_at: 1,
        status: RelayStatus::Signed,
        user_fee: None,
    }
}

#[test]
fn nothing_due_reads_nothing() {
    let now = 1_000_000;
    assert!(RelayStatusRead::new(&[row(Some(now - 1))], &Felt::ONE, now).is_none());
    assert!(RelayStatusRead::new(&[], &Felt::ONE, now).is_none());
}

// A reply missing from the batch, or one for another id, is a failed read: stamped, still signed.
#[test]
fn a_missing_or_foreign_reply_leaves_the_row_signed() {
    let mut read = RelayStatusRead::new(&[row(None)], &Felt::ONE, 5).unwrap();
    let requests = read.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].optional);
    read.accept(&[Response {
        id: 9,
        body: r#"{"jsonrpc":"2.0","id":9,"result":["0x0"]}"#.into(),
    }]);
    assert!(read.is_done());
    assert!(read.requests().is_empty());
    assert_eq!(read.reads(), vec![("0xa".to_string(), RelayStatus::Signed)]);
}
