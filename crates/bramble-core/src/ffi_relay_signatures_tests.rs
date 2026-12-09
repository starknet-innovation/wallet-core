//! The rows' words against the extension's `relayRow` (`extension-relay-signatures.jsonl`'s
//! `rows` block: the catalog's English and the side panel's formatters).

use serde_json::Value;
use wallet_core::activity::relay_signatures::RelaySignature;

use super::relay_row;

#[test]
fn each_rows_words_are_the_extensions() {
    let rows: Vec<Value> = include_str!("../tests/fixtures/extension-relay-signatures.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["block"] == "rows")
        .collect();
    assert!(rows.len() >= 10);
    for row in rows {
        let record = RelaySignature::from_json(&row["record"]).unwrap();
        let ours = relay_row(&record);
        let texts = &row["texts"];
        let hash = &record.message_hash;
        assert_eq!(ours.status_text, texts["status"], "{hash}");
        assert_eq!(ours.note, texts["note"], "{hash}");
        assert_eq!(ours.signed, texts["signed"], "{hash}");
        assert_eq!(ours.valid_until, texts["validUntil"], "{hash}");
        assert_eq!(ours.fee, texts["fee"], "{hash}");
        assert_eq!(ours.call_count.to_string(), texts["calls"], "{hash}");
        assert_eq!(
            ours.label,
            format!("Signed for {}. {}", record.origin, ours.status_text)
        );
    }
}
