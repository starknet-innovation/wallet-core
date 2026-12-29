use super::*;

#[test]
fn a_fee_reason_never_weakens_a_recorded_one() {
    let intent: SigningIntent = SigningIntent {
        account_id: String::new(),
        broadcast_transaction_hash: None,
        config_snapshot: ConfigSnapshot {
            class_hash: String::new(),
            signer_guids: Vec::new(),
            threshold: 1,
        },
        id: String::new(),
        not_found_count: Some(1),
        prepared: serde_json::from_value(serde_json::json!({
            "accountDeploymentData": [], "calldata": [], "calls": [], "chainId": "0x1",
            "feeDataAvailabilityMode": "L1", "nonce": "0x0", "nonceDataAvailabilityMode": "L1",
            "paymasterData": [], "resourceBounds": {
                "l1DataGas": {"maxAmount": "0x0", "maxPricePerUnit": "0x0"},
                "l1Gas": {"maxAmount": "0x0", "maxPricePerUnit": "0x0"},
                "l2Gas": {"maxAmount": "0x0", "maxPricePerUnit": "0x0"}},
            "senderAddress": "0x1", "tip": "0x0", "version": "0x3", "transactionHash": "0x1"
        }))
        .unwrap(),
        signatures: Vec::new(),
        stale_outcome: None,
        stale_reason: None,
        state: IntentState::Collecting,
        summary: String::new(),
    };
    let reason = |intent: &SigningIntent| (intent.state, intent.stale_reason);
    let fee = intent.marked_stale(StaleReason::Fee);
    assert_eq!(reason(&fee), (IntentState::Stale, Some(StaleReason::Fee)));
    // A stale intent carries no miss tally.
    assert_eq!(fee.not_found_count, None);
    let nonce = fee.marked_stale(StaleReason::Nonce);
    assert_eq!(
        reason(&nonce),
        (IntentState::Stale, Some(StaleReason::Nonce))
    );
    assert_eq!(
        reason(&nonce.marked_stale(StaleReason::Fee)),
        reason(&nonce)
    );
    let config = nonce.marked_stale(StaleReason::Config);
    assert_eq!(config.stale_reason, Some(StaleReason::Config));
}
