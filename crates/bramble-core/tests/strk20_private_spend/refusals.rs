use super::*;

#[test]
fn rejects_a_same_token_shortfall_and_changed_recipient_key() {
    let (_dir, core) = wallet();
    let mut script = Script::new(&core, Strk20SpendKind::PrivateSend);
    script.balance = 46;
    let session = script.open(&core);
    assert!(matches!(
        script.review(&session),
        Err(Strk20SpendError::InsufficientFunds { token_symbol }) if token_symbol == "STRK"
    ));

    script.balance = 47;
    let session = script.open(&core);
    assert!(matches!(
        script.review(&session).unwrap(),
        Step::Review { .. }
    ));
    script.recipient_key = "0x987";
    assert!(matches!(
        script.drive(&session, session.confirm(NOW).unwrap(), true),
        Err(Strk20SpendError::ReviewChanged)
    ));
}

#[test]
fn an_explicit_token_refusal_falls_back_before_review() {
    let (_dir, core) = wallet();
    let mut script = Script::new(&core, Strk20SpendKind::Unshield);
    script.token = ETH;
    script.reject_preferred = true;
    let session = script.open(&core);
    let Step::Review { review } = script.review(&session).unwrap() else {
        panic!("expected review")
    };
    assert_eq!(review.token_symbol, "ETH");
    assert_eq!(review.fee_symbol, "STRK");
}

#[test]
fn a_fee_token_shortfall_names_the_fee_token() {
    let (_dir, core) = wallet();
    let mut script = Script::new(&core, Strk20SpendKind::Unshield);
    script.token = ETH;
    script.reject_preferred = true;
    script.fee_balance = 41;
    let session = script.open(&core);
    let refusal = script.review(&session).err().expect("a shortfall");
    assert_eq!(refusal.to_string(), "Not enough private STRK");
    assert!(matches!(
        refusal,
        Strk20SpendError::InsufficientFunds { token_symbol } if token_symbol == "STRK"
    ));
}

#[test]
fn another_wallets_pool_key_is_a_final_refusal_before_any_balance_read() {
    for kind in [Strk20SpendKind::PrivateSend, Strk20SpendKind::Unshield] {
        let (_dir, core) = wallet();
        let mut script = Script::new(&core, kind);
        script.own_key = "0x999".into();
        let refusal = script.review(&script.open(&core)).err().expect("refused");
        assert_eq!(
            refusal.to_string(),
            "Another wallet set up privacy for this account. Use that wallet to shield or unshield."
        );
        assert!(matches!(
            refusal,
            Strk20SpendError::Proof {
                error: Strk20ProofError::OtherWallet
            }
        ));
        // A zero key is still this wallet's to register, not another wallet's.
        script.own_key = "0x0".into();
        assert!(matches!(
            script.review(&script.open(&core)),
            Err(Strk20SpendError::SenderUnregistered)
        ));
    }
}
