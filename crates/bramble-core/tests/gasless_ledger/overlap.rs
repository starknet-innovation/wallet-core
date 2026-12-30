use super::*;

#[test]
fn a_second_device_signature_cannot_displace_a_live_relay() {
    let ledger = ledger();
    let plan = reviewed(&ledger.core, &ledger.id);
    let (first, step) = chosen(&ledger);
    let (second, offer) = offered(&plan);
    post(second.choose(offer, Some(prices()), NOW).unwrap());
    let mut other = typed();
    other["message"]["Nonce"] = json!("0x6");
    let late = second.accept_submit_reply(built(&other), NOW).unwrap();
    post(run(&first, &mut Device::holding(KEY), step).unwrap());
    assert!(matches!(
        run(&second, &mut Device::holding(KEY), late),
        Err(GaslessFeeError::Refused { .. })
    ));
    assert_eq!(ledger.core.relay_signatures(ledger.id.clone()).len(), 1);
    let rows = ledger.core.activity(ledger.id).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].relay.as_ref().unwrap().nonce, "0x5");
}
