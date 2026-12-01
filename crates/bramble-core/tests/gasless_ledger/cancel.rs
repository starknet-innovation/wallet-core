use super::*;
use bramble_core::SendCancelOutcome;

#[test]
fn an_early_device_reply_leaves_the_build_pending() {
    let ledger = ledger();
    let (fee, offer) = offered(&ledger.plan);
    post(fee.choose(offer, Some(prices()), NOW).unwrap());
    assert_eq!(
        fee.advance_device(StepReply::Device { reply: OK.to_vec() }, NOW),
        Err(GaslessFeeError::NotFound)
    );
    assert!(matches!(
        fee.accept_submit_reply(built(&typed()), NOW),
        Ok(GaslessSubmitStep::Device { .. })
    ));
    assert_eq!(fee.cancel(), SendCancelOutcome::Cancelled);
}

#[test]
fn cancelling_a_signature_drops_its_late_reply() {
    let ledger = ledger();
    let (fee, step) = chosen(&ledger);
    let reply = until_signature(&fee, &mut Device::holding(KEY), step);
    assert_eq!(fee.cancel(), SendCancelOutcome::Cancelled);
    assert_eq!(fee.cancel(), SendCancelOutcome::Inactive);
    assert_eq!(
        fee.advance_device(StepReply::Device { reply }, NOW),
        Err(GaslessFeeError::NotFound)
    );
    assert_eq!(ledger.plan.signatures_made(), 0);
    assert!(ledger.core.activity(ledger.id.clone()).unwrap().is_empty());
}

#[test]
fn cancelling_a_parked_signature_disallows_retry() {
    let ledger = ledger();
    let (fee, step) = chosen(&ledger);
    let mut device = Device::holding(KEY);
    device.refuse = Some([0x6e, 0x04]);
    assert!(matches!(
        run(&fee, &mut device, step),
        Ok(GaslessSubmitStep::DeviceRetry { .. })
    ));
    assert_eq!(fee.cancel(), SendCancelOutcome::Cancelled);
    assert_eq!(
        fee.advance_device(StepReply::RetryDevice, NOW),
        Err(GaslessFeeError::NotFound)
    );
    assert_eq!(ledger.plan.signatures_made(), 0);
    assert!(ledger.core.activity(ledger.id.clone()).unwrap().is_empty());
}
