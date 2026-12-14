use bramble_core::testing::privacy::{set_capabilities, ALL};
use bramble_core::PrivacyCapabilities;

use super::*;

/// A first shield registers too, so it refuses once the registration read finds the account
/// unregistered while only `can_register` is off; a registered account's shield goes on.
#[test]
fn a_first_shield_needs_can_register() {
    let (_dir, core) = wallet();
    let capabilities = PrivacyCapabilities {
        can_register: false,
        ..ALL
    };
    set_capabilities(&core, capabilities);
    let session = open(&core, None);
    assert!(matches!(
        checks(&session, begin(&session), "0x0", None, BALANCE),
        Err(Strk20ProofError::Refused)
    ));
    let session = open(&core, None);
    assert!(checks(&session, begin(&session), &own_key(), None, BALANCE).is_ok());
}
