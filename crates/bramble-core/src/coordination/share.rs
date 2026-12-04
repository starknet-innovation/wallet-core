//! Who a coordination message goes to, and its gift wraps: `coordinationRecipients` and the
//! wrapping half of `publishForRecipients` (`multisig-nostr-publish.ts`). Shared by the intent
//! share (`WalletCore::share_multisig_intent`) and the STRK20 key and CallSet shares. Split in two
//! so a caller can refuse between them, as the extension's `shareIntent` checks the package size
//! after the recipients.

use wallet_core::nostr::relay::NostrGiftWrapDelivery;

use crate::account_store::VaultPayload;
use crate::{contacts, nostr, CoreError};

/// `shareIntent`'s answer when wrapping or publishing fails, or no relay accepted anything.
pub const SHARE_UNAVAILABLE: &str = "Secure co-signer sharing is unavailable. Try again shortly";

/// The Nostr keys of the saved contacts on `network_id` whose Stark key's signer GUID is in
/// `guids`, this wallet's own key excluded, one per key. "Save a co-signer wallet card before
/// sharing securely" when none qualifies.
pub(crate) fn cosigner_recipients(
    vault: &VaultPayload,
    saved: &[contacts::Entry],
    network_id: &str,
    guids: &[String],
) -> Result<Vec<String>, CoreError> {
    let own = nostr::public_key(vault.phrase()?)?;
    let saved: Vec<_> = saved
        .iter()
        .map(|entry| super::AddressBookEntry {
            id: entry.id.clone(),
            network_id: entry.network_id.clone(),
            nostr_public_key: entry.nostr_public_key.clone(),
            public_key_x: entry.public_key_x.clone(),
        })
        .collect();
    let recipients: Vec<String> = super::coordination_recipients(&saved, network_id, &own, guids)
        .iter()
        .filter_map(|contact| contact.nostr_public_key.clone())
        .collect();
    if recipients.is_empty() {
        return Err(CoreError::InvalidInput {
            reason: "Save a co-signer wallet card before sharing securely".into(),
        });
    }
    Ok(recipients)
}

/// One gift wrap of `content` per recipient, in order; one failure fails them all.
pub(crate) fn cosigner_wraps(
    vault: &VaultPayload,
    recipients: &[String],
    identifier: &str,
    content: &str,
    now: u64,
) -> Result<Vec<NostrGiftWrapDelivery>, CoreError> {
    let phrase = vault.phrase()?;
    recipients
        .iter()
        .map(|recipient| {
            Ok(NostrGiftWrapDelivery {
                event_json: wallet_core::wrap_nostr_application_data(
                    phrase, 0, 0, recipient, identifier, content, now, None,
                )?,
                recipient_public_key: recipient.clone(),
            })
        })
        .collect()
}

/// The event JSON of `content`'s wraps to the co-signers `cosigner_recipients` picks, for a
/// caller with nothing to refuse between the two (the STRK20 key and CallSet shares).
pub(crate) fn cosigner_events(
    vault: &VaultPayload,
    saved: &[contacts::Entry],
    network_id: &str,
    guids: &[String],
    identifier: &str,
    content: &str,
    now: u64,
) -> Result<Vec<String>, CoreError> {
    let recipients = cosigner_recipients(vault, saved, network_id, guids)?;
    Ok(
        cosigner_wraps(vault, &recipients, identifier, content, now)?
            .into_iter()
            .map(|wrap| wrap.event_json)
            .collect(),
    )
}
