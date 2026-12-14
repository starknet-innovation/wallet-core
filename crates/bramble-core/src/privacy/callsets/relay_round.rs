//! A multisig relay's typed-data round in the wallet (`multisig-strk20-relay.ts` and the relay
//! half of `multisig-strk20-import.ts`): a co-owner's invite imported by the coordination sync,
//! bound to this multisig's record and live signer set and decoded into a review before it is
//! stored. The proof never travels: only the typed data, its hash and the fragments do.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use wallet_core::js::json::JsValue;
use wallet_core::portfolio::model::TokenConfig;
use wallet_core::send::proof_relay::relay_typed_hash;
use wallet_core::Felt;

use super::relay_invite::{package, Fragment, Invite, Store, Upsert};
use super::typed_review::{review, Scope, TypedReview};
use super::{
    live_authority, maturity, refused, route_for, CoreError, Record, Route, Strk20CallSetOffer,
};
use crate::account_store::{KeySource, VaultPayload};
use crate::ffi_coordination::NostrPublishPlan;
use crate::multisig_rpc::MultisigAuthorityRead;
use crate::portfolio::tokens::TokenPreferences;
use crate::wallet_accounts::{sign_for, signing_record};
use crate::{contacts, coordination, felt, WalletCore};

/// A co-owner's relay invite as the panel shows it (the extension's invite card): its title and
/// lines decoded from the typed data, never from the sender's label.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Strk20RelayInviteReview {
    pub id: String,
    pub account_id: String,
    pub title: String,
    pub lines: Vec<String>,
    pub threshold: u32,
    pub signed: u32,
    /// `Sign` while a local signer of this wallet has not signed and a slot is open, else `Share`.
    pub offer: Strk20CallSetOffer,
}

const INVALID: &str = "invalid STRK20 relay invite";

fn card(
    vault: &VaultPayload,
    invite: &Invite,
    route: &Route,
    review: TypedReview,
) -> Strk20RelayInviteReview {
    let unsigned = vault.accounts.iter().any(|account| {
        account.network() == route.network
            && !matches!(account.key, KeySource::Ledger(_))
            && invite.signer_public_keys.contains(&account.public_key)
            && !invite
                .fragments
                .iter()
                .any(|part| part.public_key == account.public_key)
    });
    Strk20RelayInviteReview {
        id: invite.id.clone(),
        account_id: invite.account_id.clone(),
        title: review.title,
        lines: review.lines,
        threshold: invite.threshold,
        signed: invite.fragments.len() as u32,
        offer: if unsigned && invite.fragments.len() < invite.threshold as usize {
            Strk20CallSetOffer::Sign
        } else {
            Strk20CallSetOffer::Share
        },
    }
}

/// The multisig an invite id names (`accountId:messageHash`).
fn account_of(id: &str) -> Result<&str, CoreError> {
    id.rsplit_once(':')
        .map(|(account, _)| account)
        .ok_or_else(|| refused("STRK20 relay invite not found"))
}

/// The review scope: this multisig's own address, network and pool, and the tokens tracked on
/// that network. Nothing comes from the co-owner's package.
pub(super) fn reviewed(
    invite: &Invite,
    record: &Record,
    route: &Route,
    tokens: &TokenPreferences,
    now: u64,
) -> Option<TypedReview> {
    let tracked: Vec<TokenConfig> = tokens
        .tracked(route.network)
        .into_iter()
        .map(|tracked| tracked.token)
        .collect();
    let scope = Scope {
        account: felt::parse(&record.address)?,
        network: route.network,
        pool: route.pool,
        tokens: &tracked,
    };
    review(invite.typed_data(), &invite.message_hash, now, &scope)
}

/// A co-owner's `kind: "relay"` package as the sync opened it.
pub(crate) struct Received<'a> {
    /// The wrap's Nostr sender.
    pub sender: &'a str,
    pub invite: &'a JsValue,
}

impl WalletCore {
    /// `importRelay`: a saved co-signer's invite that checks, binds to the live signer set and
    /// reviews at `now` (Unix seconds) is stored, merged with any copy already here. Returns
    /// whether the wrap is settled; only a full store waits for a later sync.
    pub(crate) fn import_strk20_relay_invite(
        &self,
        generation: u64,
        record: &Record,
        Received { sender, invite }: Received<'_>,
        authority: (u32, Vec<Felt>),
        tokens: &TokenPreferences,
        now: u64,
    ) -> Result<bool, CoreError> {
        let _file = maturity::lock_file();
        let route = route_for(record)?;
        let guids = authority.1.iter().map(felt::canonical).collect::<Vec<_>>();
        let saved = contacts::load(self.data_dir())?;
        if !coordination::is_saved_signer(&saved, sender, &record.network_id, &guids) {
            return Ok(true);
        }
        self.with_session(false, |_| {
            if self.lock_epoch.load(Ordering::SeqCst) != generation {
                return Err(CoreError::Locked);
            }
            let current = self.multisig_record(&record.id)?;
            let Some(invite) = Invite::read(invite, route.network) else {
                return Ok(true);
            };
            if !invite.is_bound(&current, &authority)
                || reviewed(&invite, &current, &route, tokens, now).is_none()
            {
                return Ok(true);
            }
            let stored = Store::load(self.data_dir())?.upsert(
                self.data_dir(),
                &invite,
                route.network,
                now,
            )?;
            Ok(stored != Upsert::Full)
        })
    }
}

#[uniffi::export]
impl WalletCore {
    /// Cards for the co-owners' relay invites stored for this multisig: each bound to the live
    /// signer set and decoded against the tracked `tokens` at `now` (Unix seconds); an invite
    /// that does not bind or decode is left off, so it cannot be signed.
    pub fn multisig_strk20_relay_invites(
        &self,
        multisig_id: String,
        read: Arc<MultisigAuthorityRead>,
        tokens: Arc<TokenPreferences>,
        now: u64,
    ) -> Result<Vec<Strk20RelayInviteReview>, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        self.with_session(false, |session| {
            let record = self.multisig_record(&multisig_id)?;
            let route = route_for(&record)?;
            let authority = live_authority(self, &read, &record, &now_reading)?;
            Ok(Store::load(self.data_dir())?
                .invites(route.network)
                .iter()
                .filter(|invite| invite.is_bound(&record, &authority))
                .filter_map(|invite| {
                    let review = reviewed(invite, &record, &route, &tokens, now)?;
                    Some(card(&session.payload, invite, &route, review))
                })
                .collect())
        })
    }

    /// Signs a co-owner's relay invite with a local Stark signer: bound to the live signer set
    /// and reviewed again first, and signed over the hash its typed data recomputes to under this
    /// session hold, which must be the invite's `messageHash`. The fragment is saved; share it
    /// back with `share_multisig_strk20_relay`.
    pub fn sign_multisig_strk20_relay(
        &self,
        id: String,
        signer_account_id: String,
        read: Arc<MultisigAuthorityRead>,
        tokens: Arc<TokenPreferences>,
        now: u64,
    ) -> Result<Strk20RelayInviteReview, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        // A relay invite only approves the pool's deposit for a sponsored shield.
        self.require_strk20(crate::privacy::Strk20Write::Shield)?;
        self.with_session(true, |session| {
            let record = self.multisig_record(account_of(&id)?)?;
            let route = route_for(&record)?;
            let authority = live_authority(self, &read, &record, &now_reading)?;
            let mut store = Store::load(self.data_dir())?;
            let invite = store.get(&id, route.network)?;
            if !invite.is_bound(&record, &authority) {
                return Err(refused(INVALID));
            }
            let review =
                reviewed(&invite, &record, &route, &tokens, now).ok_or_else(|| refused(INVALID))?;
            let signer = signing_record(&session.payload, &signer_account_id)?;
            let member = felt::parse(&signer.public_key)
                .and_then(|key| wallet_core::accounts::multisig::signer_guid(&key).ok())
                .is_some_and(|guid| authority.1.contains(&guid));
            if signer.network() != route.network
                || !member
                || !invite.signer_public_keys.contains(&signer.public_key)
            {
                return Err(refused("selected account is not a current multisig signer"));
            }
            if invite.fragments.len() >= invite.threshold as usize
                || invite
                    .fragments
                    .iter()
                    .any(|part| part.public_key == signer.public_key)
            {
                return Ok(card(&session.payload, &invite, &route, review));
            }
            let account = felt::parse(&record.address).ok_or_else(|| refused(INVALID))?;
            let budget = &crate::dapp::DAPP_POLICY.typed_data;
            let hash = relay_typed_hash(
                invite.typed_data(),
                &account,
                route.network,
                &invite.message_hash,
                budget,
            )
            .ok_or_else(|| refused(INVALID))?;
            let sig = sign_for(&session.payload, signer, &felt::canonical(&hash))?;
            let signed = invite
                .with_fragment(Fragment {
                    public_key: sig.public_key,
                    r: sig.r,
                    s: sig.s,
                })
                .ok_or_else(|| refused(INVALID))?;
            if store.upsert(self.data_dir(), &signed, route.network, now)? != Upsert::Stored {
                return Err(refused("STRK20 relay invite conflict"));
            }
            let stored = store.get(&id, route.network)?;
            Ok(card(&session.payload, &stored, &route, review))
        })
    }

    /// Wraps a stored relay invite for the saved current co-signers. The proof is never part of
    /// it: only the typed data, its hash and the fragments.
    pub fn share_multisig_strk20_relay(
        &self,
        id: String,
        read: Arc<MultisigAuthorityRead>,
        now: u64,
    ) -> Result<Arc<NostrPublishPlan>, CoreError> {
        let now_reading = self.now();
        let _file = maturity::lock_file();
        let saved = contacts::load(self.data_dir())?;
        let relay_urls = coordination::relay_urls(&coordination::load(self.data_dir())?);
        // A relay invite only approves the pool's deposit for a sponsored shield.
        self.require_strk20(crate::privacy::Strk20Write::Shield)?;
        self.with_session(true, |session| {
            let record = self.multisig_record(account_of(&id)?)?;
            let route = route_for(&record)?;
            let authority = live_authority(self, &read, &record, &now_reading)?;
            let invite = Store::load(self.data_dir())?.get(&id, route.network)?;
            if !invite.is_bound(&record, &authority) {
                return Err(refused(INVALID));
            }
            let content = package(&invite);
            if content.len() > 30_000 {
                return Err(refused("STRK20 relay invite is too large to share"));
            }
            let guids = authority.1.iter().map(felt::canonical).collect::<Vec<_>>();
            let recipients = coordination::cosigner_recipients(
                &session.payload,
                &saved,
                &record.network_id,
                &guids,
            )?;
            NostrPublishPlan::wrap(
                &session.payload,
                &recipients,
                coordination::MULTISIG_STRK20_AUTHORIZATION_IDENTIFIER,
                &content,
                now,
                &relay_urls,
                None,
            )
        })
    }
}
