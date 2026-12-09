//! Ledger accounts a person adds (P8): the extension's `createLedgerVault` (a new wallet with no
//! phrase whose first account is a Ledger account) and `addLedgerAccount` (one more on any
//! wallet), in `vault/src/service/service-creation.ts` over `deriveLedgerAccount`.
//!
//! The host reads the account's public key from the device at the scheme's path for the index
//! (`LedgerKeyReader`, silently) and the person picks one. Before it is stored, the device shows
//! that key and the person approves it there (`LedgerKeyConfirmation`, P1 1); the store takes
//! only a confirmation that reached `Confirmed` with the key that was picked, so a transport
//! cannot plant a key (audit L8; the extension stores the silent read). The core places the
//! address from it; nothing is signed and no key is held. Every send still checks the key at the
//! path before the person confirms (`wrong-device`) and verifies the signature after.
//! Bramble never creates a Braavos account, so a Braavos request is admitted only at Ready's
//! scheme (`isLedgerApplicationForFamily`), at the class Braavos deploys (`ledgerDeployClassHash`),
//! and only once its address is proven in use: deployed, or holding a known token
//! (`ledgerStoreRefusal`, `ledger-activity.ts`). The host makes the reads
//! `ledger_account_activity_requests` names and hands the replies in; other families ignore
//! them, as the extension leaves them unchecked. No origin is recorded, as the extension writes
//! none.

use std::sync::{Arc, Mutex, PoisonError};

use wallet_core::accounts::activity::{self, Activity};
use wallet_core::ledger::{
    check_confirmed_public_key, confirm_public_key_request, LedgerPath, TransportFailure,
};
use wallet_core::{Felt, Zeroizing};

use crate::account_catalog::catalog;
use crate::account_catalog::AccountFamily;
use crate::account_store::{push_active, record_at, KeySource, StoredAccount, VaultPayload};
use crate::ledger::LedgerScheme;
use crate::networks::NetworkId;
use crate::portfolio::registry::known_tokens;
use crate::rpc_request::{RpcRequest, RpcResponse};
use crate::wallet::WalletCore;
use crate::wallet_accounts::{render, AccountRecord};
use crate::{felt, vault, CoreError};

/// One Ledger account as the device reported it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LedgerAccountRequest {
    pub network: NetworkId,
    /// OpenZeppelin or Argent at either scheme; Braavos at Ready's, once proven in use (see the
    /// module).
    pub family: AccountFamily,
    /// The scheme the key was read at.
    pub scheme: LedgerScheme,
    /// The index the key was read at (below 2^31).
    pub account_index: u32,
    /// The device's public key at that path (`getPubKey`), as hex.
    pub public_key_x: String,
}

fn invalid(reason: &str) -> CoreError {
    CoreError::InvalidInput {
        reason: reason.into(),
    }
}

/// The request's device path and key, checked: Braavos only at Ready's scheme, an index below
/// 2^31, a key on the curve.
fn path_and_key(request: &LedgerAccountRequest) -> Result<(LedgerPath, Felt), CoreError> {
    if request.family == AccountFamily::Braavos && request.scheme != LedgerScheme::Ready {
        return Err(invalid("Invalid Ledger path application"));
    }
    let device = request
        .scheme
        .device(request.account_index)
        .ok_or_else(|| invalid("Ledger account index out of range"))?;
    // Off the curve (zero included) is no device's key: it would place an address nothing signs
    // for (audit L8).
    let public_key = felt::parse_non_zero(request.public_key_x.trim())
        .filter(wallet_core::is_stark_public_key)
        .ok_or_else(|| invalid("invalid public key"))?;
    Ok((device.path, public_key))
}

/// `deriveLedgerAccount`: the record the request places, at Bramble's class for its family and
/// Braavos's deployment class for Braavos.
pub(crate) fn record(request: &LedgerAccountRequest) -> Result<StoredAccount, CoreError> {
    let braavos = request.family == AccountFamily::Braavos;
    let (_, public_key) = path_and_key(request)?;
    record_at(
        request.family,
        KeySource::Ledger(request.scheme),
        request.account_index,
        braavos.then_some(&catalog().braavos_deployment),
        None,
        &public_key,
        request.network,
    )
}

/// What the host does next with a `LedgerKeyConfirmation`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LedgerConfirmStep {
    /// Send `apdu` to the device (it shows the key and waits for the person); pass its answer to
    /// `reply`, or what the transport reported to `transport_failure`.
    Send { apdu: Vec<u8> },
    /// Done: the person approved the picked key on the device. Pass the confirmation to
    /// `create_ledger_wallet` or `add_ledger_account`.
    Confirmed,
    /// Done: nothing may be stored. `reason` is the extension's rejection code:
    /// `rejected-on-device` (the person refused), `wrong-device` (the device approved another
    /// key than the one picked), `device-locked`, ... A new confirmation starts again.
    Refused { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Confirmation {
    Ready,
    Sent,
    Confirmed,
    Ended,
}

/// The person approving a picked Ledger key on the device, the only way to store it.
#[derive(uniffi::Object)]
pub struct LedgerKeyConfirmation {
    request: LedgerAccountRequest,
    path: LedgerPath,
    public_key: Felt,
    state: Mutex<Confirmation>,
}

#[uniffi::export]
impl LedgerKeyConfirmation {
    /// Confirms `request`'s key at its path. Refuses what `add_ledger_account` would refuse for
    /// its family, scheme, index or key.
    #[uniffi::constructor]
    pub fn new(request: LedgerAccountRequest) -> Result<Arc<Self>, CoreError> {
        record(&request)?;
        let (path, public_key) = path_and_key(&request)?;
        Ok(Arc::new(Self {
            request,
            path,
            public_key,
            state: Mutex::new(Confirmation::Ready),
        }))
    }

    /// The APDU that shows the key. Asked again, the confirmation ends refused.
    pub fn start(&self) -> LedgerConfirmStep {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if *state != Confirmation::Ready {
            return end(&mut state, "unexpected-device-error");
        }
        *state = Confirmation::Sent;
        LedgerConfirmStep::Send {
            apdu: confirm_public_key_request(&self.path),
        }
    }

    /// The device's answer: its data, then the status word.
    pub fn reply(&self, reply: Vec<u8>) -> LedgerConfirmStep {
        self.advance(Ok(&reply))
    }

    /// What the transport reported in place of an answer.
    pub fn transport_failure(&self, failure: TransportFailure) -> LedgerConfirmStep {
        self.advance(Err(failure))
    }
}

fn end(state: &mut Confirmation, reason: &str) -> LedgerConfirmStep {
    *state = Confirmation::Ended;
    LedgerConfirmStep::Refused {
        reason: reason.into(),
    }
}

impl LedgerKeyConfirmation {
    fn advance(&self, reply: Result<&[u8], TransportFailure>) -> LedgerConfirmStep {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if *state != Confirmation::Sent {
            return end(&mut state, "unexpected-device-error");
        }
        match check_confirmed_public_key(reply, &self.public_key) {
            Ok(()) => {
                *state = Confirmation::Confirmed;
                LedgerConfirmStep::Confirmed
            }
            Err(rejection) => end(&mut state, rejection.code.as_str()),
        }
    }

    /// The request, only once the device confirmed its key.
    fn confirmed(&self) -> Result<&LedgerAccountRequest, CoreError> {
        match *self.state.lock().unwrap_or_else(PoisonError::into_inner) {
            Confirmation::Confirmed => Ok(&self.request),
            _ => Err(invalid("Ledger key not confirmed on the device")),
        }
    }
}

/// The known tokens' addresses on `network` (`knownTokensForNetwork`).
fn token_addresses(network: NetworkId) -> Result<Vec<wallet_core::Felt>, CoreError> {
    known_tokens(network)
        .iter()
        .map(|token| felt::parse_non_zero(&token.address).ok_or_else(|| invalid("invalid token")))
        .collect()
}

/// `readLedgerAccountState`'s reads for the address `request` places: its class hash, then its
/// balance of each known token on its network. For a Braavos request, the host answers them and
/// passes the replies to `create_ledger_wallet` or `add_ledger_account`.
#[uniffi::export]
pub fn ledger_account_activity_requests(
    request: LedgerAccountRequest,
) -> Result<Vec<RpcRequest>, CoreError> {
    let address = felt::parse_non_zero(&record(&request)?.address)
        .ok_or_else(|| invalid("invalid address"))?;
    Ok(activity::requests(
        &address,
        &token_addresses(request.network)?,
    )?)
}

/// `ledgerStoreRefusal`: a Braavos request passes only when `activity` proves its address in
/// use; every other family passes unchecked.
fn check_activity(
    request: &LedgerAccountRequest,
    activity: &[RpcResponse],
) -> Result<(), CoreError> {
    if request.family != AccountFamily::Braavos {
        return Ok(());
    }
    let tokens = token_addresses(request.network)?.len();
    match activity::judge(tokens, activity) {
        Activity::Active => Ok(()),
        Activity::Unused => Err(invalid("braavos ledger account not found")),
        Activity::Unknown => Err(CoreError::Rpc {
            reason: "braavos ledger account status unavailable".into(),
        }),
    }
}

#[uniffi::export]
impl WalletCore {
    /// Creates a wallet with no recovery phrase whose first account is the Ledger account
    /// `confirmation` names, sealed under `password`, and leaves it unlocked. Refuses a
    /// confirmation that has not reached `Confirmed`. Refuses when a wallet
    /// exists (`WalletExists`). Such a wallet signs only on its device: everything that needs a
    /// phrase (another phrase account, discovery, revealing a phrase, Nostr coordination) is
    /// refused. A Braavos account needs `activity`, the replies to
    /// `ledger_account_activity_requests`, to prove it in use; other families pass none.
    pub fn create_ledger_wallet(
        &self,
        password: String,
        confirmation: Arc<LedgerKeyConfirmation>,
        activity: Vec<RpcResponse>,
    ) -> Result<AccountRecord, CoreError> {
        let password = Zeroizing::new(password);
        vault::check_password(&password)?;
        let request = confirmation.confirmed()?;
        let record = record(request)?;
        check_activity(request, &activity)?;
        let id = record.id.clone();
        let mut payload = VaultPayload::opened(None, Vec::new(), None);
        push_active(&mut payload, record, None, None)?;
        self.create_vault(&password, payload)?;
        self.with_session(false, |session| {
            let payload = &session.payload;
            payload
                .record(&id)
                .map(|record| render(payload, record))
                .ok_or_else(|| invalid("unknown account"))
        })
    }

    /// Adds the Ledger account `confirmation` names to the unlocked wallet and makes it active.
    /// Refuses a confirmation that has not reached `Confirmed`.
    /// Refuses an account the wallet already holds ("account already exists") and a wallet still
    /// finding its accounts. A Braavos account needs `activity`, as `create_ledger_wallet` does.
    /// Renews the idle window.
    pub fn add_ledger_account(
        &self,
        confirmation: Arc<LedgerKeyConfirmation>,
        activity: Vec<RpcResponse>,
    ) -> Result<AccountRecord, CoreError> {
        let request = confirmation.confirmed()?;
        let record = record(request)?;
        check_activity(request, &activity)?;
        let id = record.id.clone();
        self.with_session(true, |session| {
            if session.payload.recovery_pending() {
                return Err(invalid("finish finding your accounts first"));
            }
            self.commit(session, |payload| push_active(payload, record, None, None))?;
            let payload = &session.payload;
            payload
                .record(&id)
                .map(|record| render(payload, record))
                .ok_or_else(|| invalid("unknown account"))
        })
    }

    /// Whether the unlocked wallet has a recovery phrase: false for a Ledger-only wallet, whose
    /// phrase screens the host hides. Passive.
    pub fn has_recovery_phrase(&self) -> Result<bool, CoreError> {
        self.with_session(false, |session| Ok(session.payload.mnemonic.is_some()))
    }
}
