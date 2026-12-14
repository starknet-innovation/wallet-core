//! A multisig's private send or unshield: the single-signer review (reads, price, quote) over the
//! shared viewing key, then the frozen fee handed to the CallSet preparation (the extension's
//! `proveRelay`: quote first, compile `actions + feeAction`, collect the CallSet).

use super::super::callsets::{RelayTerms, Strk20CallSetKind, Strk20CallSetPreparation};
use super::super::spend_spender::MultisigSpender;
use super::*;
use crate::multisig_rpc::MultisigAuthorityRead;

#[uniffi::export]
impl WalletCore {
    /// Reviews a private send from a multisig's private balance. Drive it with `advance` to its
    /// `Review`, then call `confirm_multisig`.
    pub fn prepare_multisig_strk20_private_send(
        self: Arc<Self>,
        multisig_id: String,
        token_address: String,
        amount: String,
        recipient: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<Strk20SpendSession>, Error> {
        let terms = (
            &*token_address,
            &*amount,
            &*recipient,
            Strk20SpendKind::PrivateSend,
        );
        Strk20SpendSession::open_multisig(&self, &multisig_id, read, terms)
    }

    /// Reviews an unshield from a multisig's private balance, as `..._private_send`.
    pub fn prepare_multisig_strk20_unshield(
        self: Arc<Self>,
        multisig_id: String,
        token_address: String,
        amount: String,
        recipient: String,
        read: Arc<MultisigAuthorityRead>,
    ) -> Result<Arc<Strk20SpendSession>, Error> {
        let terms = (
            &*token_address,
            &*amount,
            &*recipient,
            Strk20SpendKind::Unshield,
        );
        Strk20SpendSession::open_multisig(&self, &multisig_id, read, terms)
    }
}

#[uniffi::export]
impl Strk20SpendSession {
    /// A multisig's review, consumed once after the person approves the action and fee: compiles
    /// the CallSet with exactly this fee. Drive the preparation as a registration's: `Held` is
    /// durable, co-owners sign, then `resume_multisig_strk20_callset`.
    pub fn confirm_multisig(&self) -> Result<Arc<Strk20CallSetPreparation>, CoreError> {
        let (core, multisig, fee, recipient_key) = {
            let _file = maturity::lock_file();
            let mut state = self
                .state
                .lock()
                .map_err(|_| refused(PrivacyError::PlanClosed.into()))?;
            let Spender::Multisig(multisig) = &self.spender else {
                return Err(refused(PrivacyError::OutOfOrder.into()));
            };
            if !matches!(state.stage, Stage::Review) {
                return Err(refused(PrivacyError::OutOfOrder.into()));
            }
            let frozen = state.frozen.take();
            state.close();
            let core = self
                .core
                .upgrade()
                .filter(|core| self.current(core))
                .ok_or(CoreError::Locked)?;
            let frozen = frozen
                .filter(|terms| terms.live(&core.now()))
                .ok_or_else(|| refused(Error::ReviewChanged))?;
            self.spend
                .check_recipient(&core, &self.spender)
                .map_err(refused)?;
            (core, multisig, frozen.fee, frozen.recipient_key)
        };
        let kind = match self.spend.kind {
            Strk20SpendKind::PrivateSend => Strk20CallSetKind::Transfer,
            Strk20SpendKind::Unshield => Strk20CallSetKind::Withdraw,
        };
        core.open_multisig_relay(
            multisig.id.clone(),
            multisig.read.clone(),
            (
                kind,
                self.spend.token_address,
                self.spend.amount,
                self.spend.recipient,
            ),
            RelayTerms { fee, recipient_key },
        )
    }
}

impl Strk20SpendSession {
    fn open_multisig(
        core: &Arc<WalletCore>,
        multisig_id: &str,
        read: Arc<MultisigAuthorityRead>,
        terms: (&str, &str, &str, Strk20SpendKind),
    ) -> Result<Arc<Self>, Error> {
        // Before `multisig_key_binding`, which reads the shared viewing key.
        if !core.strk20_allows(terms.3.into()) {
            return Err(Strk20ProofError::Refused.into());
        }
        let (record, binding, route, generation) = core.multisig_key_binding(multisig_id, &read)?;
        let address =
            felt::parse_canonical_non_zero(&record.address).ok_or(PrivacyError::UnknownAccount)?;
        let network = route.network;
        let scope =
            MaturityScope::of(network, &address, route.pool).ok_or(PrivacyError::UnknownAccount)?;
        let spender = Spender::Multisig(MultisigSpender {
            id: record.id,
            network,
            address,
            generation,
            binding,
            read,
        });
        Self::open_for(core, spender, route, scope, terms)
    }
}

/// A spend refusal in the CallSet exports' error type, keeping its text.
fn refused(error: Error) -> CoreError {
    match error {
        Error::Proof {
            error:
                Strk20ProofError::Privacy {
                    error: PrivacyError::Locked,
                },
        } => CoreError::Locked,
        error => CoreError::InvalidInput {
            reason: error.to_string(),
        },
    }
}
