// Bramble's mobile wallet (`--features mobile`), ported from Bramble's `mobile/core/src/lib.rs`
// (docs/PLAN.md, 2.7): included by `lib.rs` so its modules keep the crate-root paths
// (`crate::wallet`, `crate::kms`) and UniFFI names they had in mobile.
//
// The Rust middleware shared by the iOS and Android wallets. It is the mobile counterpart of the
// extension's background service: Krusty KMS key custody (`kms`), the encrypted vault
// (`vault`, byte-compatible with the extension envelope), the bundled network catalog
// (`networks`), and sans-IO Starknet RPC (`wallet_core::rpc`). The native apps render UI and move
// bytes; they never receive a private key (one they import goes in and is sealed, `key_import`).
//
// Errors carry an operation name or a fixed reason, never input text, so nothing a user typed
// can reach a log through an error message.

// Mobile's code names wallet-core `wallet_core`, as its dependency rename did.
extern crate starknet_wallet_core as wallet_core;

// Bramble's catalogs and coordination policy, under the names mobile's modules use.
use catalogs::{accounts as account_catalog, multisig as multisig_constants, networks};

mod account_address;
mod account_class_verify;
mod account_kept;
mod account_names;
mod account_signability;
mod account_signing;
mod account_store;
mod account_validate;
mod account_visibility;
mod activity;
mod address_import;
mod address_lookup;
mod allowances;
mod argent_multisig;
mod avatar;
mod backup;
mod biometric;
mod class_declared;
mod clock;
mod commit;
mod contact_card;
mod contacts;
mod container;
mod dapp_cards;
mod dapp_chain;
mod dapp_expiry;
mod dapp_grants;
mod dapp_invoke;
mod dapp_multisig;
mod dapp_multisig_invoke;
mod dapp_multisig_sign;
mod dapp_session;
mod dapp_sign;
mod dapp_sign_device;
mod dapp_sign_read;
mod dapp_sites;
mod dapp_strk20;
mod dapp_strk20_card;
mod dapp_watch;
mod dapp_watch_nft;
mod ffi_coordination;
mod ffi_coordination_sync;
mod ffi_flags;
mod ffi_multisig_refresh;
mod ffi_multisig_remove;
mod ffi_multisig_rename;
mod ffi_nft;
mod ffi_nft_gallery;
mod ffi_nft_read;
mod ffi_nft_send;
mod ffi_nft_watched;
mod ffi_nostr_multisig;
mod ffi_relay_signatures;
mod ffi_staking;
mod ffi_staking_action;
mod files;
mod groups;
mod history;
pub(crate) use wallet_core::js;
mod key_import;
mod kms;
mod ledger_ble;
mod ledger_os_gate;
mod ledger_reader;
mod ledger_wallet;
pub use kms::Ladder;
mod multisig_guard;
mod multisig_intents;
mod multisig_rpc;
mod multisig_signer_account;
mod multisig_signer_read;
mod multisig_store;
mod multisig_tx;
mod multisig_tx_device;
mod multisig_tx_import;
mod multisig_tx_ops;
mod multisig_tx_plans;
mod multisig_tx_recover;
mod multisig_tx_refresh;
mod multisig_tx_remove;
mod nostr;
mod nostr_relay;
mod own_accounts;
mod portfolio;
#[doc(hidden)]
pub mod portfolio_testing;
mod privacy;
mod public_store;
mod records;
mod recovery;
mod recovery_scan;
pub(crate) use wallet_core::rpc;
mod rpc_override;
mod rpc_request;
mod security;
mod send;
mod sponsored_deploy;
mod sponsored_deploy_submit;
mod stark_name;
mod ui;
mod vault;
mod vault_admit;
mod vault_budget;
mod vault_pq;
mod vault_provenance;
mod vault_rules;
mod vault_v13;
mod vault_wire;
mod wallet;
mod wallet_accounts;

pub use account_catalog::{
    account_classes, account_family_name, copy_feedback, group_icons, recovery_limits,
    AccountClassInfo, AccountFamily, CopyFeedback, RecoveryLimits,
};
pub use account_class_verify::{AccountClassVerify, ClassVerification};
pub use account_kept::{UnusableAccount, UnusableReason};
pub use account_names::{
    account_display_name, account_label, account_preview_label, friendly_account_name,
    is_account_label,
};
pub use account_signability::{
    AccountSignabilityRead, ReadOnlyReason, RecoveryStage, RecoveryState, Signability,
};
pub use address_lookup::{AddressLookup, AddressLookupRequests};
pub use allowances::{
    allowance_entries_per_scope, AllowanceList, AllowanceListing, AllowanceNotice, AllowanceSource,
    AllowanceView,
};
pub use argent_multisig::{ArgentMultisigConfig, ArgentMultisigPrediction};
pub use avatar::{AccountAvatar, AvatarPaint, AvatarPart, AvatarShape};
pub use biometric::BiometricDomain;
pub use class_declared::ClassDeclaredRead;
pub use clock::HostClock;
pub use contact_card::{ContactCardParse, WalletContactCard};
pub use contacts::Contact;
pub use dapp_cards::{DappApproval, DappCard};
pub use dapp_grants::{ConnectedAccount, ConnectedSite};
pub use dapp_invoke::DappInvokeStart;
pub use dapp_session::{DappReply, DappSession, DappSettled};
pub use dapp_sign::SignRow;
pub use dapp_sign_read::DappSignStep;
pub use dapp_strk20::{DappStrk20Reply, DappStrk20Step};
pub use dapp_strk20_card::{
    Strk20CollectPolicy, Strk20NoticeKind, Strk20SettledToken, Strk20ShadowInvokeReview,
    Strk20ShadowSettlement,
};
pub use dapp_watch_nft::DappWatchNftStep;
pub use ffi_coordination::{
    CoordinationSyncOutcome, CoordinationSyncStep, NostrPublishPlan, NostrShareOutcome,
    NostrSyncPlan, RelayPolicy,
};
pub use ffi_flags::{FeatureFlagSnapshot, FeatureFlags, FlagSource};
pub use ffi_nft::{
    nft_metadata_judge, NftAttribute, NftCandidateView, NftCoverage, NftDiscoveryRequest,
    NftDiscoveryStart, NftDiscoveryView, NftError, NftMetadata, NftMetadataSource,
    NftOwnershipView, NftStandard,
};
pub use ffi_nft_gallery::{NftDetails, NftGallery, NftGalleryItem, NftGalleryView, NftHttpCall};
pub use ffi_nft_read::{NftOwnershipRead, NftTokenUriRead};
pub use ffi_nft_send::NftTransfer;
pub use ffi_nft_watched::WatchedNft;
pub use ffi_nostr_multisig::{
    argent_multisig_normalize, argent_multisig_predict, argent_signer_guid, multisig_limits,
    nostr_relay_url_normalize, wallet_contact_card_encode, wallet_contact_card_parse,
    MultisigLimits, MultisigRecord,
};
pub use ffi_staking::{
    staking_directory_request, staking_directory_view, DirectoryEntry, DirectoryPoolEntry,
    DirectoryView, PositionState, RowFigures, StakingAction, StakingChainRead, StakingError,
    StakingRowView, StakingView,
};
pub use ffi_staking_action::{StakingPlan, StakingPreparation};
pub use groups::AccountGroup;
pub use ledger_ble::{
    ledger_ble_frame_size, ledger_ble_link, LedgerBleExchange, LedgerBleFrame, LedgerBleLink,
    LedgerBleSpec, LedgerBleStep,
};
pub use ledger_os_gate::{LedgerOsGate, LedgerOsStep};
pub use ledger_reader::{
    ledger_account_candidates, LedgerCandidate, LedgerKey, LedgerKeyReader, LedgerReadStep,
};
pub use ledger_wallet::{ledger_account_activity_requests, LedgerAccountRequest};
pub use multisig_rpc::{MultisigAuthorityRead, MultisigAuthorityStatus, MultisigStateRead};
pub use multisig_signer_account::{MultisigSignerAccount, MultisigSignerAccountRead};
pub use multisig_signer_read::{MultisigSignerRead, UnsupportedSigner, UnsupportedSignerKind};
pub use multisig_tx::{
    ConfigChange, IntentState, MultisigCall, MultisigCallReview, MultisigIntent,
    MultisigIntentReview, MultisigProposal, MultisigProposalRequest, MultisigSubmission,
    MultisigTxFailure, MultisigTxStep, StaleOutcome, StaleReason,
};
pub use multisig_tx_device::{MultisigDeviceSigning, MultisigDeviceStep};
pub use networks::{NetworkInfo, TokenInfo};
pub use nostr_relay::RelayStep;
pub use privacy::callsets::account_intent::{MultisigPrivateReview, Strk20AccountProposal};
pub use privacy::callsets::{
    Strk20CallSetChange, Strk20CallSetKind, Strk20CallSetOffer, Strk20CallSetPreparation,
    Strk20CallSetReview, Strk20ProofRefresh, Strk20RelayInviteReview, Strk20RelaySubmission,
};
pub use privacy::multisig_key::MultisigStrk20KeyStatus;
pub use privacy::plan::PrivacyReadPlan;
pub use privacy::private_invoke::{Strk20InvokeFee, Strk20RelayRequest};
pub use privacy::proof_session::Strk20ProofSession;
pub use privacy::proof_steps::{
    Strk20MaturityError, Strk20Phase, Strk20Progress, Strk20ProofError, Strk20ProofPurpose,
    Strk20ProofStep,
};
pub use privacy::shadow::{Strk20ShadowBalanceRead, Strk20ShadowScope};
pub use privacy::shadow_balances::{
    Strk20ShadowAccountBalance, Strk20ShadowAccountEntry, Strk20ShadowBalanceStep,
    Strk20ShadowBalances,
};
pub use privacy::shadow_sweep::{
    Strk20ShadowSweep, Strk20ShadowSweepReview, Strk20ShadowSweepStep,
};
pub use privacy::shield_plan::{Strk20ShieldPlan, Strk20ShieldReview, Strk20ShieldStep};
pub use privacy::spend::Strk20SpendSession;
pub use privacy::spend_types::{
    Strk20SpendError, Strk20SpendKind, Strk20SpendReview, Strk20SpendStep,
};
pub use privacy::types::{
    DetailAction, DetailSummary, HomePrivateRow, PoolNotice, PrivacyBlocker, PrivacyCapabilities,
    PrivacyEntry, PrivacyError, PrivacyFailure, PrivacyPurpose, PrivacyReading,
    PrivacyRegistration, PrivacyReply, PrivacyState, PrivacyStatus, PrivacyStep, PrivateBalance,
    PrivateLine, ShieldTile, TokenDetailPrivacy, UnifiedBalance,
};
pub use privacy::{
    home_private_row, max_privacy_response_bytes, privacy_capabilities, privacy_configured,
    privacy_discovery_url, privacy_entry, privacy_status, private_line, receive_pool_notice,
    set_privacy_discovery_override, shield_tile, shielded_balances_included, token_detail_privacy,
    unified_home_balances,
};
pub use privacy::{
    Strk20SponsoredShieldPlan, Strk20SponsoredShieldReply, Strk20SponsoredShieldReview,
    Strk20SponsoredShieldStep,
};
pub use recovery::{RecoveryCandidate, RecoverySelection};
pub use recovery_scan::RecoveryScanStep;
pub use rpc_request::{RpcRequest, RpcResponse};
pub use send::gasless::{
    GaslessFee, GaslessFeeError, GaslessOffer, GaslessOfferStep, GaslessOffers, GaslessPost,
    GaslessSubmitStep,
};
pub use send::gasless_offers::GaslessBalance;
pub use send::plan::TransferPlan;
pub use send::recovery::{recovery_refusal_message, RecoveryReview, RecoveryStep, ReplacedEscape};
pub use send::revoke::{AllowanceRevoke, RevokeError};
pub use send::swap::{SwapError, SwapQuoteView, SwapReview, TokenSwap};
pub use send::types::{
    ActivityKind, CallKind, DeploymentState, FeeAffordability, FeeAmount, FeeUnit, ReviewFlag,
    ReviewedCall, RiskFlag, RiskFlagCode, RpcPurpose, SendAmountError, SendCancelOutcome,
    SendError, SendFailure, SendFailureCode, SendStep, StepReply, TransferRequest, TransferReview,
    TxStatus,
};
pub use send::{
    activity_needs_observation, activity_observation_period_for, activity_observation_period_ms,
    confirmation_checkpoints_ms, deployment_status_request, judge_deployment_status,
    parse_token_amount, validate_recipient,
};
pub use sponsored_deploy::{
    refusal_window_end, DeploySponsorship, SponsoredDeployReply, SponsoredDeployStep,
    SponsoredDeployment, SPONSOR,
};
pub use stark_name::{
    stark_name_address_request, stark_name_judge_address, stark_name_normalize, StarkNameAnswer,
};
pub use starknet_wallet_core::dapp::SiteWarning;
pub use ui::{PassphraseLevel, PassphraseStrength};
pub use wallet::{AccountInfo, RecoveryPhrase, SecurityStatus, WalletCore, WalletStatus};
pub use wallet_accounts::AccountRecord;

// Portfolio and activity (mobile/docs/portfolio-activity.md).
pub use ffi_relay_signatures::{
    RelayRefreshStep, RelaySignatureRefresh, RelaySignatureRow, RelaySignatureStatus,
};
pub use history::activity::{
    activity_csv, activity_csv_file_name, activity_fee_text, activity_value_text, ActivityEntry,
    ActivityOrigin, FailureNotice, FeePayer, RelayExecution, SubmittedPrice, TransactionFee,
    TransferDirection, UserFee,
};
pub use history::activity_book::{ActivityBook, ActivityView};
pub use history::appearance::{
    activity_empty_copy, activity_groups, activity_unavailable_notice, ActivityCounterparty,
    ActivityDayGroup, ActivityDirection, ActivityRow, ActivityTone,
};
pub use history::events::{HistoryScan, ScanStep};
pub use history::explorer::{activity_account_id, explorer_transaction_url};
pub use history::filter::{
    activity_filter_options, activity_party_summary, activity_party_summary_parts, filter_activity,
    reconcile_activity_filter, ActivityContact, ActivityFilter, ActivityFilterOptions,
    ActivityPartySummary, ActivityPartySummaryParts, ActivitySort, ActivityTokenOption,
    ActivityTokenTotal,
};
pub use portfolio::fiat::{
    compact_amount, fiat_value_text, format_fiat, portfolio_amount, portfolio_hero, token_row_fiat,
    token_sparkline, ChangeBadge, FiatDelta, PortfolioHero, Sparkline, SparklinePoint,
    SparklineTrend,
};
pub use portfolio::model::{DisplayCurrency, TokenBalance, TokenConfig};
pub use portfolio::prices::{
    ChartPlan, PriceBook, PriceOutcome, PricePlan, PricePoint, PriceRequest, PriceView,
};
pub use portfolio::snapshots::{
    balance_failure_copy, friendly_network_error, network_data_issue, BalanceHealth, BalancePlan,
    BalanceSnapshots, BalanceView,
};
pub use portfolio::token_meta::{
    balance_judge, balance_requests, discovery_judge, token_add_address, token_metadata_judge,
    token_metadata_requests, token_network_error, BalanceOutcome, DiscoveryOutcome,
    TokenMetaOutcome,
};
pub use portfolio::tokens::{
    token_config_id, token_glyph, token_spam_reasons, AddTokenOutcome, HomeRows, SpamReason,
    TokenGlyph, TokenPreferences, TrackedToken,
};
pub use portfolio::wire::{
    rpc_limits, HttpHeader, HttpMethod, HttpOutcome, HttpRequest, RpcLimits, RpcReply,
};

/// The bundled networks, with only the bundled endpoints. An unlocked wallet's endpoints, its RPC
/// overrides first, are `WalletCore::networks`; the host reads those.
#[uniffi::export]
pub fn supported_networks() -> Vec<NetworkInfo> {
    networks::all().to_vec()
}

/// Whether phrase text (any spacing or case) is a valid recovery phrase, for live form feedback.
#[uniffi::export]
pub fn is_valid_recovery_phrase(phrase: String) -> bool {
    kms::validate_mnemonic(&kms::normalise_phrase(&zeroize::Zeroizing::new(phrase)))
}

/// JSON-RPC body asking a node for its chain id.
#[uniffi::export]
pub fn rpc_chain_id_request(id: u64) -> String {
    rpc::chain_id_request(id)
}

/// Whether a chain-id response proves the endpoint serves `network`.
#[uniffi::export]
pub fn rpc_verify_chain_id(body: String, id: u64, network: NetworkId) -> Result<bool, CoreError> {
    Ok(rpc::verify_chain_id(&body, id, network)?)
}

/// JSON-RPC body for an ERC-20 balance query.
#[uniffi::export]
pub fn rpc_balance_request(id: u64, token: String, account: String) -> Result<String, CoreError> {
    Ok(rpc::balance_of_request(id, &token, &account)?)
}

/// Base-10 base-unit balance from a balance response.
#[uniffi::export]
pub fn rpc_parse_balance(body: String, id: u64) -> Result<String, CoreError> {
    Ok(rpc::parse_balance_of(&body, id)?)
}

/// The account bird for an address: tones, facing and parts, as the extension's `accountAvatar`.
#[uniffi::export]
pub fn account_avatar(address: String) -> AccountAvatar {
    avatar::account_avatar(&address)
}

/// Vault-passphrase meter reading, identical to the extension's `estimatePassphraseStrength`.
#[uniffi::export]
pub fn passphrase_strength(passphrase: String) -> PassphraseStrength {
    ui::passphrase_strength(&passphrase)
}

/// Whether a typed word is in the BIP-39 English list (flags unknown words as the user types).
#[uniffi::export]
pub fn is_recovery_word(word: String) -> bool {
    ui::is_recovery_word(&word)
}

/// Up to five BIP-39 words completing a typed prefix.
#[uniffi::export]
pub fn recovery_word_suggestions(prefix: String) -> Vec<String> {
    ui::recovery_word_suggestions(&prefix)
}

/// Public explorer page for an account, as the extension's `explorerAccountUrl`: the address in
/// the spelling given; `None` when it is not a well-formed non-zero felt, so no caller can build
/// a link that cannot resolve.
#[uniffi::export]
pub fn explorer_account_url(network: NetworkId, address: String) -> Option<String> {
    wallet_core::history::explorer::explorer_account_url(networks::all(), network, address)
}

/// Display string for a base-unit amount.
#[uniffi::export]
pub fn format_token_amount(
    raw: String,
    decimals: u8,
    max_fraction: u8,
) -> Result<String, CoreError> {
    Ok(rpc::format_amount(&raw, decimals, max_fraction)?)
}

#[cfg(test)]
mod mobile_tests {
    use super::*;

    #[test]
    fn explorer_urls_match_the_extension() {
        assert_eq!(
            explorer_account_url(NetworkId::Mainnet, "0x00ab".into()).as_deref(),
            Some("https://starkscan.co/contract/0x00ab")
        );
        assert_eq!(explorer_account_url(NetworkId::Sepolia, "0x0".into()), None);
        assert_eq!(
            explorer_account_url(NetworkId::Sepolia, "0xAB".into()),
            None
        );
    }

    /// The Krusty version the About screen shows is the one this lockfile links, the single copy
    /// wallet-core brings (tests/conformance/mobile-generated.test.ts checks there is one).
    #[test]
    fn core_info_reports_the_krusty_this_lockfile_resolves() {
        let lock = include_str!("../../../Cargo.lock");
        let resolved = lock
            .split("[[package]]")
            .find(|entry| entry.contains("name = \"krusty-kms\"\n"))
            .and_then(|entry| {
                entry
                    .lines()
                    .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
            })
            .expect("Cargo.lock resolves krusty-kms");
        assert_eq!(core_info().krusty_version, resolved);
    }
}

/// Test-only hooks for the integration suite; not part of the FFI surface. Compiled only for
/// unit tests or with the `testing` feature, so shipped libraries carry no raw vault access.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
