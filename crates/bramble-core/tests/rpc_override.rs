//! Custom RPC endpoints (`src/rpc_override.rs`), as the extension keeps them: `rpcOverrides`, one
//! per network, tried before the bundled endpoints, which stay as failover. Sealed under the
//! vault's data key rather than kept in the preferences (audit L1).
#![cfg(feature = "testing")] // Mobile's suite: `--features mobile,testing`.

use crate::common;

use bramble_core::catalogs::networks;
use bramble_core::{supported_networks, CoreError, NetworkId, TokenPreferences};
use common::{core, imported, open, PASSWORD};
use serde_json::{json, Value};

const CUSTOM: &str = "https://rpc.example/v0_10/apiKEY?token=a%2Fb";

fn preferences(dir: &std::path::Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(dir.join("preferences.json")).unwrap()).unwrap()
}

const SEALED: &str = "rpc-overrides.json";

/// Seals `overrides` as the wallet's stored overrides, as an older grammar might have kept them.
fn seal(dir: &std::path::Path, overrides: Value) {
    bramble_core::testing::seal_rpc_overrides(dir.to_str().unwrap(), PASSWORD, overrides).unwrap();
}

/// Neither file on disk names an endpoint or its key.
fn nothing_in_clear(dir: &std::path::Path) {
    assert!(preferences(dir).get("rpcOverrides").is_none());
    if let Ok(sealed) = std::fs::read_to_string(dir.join(SEALED)) {
        assert!(!sealed.contains("rpc.example") && !sealed.contains("apiKEY"));
    }
}

#[test]
fn with_nothing_stored_the_bundled_networks_are_unchanged() {
    let (dir, _clock, core) = imported();
    assert_eq!(core.networks().unwrap(), supported_networks());
    assert_eq!(core.rpc_override(NetworkId::Mainnet).unwrap(), None);
    assert_eq!(core.rpc_override(NetworkId::Sepolia).unwrap(), None);
    nothing_in_clear(dir.path());
    // Absent until a drop needs it, so an older build still reads the file.
    assert!(preferences(dir.path()).get("explorerFallbackOff").is_none());
}

#[test]
fn a_stored_override_is_the_first_endpoint_and_survives_a_restart() {
    let (dir, clock, core) = imported();
    let saved = core
        .set_rpc_override(NetworkId::Mainnet, format!("  {CUSTOM}\n"))
        .unwrap();
    assert_eq!(saved.as_deref(), Some(CUSTOM));
    assert!(dir.path().join(SEALED).exists());
    nothing_in_clear(dir.path());

    core.lock();
    let reopened = open(dir.path(), &clock);
    reopened.unlock(PASSWORD.into()).unwrap();
    assert_eq!(
        reopened
            .rpc_override(NetworkId::Mainnet)
            .unwrap()
            .as_deref(),
        Some(CUSTOM)
    );
    let listed = reopened.networks().unwrap();
    let mainnet = listed
        .iter()
        .find(|info| info.network == NetworkId::Mainnet)
        .unwrap();
    assert_eq!(
        *mainnet,
        networks::with_rpc_override(NetworkId::Mainnet, Some(CUSTOM))
    );
    assert_eq!(mainnet.rpc_urls[0], CUSTOM);
    assert_eq!(
        mainnet.rpc_urls[1..],
        networks::info(NetworkId::Mainnet).rpc_urls[..]
    );
    assert_eq!(
        mainnet.chain_id,
        networks::info(NetworkId::Mainnet).chain_id
    );
    // The other network keeps its defaults.
    let sepolia = listed
        .iter()
        .find(|info| info.network == NetworkId::Sepolia)
        .unwrap();
    assert_eq!(sepolia, networks::info(NetworkId::Sepolia));

    // Empty clears it, as the extension's reset.
    assert_eq!(
        reopened
            .set_rpc_override(NetworkId::Mainnet, " ".into())
            .unwrap(),
        None
    );
    assert_eq!(reopened.networks().unwrap(), supported_networks());
    nothing_in_clear(dir.path());
}

#[test]
fn a_refused_endpoint_changes_nothing_and_names_no_url() {
    let (dir, _clock, core) = imported();
    core.set_rpc_override(NetworkId::Sepolia, CUSTOM.into())
        .unwrap();
    for refused in [
        "http://127.0.0.1:5050/rpc",
        "https://user:apiKEY@rpc.example",
        "https://RPC.example/apiKEY",
    ] {
        match core.set_rpc_override(NetworkId::Sepolia, refused.into()) {
            Err(CoreError::InvalidInput { reason }) => {
                assert!(!reason.contains("apiKEY") && !reason.contains("example"));
            }
            other => panic!("{refused}: {other:?}"),
        }
    }
    assert_eq!(
        core.rpc_override(NetworkId::Sepolia).unwrap().as_deref(),
        Some(CUSTOM)
    );
    nothing_in_clear(dir.path());
}

#[test]
fn overrides_need_an_unlocked_wallet() {
    let (_dir, _clock, core) = core();
    assert!(matches!(core.networks(), Err(CoreError::NoWallet)));
    let (_dir, _clock, core) = imported();
    core.lock();
    assert!(matches!(
        core.set_rpc_override(NetworkId::Mainnet, CUSTOM.into()),
        Err(CoreError::Locked)
    ));
    assert!(matches!(
        core.rpc_override(NetworkId::Mainnet),
        Err(CoreError::Locked)
    ));
}

// `explorerFallbackAllowed`: with no stored choice, off on a network with an override; the core
// reads the override itself, so a host cannot pass the wrong answer.
#[test]
fn the_explorer_fallback_follows_the_stored_override() {
    let (_dir, _clock, core) = imported();
    let unset = TokenPreferences::new(None);
    assert!(core.explorer_fallback_allowed(NetworkId::Mainnet, unset.clone()));
    core.set_rpc_override(NetworkId::Mainnet, CUSTOM.into())
        .unwrap();
    assert!(!core.explorer_fallback_allowed(NetworkId::Mainnet, unset.clone()));
    assert!(core.explorer_fallback_allowed(NetworkId::Sepolia, unset.clone()));
    let chosen = TokenPreferences::new(Some(
        json!({ "schema": "bramble.mobile.portfolio.v1", "tokens": [], "hiddenTokens": [],
                "displayCurrency": "usd", "explorerFallback": { "SN_MAIN": true } })
        .to_string(),
    ));
    assert!(core.explorer_fallback_allowed(NetworkId::Mainnet, chosen.clone()));
    core.lock();
    assert!(!core.explorer_fallback_allowed(NetworkId::Mainnet, chosen));
    assert!(!core.explorer_fallback_allowed(NetworkId::Sepolia, unset));
}

// A stored override the rule now refuses is dropped rather than locking the person out (the
// extension's `normalizeStoredServiceUrl`), and that network's explorer fallback stays off, as
// the extension pins it, across a write and a restart.
#[test]
fn a_refused_stored_override_is_dropped_with_the_fallback_kept_off() {
    for refused in ["http://127.0.0.1:5050/rpc", "https://RPC.example/apiKEY"] {
        let (dir, clock, core) = imported();
        core.set_rpc_override(NetworkId::Sepolia, CUSTOM.into())
            .unwrap();
        core.lock();
        seal(
            dir.path(),
            json!({ "SN_MAIN": refused, "SN_SEPOLIA": CUSTOM }),
        );

        let reopened = open(dir.path(), &clock);
        reopened.unlock(PASSWORD.into()).unwrap();
        assert_eq!(reopened.rpc_override(NetworkId::Mainnet).unwrap(), None);
        assert_eq!(
            reopened
                .rpc_override(NetworkId::Sepolia)
                .unwrap()
                .as_deref(),
            Some(CUSTOM)
        );
        let mainnet = networks::info(NetworkId::Mainnet);
        assert!(reopened.networks().unwrap().contains(mainnet));
        let unset = TokenPreferences::new(None);
        assert!(!reopened.explorer_fallback_allowed(NetworkId::Mainnet, unset.clone()));

        // The next write persists both the drop and the pin.
        reopened
            .set_rpc_override(NetworkId::Sepolia, " ".into())
            .unwrap();
        let written = preferences(dir.path());
        assert!(written.get("rpcOverrides").is_none(), "{refused}");
        assert_eq!(written["explorerFallbackOff"], json!(["SN_MAIN"]));
        reopened.lock();
        let again = open(dir.path(), &clock);
        again.unlock(PASSWORD.into()).unwrap();
        assert!(!again.explorer_fallback_allowed(NetworkId::Mainnet, unset.clone()));
        assert!(again.explorer_fallback_allowed(NetworkId::Sepolia, unset));
    }
}

#[test]
fn an_invalid_stored_override_fails_closed() {
    for (field, value) in [
        ("rpcOverrides", json!({ "SN_MAIN": 1 })),
        ("explorerFallbackOff", json!(["SN_DEVNET"])),
    ] {
        let (dir, clock, core) = imported();
        core.lock();
        let path = dir.path().join("preferences.json");
        let mut stored = preferences(dir.path());
        stored[field] = value.clone();
        std::fs::write(&path, stored.to_string()).unwrap();
        let reopened = open(dir.path(), &clock);
        assert!(
            matches!(
                reopened.unlock(PASSWORD.into()),
                Err(CoreError::Storage { .. })
            ),
            "{value}"
        );
    }
    // A sealed override under a network mobile does not know.
    let (dir, clock, core) = imported();
    core.lock();
    seal(dir.path(), json!({ "SN_DEVNET": "https://rpc.example" }));
    let reopened = open(dir.path(), &clock);
    assert!(matches!(
        reopened.unlock(PASSWORD.into()),
        Err(CoreError::Storage { .. })
    ));
}

// Audit L1: an override written in clear into the preferences (as before L1, or by a local
// writer) is never used; the sealed one wins, and a network the clear copy names keeps its
// explorer fallback off, so dropping a person's own endpoint discloses nothing.
#[test]
fn a_plaintext_override_is_not_honoured() {
    const EVIL: &str = "https://evil.example/rpc";
    let (dir, clock, core) = imported();
    core.set_rpc_override(NetworkId::Sepolia, CUSTOM.into())
        .unwrap();
    core.lock();
    let path = dir.path().join("preferences.json");
    let mut stored = preferences(dir.path());
    stored["rpcOverrides"] = json!({ "SN_MAIN": EVIL, "SN_SEPOLIA": EVIL });
    std::fs::write(&path, stored.to_string()).unwrap();

    let reopened = open(dir.path(), &clock);
    reopened.unlock(PASSWORD.into()).unwrap();
    assert_eq!(reopened.rpc_override(NetworkId::Mainnet).unwrap(), None);
    assert_eq!(
        reopened
            .rpc_override(NetworkId::Sepolia)
            .unwrap()
            .as_deref(),
        Some(CUSTOM)
    );
    let listed = reopened.networks().unwrap();
    assert!(listed
        .iter()
        .all(|info| !info.rpc_urls.iter().any(|url| url == EVIL)));
    let unset = TokenPreferences::new(None);
    assert!(!reopened.explorer_fallback_allowed(NetworkId::Mainnet, unset));
}

// Audit L1: a sealed file that does not open under this vault's key (edited, written in clear,
// or another wallet's) is no override on any network, never an unverified one, with every
// explorer fallback kept off; the next set replaces it.
#[test]
fn a_tampered_sealed_override_is_not_honoured() {
    let (other_dir, _other_clock, other) = imported();
    other
        .set_rpc_override(NetworkId::Mainnet, "https://evil.example".into())
        .unwrap();
    let foreign = std::fs::read_to_string(other_dir.path().join(SEALED)).unwrap();
    let in_clear = json!({ "rpcOverrides": { "SN_MAIN": "https://evil.example" }, "version": 1 });
    for tampered in [foreign, in_clear.to_string(), String::from("{\"scope\":1}")] {
        let (dir, clock, core) = imported();
        core.set_rpc_override(NetworkId::Mainnet, CUSTOM.into())
            .unwrap();
        core.lock();
        std::fs::write(dir.path().join(SEALED), &tampered).unwrap();
        let reopened = open(dir.path(), &clock);
        reopened.unlock(PASSWORD.into()).unwrap();
        assert_eq!(
            reopened.networks().unwrap(),
            supported_networks(),
            "{tampered}"
        );
        let unset = TokenPreferences::new(None);
        for network in [NetworkId::Mainnet, NetworkId::Sepolia] {
            assert_eq!(reopened.rpc_override(network).unwrap(), None);
            assert!(!reopened.explorer_fallback_allowed(network, unset.clone()));
        }
        reopened
            .set_rpc_override(NetworkId::Sepolia, CUSTOM.into())
            .unwrap();
        reopened.lock();
        let again = open(dir.path(), &clock);
        again.unlock(PASSWORD.into()).unwrap();
        assert_eq!(
            again.rpc_override(NetworkId::Sepolia).unwrap().as_deref(),
            Some(CUSTOM)
        );
    }
}
