//! The wallet, chain, relay and store a sponsored-deploy replay runs against: one scenario of
//! the fixture's `offer` or `submit` block (`scripts/mobile-parity-sponsored-deploy/offer.ts`'s
//! `Scenario`), driven through `WalletCore::deploy_sponsorship`.
//!
//! The extension's accounts are keyed by the parity phrase's Sepolia public key; this wallet's
//! records of the same family stand in for them, and every stored or shown address is mapped
//! back before it is compared. The extension's wall clock is the hold's clock there; here a
//! stored `holdUntil` is placed on the core's monotonic clock at the same distance from `NOW`.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use bramble_core::{
    AccountFamily, DeploySponsorship, HttpOutcome, HttpRequest, NetworkId, SendStep,
    SponsoredDeployReply, SponsoredDeployStep, SponsoredDeployment, StepReply, TransferPlan,
    WalletCore,
};
use serde_json::{json, Value};
use starknet_wallet_core::felt;

use crate::common::{self, selection, FakeClock};
use crate::send_support::{chain_id, rpc_parts, rpc_reply, Node};

/// `NOW` in `offer.ts`: the wall clock of every scenario.
pub const NOW: u64 = 1_796_731_200_000;
pub const FILE: &str = "pending-deployments.json";
/// The fixture's accounts, by class.
const FIXTURE_OZ: &str = "0x50646a35dbd03e4023cc13be40a1e277813b5bc514ce7842765317a3db3c688";
const FIXTURE_ARGENT: &str = "0x7be1181834bdcd1e8089152a5288070260d5bbd6c1f25740f7bc24422474510";

pub fn cases(block: &str, count: usize) -> Vec<Value> {
    crate::sponsored_deploy_parity::cases(block, count)
}

/// One scenario's wallet: the account standing in for the fixture's, and its plan.
pub struct World {
    pub _dir: tempfile::TempDir,
    pub clock: Arc<FakeClock>,
    pub core: Arc<WalletCore>,
    pub record_id: String,
    pub address: String,
    pub fixture_address: String,
    pub scenario: Value,
    /// Relay methods posted, in order.
    pub methods: Vec<String>,
    executes: usize,
}

/// The family standing in for the fixture account's class; `None` for a class this wallet has
/// no record of (the class rules are `sponsored_deploy_parity.rs`'s `deployments` block).
fn family(scenario: &Value) -> Option<(AccountFamily, Option<&'static str>)> {
    let classes = bramble_core::catalogs::accounts::catalog();
    let class = felt::parse(scenario["account"]["classHash"].as_str()?)?;
    if class == classes.open_zeppelin_class {
        return Some((AccountFamily::OpenZeppelin, None));
    }
    if class == classes.argent_default {
        return Some((AccountFamily::Argent, Some("argent 0.4.0")));
    }
    let braavos = bramble_core::account_classes()
        .into_iter()
        .find(|c| c.label == "braavos 1.0.0")?;
    (felt::parse(&braavos.class_hash) == Some(class))
        .then_some((AccountFamily::Braavos, Some("braavos 1.0.0")))
}

impl World {
    pub fn new(scenario: &Value) -> Option<Self> {
        let (family, label) = family(scenario)?;
        let (dir, clock, core) = common::pending();
        let class = label.map(|label| {
            bramble_core::account_classes()
                .into_iter()
                .find(|c| c.label == label)
                .unwrap()
                .class_hash
        });
        let restored = core
            .restore_recovered_accounts(
                NetworkId::Sepolia,
                vec![selection(family, 0, class.as_deref())],
            )
            .unwrap();
        let record = &restored[0];
        let fixture_address = scenario["account"]["address"].as_str().unwrap().to_string();
        assert!(
            [FIXTURE_OZ, FIXTURE_ARGENT].contains(&fixture_address.as_str())
                || family == AccountFamily::Braavos
        );
        Some(Self {
            _dir: dir,
            clock,
            core,
            record_id: record.id.clone(),
            address: felt::canonical(&felt::parse(&record.address).unwrap()),
            fixture_address,
            scenario: scenario.clone(),
            methods: Vec::new(),
            executes: 0,
        })
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.core_dir().join(name)
    }

    fn core_dir(&self) -> &Path {
        self._dir.path()
    }

    /// The account's address in the fixture's spelling, or the address itself.
    fn to_fixture(&self, address: &str) -> String {
        if felt::parse(address) == felt::parse(&self.address) {
            self.fixture_address.clone()
        } else {
            address.into()
        }
    }

    fn ours_for(&self, address: &str) -> String {
        if felt::parse(address) == felt::parse(&self.fixture_address) {
            self.address.clone()
        } else {
            address.into()
        }
    }

    /// Seeds the scenario's `entries` as this store's file.
    pub fn seed_store(&self) {
        match &self.scenario["entries"] {
            Value::Null => {}
            Value::String(text) if text == "unreadable" => {
                fs::write(self.path(FILE), b"not json").unwrap();
            }
            Value::Array(list) => {
                let m0 = self.clock.monotonic() as i128;
                let entries: Vec<Value> = list
                    .iter()
                    .map(|entry| {
                        let mut entry = entry.clone();
                        let address = entry["address"].as_str().unwrap().to_string();
                        entry["address"] = json!(self.ours_for(&address));
                        let hold = entry["holdUntil"].as_u64().unwrap();
                        if hold > 0 {
                            entry["holdUntil"] = json!((m0 + hold as i128 - NOW as i128) as u64);
                        }
                        entry["holdBoot"] = json!("boot-1");
                        entry
                    })
                    .collect();
                let file = json!({ "version": 1, "entries": entries });
                fs::write(self.path(FILE), file.to_string()).unwrap();
            }
            other => panic!("entries {other}"),
        }
        if self.scenario["writeFails"] == true {
            fs::create_dir(self.path(&format!("{FILE}.tmp"))).unwrap();
        }
    }

    /// Seeds `rows` (another account's rows) and an activity log that cannot be written.
    pub fn seed_activity(&self) {
        if let Some(rows) = self.scenario["rows"].as_array() {
            let mut scopes = serde_json::Map::new();
            for row in rows {
                let scope = row["accountId"].as_str().unwrap().to_string();
                let entry = json!({
                    "accountId": scope, "hash": row["hash"], "kind": "invoke",
                    "networkId": "SN_SEPOLIA", "status": "pending", "submittedAt": NOW,
                    "summary": "Earlier",
                });
                scopes.insert(scope, json!([entry]));
            }
            let file = json!({ "version": 1, "scopes": scopes });
            fs::write(self.path("activity.v1.json"), file.to_string()).unwrap();
        }
        if self.scenario["activityFails"] == true {
            fs::create_dir(self.path("activity.v1.json.tmp")).unwrap();
        }
    }

    /// The chain as the scenario's `chain` (or `chain_after_execute` once the broadcast is out).
    fn chain(&self) -> &str {
        let after = self.scenario["chainAfterExecute"].as_str();
        match after {
            Some(after) if self.executes > 0 => after,
            _ => self.scenario["chain"].as_str().unwrap_or("undeployed"),
        }
    }

    fn class_reply(&self, body: &str, chain: &str) -> String {
        let request: Value = serde_json::from_str(body).unwrap();
        assert_eq!(request["method"], "starknet_getClassHashAt");
        assert_eq!(
            felt::parse(request["params"]["contract_address"].as_str().unwrap()),
            felt::parse(&self.address)
        );
        let id = request["id"].clone();
        let reply = match chain {
            "undeployed" => json!({"error": {"code": 20, "message": "Contract not found"}}),
            "fails" => json!({"error": {"code": -32603, "message": "Internal error"}}),
            "mismatch" => json!({"result": "0x1"}),
            "deployed" => {
                let class = self.scenario["account"]["classHash"].clone();
                json!({ "result": class })
            }
            other => panic!("chain {other}"),
        };
        let mut body = json!({ "jsonrpc": "2.0", "id": id });
        for (key, value) in reply.as_object().unwrap() {
            body[key] = value.clone();
        }
        body.to_string()
    }

    /// A Deploy plan reviewed against the scenario's chain (`review_chain`) and fee.
    pub fn reviewed_plan(&self, review_chain: &str) -> (Arc<TransferPlan>, Option<u128>) {
        let mut node = Node::new(NetworkId::Sepolia, review_chain == "deployed");
        match &self.scenario["fee"] {
            Value::Null if self.scenario.get("fee").is_some() => {
                node.deploy_estimate = json!({});
            }
            Value::Object(fee) => node.deploy_estimate["unit"] = fee["unit"].clone(),
            _ => {}
        }
        let plan = self
            .core
            .clone()
            .prepare_deployment(self.record_id.clone())
            .unwrap();
        let mut step = plan.advance(StepReply::Start).unwrap();
        while let SendStep::Rpc { .. } = &step {
            let (id, method, params, _) = rpc_parts(&step);
            let reply = match method.as_str() {
                "starknet_getClassHashAt" if review_chain == "fails" => {
                    json!({"error": {"code": -32603, "message": "Internal error"}})
                }
                "starknet_chainId" => json!({"result": chain_id(NetworkId::Sepolia)}),
                "starknet_blockHashAndNumber" => {
                    json!({"result": {"block_hash": "0x1", "block_number": 1}})
                }
                _ => node.reply(&method, &params, None),
            };
            step = plan.advance(rpc_reply(id, &reply)).unwrap();
        }
        let fee = plan.current_review().and_then(|review| {
            let fee = review.deployment_fee.or(review.fee)?;
            fee.max_spend.parse::<u128>().ok()
        });
        (plan, fee)
    }

    /// The scenario's balance, scaled from the fixture's fee of 1000 to the review's.
    pub fn balance(&self, fee: Option<u128>) -> Option<String> {
        let fixture = match &self.scenario["balance"] {
            Value::Null if self.scenario.get("balance").is_some() => return None,
            Value::String(text) => text.parse::<u128>().unwrap(),
            _ => 0,
        };
        Some((fixture * fee.unwrap_or(1000) / 1000).to_string())
    }

    pub fn sponsorship(
        &self,
        plan: Arc<TransferPlan>,
        fee: Option<u128>,
    ) -> Arc<SponsoredDeployment> {
        self.core
            .clone()
            .deploy_sponsorship(plan, self.balance(fee), NOW)
    }

    fn http(&mut self, request: &HttpRequest, reply: &Value) -> HttpOutcome {
        let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
        let method = body["method"].as_str().unwrap().to_string();
        self.methods.push(method.clone());
        if reply.get("throws").is_some() {
            return HttpOutcome {
                status: 0,
                retry_after: None,
                body: None,
                timed_out: false,
            };
        }
        let text = match reply {
            Value::Null => {
                // The sponsoring relay: the request's own deployment and parameters echoed.
                let result = json!({
                    "deployment": body["params"]["transaction"]["deployment"],
                    "parameters": body["params"]["parameters"],
                    "type": "deploy",
                });
                json!({ "id": "bramble-strk20", "jsonrpc": "2.0", "result": result }).to_string()
            }
            reply => reply["body"].as_str().unwrap().to_string(),
        };
        HttpOutcome {
            status: reply["status"].as_u64().unwrap_or(200) as u16,
            retry_after: None,
            body: Some(text.into_bytes()),
            timed_out: false,
        }
    }

    /// Drives `deployment` from `step` until it ends or offers, answering every read and post.
    /// `quote` answers the quote (`Null`: the sponsoring echo); `on_quote` runs as it returns.
    pub fn run(
        &mut self,
        deployment: &SponsoredDeployment,
        mut step: SponsoredDeployStep,
        quote: &Value,
        on_quote: &dyn Fn(&WalletCore),
    ) -> SponsoredDeployStep {
        loop {
            step = match step {
                SponsoredDeployStep::Rpc { id, body } => {
                    let chain = self.chain().to_string();
                    let body = self.class_reply(&body, &chain);
                    deployment.advance(SponsoredDeployReply::Rpc { id, body })
                }
                SponsoredDeployStep::Http { request } => {
                    let reply = if request
                        .body
                        .as_deref()
                        .unwrap()
                        .contains("executeTransaction")
                    {
                        let reply = self.scenario["execute"][self.executes].clone();
                        self.executes += 1;
                        reply
                    } else {
                        quote.clone()
                    };
                    let outcome = self.http(&request, &reply);
                    if !request
                        .body
                        .as_deref()
                        .unwrap()
                        .contains("executeTransaction")
                    {
                        on_quote(&self.core);
                    }
                    deployment.advance(SponsoredDeployReply::Http { outcome })
                }
                done => return done,
            };
        }
    }

    /// The store's entries in the extension's spelling: the fixture's address, the hold back on
    /// the wall clock, no boot. `None` when the file is absent.
    pub fn entries_after(&self) -> Option<Value> {
        let bytes = fs::read(self.path(FILE)).ok()?;
        let file: Value = serde_json::from_slice(&bytes).ok()?;
        let m0 = self.clock.monotonic() as i128;
        let entries: Vec<Value> = file["entries"]
            .as_array()?
            .iter()
            .map(|entry| {
                let mut entry = entry.clone();
                entry.as_object_mut().unwrap().remove("holdBoot");
                let address = entry["address"].as_str().unwrap().to_string();
                entry["address"] = json!(self.to_fixture(&address));
                let hold = entry["holdUntil"].as_u64().unwrap();
                if hold > 0 {
                    entry["holdUntil"] = json!((NOW as i128 + hold as i128 - m0) as u64);
                }
                entry
            })
            .collect();
        Some(json!(entries))
    }

    /// The account's own activity rows, as `(hash, kind, summary)`.
    pub fn rows(&self) -> Vec<(String, String, bool)> {
        self.core
            .activity(self.record_id.clone())
            .unwrap()
            .into_iter()
            .map(|row| {
                let sponsored = row.fee_payer == Some(bramble_core::FeePayer::Sponsor);
                (row.hash, row.summary, sponsored)
            })
            .collect()
    }
}

/// Compares the store with the fixture's (`{count, last}` for a long list).
pub fn same_entries(world: &World, theirs: &Value, name: &str) {
    let ours = world.entries_after();
    match theirs {
        Value::Null => assert!(ours.is_none(), "{name}: {ours:?}"),
        Value::Array(_) => assert_eq!(ours.as_ref(), Some(theirs), "{name}"),
        _ => {
            let ours = ours.unwrap();
            let list = ours.as_array().unwrap();
            assert_eq!(json!(list.len()), theirs["count"], "{name}");
            assert_eq!(list.last(), Some(&theirs["last"]), "{name}");
        }
    }
}

pub fn sponsorship(step: &SponsoredDeployStep) -> DeploySponsorship {
    match step {
        SponsoredDeployStep::Offer {
            sponsorship,
            sponsor,
        } => {
            assert_eq!(sponsor, "Starknet Foundation");
            *sponsorship
        }
        other => panic!("expected an offer, got {other:?}"),
    }
}
