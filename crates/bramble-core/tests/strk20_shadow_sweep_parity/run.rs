//! The sweep suite's wallet and its scripted discovery, prover and quote.

use super::*;

/// The parity wallet with the line's scopes recorded for its Mainnet account.
pub(super) struct Run {
    pub(super) _dir: tempfile::TempDir,
    pub(super) core: Arc<WalletCore>,
    pub(super) account: String,
    pub(super) address: String,
    pub(super) own_key: String,
    pub(super) pool: String,
}

impl Run {
    pub(super) fn new(case: &Value) -> Self {
        let (dir, core) = wallet();
        let account = account_id(&core, NetworkId::Mainnet);
        let path = dir.path().to_string_lossy().to_string();
        core.lock();
        let mut payload: Value =
            serde_json::from_str(&open_vault(&path, PASSWORD).unwrap()).unwrap();
        let mut scopes = case["scopes"].clone();
        for scope in scopes.as_array_mut().unwrap() {
            scope["accountId"] = json!(account);
        }
        payload["shadowAccountScopes"] = scopes;
        seal_container_vault(&path, PASSWORD, 14, &payload.to_string()).unwrap();
        core.unlock(PASSWORD.into()).unwrap();
        let (own_key, pool) = bramble_core::testing::strk20_viewing_public_key(
            PHRASE,
            Ladder::Account,
            0,
            NetworkId::Mainnet,
        )
        .unwrap();
        let address = account.split_once(':').unwrap().1.to_owned();
        Self {
            _dir: dir,
            core,
            account,
            address,
            own_key,
            pool,
        }
    }

    pub(super) fn preferences(case: &Value) -> Arc<TokenPreferences> {
        let tokens: Vec<Value> = case["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                json!({"address": t["address"], "decimals": t["decimals"], "id": t["id"],
                    "name": t["symbol"], "networkId": "SN_MAIN", "symbol": t["symbol"]})
            })
            .collect();
        TokenPreferences::new(Some(
            json!({"schema": PORTFOLIO_POLICY.schema, "displayCurrency": "usd",
                "explorerFallback": {}, "hiddenTokens": [], "tokens": tokens})
            .to_string(),
        ))
    }

    pub(super) fn key(&self) -> SecretFelt {
        let key = bramble_core::testing::strk20_viewing_key(PHRASE, 0, MAINNET_CHAIN, &self.pool)
            .unwrap();
        SecretFelt::new(felt::parse(&key).unwrap())
    }

    /// The private balance: one STRK note of `amount` (none when zero).
    pub(super) fn notes(&self, amount: u128) -> Value {
        let id = compute_note_id(
            &SecretFelt::new(Felt::from(0x77u64)),
            &felt::parse(STRK).unwrap(),
            0,
        );
        let notes = if amount == 0 {
            json!([])
        } else {
            json!([{"amount": amount.to_string(), "block_number": 7000, "index": 0,
                "note_id": felt::canonical(&id), "salt": "101", "sender_addr": "0x123",
                "token": STRK}])
        };
        json!({"block_ref": 7000, "channels": [{"sender_addr": "0x123", "channel_key": "0x77"}],
            "notes": notes, "subchannels": [], "cursor": {"channel_discovery_complete": true}})
    }

    pub(super) fn outgoing(&self) -> Value {
        let own = felt::parse(&self.address).unwrap();
        let channel = compute_channel_key(
            &own,
            &self.key(),
            &own,
            &felt::parse(&self.own_key).unwrap(),
        );
        json!({"block_ref": 7000, "channels": [{"recipient_addr": self.address,
            "recipient_public_key": self.own_key, "channel_key": channel.expose_secret_hex().as_str()}],
            "subchannels": [], "cursor": {"channel_discovery_complete": true, "total_n_channels": 1}})
    }

    /// The prover's answer, bound to the sweep's batch: the fee withdrawal, then the anonymizer's
    /// invoke with the commitment of this account's scope and the batch's own invoke data.
    pub(super) fn proof(
        &self,
        header: &Value,
        case: &Value,
        fee_recipient: &str,
        body: &[u8],
    ) -> Value {
        let request: Value = serde_json::from_slice(body).unwrap();
        let calldata = request["params"]["transaction"]["calldata"]
            .as_array()
            .unwrap();
        let name = encode_short_string(text(&header["dappName"])).unwrap();
        let nonce = felt::parse(text(&case["message"]["nonce"])).unwrap();
        // `ComputeAndInvoke`: the scope's name and nonce, then the invoke data.
        let compute = [
            json!("0x2"),
            json!(felt::canonical(&name)),
            json!(felt::canonical(&nonce)),
        ];
        let at = calldata
            .windows(3)
            .position(|items| items == compute)
            .expect("the shadow invoke under the origin's scope");
        // Every swept token is an open note to this account under its own key.
        for transfer in &case["submitted"][0].as_array().unwrap()[..] {
            if transfer["type"] == "transfer" {
                let token = felt::canonical(&felt::parse(text(&transfer["token"])).unwrap());
                let note = [json!(self.address), json!(self.own_key), json!(token)];
                assert!(calldata.windows(3).any(|items| items == note), "{token}");
            }
        }
        let length =
            usize::from_str_radix(text(&calldata[at + 3]).trim_start_matches("0x"), 16).unwrap();
        let data = &calldata[at + 4..at + 4 + length];
        let anonymizer = felt::parse(text(&header["anonymizer"])).unwrap();
        let commitment = scope_commitment(
            &felt::parse(&self.address).unwrap(),
            &self.key(),
            &anonymizer,
            &name,
            Some(&nonce),
        );
        let mut payload = vec![
            json!("0x5ca1ab1e"),
            json!("0x3"),
            json!("0x0"),
            json!("0x1"),
            json!("0x1"),
            json!("0x1"),
            json!("0x3"),
            json!(fee_recipient),
            json!(STRK),
            json!("0x2a"),
            json!("0xb"),
            json!(felt::canonical(&anonymizer)),
            json!(format!("{:#x}", length + 1)),
            json!(felt::canonical(&commitment)),
        ];
        payload.extend(data.iter().cloned());
        let block = request["params"]["block_id"]["block_number"]
            .as_u64()
            .unwrap();
        let mut response = json!({"jsonrpc": "2.0", "id": request["id"], "result": {
            "l2_to_l1_messages": [{"from_address": self.pool, "to_address": "0x0", "payload": payload}],
            "proof": "cHJvb2Y=",
        }});
        bind_scripted_reply(&mut response, block);
        response
    }
}

/// The recorded quote exchange (fee 42 STRK at pool fee 0x2a), re-addressed to `id`.
pub(super) fn quote(id: u64) -> Value {
    let fixture: Value = serde_json::from_str(
        include_str!("../fixtures/extension-strk20-relay.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let mut reply = fixture["calls"][0]["reply"].clone();
    reply["id"] = json!(id);
    reply
}
