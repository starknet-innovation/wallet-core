module wallet_feature_flag_refresh {
  // Immutable exports. The only changing state is the last value seen by a reader.
  type Mode = Toggle | KillOnly
  type Flag = { key: str, enabled: bool, remote: Mode, local_override: bool }
  type Catalog = List[Flag]
  type Keys = List[(str, str)]
  type Policy = {catalog: Catalog, channel: str, url: str, trusted_keys: Keys,
    refresh_ms: int, max_document_bytes: int, state_file: str, bucket_file: str}

  pure val BUNDLED_FLAGS: Catalog = [
    {key: "pq.accounts", enabled: false, remote: Toggle, local_override: false},
    {key: "swap.enabled", enabled: true, remote: KillOnly, local_override: false}]
  pure val TRUSTED_FLAG_KEYS: Keys = [("flags-2026-11", "csWr6YeIUsfNZ6XqC18YIG9wpkcMYNMLkdhUqrP0Az8")]
  pure val FEATURE_FLAG_URL = "https://flags.bramble.fi/v1/production.json"
  pure val FLAG_POLICY: Policy = {catalog: BUNDLED_FLAGS, channel: "production", url: FEATURE_FLAG_URL,
    trusted_keys: TRUSTED_FLAG_KEYS, refresh_ms: 30 * 60000, max_document_bytes: 16 * 1024,
    state_file: "feature-flags.json", bucket_file: "feature-flag-bucket.json"}

  type Sample = Unread | Flags(Catalog) | Publishers(Keys) | Endpoint(str) | Configuration(Policy)
  var seen: Sample
  action init = seen' = Unread
  action step = any { seen' = Flags(BUNDLED_FLAGS), seen' = Publishers(TRUSTED_FLAG_KEYS),
    seen' = Endpoint(FEATURE_FLAG_URL), seen' = Configuration(FLAG_POLICY) }

  val catalogs = match seen { | Flags(c) => Set(c) | Configuration(p) => Set(p.catalog) | _ => Set() }
  val rings = match seen { | Publishers(k) => Set(k) | Configuration(p) => Set(p.trusted_keys) | _ => Set() }
  val urls = match seen { | Endpoint(u) => Set(u) | Configuration(p) => Set(p.url) | _ => Set() }
  val policies = match seen { | Configuration(p) => Set(p) | _ => Set() }
  /// A reordered or extended catalog would disagree with the extension's ordered keys.
  invariant extension_order: bool = catalogs.forall(c => c.length() == 2 and c.nth(0).key == "pq.accounts" and c.nth(1).key == "swap.enabled")
  /// A different swap default or mode would advertise the wrong authority to the publisher.
  invariant swap_shipped_kill_only: bool = catalogs.forall(c => c.indices().exists(i => {
    val f = c.nth(i)
    f.key == "swap.enabled" and f.enabled and f.remote == KillOnly }))
  /// Quantum protection must not be exposed by default or lose its remote toggle.
  invariant quantum_opt_in: bool = catalogs.forall(c => c.indices().exists(i => {
    val f = c.nth(i)
    f.key == "pq.accounts" and not(f.enabled) and f.remote == Toggle }))
  /// Local overrides would let mobile diverge from the publisher's decision.
  invariant no_local_overrides: bool = catalogs.forall(c => c.indices().forall(i => not(c.nth(i).local_override)))
  /// An incorrect key or key id could prevent the wallet from recognizing its publisher.
  invariant pinned_publisher: bool = rings.forall(k => k == [("flags-2026-11", "csWr6YeIUsfNZ6XqC18YIG9wpkcMYNMLkdhUqrP0Az8")])
  /// A different URL could direct mobile to a different document.
  invariant production_document: bool = urls.forall(u => u == "https://flags.bramble.fi/v1/production.json")
  /// Changing either budget can cause excess traffic or rejection of legitimate documents.
  invariant refresh_limits: bool = policies.forall(p => p.refresh_ms == 1800000 and p.max_document_bytes == 16384)
  /// A different channel or cache filename would disconnect this policy from production state.
  invariant production_storage: bool = policies.forall(p => p.channel == "production" and p.state_file == "feature-flags.json" and p.bucket_file == "feature-flag-bucket.json")
  /// The caller obtained the ordered two-flag catalog directly.
  observation bundled_catalog_available: bool = match seen { | Flags(c) => c.length() == 2 | _ => false }
  /// The caller obtained the bundled publisher binding directly.
  observation publisher_binding_available: bool = match seen { | Publishers(k) => k.length() == 1 | _ => false }
  /// The caller obtained the production document location directly.
  observation endpoint_available: bool = match seen { | Endpoint(u) => u == "https://flags.bramble.fi/v1/production.json" | _ => false }
  /// The complete production policy was returned with both its catalog and trust list.
  observation policy_available: bool = policies.exists(p => p.catalog.length() == 2 and p.trusted_keys.length() == 1)
}
