module wallet_token_preferences {
  // Single synchronous caller. Only the harness retains the last arguments;
  // there is no core cache, IO, or preference store in catalog.rs.
  type Id = Mainnet | Sepolia
  type Token = {address: str, symbol: str, name: str, decimals: int}
  type Net = {network: Id, chain_id: str, explorer_base_url: str, name: str, rpc_urls: List[str], tokens: List[Token]}
  type Entry = {metadata: Token, network_id: str}
  type Registry = {tokens: List[Entry], logos: List[str], aliases: List[{symbol: str, addresses: List[str]}]}
  type Catalogs = {networks: List[Net], registry: Registry}
  type Answer = Missing | Found(Net)
  pure def network_info(networks: List[Net], network: Id): Answer =
    networks.foldl(Missing, (r,n) => if (r == Missing and n.network == network) Found(n) else r)
  // Debug field values, not the rendered Rust punctuation.
  type Field = IdField(Id) | Chain(str) | Explorer(str) | Name(str) | Tokens(List[Token]) | Endpoints(List[str])
  pure def fmt(n: Net): List[Field] = [IdField(n.network),Chain(n.chain_id),Explorer(n.explorer_base_url),Name(n.name),Tokens(n.tokens)]
  // Owned vectors clone their elements in order. Strings are immutable values here.
  pure def cloneToken(t: Token): Token = {address:t.address, decimals:t.decimals, name:t.name, symbol:t.symbol}
  pure def cloneNetwork(n: Net): Net = {
    network:n.network, chain_id:n.chain_id, explorer_base_url:n.explorer_base_url, name:n.name,
    rpc_urls:n.rpc_urls.foldl([], (xs,url)=>xs.append(url)),
    tokens:n.tokens.foldl([], (xs,t)=>xs.append(cloneToken(t)))
  }
  pure def cloneEntry(e: Entry): Entry = {metadata:cloneToken(e.metadata), network_id:e.network_id}
  type Alias = {symbol:str, addresses:List[str]}
  pure def cloneAlias(a: Alias): Alias = {symbol:a.symbol, addresses:a.addresses.foldl([], (xs,v)=>xs.append(v))}
  pure def cloneRegistry(r: Registry): Registry = {
    tokens:r.tokens.foldl([], (xs,e)=>xs.append(cloneEntry(e))),
    logos:r.logos.foldl([], (xs,v)=>xs.append(v)),
    aliases:r.aliases.foldl([], (xs,a)=>xs.append(cloneAlias(a)))
  }
  // Catalogs copies the two borrows, not the contents of the referents.
  pure def copyCatalogs(c: Catalogs): Catalogs = {networks:c.networks, registry:c.registry}
  pure def equal(x: a,y: a): bool = x == y
  pure val default_registry: Registry = {tokens: [], logos: [], aliases: []}
  pure def token(address: str,symbol: str,name: str,decimals: int): Token = {address:address,symbol:symbol,name:name,decimals:decimals}
  pure val eth = token("0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7","ETH","Ether",18)
  pure val strk = token("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d","STRK","Starknet Token",18)
  pure val usdc = token("0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb","USDC","USD Coin",6)
  // Chain identifiers and catalog names represented by symbolic spellings.
  pure def network(id: Id,tokens: List[Token]): Net = {network:id,chain_id:if(id==Mainnet) "main-chain" else "test-chain",name:if(id==Mainnet) "mainnet" else "sepolia",tokens:tokens,explorer_base_url:"https://starkscan.co",rpc_urls:[]}
  pure val main = network(Mainnet,[eth,strk])
  pure val testnet = network(Sepolia,[strk])
  pure val networks = [main,testnet]
  pure val registry: Registry = {tokens:[eth,strk,usdc].foldl([], (xs,t)=>xs.append({metadata:t,network_id:"SN_MAIN"})),logos:[strk.address],aliases:[]}
  pure val keyed = {...main,rpc_urls:["endpoint-with-key"]}
  pure val malformed = {...keyed,chain_id:"test-chain",tokens:[token("?","ETH","Other",255)]}
  pure val bridged = {...registry,aliases:[{symbol:"USDC",addresses:["bridged-USDC"]}]}
  pure def catalogDebug(c: Catalogs): { networks: List[List[Field]], registry: Registry } = {networks:c.networks.foldl([], (xs,n)=>xs.append(fmt(n))),registry:c.registry}
  pure val unusual: Registry = {tokens:[{metadata:eth,network_id:"?"}],logos:["?"],aliases:[{symbol:"?",addresses:["?"]}]}
  type Sample = {catalog:Catalogs, wanted:Id}
  type Call = Idle | Supplied(Sample)
  var call: Call
  action init = call' = Idle
  action supply(c: Catalogs, wanted: Id): bool = call' = Supplied({catalog:c,wanted:wanted})
  action step = {
    nondet ns = Set([], [main], networks,[keyed,main],[main,keyed],[malformed,main],[testnet,malformed]).oneOf()
    nondet r = Set(default_registry,registry,bridged,unusual).oneOf()
    nondet id = Set(Mainnet,Sepolia).oneOf()
    supply({networks:ns,registry:r},id)
  }
  pure def result(s: Sample): Answer = network_info(s.catalog.networks,s.wanted)
  pure def matches(s: Sample): Set[int] = s.catalog.networks.indices().filter(i=>s.catalog.networks.nth(i).network==s.wanted)
  /// A fabricated fallback, missed match or later duplicate can select the wrong wallet endpoints.
  invariant first_supplied_match: bool = match call { Idle => true | Supplied(s) => {
    val ix = matches(s)
    match result(s) { Missing => ix == Set() | Found(n) => ix.exists(i=>s.catalog.networks.nth(i)==n and ix.forall(j=>i<=j)) }
  }}
  /// Debug must not disclose the endpoint field, even when the caller can read it from a clone.
  invariant debug_omits_endpoints: bool = match call {Idle=>true | Supplied(s)=>s.catalog.networks.indices().forall(i=>{
    val n = s.catalog.networks.nth(i)
    val ds = catalogDebug(s.catalog).networks.nth(i)
    not(ds.indices().exists(j=>ds.nth(j)==Endpoints(n.rpc_urls)))
  })}
  /// Copying the borrowed pair must not substitute a different registry or network slice.
  invariant borrowed_pair_preserved: bool = match call {Idle=>true | Supplied(s)=>{
    val copy = copyCatalogs(s.catalog)
    copy.networks==s.catalog.networks and copy.registry==s.catalog.registry
  }}
  /// Owned registry and network clones preserve metadata and vector order.
  invariant owned_clones_preserved: bool = match call {Idle=>true | Supplied(s)=>{
    val ns = s.catalog.networks
    cloneRegistry(s.catalog.registry)==s.catalog.registry and
    ns.indices().forall(i=>cloneNetwork(ns.nth(i))==ns.nth(i))
  }}
  /// A cloned network must retain even fields that do not appear in debug output.
  invariant rpc_distinguishes_records: bool = match call {Idle=>true | Supplied(s)=>{
    val ns = s.catalog.networks
    ns.indices().forall(i=>ns.indices().forall(j=>ns.nth(i).rpc_urls != ns.nth(j).rpc_urls implies not(equal(cloneNetwork(ns.nth(i)),ns.nth(j)))))
  }}
  /// A registry using an unknown network spelling cannot reliably attribute its token (mainnet-only entries in this domain).
  invariant registry_network_spelling: bool = match call {Idle=>true | Supplied(s)=>s.catalog.registry.tokens.indices().forall(i=>s.catalog.registry.tokens.nth(i).network_id=="SN_MAIN")}
  /// An invalid logo key or orphan alias cannot identify the intended curated symbol.
  invariant registry_conventions: bool = match call {Idle=>true | Supplied(s)=>{
    val r = s.catalog.registry
    r.logos.indices().forall(i=>Set(eth.address,strk.address,usdc.address).contains(r.logos.nth(i))) and
    r.aliases.indices().forall(i=>r.tokens.indices().exists(j=>r.tokens.nth(j).metadata.symbol==r.aliases.nth(i).symbol))
  }}
  /// An empty supplied slice has no built-in fallback.
  observation empty_catalog_miss: bool = match call {Idle=>false | Supplied(s)=>s.catalog.networks==[] and result(s)==Missing}
  /// A populated slice can still lack the requested ID.
  observation absent_network: bool = match call {Idle=>false | Supplied(s)=>s.catalog.networks!=[] and result(s)==Missing}
  /// The first entry can satisfy a unique lookup.
  observation head_match: bool = match call {Idle=>false | Supplied(s)=>matches(s)==Set(0) and result(s)!=Missing}
  /// A nonmatching prefix is skipped.
  observation later_match: bool = match call {Idle=>false | Supplied(s)=>matches(s)==Set(1) and result(s)!=Missing}
  /// The earlier of two conflicting records is visible to the caller.
  observation shadowed_duplicate: bool = match call {Idle=>false | Supplied(s)=>matches(s).size()>1 and result(s)==Found(s.catalog.networks.nth(0))}
  /// No validation strips malformed token or chain metadata from a matching record.
  observation malformed_returned: bool = match call {Idle=>false | Supplied(s)=>result(s)==Found(malformed)}
  /// A caller can retrieve a credential-bearing endpoint, despite debug redaction.
  observation keyed_record_visible: bool = match call {Idle=>false | Supplied(s)=>result(s)==Found(keyed)}
  /// An explicitly defaulted registry starts with all three vectors empty.
  observation empty_registry: bool = match call {Idle=>false | Supplied(s)=> s.catalog.registry.tokens==[] and s.catalog.registry.logos==[] and s.catalog.registry.aliases==[]}
  /// The borrowed registry can include a recognized symbol's alternate deployment.
  observation alternate_deployment_supplied: bool = match call {Idle=>false | Supplied(s)=>s.catalog.registry==bridged}
  /// Caller-supplied aliases and logos need not satisfy the documented conventions.
  observation unconventional_registry: bool = match call {Idle=>false | Supplied(s)=>s.catalog.registry==unusual}
}
