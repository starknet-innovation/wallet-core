module bramble_bundled_network_catalog {
  pure val g="https://wallet.nodes.starknet.org"
  pure val d="https://a.nodes.starknet.org"
  pure val alt="https://a.nodes.starknet.org/"
  pure val c="https://api.cartridge.gg"
  pure val key="https://rpc.example/key"
  pure val ids=["Mainnet","Sepolia"]
  type Net={id:str,chain:int,tokens:List[(str,int)],explorer:str,urls:List[str]}
  pure val main={id:"Mainnet",chain:1,tokens:[("STRK",3)],explorer:"main",urls:[g,d,c]}
  pure val sep={id:"Sepolia",chain:2,tokens:[("STRK",4)],explorer:"test",urls:[g,c]}
  type Asset={decoded:bool,rows:List[Net]}
  pure val bundles=Set([sep,main,main.with("chain",2)],[main.with("urls",[]),sep],[main.with("chain",2).with("urls",["https://"]),sep],[main],[main.with("chain",0),sep],[main.with("urls",[""]),sep],[main.with("tokens",[("STRK",0)]),sep])
  pure val bridged="0x053c91253bc9682c04929ca02ed00b3e423f6710d2ee7e0d5ebb06f3ecf368a8"
  type Raw={decoded:bool,tokens:List[(str,str,str)],logos:List[str]}
  pure val curated={decoded:true,tokens:[("SN_MAIN","USDC.e",bridged)],logos:["USDC"]}
  type Reg={tokens:List[(str,str,str)],logos:List[str],aliases:List[(str,str)]}
  type Slot=Cold | Ready(Reg)
  type Override=Absent | Url(str)
  type Sources=NoSources | Pair((List[str],str))
  type Answer=Idle | Lookup((str,Net)) | Clone((str,Override,Net)) | Owner((str,List[str],Sources)) | Both((List[Net],Reg))
  // Opaque content identities, not hashes. Build variants represent independent fixture/generator revisions.
  pure val names=["accounts.json", "common-passwords.txt", "multisig.json", "networks.json", "policy.json", "privacy.json", "token-registry.json", "BrambleTokens.generated.swift"]
  pure val paths=["core/generated/accounts.json", "core/generated/common-passwords.txt", "core/generated/multisig.json", "core/generated/networks.json", "core/generated/policy.json", "core/generated/privacy.json", "core/generated/token-registry.json", "ios/Bramble/DesignSystem/BrambleTokens.generated.swift"]
  type Build={compiled:str -> int, mobile:str -> int, fixtures:str -> int,policy:int,constants:int}
  pure val shipped=names.indices().mapBy(i=>i)
  pure val bytes=names.indices().fold(Map(),(m,i)=>m.put(names.nth(i),shipped.get(i)))
  pure val destinations=names.indices().fold(Map(),(m,i)=>m.put(paths.nth(i),shipped.get(i)))
  pure val aligned={compiled:bytes,mobile:destinations,fixtures:bytes,policy:1,constants:1}
  var build:Build
  val generated=names.indices().fold(Map(),(m,i)=>m.put(paths.nth(i),build.compiled.get(names.nth(i))))
  var src:Asset
  var raw:Raw
  var rows:List[Net] // empty iff unpublished; load always publishes exactly two
  var reg:Slot
  var answer:Answer // ghost: result of completed call
  var pending:bool // catalogs has evaluated its first argument
  pure def matching(xs:List[Net],n:str):List[Net]=xs.select(x=>x.id==n)
  pure def valid(x:Net):bool=x.chain>0 and x.urls.indices().forall(i=>Set(g,d,alt,c,key,"https://").contains(x.urls.nth(i))) and x.tokens.indices().forall(i=>x.tokens.nth(i)._2>0)
  pure def canLoad(s:Asset):bool=s.decoded and ids.indices().forall(i=>{val m=matching(s.rows,ids.nth(i))
    if(m.length()==0) false else valid(m.nth(0))})
  pure def load(s:Asset):List[Net]=[matching(s.rows,ids.nth(0)).nth(0),matching(s.rows,ids.nth(1)).nth(0)]
  val available=rows.length()>0 or canLoad(src)
  val published=if(rows.length()>0) rows else load(src)
  val regAvailable=reg!=Cold or raw.decoded
  val registryValue=match reg {Cold=>{tokens:raw.tokens,logos:raw.logos,aliases:[("USDC",bridged)]} | Ready(r)=>r}
  pure def prefix(o:Override):List[str]=match o {Absent=>[] | Url(u)=>[u]}
  pure def cloneNet(x:Net,o:Override):Net=x.with("urls",prefix(o).concat(x.urls))
  pure def witnesses(x:Net):List[str]=x.urls.select(u=>Set(d,alt,c).contains(u))
  pure def sources(x:Net,us:List[str]):Sources={val ws=witnesses(x)
    if(ws.length()==0) NoSources else {val ps=us.select(u=>u!=ws.nth(0))
    if(ps.length()==0) NoSources else Pair((ps,ws.nth(0)))}}
  action frame=all {src'=src,raw'=raw,build'=build}
  action networks_all=all {available,rows'=published,reg'=reg,frame,pending'=pending,answer'=Idle}
  action networks_info(network:str):bool=all {available,matching(published,network).length()>0,rows'=published,reg'=reg,frame,pending'=pending,answer'=Lookup((network,matching(published,network).nth(0)))}
  action networks_registry=all {regAvailable,reg'=Ready(registryValue),rows'=rows,frame,pending'=pending,answer'=Idle}
  action networks_with_rpc_override(network:str,rpc_override:Override):bool=all {available,matching(published,network).length()>0,rows'=published,reg'=reg,frame,pending'=pending,answer'=Clone((network,rpc_override,cloneNet(matching(published,network).nth(0),rpc_override)))}
  action networks_owner_sources(network:str,rpc_urls:List[str]):bool=all {available,matching(published,network).length()>0,rows'=published,reg'=reg,frame,pending'=pending,answer'=Owner((network,rpc_urls,sources(matching(published,network).nth(0),rpc_urls)))}
  action networks_catalogs=all {available,rows'=published,reg'=reg,frame,pending'=true,answer'=Idle}
  action finishCatalogs=all {pending,regAvailable,rows'=rows,reg'=Ready(registryValue),frame,pending'=false,answer'=Both((rows,registryValue))}
  action install(s:Asset,r:Raw,b:Build):bool=all {src'=s,raw'=r,build'=b,rows'=[],reg'=Cold,pending'=false,answer'=Idle}
  action init={nondet s=bundles.oneOf()
    nondet ok=Set(true,false).oneOf()
    nondet r=Set(curated,curated.with("decoded",false),curated.with("tokens",[("other","?","0"),("other","?","0")])).oneOf()
    nondet b=Set(aligned,aligned.with("constants",2),aligned.with("mobile",destinations.put(paths.nth(7),9)),aligned.with("fixtures",bytes.put("networks.json",9))).oneOf()
    install({rows:s,decoded:ok},r,b)}
  action step=any {networks_all,networks_registry,networks_catalogs,finishCatalogs,
    all {available,nondet n=Set("Mainnet","Sepolia").oneOf()
      any {networks_info(n),{nondet o=Set(Absent,Url(""),Url(key),Url(g),Url("http://bad")).oneOf()
        networks_with_rpc_override(n,o)}, {nondet us=Set([], [d], [c], [alt,d], [key,g,d], ["","",d], [g,c]).oneOf()
        networks_owner_sources(n,us)}}}}
  /// Missing destinations or changed payloads ship a different mobile catalog.
  invariant inventory_matches_mobile:bool=generated==build.mobile
  /// Catalog fixtures must exercise the same bytes as production.
  invariant fixture_parity:bool=Set("accounts.json","networks.json","multisig.json","token-registry.json").forall(f=>build.fixtures.get(f)==build.compiled.get(f))
  /// Compiled policy settings must match the shipped policy tuple.
  invariant policy_parity:bool=build.policy==build.constants
  /// An invalid or incomplete asset must not become visible.
  invariant publication_valid:bool=(rows.length()==0 or canLoad(src)) and (reg==Cold or raw.decoded)
  /// Selecting a later duplicate can route callers to the wrong catalog.
  invariant first_supported_rows:bool=rows.length()==0 or (rows.length()==2 and rows.indices().forall(i=>rows.nth(i)==matching(src.rows,ids.nth(i)).nth(0)))
  /// A wrong chain ID or missing default STRK token makes the wallet target the wrong chain or balance.
  invariant canonical_networks:bool=rows.indices().forall(i=>{val x=rows.nth(i)
    x.chain==i+1 and x.tokens.indices().exists(j=>x.tokens.nth(j)._1=="STRK")})
  /// Gateway-specific refusal handling depends on the first bundled endpoint identifying the gateway.
  invariant gateway_first:bool=rows.indices().forall(i=>{val us=rows.nth(i).urls
    if(us.length()==0) false else us.nth(0)==g})
  /// A lookup of the wrong network can return testnet metadata for real funds.
  invariant requested_metadata:bool=match answer {Lookup(p)=>p._2==matching(src.rows,p._1).nth(0) | _=>true}
  /// Applying an override must not change token, explorer or chain metadata.
  invariant clone_metadata:bool=match answer {Clone(p)=>{val b=matching(rows,p._1).nth(0)
    p._3.with("urls",b.urls)==b} | _=>true}
  /// Dropping or reordering endpoints breaks transport failover.
  invariant clone_failover:bool=match answer {Clone(p)=>p._3.urls==prefix(p._2).concat(matching(rows,p._1).nth(0).urls) | _=>true}
  /// Registry readers need the embedded rows and logos with the compiled aliases.
  invariant registry_origin:bool=match reg {Ready(r)=>r.tokens==raw.tokens and r.logos==raw.logos and r.aliases==[("USDC",bridged)] | Cold=>true}
  /// An alias absent from the curated deployments cannot vouch for a token.
  invariant alias_curated:bool=match reg {Ready(r)=>r.tokens.indices().exists(i=>r.tokens.nth(i)==("SN_MAIN","USDC.e",bridged)) | Cold=>true}
  /// Both catalog references must identify published records.
  invariant paired_catalogs:bool=match answer {Both(p)=>p._1==rows and reg==Ready(p._2) and rows.length()==2 | _=>true}
  /// Wrong witness selection or removal changes the evidence used for ownership.
  invariant ordered_sources:bool=match answer {Owner(p)=>{val w=witnesses(matching(rows,p._1).nth(0))
    match p._3 {NoSources=>if(w.length()==0) true else p._2.indices().forall(i=>p._2.nth(i)==w.nth(0)) | Pair(v)=>w.length()>0 and v._2==w.nth(0) and v._1.length()>0 and v._1==p._2.select(u=>u!=v._2)}} | _=>true}
  /// Without custom configuration both proof sources should be Foundation-operated.
  invariant bundled_pair_operators:bool=match answer {Owner(p)=>match p._3 {Pair(v)=>p._2!=matching(rows,p._1).nth(0).urls or v._1.indices().forall(i=>Set(g,d,alt,c).contains(v._1.nth(i))) | _=>true} | _=>true}
  /// A registry decode error prevents completion after network publication.
  observation partial_catalog:bool=pending and not(raw.decoded)
  /// Registry can be published independently of networks.
  observation registry_alone:bool=reg!=Cold and rows.length()==0
  /// A typed but inconsistent registry was accepted.
  observation unchecked_registry:bool=reg!=Cold and raw.tokens!=curated.tokens
  /// A prefixed but hostless URL passes validation.
  observation hostless_bundle:bool=if(rows.length()==0) false else rows.nth(0).urls==["https://"]
  /// An empty bundled transport list passes validation.
  observation empty_bundle:bool=if(rows.length()==0) false else rows.nth(0).urls==[]
  /// Without an override the cloned endpoints stay bundled.
  observation plain_clone:bool=match answer {Clone(p)=>p._2==Absent | _=>false}
  /// An empty override becomes the preferred transport.
  observation empty_override:bool=match answer {Clone(p)=>p._2==Url("") | _=>false}
  /// Override and bundled first endpoint may be identical.
  observation duplicate_first:bool=match answer {Clone(p)=>if(p._3.urls.length()>1) p._3.urls.nth(0)==p._3.urls.nth(1) else false | _=>false}
  /// A private endpoint is retained in the returned clone.
  observation private_override:bool=match answer {Clone(p)=>p._2==Url(key) | _=>false}
  /// The requested network has no direct witness.
  observation no_witness:bool=match answer {Owner(p)=>witnesses(matching(rows,p._1).nth(0)).length()==0 | _=>false}
  /// Removing witness matches leaves no primary.
  observation no_primary:bool=match answer {Owner(p)=>p._3==NoSources and witnesses(matching(rows,p._1).nth(0)).length()>0 | _=>false}
  /// Two different strings for one node survive source selection.
  observation same_host_pair:bool=match answer {Owner(p)=>p._3==Pair(([alt],d)) | _=>false}
  /// Primary duplicates survive witness removal.
  observation duplicate_primary:bool=match answer {Owner(p)=>p._3==Pair((["",""],d)) | _=>false}
  /// The caller obtained both catalogs together.
  observation catalogs_returned:bool=match answer {Both(_)=>true | _=>false}
}
