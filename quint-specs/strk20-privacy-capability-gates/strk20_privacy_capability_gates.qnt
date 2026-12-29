module strk20_privacy_capability_gates {
  type Caps = Set[str]
  pure val writes=Set("Register","Shield","SendPrivately","Unshield")
  pure val privacy_capabilities:Caps=Set()
  pure val cores=Set(0,1)
  pure val networks=Set("Mainnet","Sepolia")
  pure val readings=Set("Idle","Loading","Registered","Unregistered","Failed","Unconfigured","OtherWallet")
  type Funding = Unloaded | Zero | Positive
  type Profile = Debug | Testing | Release
  type Endpoint = Absent | Generated | URL(str)
  type OverrideResult = NoAttempt | Installed | OverrideUnavailable | InvalidOverride
  type Phase = Tap | Waiting | After
  pure def of_action(a:str):str = if(a=="Register") "Register" else if(a=="Deposit") "Shield" else if(a=="Withdraw") "Unshield" else "SendPrivately"
  pure def from_callset(kind:str):str=of_action(kind)
  pure def from_spend(kind:str):str=if(kind=="PrivateSend") "SendPrivately" else "Unshield"
  pure def strk20_capabilities(cs:int -> Caps,core:int):Caps=cs.get(core)
  pure def strk20_allows(cs:int -> Caps,core:int,write:str):bool=strk20_capabilities(cs,core).contains(write)
  pure def require_strk20(cs:int -> Caps,core:int,write:str):str=if(strk20_allows(cs,core,write)) "Ok" else "InvalidInput: unsupported STRK20 action"
  pure def privacy_configured(network:str):bool=network=="Mainnet"
  pure def privacy_discovery_url(table:str -> Endpoint,network:str):Endpoint=if(not(privacy_configured(network))) Absent else if(table.get(network)==Absent) Generated else table.get(network)
  // Representative URL validation classes, not a string parser.
  pure def valid(url:Endpoint):bool=Set(URL("https://a.example"),URL("https://b.example/v1")).contains(url)
  pure def effective(network:str,reading:str):str=if(privacy_configured(network)) reading else "Unconfigured"
  pure def waiting(r:str):bool=Set("Loading","Idle").contains(r)
  pure def shield_tile(network:str,deployment:str,strk_funded:Funding,reading:str):str={ val r=effective(network,reading) if(r=="OtherWallet") r else if(r=="Registered") "Ready" else if(deployment!="Undeployed") "Activate" else if(strk_funded==Zero) "FundFirst" else "DeployFirst" }
  pure def receive_pool_notice(deployment:str,strk_funded:Funding,reading:str):str=if(reading!="Unregistered") "Hidden" else if(strk_funded!=Positive) "FundFirst" else if(deployment=="Undeployed") "DeployFirst" else "Register"
  pure def privacy_entry(network:str,deployment:str,strk_funded:Funding,reading:str,after_read:bool):str={
    val r=effective(network,reading)
    if(r=="Unconfigured") "Network" else if(r=="OtherWallet") r else if(deployment=="Unknown") "CheckDeployment" else if(deployment=="Undeployed" and r!="Registered") { if(waiting(r) and not(after_read)) "Discovering" else if(strk_funded==Zero) "Fund" else "Deploy" } else if(r=="Registered") {if(privacy_capabilities.contains("Shield")) "Shield" else "Unsupported"} else if(r=="Unregistered") {if(privacy_capabilities.contains("Register")) "Activate" else "Unsupported"} else if(after_read) "Service" else "Discovering"
  }
  pure def home_private_row(network:str,reading:str):str={val r=effective(network,reading) if(r=="Unconfigured") "NotOnThisNetwork" else if(Set("OtherWallet","Failed").contains(r)) "Retry" else "None"}
  pure def privacy_status(network:str,reading:str):str={val r=effective(network,reading) if(r=="OtherWallet") r else if(waiting(r)) "Refreshing" else if(Set("Failed","Unconfigured").contains(r)) "Unavailable" else "Current"}
  type Data = Missing | Loaded({network:str, registered:bool, balances:str -> int})
  type Line = Label(str) | Amount(int)
  pure val tokens=Set("STRK","ETH")
  pure def amount(network:str,token_address:str,state:Data):int=match state { | Missing=>0 | Loaded(d)=>if(d.network==network and token_address!="malformed" and d.balances.keys().contains(token_address)) d.balances.get(token_address) else 0 }
  pure def private_line(network:str,deployment:str,reading:str,token_address:str,state:Data):Line={ val r=effective(network,reading) if(r=="Unconfigured") Label("Unavailable") else if(r=="OtherWallet") Label(r) else if(r=="Registered") Amount(amount(network,token_address,state)) else if(deployment=="Undeployed") Label("Shield") else if(r=="Failed") Label("Unavailable") else if(waiting(r)) Label("Discovering") else Label("RegisterToStart") }
  pure def token_detail_privacy(network:str,deployment:str,reading:str,token_address:str,state:Data):(Line,str)={ val r=effective(network,reading)
    val summary=if(r=="Registered") Amount(amount(network,token_address,state)) else Label(if(r=="Unconfigured") "NotOnThisNetwork" else if(r=="OtherWallet") r else if(r=="Failed" and deployment!="Undeployed") "Retry" else if(r=="Unregistered") "RegisterToStart" else "None")
    (summary,if(Set("OtherWallet","Unconfigured").contains(r)) "None" else if(r=="Registered") "ShieldUnshield" else if(deployment=="Undeployed") "Shield" else if(r=="Failed") "None" else if(deployment=="Deployed" and r=="Unregistered") "ShieldFirst" else "GoPrivate") }
  pure def eligible(reading:str,state:Data,hidden:Set[str]):Set[str]=match state { | Missing=>Set() | Loaded(d)=>if(reading=="Registered" and d.registered) d.balances.keys().filter(t=>t=="malformed" or not(hidden.contains(t))) else Set() }
  pure def shielded_balances_included(reading:str,state:Data,hidden_token_addresses:Set[str]):bool=match state { | Missing=>false | Loaded(d)=>eligible(reading,state,hidden_token_addresses).exists(t=>d.balances.get(t)!=0) }
  pure def unified_home_balances(network:str,visible:str -> int,hidden_token_addresses:Set[str],reading:str,state:Data):str -> int={ val extra=match state { | Missing=>Set() | Loaded(d)=>if(d.network==network) eligible(reading,state,hidden_token_addresses).intersect(tokens) else Set() }
    visible.keys().union(extra).mapBy(t=>(if(visible.keys().contains(t)) visible.get(t) else 0)+(if(extra.contains(t)) amount(network,t,state) else 0)) }
  type Gate={core:int,actions:Set[str],caps:Caps,required:Caps,allowed:bool}
  type Ui={network:str,deployment:str,funding:Funding,reading:str,answer:str}
  type Rows={network:str,data:Data,reading:str,hidden:Set[str],visible:str -> int,totals:str -> int,line:Line,summary:Line}
  // Last accepted table update captures its argument and the other network's prior value.
  type ConfigCase = Malformed | Bundle({known:bool,ohttp:bool,service:bool,pool:bool,attempts:int})
  type RouteLoad = Panicked | Routes({included:bool,attempts:int})
  pure def load(c:ConfigCase):RouteLoad=match c { | Malformed=>Panicked | Bundle(b)=>Routes({included:b.known and not(b.ohttp) and b.service and b.pool, attempts:if(b.attempts<1) 1 else b.attempts}) }
  type State={config:ConfigCase,loaded:RouteLoad,advertised:Caps,lastNet:str,lastUrl:Endpoint,priorTable:str -> Endpoint,profile:Profile,caps:int -> Caps,prior:int -> Caps,target:int,installed:Caps,table:str -> Endpoint,phase:str -> Phase,readStarted:bool,wasStarted:bool,overrideResult:OverrideResult,gate:Gate,ui:Ui,rows:Rows,restored:bool,cleared:bool,plan:Endpoint,source:Endpoint}
  var s:State
  pure def applyCaps(x:State,core:int,capabilities:Caps):State={...x,caps:x.caps.set(core,capabilities),prior:x.caps,target:core,installed:capabilities}
  action CoreState_default(core:int):bool=s'=applyCaps(s,core,privacy_capabilities)
  action WalletCore_debug_set_privacy_capabilities(core:int,capabilities:Caps):bool=all {s.profile!=Release,s'=applyCaps(s,core,capabilities)}
  action testing_set_capabilities(core:int,capabilities:Caps):bool=all {s.profile==Testing,s'=applyCaps(s,core,capabilities)}
  pure def canOverride(n:str,url:Endpoint):bool=url==Absent or (privacy_configured(n) and valid(url))
  action set_privacy_discovery_override(network:str,url:Endpoint,origin:str):bool=all {
    Set("LaunchArg","Environment").contains(origin),
    // config::set_override handles release and late calls as explicit refusals.
    val result = if (s.profile == Release or s.readStarted) OverrideUnavailable
                 else if (canOverride(network,url)) Installed else InvalidOverride
    s'={...s,overrideResult:result,wasStarted:s.readStarted,priorTable:s.table,lastNet:network,lastUrl:url,
        table:if (result == Installed) s.table.set(network,url) else s.table,
        restored:s.restored or (result == Installed and s.table.get(network)!=Absent and url==Absent),
        cleared:s.cleared or (result == Installed and not(privacy_configured(network)) and url==Absent)}
  }
  action checkWrite(core:int,write:str):bool=all {strk20_allows(s.caps,core,write),s'=s}
  pure def checkBatch(x:State,core:int,actions:Set[str]):Gate={core:core,actions:actions,caps:x.caps.get(core),required:actions.map(of_action),allowed:actions.forall(a=>require_strk20(x.caps,core,of_action(a))=="Ok")}
  action review(core:int,actions:Set[str]):bool=s'={...s,gate:checkBatch(s,core,actions)}
  action queryEntry(network:str,deployment:str,strk_funded:Funding,reading:str,after_read:bool):bool=all {
    after_read == (s.phase.get(network)==After),
    val answer=privacy_entry(network,deployment,strk_funded,reading,after_read)
    s'={...s,advertised:privacy_capabilities,ui:{network:network,deployment:deployment,funding:strk_funded,reading:reading,answer:answer},phase:s.phase.set(network,if(answer=="Discovering") Waiting else Tap)} }
  action prepare(network:str):bool=all {privacy_configured(network),s'={...s,plan:privacy_discovery_url(s.table,network),source:s.table.get(network)}}
  action runRead(network:str):bool=all {privacy_configured(network),s'={...s,readStarted:true,phase:s.phase.set(network,After)}}
  action render(network:str,deployment:str,reading:str,t:str,data:Data,visible:str -> int,hidden:Set[str]):bool=s'={...s,rows:{network:network,data:data,reading:reading,hidden:hidden,visible:visible,totals:unified_home_balances(network,visible,hidden,reading,data),line:private_line(network,deployment,reading,t,data),summary:token_detail_privacy(network,deployment,reading,t,data)._1}}
  pure val defaults=cores.mapBy(i=>privacy_capabilities)
  action inspectConfig(c:ConfigCase):bool=s'={...s,config:c,loaded:load(c)}
  action start(p:Profile):bool=s'={config:Bundle({known:true,ohttp:false,service:true,pool:true,attempts:1}),loaded:Routes({included:true,attempts:1}),advertised:privacy_capabilities,priorTable:networks.mapBy(n=>Absent),lastNet:"Mainnet",lastUrl:Absent,profile:p,caps:defaults,prior:defaults,target:0,installed:Set(),table:networks.mapBy(n=>Absent),phase:networks.mapBy(n=>Tap),readStarted:false,wasStarted:false,overrideResult:NoAttempt,gate:{core:0,actions:Set(),caps:Set(),required:Set(),allowed:true},ui:{network:"Mainnet",deployment:"Unknown",reading:"Idle",funding:Unloaded,answer:"CheckDeployment"},rows:{network:"Mainnet",data:Missing,reading:"Idle",hidden:Set(),visible:Map(),totals:Map(),line:Label("Discovering"),summary:Label("None")},restored:false,cleared:false,plan:Absent,source:Absent}
  action init={nondet p=Set(Debug,Release,Testing).oneOf() start(p)}
  pure val batches=Set(Set("Register"),Set("Deposit"),Set("Transfer"),Set("OpenTransfer"),Set("Invoke"),Set("ShadowInvoke"),Set("Withdraw"),Set("Withdraw","Invoke"),Set("Register","Deposit"))
  pure val deployments=Set("Unknown","Deployed","Undeployed")
  action step=any {
    nondet c=Set(Malformed,Bundle({known:true,ohttp:true,service:true,pool:true,attempts:1}),Bundle({known:false,ohttp:false,service:true,pool:true,attempts:2}),Bundle({known:true,ohttp:false,service:false,pool:true,attempts:0}),Bundle({known:true,ohttp:false,service:true,pool:false,attempts:1}),Bundle({known:true,ohttp:false,service:true,pool:true,attempts:0})).oneOf() inspectConfig(c),
    nondet c=cores.oneOf() CoreState_default(c),
    all {s.profile!=Release,nondet c=cores.oneOf() nondet bits=writes.powerset().oneOf() WalletCore_debug_set_privacy_capabilities(c,bits)},
    all {s.profile==Testing,nondet c=cores.oneOf() nondet bits=writes.powerset().oneOf() testing_set_capabilities(c,bits)},
    nondet c=cores.oneOf() nondet w=writes.oneOf() checkWrite(c,w),
    nondet c=cores.oneOf() nondet k=Set("Register","Deposit","Transfer","Withdraw").oneOf() checkWrite(c,from_callset(k)),
    nondet c=cores.oneOf() nondet k=Set("PrivateSend","Unshield").oneOf() checkWrite(c,from_spend(k)),
    nondet c=cores.oneOf() nondet a=batches.oneOf() review(c,a),
    all {nondet o=Set("LaunchArg","Environment","Other").oneOf() all {Set("LaunchArg","Environment").contains(o),nondet n=networks.oneOf() nondet u=Set(Absent,URL("https://a.example"),URL("https://b.example/v1"),URL("http"),URL("credentials"),URL("query"),URL("fragment"),URL("backslash"),URL("whitespace"),URL("trailing slash"),URL("oversize")).oneOf() set_privacy_discovery_override(n,u,o)}},
    nondet n=networks.oneOf() prepare(n),nondet n=networks.oneOf() runRead(n),
    nondet n=networks.oneOf() nondet after=Set(false,true).oneOf() all {after==(s.phase.get(n)==After),nondet d=deployments.oneOf() nondet f=Set(Unloaded,Zero,Positive).oneOf() nondet r=readings.oneOf() queryEntry(n,d,f,r,after)},
    nondet n=networks.oneOf() nondet d=deployments.oneOf() nondet r=readings.oneOf() nondet t=Set("STRK","ETH","malformed").oneOf() nondet h=tokens.powerset().oneOf() nondet v=Set(Map("ETH"->1),Map("STRK"->2),Map()).oneOf() nondet data=Set(Missing,Loaded({network:"Mainnet",registered:true,balances:Map("ETH"->5,"STRK"->0)}),Loaded({network:"Sepolia",registered:true,balances:Map("STRK"->3)}),Loaded({network:"Mainnet",registered:false,balances:Map("malformed"->1)})).oneOf() render(n,d,r,t,data,v,h)
  }
  /// An override must neither enable another wallet nor install only part of the new record.
  invariant isolated_wallets:bool=cores.forall(c=>strk20_capabilities(s.caps,c)==(if(c==s.target) s.installed else s.prior.get(c)))
  /// Release wallets cannot gain disabled capabilities.
  invariant production_defaults:bool=s.profile!=Release or cores.forall(c=>s.caps.get(c) == Set())
  /// Wallet-local overrides must not change the version advertisement used by entry points.
  invariant version_gates:bool=if(s.ui.network=="Mainnet" and s.ui.deployment=="Deployed" and Set("Unregistered","Registered").contains(s.ui.reading)) s.ui.answer=="Unsupported" else true
  /// Incorrect classification would authorize one reviewed action under a different capability.
  invariant classified:bool=(s.gate.required.contains("Register")==s.gate.actions.contains("Register")) and (s.gate.required.contains("Shield")==s.gate.actions.contains("Deposit")) and (s.gate.required.contains("Unshield")==s.gate.actions.contains("Withdraw")) and (s.gate.required.contains("SendPrivately")==not(s.gate.actions.intersect(Set("Invoke","ShadowInvoke","Transfer","OpenTransfer")) == Set()))
  /// No mixed batch may pass when even one required capability was absent at the check.
  invariant all_writes_checked:bool=s.gate.allowed == s.gate.required.subseteq(s.gate.caps)
  /// Parsing failures cannot silently create routes, and unusable networks must not be offered.
  invariant bundle_validation:bool=match s.config { | Malformed=>s.loaded==Panicked | Bundle(b)=>match s.loaded { | Panicked=>false | Routes(r)=>r.included==(not(b.ohttp) and b.known and b.pool and b.service) and r.attempts==(if(b.attempts==0) 1 else b.attempts) } }
  /// Reading the global version must never advertise a switch made on an individual wallet.
  invariant version_advertisement:bool=s.advertised==Set()
  /// A route cannot change without an accepted update for that network.
  invariant accepted_override_only:bool=and {
    (s.overrideResult != NoAttempt and (s.profile == Release or s.wasStarted)) implies s.overrideResult == OverrideUnavailable,
    if (s.overrideResult == Installed)
      canOverride(s.lastNet,s.lastUrl) and s.table == s.priorTable.set(s.lastNet,s.lastUrl)
    else s.table == s.priorTable,
  }
  /// A release override must not redirect discovery traffic.
  invariant release_routing:bool=s.profile!=Release or networks.forall(n=>s.table.get(n)==Absent)
  /// Unrouted networks cannot gain endpoints and routed lookups must reflect the table.
  invariant current_routing:bool=networks.forall(n=>if(n=="Sepolia") privacy_discovery_url(s.table,n)==Absent else if(s.table.get(n)==Absent) privacy_discovery_url(s.table,n)==Generated else privacy_discovery_url(s.table,n)==s.table.get(n) and valid(s.table.get(n)))
  /// Changing the process table must not retarget an outstanding plan.
  invariant pinned_plan:bool=s.plan==Absent or s.plan==(if(s.source==Absent) Generated else s.source)
  /// Unknown funding must not be presented as a known need to fund before deployment.
  invariant fund_only_on_zero:bool=not(Set("Fund","Deploy").contains(s.ui.answer)) or ((s.ui.answer=="Fund")== (s.ui.funding==Zero))
  pure def noValue(v:Line):bool=match v { | Label(_) =>true | Amount(a)=>a==0 }
  /// Off-network balances cannot supply a nonzero amount on either surface.
  invariant scoped_amounts:bool=match s.rows.data { | Missing=>true | Loaded(d)=>d.network==s.rows.network or (noValue(s.rows.line) and noValue(s.rows.summary)) }
  /// Home must retain public rows and count each eligible catalog balance once on its own token.
  invariant home_totals:bool=tokens.forall(t=>{
    val p=s.rows.visible
    val extra=match s.rows.data { | Missing=>false | Loaded(d)=>d.network==s.rows.network and d.registered and s.rows.reading=="Registered" and not(s.rows.hidden.contains(t)) and d.balances.keys().contains(t) }
    val total=s.rows.totals
    total.keys().contains(t)==(p.keys().contains(t) or extra) and (not(total.keys().contains(t)) or total.get(t)==(if(p.keys().contains(t)) p.get(t) else 0)+(if(extra) amount(s.rows.network,t,s.rows.data) else 0)) })
  /// The isolated first-load probe encountered malformed bundled routing.
  observation malformed_bundle:bool=s.loaded==Panicked
  /// A syntactically valid route candidate was dropped.
  observation omitted_route:bool=match s.loaded { | Panicked=>false | Routes(r)=>not(r.included) }
  /// A zero attempt limit became one while retaining a valid network.
  observation attempts_clamped:bool=match s.config { | Malformed=>false | Bundle(b)=>b.attempts==0 and s.loaded==Routes({included:true,attempts:1}) }
  /// A wallet enabled a capability not advertised by the version.
  observation local_override:bool=cores.exists(c=>s.caps.get(c)!=privacy_capabilities)
  /// A mixed request was denied with at least one of its components enabled.
  observation partial_batch_denied:bool=not(s.gate.allowed) and not(s.gate.required.intersect(s.gate.caps) == Set())
  /// A previously checked request now needs a capability that was revoked.
  observation stale_permission:bool=s.gate.allowed and not(s.gate.required.subseteq(s.caps.get(s.gate.core)))
  /// A debug host restored a generated endpoint.
  observation generated_restored:bool=s.restored
  /// Clearing an unrouted network is accepted in debug.
  observation unrouted_clear:bool=s.cleared
  /// An outstanding plan and the current endpoint diverged.
  observation pinned_old_endpoint:bool=s.plan!=Absent and s.plan!=privacy_discovery_url(s.table,"Mainnet")
  /// Receive offers registration while the STRK shield tile offers activation.
  observation register_notice:bool=receive_pool_notice(s.ui.deployment,s.ui.funding,s.ui.reading)=="Register" and shield_tile(s.ui.network,s.ui.deployment,s.ui.funding,s.ui.reading)=="Activate"
  /// A different wallet's reading offers a retry without displaying a current balance.
  observation other_wallet_retry:bool=home_private_row(s.ui.network,s.ui.reading)=="Retry" and privacy_status(s.ui.network,s.ui.reading)=="OtherWallet"
  /// At least one nonzero unhidden balance contributes to the shielded balance badge.
  observation shielded_badge:bool=shielded_balances_included(s.rows.reading,s.rows.data,s.rows.hidden)
  /// Deployment rather than funding is required.
  observation needs_deploy:bool=s.ui.answer=="Deploy"
  /// The account must be funded before deployment.
  observation needs_funds:bool=s.ui.answer=="Fund"
  /// The host has to run discovery before deciding.
  observation needs_read:bool=s.ui.answer=="Discovering"
  /// The version lacks a settled journey's required capability.
  observation unsupported_journey:bool=s.ui.answer=="Unsupported"
  /// A completed read still could not resolve the journey.
  observation service_blocker:bool=s.ui.answer=="Service"
}
