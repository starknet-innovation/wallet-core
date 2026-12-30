module dapp_approval_requests {
  // One host serializes calls. Origin, payload and random-ID equality are finite;
  // time is a host input on each call, not a monotone process clock.
  pure def imin(a:int,b:int):int = if(a<b) a else b
  pure def imax(a:int,b:int):int = if(a>b) a else b
  type Opt = Absent | Present(int)
  type Limits = { pending:int, site:int, ttl:int, wait:int }
  type Entry = { id:int, origin:int, dedupe:Opt, payload:int, at:int, wait:int, rev:int, arrival:Opt, inserted:int }
  type Ticket = { id:int, rev:int }
  type Probe = NoProbe | Admission({holders:List[int],origin:int,ok:bool})
  type Start = NoStart | Started({old:int,ticket:Ticket})
  type Hold = NoHold | Held({oldCount:int,newCount:int})
  type Estimate = NoEstimate | Applied({ticket:Ticket,entry:Entry})
  type EnqueueAudit = NoInsert | Inserted({before:List[Entry],after:List[Entry],site:int})
  type Q = { limits:Limits, entries:List[Entry], reserved:List[int], dropped:List[int],
    claimed:Set[int], duplicateClaim:bool, expired:bool, evicted:bool, ignoredRelease:bool,
    start:Start,hold:Hold,fee:bool, drained:List[int], visible:List[Entry], seenAt:int, admitted:Probe, applied:Estimate, insertedCard:EnqueueAudit, tickets:Set[Ticket], retired:List[int], notified:List[int] }
  var q:Q
  pure val origins = 0.to(3)
  pure val clocks = Set(1000000,1000010,1060000,1299999,1300000)
  pure def empty(limits:Limits):Q = { limits:limits, entries:[], reserved:[], dropped:[], claimed:Set(), duplicateClaim:false, expired:false, evicted:false, ignoredRelease:false, start:NoStart,hold:NoHold,fee:false, drained:[], visible:[], seenAt:0, admitted:NoProbe, applied:NoEstimate,insertedCard:NoInsert,tickets:Set(), retired:[], notified:[] }
  pure def live(e:Entry,n:int,t:int):bool = (n-e.at).imax(0)<t
  pure def sweep(s:Q,n:int):Q = {
    val dead = s.entries.select(e=>not(live(e,n,s.limits.ttl)))
    { ...s, entries:s.entries.select(e=>live(e,n,s.limits.ttl)), dropped:s.dropped.concat(dead.foldl([], (a,e)=>a.append(e.id))), expired:s.expired or dead.length()>0, retired:s.entries.foldl(s.retired,(a,e)=>if(n>=e.at+s.limits.ttl) a.append(e.id) else a) }
  }
  pure def holders(s:Q,extra:List[int]):List[int] = s.entries.foldl([], (a,e)=>a.append(e.origin)).concat(extra)
  pure def share(h:List[int],o:int):int = h.select(x=>x==o).length()
  pure def largest(h:List[int]):int = h.foldl(0,(k,o)=>k.imax(share(h,o)))
  pure def canAdmit(s:Q,o:int,extra:List[int]):bool = {
    val h=holders(s,extra)
    share(h,o)<s.limits.site and (h.length()<s.limits.pending or (share(h,o)==0 and largest(h)>=2))
  }
  pure def removeAt(xs:List[a],i:int):List[a] = xs.slice(0,i).concat(xs.slice(i+1,xs.length()))
  pure def evict(s:Q):Q = {
    val h=holders(s,[])
    val k=largest(h)
    if(h.length()<s.limits.pending or k<2) s else {
      val tied=h.select(o=>share(h,o)==k)
      val o=tied.nth(tied.length()-1)
      val i=h.indices().filter(j=>h.nth(j)==o).fold(h.length(),(a,b)=>a.imin(b))
      { ...s, entries:removeAt(s.entries,i), dropped:s.dropped.append(s.entries.nth(i).id), evicted:true, retired:s.retired.append(s.entries.nth(i).id) }
    }
  }
  pure def position(s:Q,id:int):int = s.entries.indices().filter(i=>s.entries.nth(i).id==id).fold(s.entries.length(),(a,b)=>a.imin(b))
  pure def insertOrJoin(s:Q,origin:int,dedupe:Opt,payload:int,now:int,arrived_at:Opt,rng:Opt):Q = {
    val es=s.entries
    val i=es.indices().filter(j=>dedupe!=Absent and es.nth(j).origin==origin and es.nth(j).dedupe==dedupe).fold(es.length(),(a,b)=>a.imin(b))
    if(i<es.length()) { val e=es.nth(i)
      if(e.wait>=s.limits.wait) s else { ...s, entries:es.replaceAt(i,{ ...e, wait:e.wait+1 }) }
    } else if(not(canAdmit(s,origin,[]))) s else match rng {
      | Absent => s
      | Present(id) => { val v=evict(s)
        val at=match arrived_at { | Absent=>now | Present(t)=>t.imin(now) }
        val entries=v.entries.append({ id:id, origin:origin, dedupe:dedupe, payload:payload, at:at, wait:1, rev:0, inserted:now, arrival:arrived_at })
        { ...v, entries:entries, insertedCard:Inserted({before:s.entries,after:entries,site:origin}) }
      }
    }
  }
  action ApprovalQueue_new(limits:Limits):bool = q'=empty(limits)
  action ApprovalQueue_take_dropped = q'={ ...q, drained:q.dropped, notified:q.notified.concat(q.dropped), dropped:[] }
  action ApprovalQueue_can_admit(origin:int,now:int):bool = { val s=sweep(q,now)
    q'={ ...s, admitted:Admission({holders:holders(s,s.reserved),origin:origin,ok:canAdmit(s,origin,s.reserved)}) } }
  action ApprovalQueue_reserve(origin:int,now:int):bool = { val s=sweep(q,now)
    q'=if(canAdmit(s,origin,s.reserved)) { val reserved=s.reserved.append(origin) { ...s,reserved:reserved,hold:Held({oldCount:share(s.reserved,origin),newCount:share(reserved,origin)}) } } else s }
  action ApprovalQueue_release(reservation:int):bool = { val r=q.reserved
    val i=r.indices().filter(j=>r.nth(j)==reservation).fold(r.length(),(a,b)=>a.imin(b))
    q'=if(i<r.length()) { ...q, reserved:removeAt(r,i) } else { ...q, ignoredRelease:true } }
  action ApprovalQueue_enqueue(origin:int,dedupe:Opt,payload:int,now:int,arrived_at:Opt,rng:Opt):bool = q'=insertOrJoin(sweep(q,now),origin,dedupe,payload,now,arrived_at,rng)
  action ApprovalQueue_get(id:int,now:int):bool = { val s=sweep(q,now)
    val i=position(s,id)
    q'={ ...s, visible:if(i<s.entries.length()) List(s.entries.nth(i)) else List(), seenAt:now } }
  action ApprovalQueue_list(now:int):bool = { val s=sweep(q,now)
    q'={ ...s, visible:s.entries, seenAt:now } }
  action ApprovalQueue_payload_mut(id:int,now:int,update:int):bool = { val s=sweep(q,now)
    val i=position(s,id)
    q'=if(i<s.entries.length()) { ...s, entries:s.entries.replaceAt(i,{ ...s.entries.nth(i), payload:update }) } else s }
  action ApprovalQueue_claim(id:int,now:int):bool = { val s=sweep(q,now)
    val i=position(s,id)
    q'=if(i<s.entries.length()) { ...s, entries:removeAt(s.entries,i), visible:List(s.entries.nth(i)), seenAt:now, claimed:s.claimed.union(Set(id)), duplicateClaim:s.duplicateClaim or s.claimed.contains(id) } else s }
  action ApprovalQueue_begin_fee_estimate(id:int,now:int):bool = { val s=sweep(q,now)
    val i=position(s,id)
    q'=if(i<s.entries.length()) { ...s, entries:s.entries.replaceAt(i,{ ...s.entries.nth(i), rev:s.entries.nth(i).rev+1 }),tickets:s.tickets.union(Set({id:id,rev:s.entries.nth(i).rev+1})),start:Started({old:s.entries.nth(i).rev,ticket:{id:id,rev:s.entries.nth(i).rev+1}}) } else s }
  action ApprovalQueue_update_fee(revision:Ticket,now:int,update:int):bool = { val s=sweep(q,now)
    val i=position(s,revision.id)
    q'=if(i<s.entries.length() and s.entries.nth(i).rev==revision.rev) { ...s, entries:s.entries.replaceAt(i,{ ...s.entries.nth(i), payload:update }), fee:true, applied:Applied({ticket:revision,entry:s.entries.nth(i)}) } else s }
  type Grant = {origin:int, ids:List[int]}
  type Grants = List[Grant]
  type Writeback = NoWrite | Save(Grants)
  type Reply = Error(int) | Account(int) | Ask | Quiet | Current | Switch(int)
  type Site = {origin:int,blocked:bool,unlocked:bool,active:Opt,chain:int,grants:Grants}
  type Snapshot = {reviewed:int,site:Site,echo:Opt,silent:bool,target:Opt,multi:bool,version:Opt}
  type Review = {destAccount:Opt,permissions:Reply,input:Snapshot,accounts:Reply,approval:Writeback,revoke:Writeback,switchTo:Reply,add:Reply,deployment:Reply}
  type Host = IdleHost | Results(Review) | Parsed({wire:Wire,reply:Reply,needsCard:bool,member:Opt}) | SignView({document:Envelope,chain:int,hashOk:bool,escaped:bool,anyCaller:bool})
  var host:Host
  // Project lexical work to decoded lengths, key membership, and normalized URL identity.
  // The byte parser, normalization algorithms, and Unicode rendering are not reimplemented.
  type Usage = {nodes:int, keyUnits:int, textUnits:int, keys:int, texts:int, maxKeys:int, maxArray:int, depth:int,containerDepth:int,longest:int,numbersOk:bool}
  type Budget = {nodes:int,bytes:int,keys:int,arr:int,depth:int,text:int}
  type Url = {input:str,href:str,hostname:str,credentials:bool}
  type Envelope = {domainType:str,revision:str,fields:Set[str],values:Set[str],chain:Opt,depth:int,scalarType:str,scalar:int,enumUsed:bool,codepoint:int,caller:str,domainName:str,primary:str}
  type Params = ChainParam({nameUnits:int,reserved:bool,digits:int,nonzero:bool,urls:List[Url]}) | AssetParam({kind:str,address:int,decimals:Opt,token:Opt}) | InvokeParam({calls:int,calldata:int,nameUnits:int,feltUnits:int,address:int,proof:str}) | TypedParam(Envelope)
  // JSON object keys retain first-insertion order; repeated members replace the value.
  type Member = {key:str,value:int}
  pure def jsonMembers(input:List[Member]):List[Member] = input.foldl(List(),(acc,m)=>{ val i=acc.indices().filter(j=>acc.nth(j).key==m.key).fold(acc.length(),(a,b)=>a.imin(b)) if(i==acc.length()) acc.append(m) else acc.replaceAt(i,m) })
  pure def js_get(entries:List[Member],key:str):Opt = { val hits=entries.select(m=>m.key==key) if(hits.length()==0) Absent else Present(hits.nth(0).value) }
  type Wire = {members:List[Member],method:str,rawBytes:int,usage:Usage,params:Params}
  pure val names:List[str] = ["wallet_addDeclareTransaction","wallet_addInvokeTransaction","wallet_addStarknetChain","wallet_deploymentData","wallet_getPermissions","wallet_requestAccounts","wallet_requestChainId","wallet_signTypedData","wallet_strk20Balances","wallet_strk20InvokeTransaction","wallet_strk20PrepareInvoke","wallet_strk20ShadowAccountCommitment","wallet_supportedSpecs","wallet_supportedWalletApi","wallet_switchStarknetChain","wallet_watchAsset"]
  pure def from_name(name:str):Opt = names.indices().fold(Absent,(v,i)=>if(names.nth(i)==name) Present(i) else v)
  pure def method_name(method:int):str = names.nth(method)
  pure def may_need_approval(method:int):bool = not(Set(2,3,4,6,12,13).contains(method))
  pure val standard:Budget={nodes:50000,bytes:1048576,keys:2048,arr:4096,depth:32,text:524288}
  pure val signing:Budget={nodes:10000,bytes:262144,keys:512,arr:1024,depth:24,text:65536}
  pure def for_method(method:int,defaultBudget:Budget,declare:Budget,invoke:Budget,typed:Budget):Budget = if(method==0) declare else if(method==1) invoke else if(method==7) typed else defaultBudget
  pure def is_within(value:Usage,budget:Budget):bool = value.numbersOk and value.nodes<=budget.nodes and value.nodes*32+6*(value.keyUnits+value.textUnits)+3*value.keys+2*value.texts<=budget.bytes and value.longest<=budget.text and value.depth<=budget.depth and value.containerDepth<budget.depth and value.maxKeys<=budget.keys and value.maxArray<=budget.arr
  pure def parse_within(w:Wire,b:Budget):bool = w.rawBytes<=b.bytes and is_within(w.usage,b)
  pure def canonicalUrl(u:Url):bool = not(u.credentials) and u.input==u.href and u.hostname!=""
  pure def chain_params(p:{nameUnits:int,reserved:bool,digits:int,nonzero:bool,urls:List[Url]}):bool = p.nameUnits>0 and p.nameUnits<=256 and not(p.reserved) and p.digits>0 and p.digits<=64 and p.nonzero and p.urls.length()>0 and p.urls.length()<=4 and p.urls.indices().forall(i=>canonicalUrl(p.urls.nth(i)) and p.urls.indices().forall(j=>i==j or p.urls.nth(i).input!=p.urls.nth(j).input))
  pure def watch_asset(p:{kind:str,address:int,decimals:Opt,token:Opt}):bool = p.address>0 and (if(p.kind=="ERC20") p.token==Absent and (match p.decimals { | Absent=>true | Present(d)=>d>=0 and d<=36 }) else Set("ERC721","ERC1155").contains(p.kind) and p.decimals==Absent and p.token!=Absent)
  pure def invoke_params(p:{calls:int,calldata:int,nameUnits:int,feltUnits:int,address:int,proof:str}):bool = p.calls>0 and p.calls<=56 and p.calldata<=4096 and p.nameUnits>0 and p.nameUnits<=64 and p.feltUnits<=78 and p.address>0 and p.proof!="null"
  pure def domain_type(rev:int):str = if(rev==0) "StarkNetDomain" else "StarknetDomain"
  pure def has_enums(rev:int):bool = rev==1
  pure def scalar(ty:str,n:int):bool = if(ty=="u128") n>=0 and n<2^128 else if(ty=="ContractAddress" or ty=="felt") n>=0 and n<2^251+17*2^192+1 else false
  pure def conforms(e:Envelope):bool = e.fields.subseteq(e.values) and scalar(e.scalarType,e.scalar) and e.depth<=signing.depth
  pure def checked(e:Envelope):bool = ((e.domainType==domain_type(1) and e.revision=="1") or (e.domainType==domain_type(0) and Set("0","absent").contains(e.revision))) and (not(e.enumUsed) or has_enums(if(e.revision=="1") 1 else 0)) and conforms(e)
  pure def chain_bound(e:Envelope,chain_id:int):bool = e.fields.contains("chainId") and e.chain==Present(chain_id)
  pure def moves_or_hides_text(c:int):bool = c<32 or (127<=c and c<=159) or Set(173,1564,8232,8233,65279).contains(c) or (8203<=c and c<=8207) or (8234<=c and c<=8238) or (8294<=c and c<=8297)
  pure def read_request(w:Wire):Reply = match from_name(w.method) { | Absent=>Error(114) | Present(m)=>if(not(parse_within(w,for_method(m,standard,standard,standard,signing)))) Error(114) else match w.params { | ChainParam(p)=>if(m==2 and chain_params(p)) Current else Error(114) | AssetParam(p)=>if(m==15 and watch_asset(p)) Current else Error(114) | InvokeParam(p)=>if(m!=1 or not(invoke_params(p))) Error(114) else if(p.proof!="absent") Error(163) else Current | TypedParam(_)=>if(m==7) Current else Error(114) } }
  action parseRequest(w:Wire):bool = host'=Parsed({wire:w,member:js_get(jsonMembers(w.members),"a"),reply:read_request(w),needsCard:match from_name(w.method) { | Absent=>false | Present(m)=>may_need_approval(m) }})
  pure def nameAnyCaller(d:Envelope):bool = d.primary=="OutsideExecution" and d.domainName=="Account.execute_from_outside" and d.caller=="ANY_CALLER"
  action typedReview(d:Envelope,chain_id:int,backend:bool):bool = all { checked(d), host'=SignView({document:d,chain:chain_id,hashOk:chain_bound(d,chain_id) and backend,escaped:moves_or_hides_text(d.codepoint),anyCaller:nameAnyCaller(d)}) }
  /// A signing backend result is usable only on the network bound by the reviewed domain.
  invariant typed_chain_binding:bool = match host { | SignView(v)=>not(v.hashOk) or (v.document.chain==Present(v.chain) and v.document.fields.contains("chainId")) | _=>true }
  /// A later duplicate member wins rather than the first supplied value.
  invariant last_object_member:bool = match host { | Parsed(p)=>{ val ms=p.wire.members.select(m=>m.key=="a") if(ms.length()==0) p.member==Absent else p.member==Present(ms.nth(ms.length()-1).value) } | _=>true }
  /// No oversized or malformed-number measurement gets past the provider budget gate.
  invariant bounded_request:bool = match host { | Parsed(p)=>p.reply!=Current or (p.wire.usage.numbersOk and p.wire.rawBytes<=(if(p.wire.method=="wallet_signTypedData") signing.bytes else standard.bytes)) | _=>true }
  /// An invoke carrying a non-null proof is refused distinctly from malformed parameters.
  observation proof_refused:bool = match host { | Parsed(p)=>p.reply==Error(163) | _=>false }
  /// Well-shaped typed data can bind the signing chain and produce a usable hash.
  observation typed_signable:bool = match host { | SignView(v)=>v.hashOk | _=>false }
  /// The message review identifies an unrestricted outside caller.
  observation unrestricted_caller:bool = match host { | SignView(v)=>v.anyCaller | _=>false }
  pure val baseUsage:Usage = {nodes:8,keyUnits:30,textUnits:12,keys:5,texts:2,maxKeys:4,maxArray:1,depth:2,containerDepth:1,longest:12,numbersOk:true}
  pure val goodUrl:Url = {input:"https://rpc.example/key",href:"https://rpc.example/key",hostname:"rpc.example",credentials:false}
  pure val cp={nameUnits:6,reserved:false,digits:1,nonzero:true,urls:[goodUrl]}
  pure val ip={calls:1,calldata:1,nameUnits:8,feltUnits:3,address:1,proof:"absent"}
  pure val ap={kind:"ERC20",address:1,decimals:Present(6),token:Absent}
  pure val env:Envelope={domainType:"StarknetDomain",revision:"1",fields:Set("chainId"),values:Set("chainId"),chain:Present(1),depth:2,scalarType:"felt",scalar:1,enumUsed:false,codepoint:65,caller:"specific",domainName:"mail",primary:"Mail"}
  pure val requests=Set((method_name(2),ChainParam(cp)),(method_name(2),ChainParam({...cp,urls:[goodUrl,goodUrl]})),(method_name(2),ChainParam({...cp,reserved:true})),(method_name(1),InvokeParam(ip)),(method_name(1),InvokeParam({...ip,proof:"present"})),(method_name(1),InvokeParam({...ip,calls:57})),(method_name(15),AssetParam(ap)),(method_name(15),AssetParam({...ap,decimals:Present(37)})),(method_name(7),TypedParam(env)),("unknown",TypedParam(env)))
  pure def first(g:Grants,o:int):int = g.indices().filter(i=>g.nth(i).origin==o).fold(g.length(),(a,b)=>a.imin(b))
  pure def held(g:Grants,o:int):List[int] = { val i=first(g,o) if(i<g.length()) g.nth(i).ids else List() }
  pure def hasId(ids:List[int],a:int):bool = ids.indices().exists(i=>ids.nth(i)==a)
  pure def granted_account(grants:Grants,active_account_id:Opt,origin:int):Opt = match active_account_id { | Absent=>Absent | Present(a)=>if(hasId(held(grants,origin),a)) Present(a) else Absent }
  pure def with_origin_grant(grants:Grants,origin:int,account_id:int):Grants = { val ids=held(grants,origin)
    grants.select(g=>g.origin!=origin).append({origin:origin,ids:if(hasId(ids,account_id)) ids else ids.append(account_id)}) }
  pure def without_origin_access(grants:Grants,origin:int,account_id:Opt):Writeback = { val i=first(grants,origin)
    if(i==grants.length()) NoWrite else { val ids=grants.nth(i).ids
      val remaining=ids.select(a=>account_id!=Absent and Present(a)!=account_id)
      if(account_id!=Absent and remaining.length()==ids.length()) NoWrite else Save(if(remaining.length()==0) removeAt(grants,i) else grants.replaceAt(i,{origin:origin,ids:remaining})) } }
  pure def granted(site:Site):Opt = if(site.blocked or not(site.unlocked)) Absent else granted_account(site.grants,site.active,site.origin)
  pure def request_accounts(site:Site,silent:bool):Reply = if(site.blocked) Error(163) else match granted(site) { | Present(a)=>Account(a) | Absent=>if(silent) Quiet else Ask }
  pure def approve_connect(site:Site,reviewed_account_id:Opt):Writeback = if(site.blocked or not(site.unlocked) or (reviewed_account_id!=Absent and reviewed_account_id!=site.active)) NoWrite else match site.active { | Absent=>NoWrite | Present(a)=>Save(with_origin_grant(site.grants,site.origin,a)) }
  pure def add_chain(site:Site,chain_id:Opt):Reply = if(site.blocked) Error(163) else if(chain_id==Absent) Error(117) else Current
  pure def switch_chain(site:Site,chain_id:Opt,multisig:bool):Reply = if(site.blocked) Error(163) else match chain_id { | Absent=>Error(117) | Present(net)=>match granted(site) { | Absent=>Error(163) | Present(a)=>if(site.chain==net and not(multisig) and a/2==net) Current else Switch(net) } }
  pure def deployment_data_gate(site:Site,api_version:Opt,versions:Set[int]):Reply = if(site.blocked) Error(163) else if(match api_version { | Absent=>false | Present(v)=>not(versions.contains(v)) }) Error(162) else match granted(site) { | Absent=>Error(163) | Present(a)=>Account(a) }
  pure def held_account_on(grants:Grants,accounts:List[int],origin:int,network:Opt):Opt = { val candidates=accounts.select(a=>network==Present(a/2) and hasId(held(grants,origin),a)) if(candidates.length()==0) Absent else Present(candidates.nth(0)) }
  pure def answer(request:str,site:Site,versions:Set[int],silent:bool,version:Opt):Reply = if(request=="accounts") request_accounts(site,silent) else if(request=="permissions") (if(granted(site)==Absent) Quiet else Current) else if(site.blocked) Error(163) else if(request=="chain") Switch(site.chain) else if(match version { | Absent=>false | Present(v)=>not(versions.contains(v)) }) Error(162) else Current
  action reviewSite(x:Snapshot):bool = host'=Results({destAccount:held_account_on(x.site.grants,[0,1,2,3],x.site.origin,x.target),permissions:answer("permissions",x.site,Set(1),x.silent,x.version),input:x,accounts:answer("accounts",x.site,Set(1),x.silent,x.version),approval:approve_connect(x.site,x.echo),revoke:without_origin_access(x.site.grants,x.site.origin,x.echo),switchTo:switch_chain(x.site,x.target,x.multi),add:add_chain(x.site,x.target),deployment:deployment_data_gate(x.site,x.version,Set(1))})
  pure val gs:Set[Grants] = Set([], [{origin:0,ids:[0,1]}], [{origin:1,ids:[2]},{origin:0,ids:[0]}], [{origin:0,ids:[0]},{origin:0,ids:[1,0]}])
  /// No page can learn an inactive account, or an account from a blocked or locked snapshot.
  invariant account_disclosure:bool = match host { | IdleHost=>true | Parsed(_)=>true | SignView(_)=>true | Results(r)=>match r.accounts { | Account(a)=>not(r.input.site.blocked) and r.input.site.unlocked and r.input.site.active==Present(a) and hasId(held(r.input.site.grants,r.input.site.origin),a) | _=>true } }
  /// A locked or blocked polling page sees no accounts permission.
  invariant permissions_private:bool = match host { | Results(r)=>not(r.input.site.blocked or not(r.input.site.unlocked)) or r.permissions==Quiet | _=>true }
  /// Destination selection cannot reconnect the page to an ungranted account.
  invariant destination_granted:bool = match host { | Results(r)=>match r.destAccount { | Absent=>true | Present(a)=>hasId(held(r.input.site.grants,r.input.site.origin),a) and r.input.target==Present(a/2) } | _=>true }
  /// The account that gets a grant must be the one the open card named, even when the host omits the echo.
  invariant reviewed_account_only:bool = match host { | Results(r)=>r.approval==NoWrite or r.input.site.active==Present(r.input.reviewed) | _=>true }
  /// A blocked page is refused before silent-mode or grant checks.
  invariant account_gate_order:bool = match host { | IdleHost=>true | Parsed(_)=>true | SignView(_)=>true | Results(r)=>{ val x=r.input if(x.site.blocked) r.accounts==Error(163) else if(granted(x.site)==Absent) r.accounts==(if(x.silent) Quiet else Ask) else match r.accounts { | Account(a)=>Present(a)==x.site.active | _=>false } } }
  /// Only a still-available active account may acquire a grant on approval.
  invariant approval_current:bool = match host { | IdleHost=>true | Parsed(_)=>true | SignView(_)=>true | Results(r)=>match r.approval { | NoWrite=>true | Save(g)=>{ val s=r.input.site not(s.blocked) and s.unlocked and s.active!=Absent and (r.input.echo==Absent or r.input.echo==s.active) and granted_account(g,s.active,s.origin)==s.active and g.nth(g.length()-1).origin==s.origin } } }
  /// Revoking a whole site must not reveal a later grant for that site.
  invariant revocation_effective:bool = match host { | IdleHost=>true | Parsed(_)=>true | SignView(_)=>true | Results(r)=>match r.revoke { | NoWrite=>true | Save(g)=>g.indices().forall(i=>g.nth(i).origin!=r.input.site.origin or (r.input.echo!=Absent and g.nth(i).ids.indices().forall(j=>Present(g.nth(i).ids.nth(j))!=r.input.echo))) } }
  /// A blocked site cannot probe chain support or API versions.
  invariant blocked_network_private:bool = match host { | IdleHost=>true | Parsed(_)=>true | SignView(_)=>true | Results(r)=>not(r.input.site.blocked) or (r.add==Error(163) and r.switchTo==Error(163) and r.deployment==Error(163)) }
  /// A multisig never skips its switch card.
  invariant multisig_keeps_card:bool = match host { | IdleHost=>true | Parsed(_)=>true | SignView(_)=>true | Results(r)=>not(r.input.multi) or r.switchTo!=Current }
  /// An unconnected page can request an interactive card.
  observation connect_prompt:bool = match host { | IdleHost=>false | Parsed(_)=>false | SignView(_)=>false | Results(r)=>r.accounts==Ask }
  /// An unconnected silent request gets no account and no card.
  observation silent_disconnected:bool = match host { | IdleHost=>false | Parsed(_)=>false | SignView(_)=>false | Results(r)=>r.accounts==Quiet }
  /// A previously granted active account can be disclosed without a card.
  observation visible_account:bool = match host { | IdleHost=>false | Parsed(_)=>false | SignView(_)=>false | Results(r)=>match r.accounts { | Account(_)=>true | _=>false } }
  // Outside-execution review projects decoded calls to target and recipient identities.
  type Call = {target:int,recipient:int}
  type Batch = Ordinary | Malformed | Calls(List[Call])
  type Stage = QueueReview | SignReview
  type Outside = {pending:Set[Batch],signed:Set[Batch],trusted:Set[int]}
  var outside:Outside
  pure def review_outside_execution(typed:Batch,account:int,trusted:Set[int],stage:Stage):Reply = match typed {
    | Ordinary => Quiet | Malformed => Error(114) | Calls(cs) =>
      if(cs.indices().exists(i=>cs.nth(i).target==account)) Error(163)
      else if(stage==SignReview and cs.indices().exists(i=>trusted.contains(cs.nth(i).recipient))) Error(163) else Current }
  // trusted is the projection onto recipients flagged by the trusted-address comparison,
  // not a set of addresses whose exact equality would imply impersonation.
  action reviewOutside(typed:Batch,account:int,stage:Stage):bool = all {
    stage==QueueReview or outside.pending.contains(typed),
    review_outside_execution(typed,account,outside.trusted,stage)==Current,
    outside'=if(stage==QueueReview) { ...outside,pending:outside.pending.union(Set(typed)) } else { ...outside,signed:outside.signed.union(Set(typed)),pending:outside.pending.exclude(Set(typed)) } }
  action growTrust(recipient:int):bool = outside'={ ...outside,trusted:outside.trusted.union(Set(recipient)) }
  pure val batches:Set[Batch] = Set(Ordinary,Malformed,Calls([]),Calls([{target:0,recipient:0}]),Calls([{target:1,recipient:1}]))
  /// A reviewed outside execution was cleared again at sign time.
  observation outside_signed:bool = outside.signed.size()>0
  /// A queued card now faces an address-poisoning check under changed trust.
  observation trust_changed:bool = outside.pending.exists(b=>match b { | Calls(cs)=>cs.indices().exists(i=>outside.trusted.contains(cs.nth(i).recipient)) | _=>false })
  action init = { nondet lim=Set({pending:2,site:2,ttl:300000,wait:2},{pending:50,site:5,ttl:300000,wait:8}).oneOf()
    all { ApprovalQueue_new(lim),host'=IdleHost,outside'={pending:Set(),signed:Set(),trusted:Set()} } }
  action step = any { all { q'=q,outside'=outside, { nondet d=Set(env,{...env,chain:Absent},{...env,revision:"2"},{...env,values:Set()},{...env,codepoint:8238,caller:"ANY_CALLER",domainName:"Account.execute_from_outside",primary:"OutsideExecution"}).oneOf() nondet chain_id=0.to(1).oneOf() nondet backend=Bool.oneOf() typedReview(d,chain_id,backend) } }, all { q'=q,outside'=outside, { nondet pair=requests.oneOf() nondet raw=Set(120,262145,1048577).oneOf() nondet u=Set(baseUsage,{...baseUsage,depth:40},{...baseUsage,numbersOk:false}).oneOf() nondet members=Set(List(),[{key:"a",value:1},{key:"b",value:2}],[{key:"a",value:1},{key:"b",value:2},{key:"a",value:3}]).oneOf() parseRequest({members:members,method:pair._1,params:pair._2,rawBytes:raw,usage:u}) } }, all { host'=host,q'=q, any { { nondet recipient=0.to(1).oneOf() growTrust(recipient) }, { nondet b=batches.oneOf() nondet a=0.to(1).oneOf() nondet stage=Set(QueueReview,SignReview).oneOf() reviewOutside(b,a,stage) } } }, all { host'=host,outside'=outside, { nondet now=clocks.oneOf() { nondet o=origins.oneOf() nondet k=Set(Absent,Present(0),Present(1)).oneOf() nondet p=0.to(2).oneOf() nondet a=Set(Absent,Present(1000000),Present(1000099)).oneOf() nondet r=Set(Absent,Present(0),Present(1),Present(2)).oneOf() ApprovalQueue_enqueue(o,k,p,now,a,r) } } },
    all { host'=host,outside'=outside, { nondet now=clocks.oneOf() { nondet o=origins.oneOf() any { ApprovalQueue_release(o),ApprovalQueue_reserve(o,now),ApprovalQueue_can_admit(o,now) } } } },
    all { host'=host,outside'=outside, { nondet now=clocks.oneOf() { nondet id=0.to(3).oneOf() nondet p=0.to(2).oneOf() any { ApprovalQueue_claim(id,now),ApprovalQueue_get(id,now),ApprovalQueue_payload_mut(id,now,p) } } } },
    all { host'=host,outside'=outside, { nondet now=clocks.oneOf() nondet id=0.to(3).oneOf() ApprovalQueue_begin_fee_estimate(id,now) } },
    all { host'=host,outside'=outside,q.tickets.size()>0, { nondet ticket=q.tickets.oneOf() nondet now=clocks.oneOf() nondet p=0.to(2).oneOf() ApprovalQueue_update_fee(ticket,now,p) } },
    all { host'=host,outside'=outside, { nondet now=clocks.oneOf() ApprovalQueue_list(now) } },
    all { host'=host,outside'=outside, { nondet now=clocks.oneOf() ApprovalQueue_take_dropped } }, all { q'=q,outside'=outside, { nondet site=Set({origin:0,blocked:false,unlocked:true,active:Present(0),chain:0},{origin:1,blocked:false,unlocked:true,active:Present(2),chain:1},{origin:0,blocked:true,unlocked:true,active:Present(0),chain:0},{origin:0,blocked:false,unlocked:false,active:Absent,chain:0},{origin:0,blocked:false,unlocked:true,active:Absent,chain:0}).oneOf() nondet g=gs.oneOf() nondet echo=Set(Absent,Present(0),Present(1)).oneOf() nondet silent=Bool.oneOf() nondet target=Set(Absent,Present(0),Present(1)).oneOf() nondet multi=Bool.oneOf() nondet version=Set(Absent,Present(1),Present(2)).oneOf() nondet reviewed=Set(0,1,2).oneOf() reviewSite({reviewed:reviewed,site:{origin:site.origin,active:site.active,unlocked:site.unlocked,blocked:site.blocked,chain:site.chain,grants:g},echo:echo,silent:silent,target:target,multi:multi,version:version}) } } }
  /// Starting an estimate must supersede the card's previous revision.
  invariant revision_advances:bool = match q.start { | NoStart=>true | Started(p)=>p.ticket.rev>p.old and q.tickets.contains(p.ticket) }
  /// A successful reserve must account for one more request of its origin.
  invariant reserve_holds_place:bool = match q.hold { | NoHold=>true | Held(p)=>p.newCount==p.oldCount+1 }
  /// Full-queue replacement cannot displace a singleton, an unrelated site, or a later card of the chosen site.
  invariant fair_replacement:bool = match q.insertedCard { | NoInsert=>true | Inserted(p)=>p.before.length()<q.limits.pending or { val old=p.before val new=p.after val h=old.foldl([], (a,e)=>a.append(e.origin))
    old.indices().exists(i=>{ val victim=old.nth(i).origin
      share(h,victim)>=2 and old.indices().forall(j=>share(h,old.nth(j).origin)<=share(h,victim) and (j>=i or old.nth(j).origin!=victim)) and new.slice(0,new.length()-1)==removeAt(old,i) and share(h,p.site)==0 }) } }
  /// An admitted new card must fit the entries-only cap even when preparations remain.
  invariant enqueue_card_capacity:bool = q.entries.length()<=q.limits.pending
  /// An admission promise must account for both waiting cards and preparations.
  invariant admission_includes_preparations:bool = match q.admitted { | NoProbe=>true | Admission(p)=>{ val h=p.holders val mine=h.select(o=>o==p.origin).length() val spare=h.indices().exists(i=>h.indices().exists(j=>j!=i and h.nth(j)==h.nth(i))) p.ok==(mine<q.limits.site and (h.length()<q.limits.pending or (mine==0 and spare))) } }
  /// Every removed card awaiting notification or already drained must correspond to one retirement.
  invariant notification_accounting:bool = q.retired==q.notified.concat(q.dropped)
  /// A callback cannot write to a different card or an obsolete estimate.
  invariant newest_estimate_only:bool = match q.applied { | NoEstimate=>true | Applied(p)=>p.ticket.id==p.entry.id and p.ticket.rev==p.entry.rev }
  /// Outstanding preparations must not be crowded out by a later unreserved enqueue.
  invariant preparation_capacity:bool = q.reserved.length()+q.entries.length()<=q.limits.pending
  /// One echoed identifier must not decide two cards.
  invariant claim_once:bool = not(q.duplicateClaim)
  /// A site cannot occupy more cards than its share of the queue.
  invariant site_capacity:bool = origins.forall(o=>q.entries.select(e=>e.origin==o).length()<=q.limits.site)
  /// Admissions with a key must never create two cards for that site's key.
  invariant dedupe_unique:bool = q.entries.indices().forall(i=>q.entries.indices().forall(j=>{ val a=q.entries.nth(i) val b=q.entries.nth(j) i==j or a.dedupe==Absent or a.origin!=b.origin or a.dedupe!=b.dedupe }))
  /// No join may promise a reply beyond the waiter limit.
  invariant waiter_capacity:bool = q.entries.indices().forall(i=>q.entries.nth(i).wait<=q.limits.wait)
  /// Backdating must not extend or shorten a card's requested lifetime.
  invariant arrival_date:bool = q.entries.indices().forall(i=>{ val e=q.entries.nth(i) match e.arrival { | Absent=>e.at==e.inserted | Present(t)=>e.at<=t and e.at<=e.inserted and (e.at==t or e.at==e.inserted) } })
  /// An expired card cannot appear in a lookup, listing or successful claim.
  invariant visible_before_deadline:bool = q.visible.indices().forall(i=>q.seenAt<q.visible.nth(i).at+q.limits.ttl)
  /// Listing must put older arrivals before newer arrivals.
  invariant oldest_first:bool = q.visible.indices().forall(i=>i==0 or q.visible.nth(i-1).at<=q.visible.nth(i).at)
  /// One card is shared by multiple requests.
  observation joined:bool = q.entries.indices().exists(i=>q.entries.nth(i).wait>1)
  /// A site has a preparation outstanding with no card yet.
  observation preparing:bool = q.reserved.length()>0 and q.entries.length()==0
  /// Preparation and cards together exceed the nominal global capacity.
  observation overbooked:bool = q.reserved.length()+q.entries.length()>q.limits.pending
  /// A sweep retired a card.
  observation expired_card:bool = q.expired
  /// A newcomer displaced a card at capacity.
  observation displaced_card:bool = q.evicted
  /// The host collected identifiers awaiting notification.
  observation notifications_collected:bool = q.drained.length()>0
  /// A claim delivered a pending card for decision.
  observation claimed_card:bool = q.claimed.size()>0
  /// A newer estimate superseded an earlier revision.
  observation estimate_superseded:bool = q.entries.indices().exists(i=>q.entries.nth(i).rev>=2)
  /// A callback installed a fee while the ticket matched.
  observation fee_applied:bool = q.fee
  /// A release found no matching preparation.
  observation unmatched_release:bool = q.ignoredRelease
}
