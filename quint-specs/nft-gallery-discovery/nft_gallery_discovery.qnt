module nft_gallery_discovery {
  // One host, one live run. Calls and deliveries interleave; no fairness or trusted clock.
  // Integers denote parsed NFT identities; spelling is separate from the on-chain key.
  type Input = {owner:int, main:bool, shown:bool, url:str, explorer:bool}
  type Watch = {id:int,key:int,label:str,owner:int,main:bool,hidden:bool}
  type Policy = {page:int,cap:int}
  type Limits = {uri:int,dataBytes:int,document:int}
  type Phase = Idle | Outgoing | Sent | Reading | Finished
  type Source = Indexer | Starkscan | Disabled | Invalid
  type Coverage = Whole | Partial | NoSource | Unavailable
  type Dispatch = Ready(int) | Waiting(int) | Stalled
  type Read = {uri:bool, rung:int, dispatch:Dispatch}
  type Stage = Queued | Checking(Read) | FetchReady | FetchSent | Kept | Fault | NotHeld
  type Proof = Unproved | Evidence({rung:int,value:int,account:int})
  type Item = {id:int,key:int,name:str,art:bool,missing:bool,watched:bool,stage:Stage,balance:int,proof:Proof, indexed:bool}
  type Http = {status:int,bytes:int,body:bool,schema:bool,ownerOk:bool,more:bool,rows:List[int], art:bool,title:str}
  type Reply = {id:int,kind:str,value:int}
  type Reader = {uri:bool,contract:int,account:int,token:int,maxBytes:int,rung:int,id:int,verdict:str,balance:int,method:str}
  type Event = Construct | Start(int) | Judge({before:Reader,reply:Reply,nextId:int})
  type Handle = Absent | LiveReader({reader:Reader,event:Event})
  type Run = {phase:Phase,input:Input,lane:str,watches:List[Watch],policy:Policy,limits:Limits,source:Source,coverage:Coverage,items:List[Item],serial:int,result:List[Item], emitted:List[int],requests:List[(Source,int)],page:List[Http],ignored:bool,handle:Handle,httpChanged:bool,badMetadata:bool}
  var s:Run
  pure val base = {owner:1,main:true,shown:true,url:"indexer",explorer:true}
  pure val pol = {page:100,cap:100}
  pure val lim = {uri:32768,dataBytes:32768,document:65536}
  pure val emptyRun:Run = {phase:Idle,input:base,lane:"complete",watches:List(),policy:pol,limits:lim,source:Disabled,coverage:NoSource,items:List(),serial:1,result:List(),emitted:List(),requests:List(),page:List(),ignored:false,handle:Absent,httpChanged:false,badMetadata:false}
  pure def sourceFor(input:Input,policy:Policy):Source = if(not(input.shown)) Disabled else if(input.url!="none") {if(input.owner>0 and input.url=="indexer") Indexer else Invalid} else if(not(input.explorer and input.main)) Disabled else if(input.owner>0 and policy.page>=1 and policy.page<=100) Starkscan else Invalid
  pure def qualified(input:Input,watched:List[Watch]):bool = watched.indices().forall(i=> {val w=watched.nth(i) w.owner==input.owner and w.main==input.main and not(w.hidden)})
  pure def candidate(id:int,key:int,label:str,w:bool,src:bool):Item = {id:id,key:key,name:label,art:false,missing:false,watched:w,stage:Queued,balance:0,proof:Unproved,indexed:src}
  pure def hasId(xs:List[Item],id:int):bool = xs.indices().exists(i=>xs.nth(i).id==id)
  pure def merge(r:Run,ids:List[int],c:Coverage):Run = {
    val src=ids.foldl(List(),(xs,id)=>{val w=r.watches.indices().exists(i=>r.watches.nth(i).id==id) if(w and r.lane=="indexed") xs else xs.append({...candidate(id,id,if(r.source==Starkscan) "" else "source",w,true),art:r.source==Indexer and r.page.length()>0 and r.page.head().art})})
    val start={...r,items:src,coverage:c,phase:Reading}
    if(r.lane=="indexed") start else r.watches.foldl(start,(a,w)=>if(hasId(a.items,w.id)) a else if(w.key<0) { ...a,coverage:if(a.coverage==Whole) Partial else a.coverage } else {...a,items:a.items.append(candidate(w.id,w.key,w.label,true,false))})
  }
  pure def startRun(input:Input,lane:str,watched:List[Watch],policy:Policy,limits:Limits):Run = {
    val src=sourceFor(input,policy)
    val r={...emptyRun,input:input,lane:lane,watches:watched,source:src,policy:policy,limits:limits}
    if(src==Indexer or src==Starkscan) {...r,phase:Outgoing} else merge(r,List(),if(src==Invalid) Unavailable else NoSource)
  }
  action GalleryRun_start(input:Input,lane:str,watched:List[Watch],policy:Policy,limits:Limits):bool = all {s.phase==Idle or s.phase==Finished,input.owner>0,qualified(input,watched),s'={...startRun(input,lane,watched,policy,limits),handle:s.handle}}
  pure def active(r:Run):bool = r.phase!=Idle and r.phase!=Finished
  pure def sendHttp(r:Run):Run = if(r.phase==Outgoing) {...r,phase:Sent,emitted:r.emitted.append(0),requests:r.requests.append((r.source,r.input.owner))} else r.items.indices().fold(r,(a,i)=>if(r.items.nth(i).stage==FetchReady) {...a,items:a.items.replaceAt(i,{...a.items.nth(i),stage:FetchSent}),emitted:a.emitted.append(i+1)} else a)
  action GalleryRun_http_requests = all {active(s),s'=sendHttp(s)}
  pure def ok(h:Http,max:int):bool = h.body and h.status>=200 and h.status<300 and h.bytes<=max and h.schema
  pure def judge(r:Run,h:Http):Run = {
    val ids=h.rows.foldl(List(),(xs,id)=>if(id<=0 or xs.indices().exists(i=>xs.nth(i)==id) or (r.source==Indexer and xs.length()>=r.policy.cap)) xs else xs.append(id))
    val bad=h.rows.indices().exists(i=>h.rows.nth(i)<=0)
    val valid=ok(h,4194304) and (r.source!=Starkscan or (h.ownerOk and ids.length()==h.rows.length() and ids.length()<=100))
    val partial=if(r.source==Indexer) bad or h.rows.length()>r.policy.cap else h.more
    merge({...r,page:List(h)},if(valid) ids else List(),if(not(valid)) Unavailable else if(partial) Partial else Whole)
  }
  pure def enrich(i:Item,art:bool):Item = {...i,stage:Kept,art:i.art or art,missing:not(i.art or art)}
  pure def metadata_fetch_judge(outcome:Http,limits:Limits):bool = ok(outcome,limits.document) and (outcome.art or outcome.title!="")
  pure def overlay(i:Item,h:Http,l:Limits):Item = if(metadata_fetch_judge(h,l)) {...enrich(i,h.art),name:if(h.title=="") i.name else h.title} else enrich(i,false)
  pure def httpReply(r:Run,key:int,h:Http):Run = if(key==0 and r.phase==Sent) judge(r,h) else if(key>0 and key<=r.items.length() and r.items.nth(key-1).stage==FetchSent) {...r,items:r.items.replaceAt(key-1,overlay(r.items.nth(key-1),h,r.limits))} else {...r,ignored:true}
  pure def auditedHttp(r:Run,key:int,h:Http):Run = {val n=httpReply(r,key,h)
    val fetch=r.items.indices().exists(k=>key==k+1 and r.items.nth(k).stage==FetchSent)
    val unknown=not(fetch or (key==0 and r.phase==Sent))
    {...n,httpChanged:r.httpChanged or (unknown and {...n,ignored:r.ignored}!=r),badMetadata:r.badMetadata or (fetch and n.items.nth(key-1).art and not(r.items.nth(key-1).art) and (not(h.body) or h.status<200 or h.status>=300 or h.bytes>r.limits.document))}}
  action GalleryRun_accept_http(key:int,outcome:Http):bool = all {active(s),s'=auditedHttp(s,key,outcome)}
  pure def checking(uri:bool,rung:int,d:Dispatch):Stage = Checking({uri:uri,rung:rung,dispatch:d})
  pure def busy(i:Item):bool = match i.stage {Checking(_) => true | _ => i.stage==FetchReady or i.stage==FetchSent}
  pure def store(r:Run,k:int,i:Item):Run = {...r,items:r.items.replaceAt(k,i)}
  pure def calls(r:Run):Run = ListRange(r.items.length()).foldl(r,(a,k)=>{
    val i=a.items.nth(k)
    match i.stage { Checking(rd)=>match rd.dispatch {Ready(id)=>store(a,k,{...i,stage:checking(rd.uri,rd.rung,Waiting(id))}) | _=>a} | Queued=>if(a.items.select(x=>busy(x)).length()>=5) a else if(i.key==0) store(a,k,{...i,stage:Fault}) else store({...a,serial:a.serial+1},k,{...i,stage:checking(false,0,Waiting(a.serial))}) | _=>a}
  })
  pure def ListRange(n:int):List[int] = range(0,n)
  action GalleryRun_next_calls = all {active(s),s'=calls(s)}
  pure def owned(balance:int):bool = balance>0
  pure def resolve_metadata_uri(uri:str,limits:Limits):Stage = if(limits.dataBytes>=24 and uri=="url") FetchReady else Kept
  action resolveForWatch(watched:bool,uri:str,limits:Limits):bool = all {watched,resolve_metadata_uri(uri,limits)==FetchReady,s'=s}
  pure def judgedItem(r:Run,i:Item,rd:Read,p:Reply):Item = {
    val transport=p.kind=="transport" or (rd.uri and p.kind=="object")
    val usable=if(rd.uri) Set("url","inline","unsafe").contains(p.kind) and r.limits.uri>0 else p.kind=="answer"
    if(transport) {...i,stage:checking(rd.uri,rd.rung,Stalled)} else if(not(usable)) {
      if(rd.rung<(if(rd.uri) 2 else 3)) {...i,stage:checking(rd.uri,rd.rung+1,Ready(r.serial))} else if(rd.uri) enrich(i,false) else {...i,stage:Fault}
    } else if(rd.uri) {if(resolve_metadata_uri(p.kind,r.limits)==FetchReady) {...i,stage:FetchReady} else enrich(i,p.kind=="inline")} else {
      val b=if(rd.rung<2) (if(p.value==r.input.owner) 1 else 0) else p.value
      {...i,balance:b,proof:Evidence({rung:rd.rung,value:p.value,account:r.input.owner}),stage:if(not(owned(b))) NotHeld else if(i.watched and r.lane=="complete") checking(true,0,Ready(r.serial+1)) else Kept}
    }
  }
  pure def acceptRpc(r:Run,p:Reply):Run = r.items.indices().fold(r,(a,k)=>{val i=r.items.nth(k) match i.stage {Checking(rd)=>if(rd.dispatch==Waiting(p.id)) {val updated=judgedItem(r,i,rd,p) val begun=not(rd.uri) and busy(updated) and updated.balance>0 store({...a,serial:a.serial+(if(begun) 2 else 1)},k,updated)} else a | _=>a}})
  action GalleryRun_accept(reply:Reply):bool = all {active(s),s'=acceptRpc(s,reply)}
  pure def replay(r:Run):Run = range(0,r.items.length()).foldl(r,(a,k)=>{val i=a.items.nth(k) match i.stage {Checking(rd)=>if(rd.dispatch==Stalled) store({...a,serial:a.serial+1},k,{...i,stage:checking(rd.uri,0,Ready(a.serial))}) else a | _=>a}})
  action GalleryRun_restart = all {active(s),s'=replay(s)}
  pure def pendingArt(i:Item):bool = match i.stage {Checking(rd)=>rd.uri | _=>i.stage==FetchReady or i.stage==FetchSent}
  pure def finishRun(r:Run):Run = {val a=if(r.phase==Reading) r else merge(r,List(),Unavailable)
    val faults=a.items.select(i=>not(pendingArt(i)) and i.stage!=Kept and i.stage!=NotHeld)
    {...a,phase:Finished,coverage:if(a.coverage==Whole and faults.length()>0) Partial else a.coverage,result:a.items.foldl(List(),(xs,i)=>if(i.stage==Kept) xs.append(i) else if(pendingArt(i)) xs.append(enrich(i,false)) else xs)}
  }
  action GalleryRun_finish = all {active(s),s'=finishRun(s)}
  pure def watch(id:int,key:int):Watch = {id:id,key:key,label:"stored",owner:1,main:true,hidden:false}
  pure val w=watch(1,1)
  pure val h:Http={status:200,bytes:64,body:true,schema:true,ownerOk:true,more:false,rows:List(1,2,3),art:true,title:"Read"}
  // Readers can also be held and driven without GalleryRun's Waiting gate.
  pure def method(uri:bool,k:int):str = if(uri) List("token_uri","tokenURI","uri").nth(k) else List("owner_of","ownerOf","balance_of","balanceOf").nth(k)
  pure def create(uri:bool,c:int,a:int,t:int,m:int):Handle = LiveReader({reader:{uri:uri,contract:c,account:a,token:t,maxBytes:m,rung:0,id:0,method:method(uri,0),verdict:"new",balance:0},event:Construct})
  action OwnershipRead_new(contract:int,account:int,token_id:int):bool = all {contract!=0,account!=0,s'={...s,handle:create(false,contract,account,token_id,0)}}
  action TokenUriRead_new(contract:int,token_id:int,max_uri_bytes:int):bool = all {contract!=0,s'={...s,handle:create(true,contract,0,token_id,max_uri_bytes)}}
  pure def isReader(hd:Handle,uri:bool):bool = match hd {LiveReader(x)=>x.reader.uri==uri | _=>false}
  pure def issue(rd:Reader,k:int,id:int):Reader = {...rd,rung:k,id:id,method:method(rd.uri,k),verdict:"request"}
  pure def first(hd:Handle,id:int):Handle = match hd {LiveReader(x)=>LiveReader({reader:issue(x.reader,0,id),event:Start(id)}) | _=>Absent}
  action OwnershipRead_start(id:int):bool = all {isReader(s.handle,false),s'={...s,handle:first(s.handle,id)}}
  action TokenUriRead_start(id:int):bool = all {isReader(s.handle,true),s'={...s,handle:first(s.handle,id)}}
  // Zero full words plus one ASCII pending word. Its declaration is a range check,
  // not a slice. legacy is one printable word; the merged fix saturates the size bound.
  pure val USIZE_MAX = 2^64-1
  pure def usableUri(rd:Reader,p:Reply):bool = p.value>0 and p.value<=rd.maxBytes and (Set("url","pending-zero").contains(p.kind) or (p.kind=="legacy" and 2<=(if(rd.maxBytes==USIZE_MAX) USIZE_MAX else rd.maxBytes+1)))
  pure def classify(rd:Reader,p:Reply,nextId:int):Reader = if(rd.id!=p.id or p.kind=="transport" or (rd.uri and p.kind=="object")) {...rd,verdict:"transport"} else if(rd.uri and usableUri(rd,p)) {...rd,verdict:"uri"} else if(not(rd.uri) and p.kind=="answer") {...rd,verdict:if(rd.rung<2) "721" else "1155",balance:if(rd.rung>=2) p.value else if(rd.account==p.value) 1 else 0} else if(rd.rung+1<(if(rd.uri) 3 else 4)) issue(rd,rd.rung+1,nextId) else {...rd,rung:rd.rung+1,verdict:"failed"}
  pure def decide(hd:Handle,p:Reply,n:int):Handle = match hd {LiveReader(x)=>LiveReader({reader:classify(x.reader,p,n),event:Judge({before:x.reader,reply:p,nextId:n})}) | _=>Absent}
  action OwnershipRead_judge(reply:Reply,next_id:int):bool = all {isReader(s.handle,false),s'={...s,handle:decide(s.handle,reply,next_id)}}
  action TokenUriRead_judge(reply:Reply,next_id:int):bool = all {isReader(s.handle,true),s'={...s,handle:decide(s.handle,reply,next_id)}}
  action seed(input:Input,lane:str,watched:List[Watch],policy:Policy,limits:Limits):bool = all {input.owner>0,qualified(input,watched),s'=startRun(input,lane,watched,policy,limits)}
  action init = {nondet input=Set(base,{...base,shown:false},{...base,url:"none"},{...base,owner:0}).oneOf() nondet lane=Set("complete","indexed").oneOf() nondet watched=Set(List(w),range(1,9).foldl(List(),(xs,i)=>xs.append(watch(i,i))),List({...w,hidden:true})).oneOf() nondet policy=Set(pol,{...pol,cap:2}).oneOf() nondet limits=Set(lim,{...lim,document:0}).oneOf() seed(input,lane,watched,policy,limits)}
  pure def waitingIds(r:Run):Set[int] = r.items.foldl(Set(),(ids,i)=>match i.stage {Checking(rd)=>match rd.dispatch {Waiting(id)=>ids.union(Set(id)) | _=>ids} | _=>ids})
  action step = any {
    all {s.phase==Idle or s.phase==Finished,
      nondet input=Set(base,{...base,url:"none"},{...base,url:"invalid"},{...base,owner:0},{...base,owner:2},{...base,shown:false},{...base,main:false,url:"none"}).oneOf()
      all {input.owner>0,
        nondet watched=Set(List(),List(w),List({...w,hidden:true}),List(w,watch(11,1),watch(1,2)),List(watch(1,-1)),List(watch(1,0)),range(1,13).foldl(List(),(xs,i)=>xs.append(watch(i,i)))).oneOf()
        all {qualified(input,watched),nondet lane=Set("complete","indexed").oneOf() nondet policy=Set(pol,{...pol,page:0},{...pol,cap:2}).oneOf() nondet limits=Set(lim,{...lim,document:0},{...lim,uri:0}).oneOf() GalleryRun_start(input,lane,watched,policy,limits)} }},
    {nondet contract=0.to(2).oneOf() nondet account=0.to(2).oneOf() nondet token_id=Set(0,1,342).oneOf() OwnershipRead_new(contract,account,token_id)},
    {nondet contract=0.to(2).oneOf() nondet token_id=Set(0,1,342).oneOf() nondet max_uri_bytes=Set(0,1,32768,USIZE_MAX).oneOf() TokenUriRead_new(contract,token_id,max_uri_bytes)},
    all {isReader(s.handle,true),nondet id=Set(0,1,2,7,8).oneOf() nondet kind=Set("pending-zero","pending-oversize","legacy").oneOf() nondet value=0.to(2).oneOf() nondet next_id=Set(1,2,7).oneOf() TokenUriRead_judge({id:id,kind:kind,value:value},next_id)},
    {nondet id=Set(1,2,7).oneOf() any {OwnershipRead_start(id),TokenUriRead_start(id)}},
    all {s.handle!=Absent,nondet id=Set(0,1,2,7,8).oneOf() nondet next_id=Set(1,2,7,8).oneOf() nondet kind=Set("answer","url","pending-zero","pending-oversize","legacy","object","skip","transport").oneOf() nondet value=0.to(2).oneOf() any {OwnershipRead_judge({id:id,kind:kind,value:value},next_id),TokenUriRead_judge({id:id,kind:kind,value:value},next_id)}},
    all {active(s),waitingIds(s).size()>0,nondet id=waitingIds(s).union(Set(0,s.serial)).oneOf() nondet kind=Set("answer","url","transport","skip").oneOf() nondet value=0.to(2).oneOf() GalleryRun_accept({id:id,kind:kind,value:value})},
    all {active(s),s.items.indices().exists(k=>s.items.nth(k).stage==Queued),GalleryRun_next_calls},
    all {active(s),s.items.indices().exists(k=>s.items.nth(k).balance>0),GalleryRun_finish},
    GalleryRun_http_requests,GalleryRun_next_calls,GalleryRun_restart,GalleryRun_finish,
    all {active(s),nondet key=0.to(s.items.length()+1).oneOf() nondet outcome=Set(h,{...h,rows:List()},{...h,rows:List(1,1)},{...h,rows:List(1,-1)},{...h,more:true},{...h,status:429},{...h,bytes:4194305},{...h,schema:false},{...h,ownerOk:false},{...h,body:false},{...h,art:false},{...h,title:""}).oneOf() GalleryRun_accept_http(key,outcome)},
    all {active(s),nondet id=0.to(s.serial).oneOf() nondet kind=Set("answer","url","inline","unsafe","skip","transport","object").oneOf() nondet value=0.to(2).oneOf() GalleryRun_accept({id:id,kind:kind,value:value})},
    {nondet watched=Set(true,false).oneOf() nondet uri=Set("url","inline","unsafe").oneOf() nondet limits=Set(lim,{...lim,uri:0}).oneOf() resolveForWatch(watched,uri,limits)}
  }
  /// Stale replies cannot advance a reader, and a fallback uses the caller's next ID.
  invariant correlated_ladder:bool = match s.handle {LiveReader(x)=>match x.event {Judge(e)=> (e.reply.id==e.before.id or x.reader.verdict=="transport") and (x.reader.verdict!="request" or (x.reader.id==e.nextId and x.reader.rung==e.before.rung+1)) and (x.reader.verdict!="failed" or x.reader.rung>=(if(x.reader.uri) 3 else 4)) | _=>true} | _=>true}
  /// A fresh endpoint must not inherit the previous endpoint's spelling or request id.
  invariant restart_first:bool = match s.handle {LiveReader(x)=>match x.event {Start(id)=>x.reader.id==id and x.reader.rung==0 and x.reader.method==(if(x.reader.uri) "token_uri" else "owner_of") | _=>true} | _=>true}
  /// An owner address is not a quantity and a multi-token balance is not a boolean.
  invariant answer_standard:bool = match s.handle {LiveReader(x)=>match x.event {Judge(e)=> (x.reader.verdict!="721" or (e.before.rung<2 and x.reader.balance==(if(e.reply.value==e.before.account) 1 else 0))) and (x.reader.verdict!="1155" or (e.before.rung>=2 and x.reader.balance==e.reply.value)) | _=>true} | _=>true}
  /// Each requested entrypoint must use the correct standard and spelling.
  invariant spelling_order:bool = match s.handle {LiveReader(x)=> x.reader.verdict!="request" or (if(x.reader.uri) List("token_uri","tokenURI","uri").nth(x.reader.rung) else List("owner_of","ownerOf","balance_of","balanceOf").nth(x.reader.rung))==x.reader.method | _=>true}
  /// An unrelated HTTP reply must not affect the gallery.
  invariant unknown_is_inert:bool = not(s.httpChanged)
  /// A selected source that returned no valid page must not become a whole empty inventory.
  invariant source_gap_preserved:bool = (s.phase==Finished and s.page.length()==0) implies s.coverage==(if(s.source==Disabled) NoSource else Unavailable)
  /// An incomplete fetch must not install remote art.
  invariant valid_metadata_exchange:bool = not(s.badMetadata)
  /// Unproved candidates must never enter the returned collection.
  invariant proved_only:bool = s.result.indices().forall(k=>s.result.nth(k).balance>0)
  /// A displayed quantity must be supported by this run's account proof, not another account's answer.
  invariant bound_proof:bool = s.result.indices().forall(k=>{val i=s.result.nth(k) match i.proof {Unproved=>false | Evidence(e)=>e.account==s.input.owner and (if(e.rung<2) e.value==s.input.owner and i.balance==1 else i.balance==e.value and e.value>0)}})
  /// Discovery may emit at most one owner-bound request and cannot judge an unissued one.
  invariant bound_request:bool = s.requests.length()<=1 and s.requests.indices().forall(k=>s.requests.nth(k)==(s.source,s.input.owner)) and (s.page.length()>0 implies s.requests.length()==1)
  /// Every readable watch is accounted for in the complete lane, even when discovery was unavailable.
  invariant watches_in_complete:bool = (s.lane=="complete" and (s.phase==Reading or s.phase==Finished)) implies s.watches.indices().forall(k=>s.watches.nth(k).key<0 or hasId(s.items,s.watches.nth(k).id))
  /// A whole result must account for every ownership decision, even at early finish.
  invariant whole_never_hides_fault:bool = (s.phase==Finished and s.coverage==Whole) implies s.items.indices().forall(k=>s.items.nth(k).balance>0 or s.items.nth(k).stage==NotHeld)
  /// A bounded gallery must count stalled calls and HTTP fetches against its budget.
  invariant within_slots:bool = s.items.select(i=>busy(i)).length()<=5
  /// An unsolicited item must not cause an art lookup.
  invariant private_metadata:bool = s.items.indices().forall(k=>pendingArt(s.items.nth(k)) implies (s.lane=="complete" and s.watches.indices().exists(j=>s.watches.nth(j).id==s.items.nth(k).id)))
  /// No duplicate HTTP dispatches within a run, and every metadata key identifies a watched item.
  invariant unique_http:bool = s.emitted.indices().forall(k=>{val key=s.emitted.nth(k) (key==0 or (key<=s.items.length() and s.items.nth(key-1).watched)) and s.emitted.indices().forall(j=>j==k or s.emitted.nth(j)!=key)})
  /// Discovery may ask only the configured source and must honor the fallback policy.
  invariant bound_source:bool = active(s) implies (if(not(s.input.shown)) s.source==Disabled else if(s.input.url=="indexer") s.source==Indexer else if(s.input.url!="none") s.source==Invalid else if(not(s.input.main and s.input.explorer)) s.source==Disabled else if(s.policy.page<1 or s.policy.page>100) s.source==Invalid else s.source==Starkscan)
  /// An invalid response must not be reported as a successful partial inventory.
  invariant failed_exchange_unavailable:bool = (s.page.length()>0 and not(ok(s.page.head(),4194304))) implies (s.coverage==Unavailable and s.items.indices().forall(k=>not(s.items.nth(k).indexed)))
  /// A local-only or disabled source must not disclose an address.
  invariant source_privacy:bool = s.emitted.indices().forall(k=>s.emitted.nth(k)!=0 or (s.input.shown and (s.input.url=="indexer" or (s.input.url=="none" and s.input.main and s.input.explorer))))
  /// A gap or outage must not be presented as a verified empty inventory.
  invariant whole_has_page:bool = s.coverage==Whole implies (s.page.length()==1 and ok(s.page.head(),4194304) and (if(s.source==Indexer) s.page.head().rows.length()<=s.policy.cap and s.page.head().rows.indices().forall(k=>s.page.head().rows.nth(k)>0) else not(s.page.head().more)))
  /// No-source results can only come from the watch list.
  invariant no_source_is_local:bool = s.coverage==NoSource implies s.items.indices().forall(k=>not(s.items.nth(k).indexed))
  /// Every indexed row must fit the configured cap regardless of final coverage.
  invariant source_cap:bool = s.source==Indexer implies s.items.select(i=>i.indexed).length()<=s.policy.cap
  /// A run cannot merge one spelling twice or overwrite a discovery with a conflicting watch label.
  invariant merged_identity:bool = s.items.indices().forall(k=>{val i=s.items.nth(k) s.items.indices().forall(j=>j==k or s.items.nth(j).id!=i.id) and (i.indexed or s.watches.indices().exists(j=>s.watches.nth(j).id==i.id and s.watches.nth(j).key==i.key))})
  /// Source records precede appended watches and the indexed lane excludes stored identifiers.
  invariant lane_membership:bool = s.items.indices().forall(k=>{val i=s.items.nth(k) (s.lane!="indexed" or (i.indexed and not(s.watches.indices().exists(j=>s.watches.nth(j).id==i.id)))) and (not(i.indexed) or s.items.indices().forall(j=>j>=k or s.items.nth(j).indexed))})
  /// A pending metadata read must not cost its already proved item.
  invariant pending_art_retained:bool = s.phase==Finished implies s.items.indices().forall(k=>{val i=s.items.nth(k) pendingArt(i) implies s.result.indices().exists(j=>s.result.nth(j).id==i.id and s.result.nth(j).missing==not(i.art))})
  /// The host has taken the discovery request.
  observation discovery_dispatched:bool = s.phase==Sent
  /// A bad exchange or source configuration made discovery unavailable.
  observation source_unavailable:bool = s.coverage==Unavailable
  /// A partial list remains usable.
  observation incomplete_inventory:bool = s.coverage==Partial and s.items.length()>0
  /// All five slots are occupied with more work queued.
  observation saturated:bool = s.items.select(i=>busy(i)).length()==5 and s.items.select(i=>i.stage==Queued).length()>0
  /// A pending word with declared length zero still decoded to nonempty content.
  observation untrimmed_pending:bool = match s.handle {LiveReader(x)=>match x.event {Judge(e)=>x.reader.verdict=="uri" and e.reply.kind=="pending-zero" | _=>false} | _=>false}
  /// A zero declaration leaves actual pending-word content intact, bounded by the URI budget.
  invariant pending_length_matches:bool = match s.handle {LiveReader(x)=>match x.event {Judge(e)=>(e.before.uri and e.reply.id==e.before.id and e.reply.kind=="pending-zero" and e.reply.value>0 and e.reply.value<=e.before.maxBytes) implies x.reader.verdict=="uri" | _=>true} | _=>true}
  /// A valid one-word legacy URI within budget must not be lost to limit arithmetic.
  invariant legacy_length_safe:bool = match s.handle {LiveReader(x)=>match x.event {Judge(e)=>(e.before.uri and e.reply.id==e.before.id and e.reply.kind=="legacy" and e.reply.value>0 and e.reply.value<=e.before.maxBytes) implies x.reader.verdict=="uri" | _=>true} | _=>true}
  /// Two different stored spellings survived the string-ID comparison for one chain key.
  observation aliased_keys:bool = s.items.indices().exists(k=>s.items.indices().exists(j=>j>k and s.items.nth(k).key==s.items.nth(j).key and s.items.nth(k).id!=s.items.nth(j).id))
  /// A watched, proved token has reached its token URI ladder.
  observation watched_enrichment:bool = s.items.indices().exists(k=>pendingArt(s.items.nth(k)))
  /// A transport failure retains a slot.
  observation stalled_read:bool = s.items.indices().exists(k=>match s.items.nth(k).stage {Checking(rd)=>rd.dispatch==Stalled | _=>false})
  /// A refused entrypoint caused another spelling to be tried.
  observation fallback_read:bool = s.items.indices().exists(k=>match s.items.nth(k).stage {Checking(rd)=>rd.rung>0 | _=>false})
  /// A confirmed different owner was omitted without a proof fault.
  observation not_held:bool = s.items.indices().exists(k=>s.items.nth(k).stage==NotHeld)
  /// The gallery returned at least one re-proved item.
  observation returned_owned:bool = s.result.length()>0
  /// A reply did not correspond to a dispatched HTTP request.
  observation ignored_http:bool = s.ignored
}
