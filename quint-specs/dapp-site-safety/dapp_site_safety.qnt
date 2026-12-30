module dapp_site_safety {
  // Finite lexical corpus. Host/JSON lexical analysis is outside the model;
  // string equality here denotes equality of whole tokens, not suffix matching.
  type Time = Missing | At(int)
  type Load = { names: Set[str], at: Time }
  type Policy = { count: int, chars: int }
  type Body = { main: str, alias: str, entries: List[str] }
  type Reply = { status: int, bytes: int, body: Body }
  type Disk = { data: Load, schemaSourceUniqueCanonical: bool }
  type History = str -> int
  type Pending = Idle | Write({base: History, kept: History})
  pure val emptyLoad: Load = {names:Set(), at:Missing}
  pure val times = Set(-1,0,1000,21600999,21601000,86401000,86401001)
  pure val origins = Set("bad/path","a.com","sub.a.com","nota.com","b.com","st4rknet.io","xn--name.zip","localhost:5173")
  pure def host(o: str): Set[str] = if(o == "bad/path") Set() else if(o == "localhost:5173") Set("localhost") else Set(o)
  pure def parents(o: str): Set[str] = if(o == "sub.a.com") Set("sub.a.com","a.com","com") else host(o)
  pure def blocked(lists:Set[str], feed:Set[str], origin:str):bool = parents(origin).intersect(lists.union(feed)) != Set()
  pure def first_seen(h:History,o:str):Time = if(h.keys().contains(o)) At(h.get(o)) else Missing
  pure def warnings(l:Set[str],f:Set[str],o:str,c:bool,t:Time,n:int):List[int] = if(host(o)==Set()) List(0) else
    (if(blocked(l,f,o)) List(1) else List()).concat(if(o=="xn--name.zip") List(2) else List()).concat(if(o=="st4rknet.io") List(3) else List()).concat(if(o=="xn--name.zip") List(4) else List()).concat(if(c) List(5) else match t { Missing => [6] | At(a) => if(n-a<86400000) List(7) else List() })
  pure def normalize(x:str):Set[str] = if(x==" A.COM. ") Set("a.com") else if(Set("a.com","b.com","c.com").contains(x)) Set(x) else Set()
  pure def arrayBody(b:Body):bool = b.main=="array" or (b.main=="null" and b.alias=="array")
  // All canonical names in the feed corpus have five bytes; charge 5+3.
  pure def collect_domains(p:Policy,b:Body):Set[str] = b.entries.foldl(Set(), (ds,x) => {
    val added = ds.union(normalize(x))
    if(ds.size()>0 and ds.size()>=p.count or added.size()*8>p.chars) ds else added })
  type Parsed = BadBody | Domains(Set[str])
  pure def parse_feed(p:Policy,b:Body):Parsed = if(arrayBody(b)) Domains(collect_domains(p,b)) else BadBody
  pure val bodies = Set({main:"array",alias:"null",entries:["bad"," A.COM. ","a.com","b.com","c.com"]},{main:"null",alias:"array",entries:["b.com"]},{main:"array",alias:"null",entries:[]},{main:"wrong",alias:"array",entries:["b.com"]})
  pure val replies = bodies.map(b=>{status:200,bytes:100,body:b}).union(Set({status:500,bytes:100,body:{main:"array",alias:"null",entries:[]}}, {status:200,bytes:9437184,body:{main:"array",alias:"null",entries:[]}}))
  pure def good(r:Reply):bool = r.status>=200 and r.status<300 and r.bytes<=8388608 and arrayBody(r.body)
  pure def age(at:Time,n:int):Time = match at { Missing=>Missing | At(a)=>At(if(n<a) 0 else n-a) }
  pure def hours(at:Time,n:int):Time = match age(at,n) { Missing=>Missing | At(a)=>At(a/3600000) }
  pure def stale(at:Time,n:int):bool = match age(at,n) { Missing=>true | At(a)=>a>86400000 }
  pure def usable(d:Disk,p:Policy,n:int):bool = d.schemaSourceUniqueCanonical and d.data.names.size()<=p.count and match d.data.at {Missing=>false | At(a)=>a>=0 and a<=n}
  pure def fresh(at:Time,n:int):bool = match at {Missing=>false | At(a)=>n-a<21600000}
  type Feed = { mem:Load, disk:Disk, p:Policy, failures:int, failedWrite:bool, event:str, old:Load, priorFailures:int, now:int, request:bool, promoted:bool, writable:bool, rollback:bool, reply:Reply, delayed:bool }
  var s:Feed
  var h: History
  var pending: Pending
  var lost: bool
  var cap:int
  var visit:{o:str,n:int,result:int,prior:Time,kind:str}
  var site:{o:str, l:Set[str], f:Set[str], c:bool,t:Time,n:int, denied:bool,w:List[int],valid:bool}
  pure def reset(p:Policy,d:Disk):Feed = {mem:emptyLoad,disk:d,p:p,failures:0,failedWrite:false,event:"new",old:emptyLoad,priorFailures:0,now:0,request:false,promoted:false,writable:false,rollback:false,delayed:false,reply:{status:0,bytes:0,body:{main:"null",alias:"null",entries:[]}}}
  action PhishingFeed_new(policy:Policy):bool = all {s'=reset(policy,s.disk),h'=h,pending'=pending,lost'=lost,visit'=visit,cap'=cap,site'=site}
  action PhishingFeed_refresh(storage:bool,now_ms:int):bool = {
    val useDisk=storage and usable(s.disk,s.p,now_ms)
    all {s'={...s,event:"refresh", old:s.mem, now:now_ms,mem:if(useDisk) s.disk.data else s.mem,promoted:useDisk,request:not(useDisk and fresh(s.disk.data.at,now_ms)),rollback:s.rollback or (useDisk and s.failedWrite and s.mem.names!=s.disk.data.names and (match s.mem.at {Missing=>false | At(m)=>match s.disk.data.at {Missing=>false | At(d)=>m>d}}))},h'=h,pending'=pending,lost'=lost,visit'=visit,cap'=cap,site'=site}}
  action PhishingFeed_answer(storage:bool,outcome:Reply,now_ms:int):bool = {
    val data={names:match parse_feed(s.p,outcome.body) { BadBody=>Set() | Domains(ds)=>ds },at:At(now_ms)}
    val ok=good(outcome)
    all {s'={...s,event:if(ok) "accept" else "reject",delayed:(s.delayed or (ok and match s.mem.at {Missing=>false | At(a)=>now_ms<a and data.names!=s.mem.names})),reply:outcome,old:s.mem,priorFailures:s.failures,now:now_ms,writable:storage,mem:if(ok) data else s.mem,failures:if(ok) 0 else if(s.failures<4294967295) s.failures+1 else s.failures,failedWrite:if(ok) not(storage) else s.failedWrite,disk:if(ok and storage) {data:data,schemaSourceUniqueCanonical:true} else s.disk},h'=h,pending'=pending,lost'=lost,visit'=visit,cap'=cap,site'=site}}
  action externalCache(d:Disk):bool = all {s'={...s,disk:d,event:"disk"},h'=h,pending'=pending,lost'=lost,visit'=visit,cap'=cap,site'=site}
  pure def retain(hh:History,o:str,n:int,k:int):History = {
    val ids=hh.keys().union(Set(o))
    val m=ids.mapBy(i=>if(i==o) n else hh.get(i))
    // cap 0 or 1 or unpruned corpus. Existing entries precede the appended one on ties.
    val keep=ids.filter(i=>k>=ids.size() or (k>0 and ids.forall(j=>m.get(j)<m.get(i) or (m.get(j)==m.get(i) and (i!=o or j==o)))))
    keep.mapBy(i=>m.get(i)) }
  action OriginHistory_record(origin:str,now_ms:int):bool = {
    val valid=host(origin)!=Set() and now_ms>=0 and now_ms<=9007199254740991
    val prior=first_seen(h,origin)
    val insert=valid and prior==Missing
    all {h'=if(insert) retain(h,origin,now_ms,cap) else h, visit'={o:origin,n:now_ms,result:if(valid and prior!=Missing) h.get(origin) else now_ms,prior:prior,kind:if(insert) "insert" else if(valid) "repeat" else "invalid"},s'=s,cap'=cap,site'=site,lost'=lost,pending'=pending}}
  action concurrentRead(o:str,n:int):bool=all {pending==Idle,host(o)!=Set(),n>=0,not(h.keys().contains(o)),pending'=Write({base:h,kept:retain(h,o,n,cap)}),s'=s,h'=h,visit'=visit,cap'=cap,site'=site,lost'=lost}
  action commit = { val w=match pending {Idle=>{kept:h,base:h} | Write(x)=>x} all {pending!=Idle,h'=w.kept,lost'=(lost or h.keys().exclude(w.base.keys()).exclude(w.kept.keys())!=Set()),pending'=Idle,s'=s,visit'={...visit,kind:"commit"},cap'=cap,site'=site} }
  action assess(o:str,l:Set[str],c:bool,n:int):bool = {val t=first_seen(h,o)
    all {site'={o:o,l:l,f:s.mem.names,c:c,t:t,n:n,denied:blocked(l,s.mem.names,o),w:warnings(l,s.mem.names,o,c,t,n),valid:true},h'=h,visit'=visit,pending'=pending,lost'=lost,cap'=cap,s'=s}}
  pure val policies=Set({count:0,chars:17},{count:2,chars:17},{count:150000,chars:4194304},{count:2,chars:7})
  action start(k:int,p:Policy):bool=all {s'=reset(p,{data:emptyLoad,schemaSourceUniqueCanonical:false}),cap'=k,h'=Map(),pending'=Idle,lost'=false,visit'={o:"",n:0,result:0,prior:Missing,kind:"none"},site'={o:"",l:Set(),f:Set(),c:false,t:Missing,n:0,denied:false,w:[],valid:false}}
  action init = {nondet k=Set(0,1,500).oneOf() nondet p=policies.oneOf() start(k,p)}
  action step = any {
    nondet p=policies.oneOf() PhishingFeed_new(p),
    nondet ok=Bool.oneOf() nondet n=times.oneOf() PhishingFeed_refresh(ok,n),
    nondet ok=Bool.oneOf() nondet r=replies.oneOf() nondet n=times.oneOf() PhishingFeed_answer(ok,r,n),
    nondet d=Set({data:{names:Set("c.com"),at:At(1000)},schemaSourceUniqueCanonical:true},{data:{names:Set("a.com","b.com","c.com"),at:At(0)},schemaSourceUniqueCanonical:false}).oneOf() externalCache(d),
    nondet o=origins.oneOf() nondet n=times.oneOf() OriginHistory_record(o,n),
    all {pending==Idle,nondet o=origins.oneOf() all {host(o)!=Set(),not(h.keys().contains(o)),nondet n=times.oneOf() concurrentRead(o,n)}},commit,
    nondet o=origins.oneOf() nondet l=Set(Set("a.com"),Set("A.COM")).oneOf() nondet c=Bool.oneOf() nondet n=times.oneOf() assess(o,l,c,n)}
  /// Warnings alone must not deny a legitimate origin and a listed ancestor must not be bypassed.
  invariant listed_only:bool=not(site.valid) or site.denied==(site.o!="bad/path" and (site.l.union(site.f).contains(site.o) or (site.o=="sub.a.com" and site.l.union(site.f).contains("a.com"))))
  /// A site card must not reorder warnings or disagree with the load decision.
  invariant ordered_card:bool=not(site.valid) or (if(site.o=="bad/path") site.w==[0] else site.w.indices().forall(i=>site.w.indices().forall(j=>i>=j or site.w.nth(i)<site.w.nth(j))) and site.w.indices().exists(i=>site.w.nth(i)==1)==site.denied and site.w.indices().exists(i=>site.w.nth(i)==5)==site.c and site.w.indices().exists(i=>site.w.nth(i)==6)==(not(site.c) and site.t==Missing) and site.w.indices().exists(i=>site.w.nth(i)==7)==(not(site.c) and match site.t {Missing=>false | At(a)=>site.n-a<86400000}))
  /// An exchange failure must not discard the active protection.
  invariant retained:bool=s.event!="reject" or s.mem==s.old
  /// A successful exchange installs its list independently of persistence.
  invariant accepted:bool=s.event!="accept" or (s.mem.at==At(s.now) and s.failedWrite!=s.writable and (not(s.writable) or s.disk.data==s.mem))
  /// Counting failures incorrectly misreports the reliability of the feed.
  invariant failure_count:bool=(s.event!="accept" or s.failures==0) and (s.event!="reject" or s.failures== (if(s.priorFailures==4294967295) s.priorFailures else s.priorFailures+1))
  /// A request must not suppress or delay installation of a valid disk snapshot.
  invariant promotion:bool=s.event!="refresh" or s.mem==(if(s.promoted) s.disk.data else s.old)
  /// Suppressing a fetch without fresh disk data leaves the wallet unprotected.
  invariant suppressed_only_fresh:bool=s.event!="refresh" or s.request!= (s.promoted and fresh(s.mem.at,s.now))
  /// Refetching while an active list is fresh wastes a network request.
  invariant fresh_memory_no_fetch:bool=s.event!="refresh" or not(fresh(s.mem.at,s.now)) or not(s.request)
  /// An over-budget network feed consumes more space than policy permits.
  invariant accepted_limits:bool=s.event!="accept" or (s.mem.names.size()<=s.p.count and s.mem.names.size()*8<=s.p.chars)
  /// A cache rollback must not undo newer in-memory protection after persistence failed.
  invariant no_cache_regression:bool=not(s.rollback)
  /// An overlapping file write must not erase a concurrently recorded origin.
  invariant no_lost_visit:bool=not(lost)
  /// A repeat visit must not reset reputation to the current time.
  invariant record_result:bool=if(visit.kind=="repeat") At(visit.result)==visit.prior else visit.kind=="commit" or visit.result==visit.n
  /// Excess history retains more site identifiers than allowed.
  invariant bounded_history:bool=h.keys().size()<=cap
  /// An ill-typed primary field must not fall through to the alias, while empty arrays are successful.
  invariant wire_shape:bool=not(Set("accept","reject").contains(s.event)) or ((s.event=="accept")== (s.reply.status>=200 and s.reply.status<300 and s.reply.bytes<=8388608 and (s.reply.body.main=="array" or (s.reply.body.main=="null" and s.reply.body.alias=="array"))))
  /// An accepted response cannot manufacture names or skip an affordable unique name before its cap.
  invariant admitted_prefix:bool=s.event!="accept" or {
    val entries=s.reply.body.entries
    val raw=entries.indices().map(i=>entries.nth(i))
    val canonical=Set("a.com","b.com","c.com").filter(x=>raw.contains(x) or (x=="a.com" and raw.contains(" A.COM. ")))
    s.mem.names.subseteq(canonical) and (s.mem.names==canonical or s.mem.names.size()>=s.p.count or (s.mem.names.size()+1)*8>s.p.chars) }
  /// A delayed successful answer should not replace a later-dated feed with older data.
  invariant no_delayed_replacement:bool=not(s.delayed)
  /// Loading from disk should not circumvent the configured character budget.
  invariant cached_budget:bool=s.event!="refresh" or not(s.promoted) or s.mem.names.size()*8<=s.p.chars
  /// Corpus lexical aliases must not create noncanonical active feed entries.
  invariant canonical_reply:bool=s.event!="accept" or s.mem.names.forall(x=>Set("a.com","b.com","c.com").contains(x))
  /// An unparseable origin must receive exactly one warning and no refusal.
  invariant bad_origin_card:bool=site.o!="bad/path" or (not(site.denied) and site.w==[0])
  /// Warning-only heuristics must still be reported even alongside other warnings.
  invariant heuristic_codes:bool=not(site.valid) or ((site.o=="st4rknet.io")==site.w.indices().exists(i=>site.w.nth(i)==3) and (site.o=="xn--name.zip")==site.w.indices().exists(i=>site.w.nth(i)==2) and (site.o=="xn--name.zip")==site.w.indices().exists(i=>site.w.nth(i)==4))
  /// Misreported age in hours can hide an outdated list in diagnostics.
  invariant age_bucket:bool=match s.mem.at {Missing=>hours(s.mem.at,s.now)==Missing | At(a)=>match hours(s.mem.at,s.now) { Missing=>false | At(k)=>if(a>s.now) k==0 else k*3600000<=s.now-a and s.now-a<(k+1)*3600000 }}
  /// A list at the threshold is not yet stale.
  invariant stale_boundary:bool=stale(s.mem.at,s.now)==(match s.mem.at {Missing=>true | At(a)=>s.now>a+86400000})
  /// A returned timestamp must identify the retained entry after recording it.
  invariant seen_lookup:bool=(visit.kind!="repeat" and visit.kind!="insert") or not(h.keys().contains(visit.o)) or first_seen(h,visit.o)==At(visit.result)
  /// An invalid visit must not create an origin-history entry.
  invariant invalid_absent:bool=visit.kind!="invalid" or host(visit.o)!=Set() or first_seen(h,visit.o)==Missing
  /// The browser can decline a listed site.
  observation listed_site:bool=site.denied
  /// Invalid authority yields an unparseable-only card.
  observation malformed_card:bool=site.w==[0]
  /// Heuristics warn without blocking.
  observation warning_only:bool=site.w.indices().exists(i=>site.w.nth(i)==3) and not(site.denied)
  /// Fresh cache suppresses the request.
  observation cache_hit:bool=s.event=="refresh" and not(s.request)
  /// Expired cache is promoted while fetching.
  observation expired_cache:bool=s.event=="refresh" and s.promoted and s.request
  /// Missing or invalid cache requires a fetch.
  observation cache_miss:bool=s.event=="refresh" and not(s.promoted)
  /// Failed persistence still leaves a loaded feed.
  observation volatile_list:bool=s.failedWrite and s.mem.at!=Missing
  /// An empty but loaded feed is valid.
  observation empty_list:bool=s.mem.names==Set() and s.mem.at!=Missing
  /// A failed exchange leaves the old feed in use.
  observation failed_exchange:bool=s.failures>0 and s.mem.at!=Missing
  /// A newly recorded entry did not survive pruning.
  observation pruned_visit:bool=visit.kind=="insert" and not(h.keys().contains(visit.o))
  /// A repeat lookup preserved a first visit.
  observation repeat_visit:bool=visit.kind=="repeat"
  /// The count check after insertion admits a domain at zero capacity.
  observation zero_limit_entry:bool=s.event=="accept" and s.p.count==0 and s.mem.names!=Set()
}
