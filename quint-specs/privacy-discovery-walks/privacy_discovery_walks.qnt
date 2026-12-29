module privacy_discovery_walks {
  // Two independently owned walks may be interleaved by switching handles.
  // Terminal handles have no on_reply operation; their old fields are audit data.
  // Service inputs are decoded fields (not JSON bytes). A page has a bounded
  // list of notes and a representative recipient/token entry and cursor branch.
  type Block = Absent | Number(int) | Text(str)
  type Flag = Missing | Yes | No | Other
  type Mode = Filtered | Unfiltered | Shadow | Outgoing
  type Phase = Idle | Walking | Done | Reorg | Invalid | RateLimited | Unavailable
  type Cursor = {top:Flag, channel:Flag, sub:Flag, hasChannel:bool, hasSub:bool, indexed:bool}
  type Note = {id:int, token:int, sender:int, spelling:str, amount:int, nonce:int, salt:str}
  type Kept = {n:Note, key:int, open:bool, seq:int}
  type Channel = {recipient:int, spelling:str, token:int, tokenText:str, key:int, pre:bool, last:Block}
  type Page = {hasEntry:bool,hasToken:bool,total:Block,block:Block, bytes:int, json:bool, retry:bool, cursor:Cursor, notes:List[Note], sender:int, spelling:str, key:int, duplicateSender:bool, cached:Block, channel:Channel}
  type Config = {mode:Mode, pool:int, account:int, targets:List[int], proving:Block, cap:int}
  type Walk = {resultTotal:Block,cfg:Config, phase:Phase, pages:List[Page], pin:Block, cursor:Cursor, known:int -> Block, kept:List[Kept], tokenOrder:List[int], dropped:int -> int, channels:int -> Channel, subs:(int,int) -> Channel, spell:int -> str, seq:int, replay:bool, excluded:Set[int], lost:Set[int]}
  pure val EMPTY:Cursor = {top:Missing,channel:Missing,sub:Missing,hasChannel:false,hasSub:false,indexed:false}
  pure val U32 = 4294967295
  pure val U128 = 340282366920938463463374607431768211455
  pure val FIELD = 2^251 + 17 * 2^192 + 1
  pure val PAGE_LIMIT = 256
  pure val MAX_BYTES = 2097152
  pure def member(xs:List[a], x:a):bool = xs.indices().exists(i=>xs.nth(i)==x)
  pure def fresh(cfg:Config):Walk = {resultTotal:Absent,cfg:cfg,phase:Walking,pages:[],pin:Absent,cursor:if(cfg.mode==Outgoing) {...EMPTY,top:if(cfg.targets.length()==0) Yes else No} else EMPTY,known:Map(),kept:[],tokenOrder:[],dropped:Map(),channels:Map(),subs:Map(),spell:Map(),seq:0,replay:false,excluded:Set(),lost:Set()}
  pure def incoming_new(pool:int,account:int,tokens:List[int],proving_block:Block,max_notes:int):Walk = fresh({mode:Filtered,pool:pool,account:account,targets:tokens,proving:proving_block,cap:if(max_notes>64)64 else max_notes})
  pure def unfiltered(pool:int,account:int,max_notes:int):Walk = { val w=incoming_new(pool,account,[],Absent,max_notes) { ...w,cfg:{...w.cfg,mode:Unfiltered}} }
  pure def outgoing_new(pool:int,account:int,recipients:List[int],proving_block:Block):Walk = fresh({mode:Outgoing,pool:pool,account:account,targets:recipients,proving:proving_block,cap:0})
  pure def requestBlock(w:Walk):Block = if(w.pin==Absent or w.pin==Number(0)) w.cfg.proving else w.pin
  pure def bodyOf(w:Walk,viewing_key:int):{pool:int,account:int,key:int,block:Block,cursor:Cursor,recipients:List[int]} =  {pool:w.cfg.pool,account:w.cfg.account,key:viewing_key,block:requestBlock(w),cursor:w.cursor,recipients:if(w.cfg.mode==Outgoing) w.cfg.targets else List()}
  pure def cursor_complete(c:Cursor):Flag = if(c.top==Other) Other else if(c.top!=Yes) No else if(not(c.hasChannel)) Yes else if(c.channel==Other) Other else if(c.channel!=Yes) No else if(not(c.hasSub)) Yes else if(c.sub==Other) Other else if(c.sub==Yes) Yes else No
  pure def prune(c:Cursor):Cursor = if(c.hasChannel and c.channel==Yes and c.hasSub and c.sub==Yes) {...c,hasChannel:false,hasSub:false} else c
  pure def validBlock(b:Block):bool = match b { Absent=>false | Number(n)=>n>=0 and n<=9007199254740991 | Text(s)=>Set("0x5a1f00d","latest","pre_confirmed","l1_accepted").contains(s) }
  pure def judge_page(status:int,p:Page):Phase = if(status==409) Reorg else if(status<200 or status>=300) {if(p.retry) RateLimited else Unavailable} else if(p.bytes>MAX_BYTES or not(p.json) or not(validBlock(p.block))) Invalid else Walking
  pure def keyOf(w:Walk,p:Page,n:Note):int = if(n.sender==p.sender) {if(n.spelling==p.spelling)p.key else 0} else if(w.known.keys().contains(n.sender)) {match w.known.get(n.sender) {Number(k)=>k | _=>0}} else 0
  pure def dropValue(w:Walk,n:Note):Walk = {val m=w.dropped val v=if(m.keys().contains(n.token))m.get(n.token) else 0 {...w,dropped:m.put(n.token,v+n.amount),lost:w.lost.union(Set(n.id))}}
  pure def keep(w:Walk,n:Note,k:int):Walk = {
    val group=w.kept.select(e=>e.n.token==n.token)
    val entry={n:n,key:k,seq:w.seq,open:n.salt=="1"}
    val order=if(member(w.tokenOrder,n.token)) w.tokenOrder else w.tokenOrder.append(n.token)
    if(group.length()<w.cfg.cap) {...w,kept:w.kept.append(entry),tokenOrder:order} else if(group.length()==0) dropValue(w,n) else {
      val least=group.foldl(group.head(),(a,b)=>if(b.n.amount<=a.n.amount)b else a)
      if(least.n.amount>=n.amount) dropValue(w,n) else {...dropValue(w,least.n),kept:w.kept.select(e=>e.n.id!=least.n.id).append(entry)}
    }
  }
  pure def foldIncoming(w:Walk,p:Page):Walk = {
    val base=if(p.duplicateSender or p.key<=0 or p.key>=FIELD) {...w,phase:Invalid} else w
    val folded=p.notes.foldl((base,Set()),(acc,n)=>{
      val t=acc._1 val seen=acc._2 val k=keyOf(t,p,n)
      if(t.phase==Invalid or n.token<0 or n.token>=FIELD) ({...t,phase:Invalid},seen)
      else if(t.cfg.mode==Filtered and not(member(t.cfg.targets,n.token))) ({...t,excluded:t.excluded.union(Set(n.token))},seen)
      else if(k<=0 or n.amount<0 or n.amount>U128 or n.id<0 or n.id>=FIELD or n.nonce<0 or n.nonce>U32 or n.salt=="0x1" or n.salt=="01" or seen.contains(n.id) or t.kept.indices().exists(i=>t.kept.nth(i).n.id==n.id)) ({...t,phase:Invalid},seen)
      else {val u={...t,seq:t.seq+1,replay:t.replay or t.lost.contains(n.id)} (if(n.amount==0)u else keep(u,n,k),seen.union(Set(n.id)))} })
    val t=folded._1
    if(not(p.cursor.hasChannel)) t else if(p.cached==Number(0)) {...t,phase:Invalid} else {...t,known:t.known.put(p.sender,p.cached)}
  }
  pure def foldOutgoing(w:Walk,p:Page):Walk = {
    val c=p.channel val r=c.recipient val pair=(r,c.token)
    val old=w.subs.keys().contains(pair)
    val valid=match c.last {Absent=>true | Number(i)=>i>=0 and i<=U32 | _=>false}
    if((p.hasEntry and (c.key<=0 or c.key>=FIELD)) or (p.hasToken and not(valid))) {...w,phase:Invalid}
    else if(not(member(w.cfg.targets,r))) {...w,excluded:w.excluded.union(Set(r))}
    else if((w.spell.keys().contains(r) and w.spell.get(r)!=c.spelling) or (p.hasToken and (w.subs.keys().size()>=4096 or (old and w.subs.get(pair).tokenText!=c.tokenText)))) {...w,phase:Invalid}
    else {val sub=if(old and c.last==Absent) w.subs.get(pair) else c
      val ch=if(c.pre and w.channels.keys().contains(r) and not(w.channels.get(r).pre))w.channels else w.channels.put(r,c)
      {...w,channels:if(p.hasEntry)ch else w.channels,subs:if(p.hasToken)w.subs.put(pair,sub) else w.subs,spell:w.spell.put(r,c.spelling)}}
  }
  pure def applyReply(w:Walk,status:int,p:Page):Walk = {
    val j=judge_page(status,p) val complete=cursor_complete(p.cursor) val out=w.cfg.mode==Outgoing
    if(j!=Walking) {...w,phase:j} else if(w.pin!=Absent and w.pin!=p.block) {...w,phase:Invalid} else {
      val t=if(out)foldOutgoing(w,p) else foldIncoming(w,p)
      val overflow=out and complete==Yes and t.subs.keys().exists(pair=>t.channels.keys().contains(pair._1) and not(t.channels.get(pair._1).pre) and t.subs.get(pair).last==Number(U32))
      val totalOk=match p.total {Absent=>true | Number(v)=>v>=0 and v<=U32 | _=>false}
      if(t.phase==Invalid or (out and not(totalOk)) or complete==Other or (out and (p.cursor.channel==Other or p.cursor.sub==Other)) or ((out or complete!=Yes) and p.cursor.indexed) or overflow or (complete!=Yes and w.pages.length()+1>=PAGE_LIMIT)) {...w,phase:Invalid}
      else {...t,resultTotal:if(out and complete==Yes)p.total else Absent,pages:w.pages.append(p),pin:if(w.pin==Absent)p.block else w.pin,cursor:if(complete==Yes)w.cursor else if(out)prune(p.cursor) else p.cursor,phase:if(complete==Yes)Done else Walking,kept:if(complete==Yes and w.cfg.mode==Shadow)[] else t.kept,dropped:if(complete==Yes and w.cfg.mode==Shadow)Map() else t.dropped}
    }
  }
  // AddressMap: independent insertion-ordered storage and value-to-position index.
  type AM={entries:List[(int,int)],idx:int -> int}
  pure val emptyMap:AM={entries:[],idx:Map()}
  pure def insert(m:AM,k:int,v:int):AM = if(m.idx.keys().contains(k)) {...m,entries:m.entries.replaceAt(m.idx.get(k),(k,v))} else {entries:m.entries.append((k,v)),idx:m.idx.put(k,m.entries.length())}
  pure def retain(m:AM,keepKeys:Set[int]):AM = { val es=m.entries.select(e=>keepKeys.contains(e._1)) {entries:es,idx:es.indices().fold(Map(),(a,i)=>a.put(es.nth(i)._1,i))} }
  pure def removeKey(m:AM,k:int):AM = {val i=m.idx.get(k) val surviving=m.idx.keys().exclude(Set(k)) {entries:m.entries.select(e=>e._1!=k),idx:surviving.mapBy(x=>if(m.idx.get(x)>i)m.idx.get(x)-1 else m.idx.get(x))}}
  type Window=(int,int)
  pure def nonce_windows(nonces:List[int],maxRange:int):List[Window] = {
    val sorted=nonces.indices().map(i=>nonces.nth(i)).fold([], (xs,n)=>xs.select(x=>x<n).concat([n]).concat(xs.select(x=>x>n)))
    sorted.foldl([], (ws,n)=>if(ws.length()==0) [(n,n+1)] else {val i=ws.length()-1 val last=ws.nth(i) if(n==last._2 and last._2-last._1<maxRange)ws.replaceAt(i,(last._1,n+1)) else ws.append((n,n+1))})
  }
  type Scan={nonces:List[int],range:int,windows:List[Window]}
  type Totals={sums:int -> int, counts:int -> int, senders:Set[int], ok:bool}
  pure val emptyTotals:Totals={sums:Map(),counts:Map(),senders:Set(),ok:true}
  pure def total(m:int -> int,token:int):int = if(m.keys().contains(token))m.get(token) else 0
  pure def foldTotals(t:Totals,p:Page,limits:(int,int),requested:Set[int]):Totals = {
    val a=p.notes.foldl({...t,ok:p.json},(b,n)=>{
      if(not(b.ok) or (n.spelling!=p.spelling and not(b.senders.contains(n.sender))) or n.token<=0 or n.token>=FIELD) {...b,ok:false}
      else if(not(requested.contains(n.token))) b else if(n.amount>=FIELD) {...b,ok:false} else if(n.amount==0)b
      else if(not(b.sums.keys().contains(n.token)) and b.sums.keys().size()>=limits._1) {...b,ok:false}
      else {val count=total(b.counts,n.token)+1 val c={...b,counts:b.counts.put(n.token,count)} val amount=total(b.sums,n.token)+n.amount
        if(count>limits._2) {...c,ok:false} else if(amount>=FIELD) {...c,sums:b.sums.put(n.token,total(b.sums,n.token)),ok:false} else {...c,sums:b.sums.put(n.token,amount)}}})
    if(a.ok and p.cursor.hasChannel) {...a,senders:a.senders.union(Set(p.sender))} else a }
  type Rpc={id:int,error:bool,felts:bool,words:List[int]}
  type Verdict=NotRead | NodeError | Shape | Malformed | Accounts(List[(int,int,bool)])
  pure def judge_shadow_accounts(body:Rpc,id:int,window:Window):Verdict = {
    val n=window._2-window._1 val words=body.words
    if(body.id!=id or body.error) NodeError else if(not(body.felts) or words.length()==0 or n<0 or words.head()!=n or words.length()!=1+3*n) Shape
    else words.foldl((Accounts([]),0),(acc,_unused)=>{val i=acc._2 val a=acc._1
      if(i>=n or a==Malformed)acc else {val nonce=words.nth(1+3*i) val addr=words.nth(2+3*i) val flag=words.nth(3+3*i)
      val xs=match a {Accounts(entries)=>entries | _=>List()}
      (if(nonce!=window._1+i or addr==0 or (flag!=0 and flag!=1)) Malformed else Accounts(xs.append((nonce,addr,flag==1))),i+1)}})._1 }
  type Call={id:int,to:int,method:str,block:str,data:List[int]}
  pure def get_shadow_accounts_body(id:int,anonymizer:int,partial:int,window:Window):Call = {id:id,to:anonymizer,method:"get_shadow_accounts",block:"latest",data:[partial,window._1,window._2,0]}
  type Audit={call:Call,window:Window,rpc:Rpc,result:Verdict}
  pure val rpc:Rpc={id:3,error:false,felts:true,words:[2,7,10,1,8,11,0]}
  type Fee = Failed | Retryable | Amount(int)
  type FeeRpc={size:int,v2:bool,id:int,error:bool,code:int,retry:bool,result:List[int]}
  pure def rpc_throttled(answer:FeeRpc):bool = answer.error and (answer.code == -32005 or answer.retry)
  pure def pool_fee(body:FeeRpc,id:int,max_fee:int):Fee = if(body.size>65536 or not(body.v2) or body.id!=id) Failed else if(body.error){if(rpc_throttled(body)) Retryable else Failed} else if(body.result.length()!=1 or body.result.head()<0 or body.result.head()>U128 or body.result.head()>max_fee) Failed else Amount(body.result.head())
  pure def preflight_registered(reply:(bool,Flag)):Flag = if(not(reply._1) or reply._2==Other)Other else if(reply._2==Yes)Yes else No
  type Change={before:AM,key:int,value:int,kind:str}
  type Request={pool:int,account:int,key:int,block:Block,cursor:Cursor,recipients:List[int]}
  type Issued=NotIssued | Sent((Walk,int,Request))
  type S={other:Walk,issued:Issued,beforeMap:Change,fee:Fee,registered:Flag,walk:Walk,m:AM,scan:Scan,totals:Totals,audit:Audit,measure:(int,int)}
  var s:S
  action init = s'={other:{...unfiltered(1,520,0),phase:Idle},issued:NotIssued,fee:Failed,registered:Missing,beforeMap:{before:emptyMap,key:0,value:0,kind:"none"},walk:{...incoming_new(1,520,[],Absent,0),phase:Idle},m:emptyMap,totals:emptyTotals,measure:(0,0),audit:{call:get_shadow_accounts_body(3,2577,192,(7,9)),window:(7,9),rpc:rpc,result:NotRead},scan:{nonces:[],range:0,windows:[]}}
  action start(w:Walk):bool = s'={...s,other:s.walk,walk:w}
  action switchWalk = s'={...s,walk:s.other,other:s.walk}
  action request(viewing_key:int):bool = all {s.walk.phase==Walking,s'={...s,issued:Sent((s.walk,viewing_key,bodyOf(s.walk,viewing_key)))}}
  action IncomingWalk_on_reply(status:int,body:Page):bool = all {s.walk.phase==Walking,s.walk.cfg.mode!=Outgoing,s'={...s,walk:applyReply(s.walk,status,body)}}
  action OutgoingWalk_on_reply(status:int,body:Page):bool = all {s.walk.phase==Walking,s.walk.cfg.mode==Outgoing,s'={...s,walk:applyReply(s.walk,status,body)}}
  action AddressMap_insert(key:int,value:int):bool = s'={...s,m:insert(s.m,key,value),beforeMap:{before:s.m,key:key,value:value,kind:"insert"}}
  action AddressMap_get_or_insert_with(key:int,default:int):bool = s'={...s,m:if(s.m.idx.keys().contains(key))s.m else insert(s.m,key,default),beforeMap:{before:s.m,key:key,value:default,kind:"default"}}
  action AddressMap_remove(key:int):bool = all {s.m.idx.keys().contains(key),s'={...s,m:removeKey(s.m,key),beforeMap:{before:s.m,key:key,value:0,kind:"remove"}}}
  action AddressMap_retain(keep:Set[int]):bool = s'={...s,m:retain(s.m,keep),beforeMap:{...s.beforeMap,before:s.m,kind:"retain"}}
  action scan(nonces:List[int],limits:(int,int)):bool = all {
    nonces.length()==0 or limits._2>0,
    nonces.indices().forall(i=>nonces.nth(i)<limits._1),
    s'={...s,scan:{nonces:nonces,range:limits._2,windows:nonce_windows(nonces,limits._2)}}}
  action Totals_fold_page(reply:Page,limits:(int,int),requested:Set[int]):bool = s'={...s,totals:foldTotals(s.totals,reply,limits,requested)}
  action shadowCall(body:Rpc,id:int,anonymizer:int,partial:int,window:Window):bool = s'={...s,audit:{call:get_shadow_accounts_body(id,anonymizer,partial,window),window:window,rpc:body,result:judge_shadow_accounts(body,id,window)}}
  // Both passes serialize the same immutable cursor, block and recipients.
  // Count chunk lengths first, then append the corresponding bytes to the output.
  pure def emitted(chunks:List[int]):int = chunks.foldl(0,(a,n)=>a+n)
  action json_sized(build:List[int]):bool = {
    val written = build.foldl([], (out,n) => out.concat(range(0,n)))
    s'={...s,measure:(emitted(build),written.length())}
  }
  action feeRead(body:FeeRpc,id:int,max_fee:int):bool = s'={...s,fee:pool_fee(body,id,max_fee)}
  action registrationRead(reply:(bool,Flag)):bool = s'={...s,registered:preflight_registered(reply)}
  pure val feeRpc:FeeRpc={size:100,v2:true,id:5,error:false,code:0,retry:false,result:[0]}
  pure val note:Note={id:1,token:10,sender:5,spelling:"0x5",amount:1,nonce:0,salt:"1"}
  pure val ch:Channel={recipient:5,spelling:"0x5",token:10,tokenText:"0xa",key:7,pre:false,last:Number(0)}
  pure val p0:Page={hasEntry:true,hasToken:true,total:Absent,block:Number(123456),bytes:500,json:true,retry:false,cursor:EMPTY,notes:[note],sender:5,spelling:"0x5",key:7,duplicateSender:false,cached:Number(8),channel:ch}
  pure val pages=Set(p0,{...p0,sender:6,spelling:"0x6",notes:[{...note,id:3}],channel:{...ch,token:11,tokenText:"0xb",last:Absent}},{...p0,cursor:{...EMPTY,hasChannel:true},cached:Absent},{...p0,notes:[{...note,id:2,salt:"3",amount:4},{...note,id:3,salt:"3",amount:4}]},{...p0,hasEntry:false},{...p0,hasToken:false,total:Number(3)},{...p0,total:Number(U32),cursor:{...EMPTY,top:Yes}},{...p0,total:Text("3")},{...p0,notes:[]},{...p0,notes:[{...note,id:2,amount:100}]},{...p0,notes:[note,note]},{...p0,notes:[{...note,id:2,sender:6,spelling:"0x6"}]},{...p0,cursor:{...EMPTY,indexed:true}},{...p0,notes:[{...note,amount:U128+1}]},{...p0,cursor:{...EMPTY,top:Other}},{...p0,notes:[{...note,id:2,salt:"01"}]},{...p0,channel:{...ch,tokenText:"0x0a"}},{...p0,channel:{...ch,last:Number(U32+1)}},{...p0,notes:[{...note,token:11,amount:0}]},{...p0,cursor:{...EMPTY,top:Yes}},{...p0,cursor:{...EMPTY,hasChannel:true,channel:Yes,hasSub:true,sub:Yes}},{...p0,block:Number(0)},{...p0,block:Text("0x5a1f00d")},{...p0,block:Text("")},{...p0,bytes:MAX_BYTES+1},{...p0,json:false,retry:true},{...p0,key:0},{...p0,duplicateSender:true},{...p0,spelling:"0x05"},{...p0,channel:{...ch,spelling:"0x05",pre:true}},{...p0,channel:{...ch,recipient:12}},{...p0,channel:{...ch,last:Number(U32)},cursor:{...EMPTY,top:Yes}})
  action step = any {
    {nondet mode=Set(Filtered,Unfiltered,Shadow,Outgoing).oneOf() nondet pool=Set(1,2).oneOf() nondet account=Set(5,520).oneOf() nondet targets=Set([], [5,10],[520,2748,5]).oneOf() nondet block=Set(Number(7000),Number(0)).oneOf() nondet cap=Set(0,1,64,10000).oneOf() val u=unfiltered(pool,account,cap) start(if(mode==Outgoing) outgoing_new(pool,account,targets,block) else if(mode==Filtered) incoming_new(pool,account,targets,block,cap) else {...u,cfg:{...u.cfg,mode:mode}})},
    all {s.walk.phase==Walking, nondet body=pages.oneOf() nondet status=Set(200,201,204,409,429,503).oneOf() any {IncomingWalk_on_reply(status,body),OutgoingWalk_on_reply(status,body)}},
    any {switchWalk, {nondet key=Set(59,7).oneOf() request(key)},
    {nondet k=1.to(3).oneOf() nondet v=1.to(4).oneOf() any {AddressMap_insert(k,v),AddressMap_get_or_insert_with(k,v),AddressMap_remove(k)}},
    {nondet ks=Set(Set(),Set(1),Set(2,3)).oneOf() AddressMap_retain(ks)},
    {nondet build=Set([], [2,1], [2], [3,1], [1,1], [1], [0,3]).oneOf() json_sized(build)},
    {nondet reply=pages.oneOf() nondet limits=Set((1,1),(3,64),(0,0)).oneOf() nondet requested=Set(Set(),Set(10)).oneOf() Totals_fold_page(reply,limits,requested)},
    {nondet body=Set(rpc,{...rpc,error:true},{...rpc,felts:false},{...rpc,words:[]},{...rpc,words:[1,7,0,0]},{...rpc,words:[1,8,11,1]},{...rpc,words:[1,7,10,2]}).oneOf() nondet id=Set(3,4,9).oneOf() nondet window=Set((7,9),(7,8),(9,7),(5,6)).oneOf() nondet anon=Set(2577,1).oneOf() nondet partial=Set(192,2).oneOf() shadowCall(body,id,anon,partial,window)},
    {nondet reply=Set((true,Missing),(true,Yes),(true,No),(true,Other),(false,Missing)).oneOf() registrationRead(reply)},
    {nondet reply=Set(feeRpc,{...feeRpc,size:65537},{...feeRpc,v2:false},{...feeRpc,result:[U128+1]},{...feeRpc,result:[1,2]},{...feeRpc,result:[U128]},{...feeRpc,error:true,code: -32005},{...feeRpc,error:true,retry:true}).oneOf() nondet id=Set(4,5).oneOf() nondet cap=Set(0,U128).oneOf() feeRead(reply,id,cap)},
    {nondet ns=Set([], [5,0,2,1,2],[0,1,2,3,4],[100],[18446744073709551616]).oneOf() nondet lim=Set((100,2),(100,0),(18446744073709551615,1024)).oneOf() scan(ns,lim)} }
  }
  /// Replacing a key must not move its position or overwrite a neighbor's value.
  invariant insertion_order:bool = {val b=s.beforeMap val old=b.before val es=s.m.entries val k=b.key
    if(b.kind=="insert" or b.kind=="default") {val hits=old.entries.select(e=>e._1==k) val hit=hits.length()>0
      es.length()==old.entries.length()+(if(hit)0 else 1) and old.entries.indices().forall(i=>{val e=old.entries.nth(i) es.nth(i)==(if(e._1==k and b.kind=="insert")(k,b.value) else e)}) and (hit or es.nth(es.length()-1)==(k,b.value))}
    else if(b.kind=="remove") es==old.entries.select(e=>e._1!=k) else if(b.kind=="retain") es==old.entries.select(e=>s.m.idx.keys().contains(e._1)) else true }
  /// Culled notes and kept notes must account for exactly the selected incoming value.
  invariant selected_value_conserved:bool = (s.walk.cfg.mode!=Outgoing and not(s.walk.cfg.mode==Shadow and s.walk.phase==Done)) implies (s.walk.pages.foldl(0,(a,p)=>p.notes.foldl(a,(b,n)=>if(s.walk.cfg.mode!=Filtered or member(s.walk.cfg.targets,n.token))b+n.amount else b))==s.walk.kept.foldl(0,(a,e)=>a+e.n.amount)+s.walk.dropped.keys().fold(0,(a,k)=>a+s.walk.dropped.get(k)))
  /// Token groups must retain the order of the first accepted nonzero notes.
  invariant first_seen_tokens:bool = s.walk.tokenOrder==s.walk.pages.foldl([], (xs,p)=>p.notes.foldl(xs,(ys,n)=>if(s.walk.cfg.mode!=Outgoing and n.amount>0 and s.walk.cfg.cap>0 and (s.walk.cfg.mode!=Filtered or member(s.walk.cfg.targets,n.token)) and not(member(ys,n.token)))ys.append(n.token) else ys))
  /// A stale position would read the wrong recipient's value.
  invariant address_index_agrees:bool = s.m.idx.keys().size()==s.m.entries.length() and s.m.entries.indices().forall(i=>s.m.idx.get(s.m.entries.nth(i)._1)==i)
  /// Combining different blocks could spend notes absent at the pinned snapshot.
  invariant pages_match_first_block:bool = s.walk.pages.indices().forall(i=>s.walk.pages.nth(i).block==s.walk.pin)
  /// Oversized or invalid documents cannot authorize notes.
  invariant pages_are_bounded:bool = s.walk.pages.indices().forall(i=>{val p=s.walk.pages.nth(i) p.json and p.bytes<=MAX_BYTES and validBlock(p.block)})
  /// A zero witness or a witness from the wrong salt branch cannot open a note.
  invariant valid_witnesses:bool = s.walk.kept.indices().forall(i=>{val e=s.walk.kept.nth(i) e.key>0 and e.key<FIELD and e.open==(e.n.salt=="1") and e.n.nonce<=U32})
  /// Retaining an irrelevant or excess note distorts the spend candidate set.
  invariant kept_candidates:bool = s.walk.kept.indices().forall(i=>{val n=s.walk.kept.nth(i).n n.amount>0 and (s.walk.cfg.mode!=Filtered or member(s.walk.cfg.targets,n.token)) and s.walk.kept.select(e=>e.n.token==n.token).length()<=s.walk.cfg.cap and s.walk.kept.select(e=>e.n.id==n.id).length()==1})
  /// A reordered kept list changes equal-value note selection.
  invariant arrival_order:bool = s.walk.kept.indices().forall(i=>i==0 or s.walk.kept.nth(i-1).seq<s.walk.kept.nth(i).seq)
  /// Requests must not silently switch snapshots except for the SDK numeric-zero fallback.
  invariant request_uses_first_reply:bool = bodyOf(s.walk,59).block==(if(s.walk.pages.length()==0 or s.walk.pages.head().block==Number(0))s.walk.cfg.proving else s.walk.pages.head().block)
  /// Shadow completion must not return discovered notes to the caller.
  invariant shadow_discards_results:bool = (s.walk.cfg.mode==Shadow and s.walk.phase==Done) implies (s.walk.kept.length()==0 and s.walk.dropped.keys().size()==0)
  /// Incorrect filtering could expose another recipient in the result.
  invariant recipients_requested:bool = s.walk.channels.keys().forall(r=>member(s.walk.cfg.targets,r) and s.walk.channels.get(r).spelling==s.walk.spell.get(r))
  /// No scan may exceed the requested range, including when that range is zero.
  invariant scan_respects_limit:bool = s.scan.windows.indices().forall(i=>{val w=s.scan.windows.nth(i) w._2-w._1<=s.scan.range and w._1<w._2})
  /// A skipped or invented nonce would lose an account or query unrelated accounts.
  invariant scan_covers_inputs:bool = s.scan.windows.indices().fold(Set(),(ns,i)=>{val w=s.scan.windows.nth(i) ns.union(w._1.to(w._2-1))})==s.scan.nonces.indices().map(i=>s.scan.nonces.nth(i))
  pure def finishedTokens(w:Walk,r:int):List[(int,int,int)] = {
    val order=w.pages.foldl([], (xs,p)=>{val c=p.channel if(p.hasToken and c.recipient==r and not(member(xs,c.token)))xs.append(c.token) else xs})
    if(w.channels.get(r).pre) List() else order.foldl([], (xs,k)=>{val last=w.subs.get((r,k)).last val nonce=match last {Number(i)=>i+1 | _=>0} xs.append((k,xs.length(),nonce))}) }
  pure def resultKey(c:Channel):Block = if(c.pre)Absent else Number(c.key)
  /// A precomputed entry must never displace an opened channel.
  invariant created_supersedes_precomputed:bool = s.walk.channels.keys().forall(r=>{val entries=s.walk.pages.select(p=>p.hasEntry and p.channel.recipient==r and not(p.channel.pre)) if(entries.length()==0)resultKey(s.walk.channels.get(r))==Absent else resultKey(s.walk.channels.get(r))==Number(entries.nth(entries.length()-1).channel.key)})
  /// Returning the last used index instead of its successor would reuse a note slot.
  invariant token_nonces:bool = (s.walk.phase==Done and s.walk.cfg.mode==Outgoing) implies s.walk.channels.keys().forall(r=>{val xs=finishedTokens(s.walk,r) xs.indices().forall(i=>{val x=xs.nth(i) val ps=s.walk.pages.select(p=>p.hasToken and p.channel.recipient==r and p.channel.token==x._1 and p.channel.last!=Absent) x._2==i and x._3<=U32 and (if(ps.length()==0)x._3==0 else Number(x._3-1)==ps.nth(ps.length()-1).channel.last)})})
  /// Incoming requests must echo the unpruned cursor, including its original spelling class.
  invariant incoming_echo:bool = (s.walk.phase==Walking and s.walk.cfg.mode!=Outgoing) implies (if(s.walk.pages.length()==0)s.walk.cursor==EMPTY else s.walk.cursor==s.walk.pages.nth(s.walk.pages.length()-1).cursor)
  /// An outgoing initial request must preserve the recipient vector and its empty-list cursor rule.
  invariant initial_outgoing:bool = (s.walk.cfg.mode==Outgoing and s.walk.pages.length()==0) implies (bodyOf(s.walk,59).recipients==s.walk.cfg.targets and not(s.walk.cursor.hasChannel) and (s.walk.cursor.top==Yes)==(s.walk.cfg.targets.length()==0))
  /// Only a complete reply may produce a finished walk.
  invariant completion_flags:bool = s.walk.pages.indices().forall(i=>{val c=s.walk.pages.nth(i).cursor val complete=c.top==Yes and (not(c.hasChannel) or (c.channel==Yes and (not(c.hasSub) or c.sub==Yes))) complete==(i==s.walk.pages.length()-1 and s.walk.phase==Done)})
  /// Cached keys cannot authorize a conflicting sender spelling in the current page.
  invariant sender_witness_source:bool = s.walk.kept.indices().forall(i=>{val e=s.walk.kept.nth(i) s.walk.pages.indices().exists(j=>{val p=s.walk.pages.nth(j) member(p.notes,e.n) and not(p.duplicateSender) and (if(p.sender==e.n.sender)p.spelling==e.n.spelling and p.key==e.key else s.walk.pages.indices().exists(h=>h<j and s.walk.pages.nth(h).cursor.hasChannel and s.walk.pages.nth(h).sender==e.n.sender and s.walk.pages.nth(h).cached==Number(e.key)))})})
  /// A normal page must not introduce more subchannels than the hard limit.
  invariant bounded_subchannels:bool = s.walk.subs.keys().size()<=4096 and s.walk.channels.keys().forall(r=>s.walk.channels.get(r).key>0)
  /// A commitment walk must never send a proving block on its initial request.
  invariant unfiltered_configuration:bool = (s.walk.cfg.mode==Unfiltered or s.walk.cfg.mode==Shadow) implies (s.walk.cfg.proving==Absent and s.walk.cfg.cap<=64)
  /// A request carries exactly the selected account and caller's key, not another walk's.
  invariant request_identity:bool = match s.issued {NotIssued=>true | Sent(q)=>q._3.pool==q._1.cfg.pool and q._3.account==q._1.cfg.account and q._3.key==q._2}
  /// A continued walk must remain below the page bound.
  invariant page_budget:bool = s.walk.pages.length()<=PAGE_LIMIT and (s.walk.phase==Walking implies s.walk.pages.length()<PAGE_LIMIT)
  /// Dropping all-time IDs must not cause duplicates inside a single accepted page.
  invariant distinct_page_ids:bool = s.walk.cfg.mode==Outgoing or s.walk.pages.indices().forall(j=>{val ns=s.walk.pages.nth(j).notes.select(n=>s.walk.cfg.mode!=Filtered or member(s.walk.cfg.targets,n.token)) ns.indices().map(i=>ns.nth(i).id).size()==ns.length()})
  /// A rejected entry must not be reported as a successful account, even for an invalid flag.
  invariant triples_are_boolean:bool = match s.audit.result {Accounts(xs)=>xs.indices().forall(i=>Set(0,1).contains(s.audit.rpc.words.nth(3+3*i)) and xs.nth(i)._2==s.audit.rpc.words.nth(2+3*i) and xs.nth(i)._1==s.audit.rpc.words.nth(1+3*i)) | _=>true}
  /// The result must not contain a smaller note while a strictly larger one is missing.
  invariant largest_kept:bool = (s.walk.cfg.mode!=Outgoing and not(s.walk.cfg.mode==Shadow and s.walk.phase==Done)) implies s.walk.kept.indices().forall(i=>{val n=s.walk.kept.nth(i).n val higher=s.walk.pages.foldl(0,(a,p)=>a+p.notes.select(x=>x.token==n.token and x.amount>n.amount).length()) higher==s.walk.kept.select(e=>e.n.token==n.token and e.n.amount>n.amount).length()})
  /// The final count cannot be inherited from an earlier incomplete page.
  invariant final_channel_count:bool = (s.walk.phase==Done and s.walk.cfg.mode==Outgoing) implies s.walk.resultTotal==s.walk.pages.nth(s.walk.pages.length()-1).total
  /// A later spelling must not silently overwrite the first accepted spelling.
  invariant spellings_persist:bool = s.walk.spell.keys().forall(r=>s.walk.pages.indices().forall(j=>{val c=s.walk.pages.nth(j).channel c.recipient!=r or c.spelling==s.walk.spell.get(r)})) and s.walk.subs.keys().forall(k=>s.walk.pages.indices().forall(j=>{val p=s.walk.pages.nth(j) not(p.hasToken) or (p.channel.recipient,p.channel.token)!=k or p.channel.tokenText==s.walk.subs.get(k).tokenText}))
  /// A structurally invalid felt span is a shape error, not a malformed account.
  invariant shape_refusal:bool = {val a=s.audit val n=a.window._2-a.window._1 (a.result!=NotRead and a.rpc.id==a.call.id and not(a.rpc.error) and (not(a.rpc.felts) or a.rpc.words.length()==0 or a.rpc.words.length()!=1+3*n or a.rpc.words.head()!=n)) implies a.result==Shape}
  /// Invalid fields in a well-shaped span must receive the Malformed refusal.
  invariant malformed_refusal:bool = {val a=s.audit val n=a.window._2-a.window._1 val ws=a.rpc.words (a.result!=NotRead and a.rpc.id==a.call.id and not(a.rpc.error) and a.rpc.felts and n>=0 and ws.length()==1+3*n and ws.head()==n and 0.to(n-1).exists(i=>ws.nth(1+3*i)!=a.window._1+i or ws.nth(2+3*i)==0 or not(Set(0,1).contains(ws.nth(3+3*i))))) implies a.result==Malformed}
  /// Wrong nonce order would associate an account with the wrong scope.
  invariant account_order:bool = match s.audit.result {Accounts(xs)=>xs.indices().forall(i=>xs.nth(i)._1==s.audit.window._1+i and xs.nth(i)._2>0 and xs.nth(i)._3==(s.audit.rpc.words.nth(3+3*i)==1)) | _=>true}
  /// A mismatched reply or truncated span must not appear as account data.
  invariant account_shape:bool = match s.audit.result {Accounts(xs)=>s.audit.call.id==s.audit.rpc.id and not(s.audit.rpc.error) and s.audit.rpc.felts and xs.length()==s.audit.window._2-s.audit.window._1 and s.audit.rpc.words.length()==1+3*xs.length() | _=>true}
  /// A call must query the exact supplied half-open range, even if reversed.
  invariant call_bounds:bool = s.audit.call.block=="latest" and s.audit.call.method=="get_shadow_accounts" and s.audit.call.data.nth(1)==s.audit.window._1 and s.audit.call.data.nth(2)==s.audit.window._2 and s.audit.call.data.nth(3)==0
  /// A longer second pass may reallocate a buffer containing secret bytes.
  invariant measured_length_matches:bool = s.measure._1==s.measure._2
  /// The incremental count survived a failed page.
  observation partial_total:bool = not(s.totals.ok) and s.totals.counts.keys().exists(k=>s.totals.counts.get(k)>1 and s.totals.sums.keys().contains(k))
  /// A malformed triple was not returned as an account.
  observation malformed_account:bool = s.audit.result==Malformed
  /// A full account span was decoded.
  observation accounts_read:bool = match s.audit.result { Accounts(xs)=>xs.length()>0 | _=>false }
  /// A nonempty span failed shape checks before triple validation.
  observation wrong_span_shape:bool = s.audit.result==Shape
  /// A precomputed channel was retained without an on-chain key.
  observation precomputed_only:bool = s.walk.channels.keys().exists(r=>resultKey(s.walk.channels.get(r))==Absent)
  /// A real opened channel carries the nonzero key.
  observation opened_channel:bool = s.walk.channels.keys().exists(r=>resultKey(s.walk.channels.get(r))!=Absent)
  /// A direct caller constructed a reversed interval.
  observation reversed_window:bool = s.audit.window._1>s.audit.window._2
  /// The service supplied a continuation at a numeric zero block.
  observation zero_pin:bool = s.walk.pin==Number(0) and s.walk.phase==Walking
  /// A completed reply delivered spendable notes.
  observation spendable_result:bool = s.walk.phase==Done and s.walk.kept.length()>0
  /// A shadow walk discarded its notes on completion.
  observation commitment_done:bool = s.walk.phase==Done and s.walk.cfg.mode==Shadow
  /// A nonzero note was culled from the spend set.
  observation dust_dropped:bool = s.walk.dropped.keys().size()>0
  /// The service repeated an ID no longer in the kept set.
  observation dropped_id_replayed:bool = s.walk.replay
  /// A foreign token or recipient was ignored after parsing.
  observation foreign_ignored:bool = s.walk.excluded.size()>0
  /// An outgoing cursor no longer includes a completed branch.
  observation branch_pruned:bool = s.walk.phase==Walking and s.walk.cfg.mode==Outgoing and s.walk.pages.length()>0 and s.walk.pages.nth(s.walk.pages.length()-1).cursor.hasChannel and not(s.walk.cursor.hasChannel)
  /// A 409 consumed the walk.
  observation reorg:bool = s.walk.phase==Reorg
  /// A bounded retry marker consumed the walk as throttled.
  observation throttled:bool = s.walk.phase==RateLimited
  /// A non-retryable service failure consumed the walk.
  observation service_unavailable:bool = s.walk.phase==Unavailable
  /// An inconsistent or malformed service page consumed the walk.
  observation invalid_reply:bool = s.walk.phase==Invalid
  /// Zero range still yielded singleton windows.
  observation zero_range_singletons:bool = s.scan.range==0 and s.scan.windows.length()>0
}
