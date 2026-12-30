module dapp_strk20_requests {
  // Addresses and calldata are represented after felt normalization.
  pure def mapList(ls: List[a], f: a => b): List[b] = ls.foldl([], (acc,x)=>acc.append(f(x)))
  pure val MAX = 18446744073709551615
  type Policy = AllFunds | Difference | Exact(int)
  type Call = {target:int, entry:str, data:List[int]}
  type Wire = {kind:str, token:int, recipient:int, nonce:int, selector:bool, calls:List[Call], policy:Policy, indices:List[int], amount:int, valid:bool, convertible:bool}
  type Batch = List[Wire]
  pure val base = {kind:"invoke", token:10, recipient:1, nonce:16, selector:false, calls:[{target:291,entry:"swap",data:[5,6]}, {target:1110,entry:"stake",data:[]}], policy:AllFunds, indices:[], amount:1, valid:true, convertible:true}
  pure val sh = base.with("kind","shadow")
  pure val opn = base.with("kind","open")
  pure val dep = base.with("kind","deposit")
  pure val wd = base.with("kind","withdraw")
  pure val reg = base.with("kind","register")
  pure val groups = [opn,opn.with("token",11).with("recipient",2457),opn.with("token",1911).with("recipient",2457)]
  pure def inv(a:Wire):bool = a.kind == "invoke" or a.kind == "shadow"
  pure def shapes(actions:Batch):bool = actions.length() > 0 and actions.length() <= 32 and actions.indices().forall(i => {val a=actions.nth(i) a.valid and a.kind != "register" and a.token != 0 and a.recipient != 0 and (a.kind != "shadow" or (a.calls.length()>0 and a.calls.length()<=16 and a.calls.indices().forall(j=>a.calls.nth(j).target!=0 and a.calls.nth(j).data.length()<=4096)))})
  pure def refusal(actions:Batch):str = {
    val ins = actions.select(inv)
    val os = actions.select(a=>a.kind=="open")
    if(ins.length()>1) "multiple" else if(ins.length()==1 and ins.nth(0).kind=="shadow" and ins.nth(0).selector) "selector" else if(ins.length()==1 and ins.nth(0).kind=="shadow" and ins.nth(0).nonce>=MAX) "nonce" else if(os.length()==0) "ok" else if(ins.length()==0) "alone" else if(actions.indices().exists(i=>inv(actions.nth(i)) and actions.indices().exists(j=>j>i and actions.nth(j).kind=="open"))) "late" else if(ins.nth(0).kind!="shadow") "ok" else if(os.mapList(a=>a.token).foldl(Set(), (xs,x)=>xs.union(Set(x))).size()<os.length()) "repeat" else if(actions.select(a=>a.kind=="deposit").length()>0) "screening" else "ok"
  }
  pure def leaks(actions:Batch):bool = { val ws=actions.select(a=>a.kind=="withdraw").mapList(a=>a.token).foldl(Set(), (xs,x)=>xs.union(Set(x))) actions.indices().exists(i=>actions.nth(i).kind=="deposit" and ws.contains(actions.nth(i).token)) }
  pure def read(params:{ envelope:bool, actions:Batch }):str = {
    val b=params.actions
    if(not(params.envelope)) "invalid" else if(b==[reg]) "register" else if(not(shapes(b))) "invalid" else if(refusal(b)!="ok") refusal(b) else if(leaks(b)) "leak" else if(b.select(inv).length()!=1 or b.indices().exists(i=>{ val a=b.nth(i) not(a.convertible) or (a.kind=="shadow" and (match a.policy { Exact(n)=>n>=2^128 | _=>false })) or a.kind=="deposit" or ((a.kind=="withdraw" or a.kind=="transfer") and (a.amount<=0 or a.amount>=2^128)) or a.indices.foldl(Set(), (xs,x)=>xs.union(Set(x))).exists(j=>j>=b.select(o=>o.kind=="open").length()) })) "unsupported" else "invoke"
  }
  type Symbol = Unnamed | Ticker(str)
  type Group = { recipient:int, own:bool, tokens:List[(int,Symbol)] }
  type Descriptor = Missing | Scope((str,int))
  type Request = { actions:Batch, shadow:Descriptor }
  type Facts = {origin:str,label:str,nonce:int,anonymizer:str,calls:List[Call],policy:Policy,settlements:List[Group]}
  type Review = Absent | Reviewed(Facts)
  pure val anon = "0x4f33230dc57855c6e7eabe66dfa0fde82c5458fd0e54827cdb7cb4c474888a7"
  pure def shadow_review(origin:str,request:Request,own:int,trusted:List[(int,str)]):Review = {
    val ss=request.actions.select(a=>a.kind=="shadow")
    match request.shadow { Missing => Absent | Scope(d) => if(ss.length()==0 or d._2>MAX) Absent else {
      val empty:List[Group]=[]
      val gs=request.actions.select(a=>a.kind=="open").foldl(empty,(acc,a)=>{
        val ts=trusted.select(t=>t._1==a.token)
        val t=(a.token, if(ts.length()==0) Unnamed else Ticker(ts.nth(0)._2))
        if(acc.indices().exists(i=>acc.nth(i).recipient==a.recipient)) acc.mapList(g=>if(g.recipient==a.recipient) g.with("tokens",g.tokens.append(t)) else g) else acc.append({recipient:a.recipient,own:a.recipient==own,tokens:[t]}) })
      Reviewed({origin:origin,label:d._1,nonce:d._2,anonymizer:anon,calls:ss.nth(0).calls,policy:ss.nth(0).policy,settlements:gs}) } }
  }
  pure def strk20_notice(shadow:Descriptor,mainnet:bool,exceeds:bool):str = if(shadow==Missing) "none" else if(not(mainnet)) "NoAnonymizer" else if(exceeds) "RecordLimit" else "none"
  pure def close_error(n:str):str = if(n=="NoAnonymizer") "163 with no-anonymizer data" else "163 without data"
  type Name = Placeholder | Bound((str,str))
  type Binding = Failed | Copies(List[(Wire,Name)])
  pure def bound_actions(request:Request, origin:str):Binding = match request.shadow {
    Missing => Copies(request.actions.mapList(a=>(a,Placeholder)))
    | Scope(d) => if(origin=="unbound") Failed else Copies(request.actions.mapList(a=>(a,if(a.kind=="shadow") Bound((origin,d._1)) else Placeholder)))
  }
  type Presented = InvokeCard((int,bool,Batch,Review)) | RegisterCard((int,bool)) | BalanceCard((int,bool,List[str])) | CommitmentCard((int,bool,Descriptor,str))
  type CardRequest = InvokeBatch(Batch) | Register | Balances(List[str]) | Commitment(Descriptor)
  pure def card(r:CardRequest,account:int,network:bool,cached:Review):Presented = match r {
    InvokeBatch(b)=>InvokeCard((account,network,b,cached)) | Register=>RegisterCard((account,network))
    | Balances(ts)=>BalanceCard((account,network,ts)) | Commitment(d)=>CommitmentCard((account,network,d,anon))
  }
  // Labels are represented by one printable site label; nonce comes from the parsed action.
  pure def parsed_scope(b:Batch):Descriptor = { val ss=b.select(a=>a.kind=="shadow") if(ss.length()==0) Missing else Scope(("checkout",ss.head().nonce)) }
  pure def scope_for(r:CardRequest):Descriptor = match r { InvokeBatch(b)=>parsed_scope(b) | Commitment(d)=>d | _=>Missing }
  var bound:Binding
  var display:Presented
  var reply:str
  // Harness snapshots of pure query inputs and outputs, not the session queue.
  var batch:Batch
  var envelope:bool
  var result:str
  var leak:bool
  var descriptor:Descriptor
  var facts:Review
  var site:str
  var own:int
  var trusted:List[(int,str)]
  var mainnet:bool
  var exceeds:bool
  var notice:str
  action inspect(params:{actions:Batch,envelope:bool}, origin:str, request:Descriptor, account:int, tokens:List[(int,str)], network:bool, full:bool, r:CardRequest):bool = all {
    bound'=bound_actions({actions:params.actions,shadow:request},origin),display'=card(r,account,network,shadow_review(origin,{actions:params.actions,shadow:parsed_scope(params.actions)},account,tokens)),reply'=if(strk20_notice(scope_for(r),network,full)=="none") "none" else close_error(strk20_notice(scope_for(r),network,full)),
    batch'=params.actions,envelope'=params.envelope,result'=read(params),leak'=leaks(params.actions),descriptor'=request,site'=origin, own'=account,trusted'=tokens,facts'=shadow_review(origin,{actions:params.actions,shadow:request},account,tokens),mainnet'=network,exceeds'=full,notice'=strk20_notice(scope_for(r),network,full)
  }
  action init = all {bound'=Failed,display'=RegisterCard((0,false)),reply'="none",batch'=[],envelope'=false,result'="idle",leak'=false,descriptor'=Missing,facts'=Absent,site'="",own'=0,trusted'=[],mainnet'=false,exceeds'=false,notice'="none"}
  pure val batches = Set([], [reg],[base],[sh],[sh.with("valid",false)],[opn],[dep,wd],[dep,base],[base,opn],[sh,base],[opn,opn,sh],[opn,dep,sh],[sh.with("nonce",MAX)],[sh.with("selector",true)],[wd.with("amount",0),base],[base.with("indices",[1])],[opn,base.with("indices",[0])],groups.append(sh),[sh.with("policy",Exact(42))],[sh.with("policy",Difference)],[sh.with("convertible",false)],[sh.with("policy",Exact(2^128))],[sh,sh.with("policy",Difference)],[sh.with("nonce",MAX-1)],range(0,32).mapList(_=>wd).append(base),range(0,31).mapList(_=>wd).append(base))
  action step = {
    nondet b=batches.oneOf()
    nondet env=Set(true,false).oneOf()
    nondet scope=Set(Missing,Scope(("checkout",0)),Scope(("checkout",16)),Scope(("checkout",MAX)),Scope(("checkout",MAX+1))).oneOf()
    nondet origin=Set("siteA","siteB","unbound").oneOf()
    nondet account=Set(1,2457).oneOf()
    nondet tokens=Set([],[(10,"STRK"),(11,"ETH")]).oneOf()
    nondet net=Set(true,false).oneOf()
    nondet full=Set(true,false).oneOf()
    nondet r=Set(InvokeBatch(b), Register, Balances(["0x9","0x0001"]),Commitment(Scope(("checkout",0))),Commitment(Scope(("checkout",64)))).oneOf()
    inspect({actions:b,envelope:env},origin,scope,account,tokens,net,full,r)
  }
  /// A link between public deposit and withdrawal must not escape detection.
  invariant detects_batch_link:bool = leak == batch.indices().exists(i=>batch.nth(i).kind=="withdraw" and batch.indices().exists(j=>batch.nth(j).kind=="deposit" and batch.nth(i).token==batch.nth(j).token))
  /// Only singleton registration can be presented as registration.
  invariant register_form:bool = result!="register" or (envelope and batch==[reg])
  /// Malformed, refused, or linkable batches must not become approvable invokes.
  invariant safe_admission:bool = result!="invoke" or (envelope and shapes(batch) and refusal(batch)=="ok" and not(leak) and batch.select(inv).length()==1)
  /// Absence of either shadow source or an overflowing nonce leaves no review.
  invariant review_presence:bool = (facts!=Absent)==(batch.select(a=>a.kind=="shadow").length()>0 and (match descriptor { Missing=>false | Scope(d)=>d._2<=MAX }))
  /// Calls and policy must describe the first shadow action.
  invariant call_details:bool = match facts { Absent=>true | Reviewed(f)=>{ val a=batch.select(x=>x.kind=="shadow").nth(0) f.calls==a.calls and f.policy==a.policy } }
  /// A review cannot authorize a different site's scope or anonymizer.
  invariant review_identity:bool = match facts {Absent=>true | Reviewed(f)=>f.origin==site and descriptor==Scope((f.label,f.nonce)) and f.anonymizer==anon}
  /// Missing, invented or reordered settlements misdescribe the destination of funds.
  invariant settlements_match:bool = match facts {Absent=>true | Reviewed(f)=>{
    val os=batch.select(a=>a.kind=="open")
    val rs=f.settlements.mapList(g=>g.recipient)
    rs==os.mapList(a=>a.recipient).foldl([], (acc,r)=>if(acc.foldl(Set(), (xs,x)=>xs.union(Set(x))).contains(r)) acc else acc.append(r)) and f.settlements.indices().forall(i=>{ val g=f.settlements.nth(i) g.own==(g.recipient==own) and g.tokens.mapList(t=>t._1)==os.select(a=>a.recipient==g.recipient).mapList(a=>a.token) and g.tokens.indices().forall(j=>{val t=g.tokens.nth(j) val ts=trusted.select(p=>p._1==t._1) t._2==(if(ts.length()==0) Unnamed else Ticker(ts.nth(0)._2))}) }) } }
  /// Only shadow commitments and invoke batches containing a shadow action need a scope check.
  val shadow_selected = match display { InvokeCard(p)=>p._3.indices().exists(i=>p._3.nth(i).kind=="shadow") | CommitmentCard(_)=>true | _=>false }
  /// A shadow commitment or shadow invoke gets a close-only NoAnonymizer notice off mainnet.
  /// On mainnet it gets RecordLimit only if its scope would exceed the vault limit; other requests get neither notice.
  invariant notice_disposition:bool = notice == (
    if (not(shadow_selected)) "none"
    else if (not(mainnet)) "NoAnonymizer"
    else if (exceeds) "RecordLimit"
    else "none"
  )
  /// Rebinding must not replace another action or authorize another site's scope.
  invariant bound_scope:bool = match bound {Failed=>result=="idle" or (site=="unbound" and descriptor!=Missing) | Copies(xs)=>xs.mapList(p=>p._1)==batch and xs.indices().forall(i=>{ val a=xs.nth(i) match descriptor {Missing=>a._2==Placeholder | Scope(d)=>a._2==(if(a._1.kind=="shadow") Bound((site,d._1)) else Placeholder)} })}
  /// An invoke projection must retain the cached facts and the original ordered batch.
  invariant cached_card:bool = match display { InvokeCard(p)=>p._1==own and p._2==mainnet and p._3==batch and (result!="invoke" or ((p._4!=Absent)==batch.indices().exists(i=>batch.nth(i).kind=="shadow"))) and (match p._4 { Absent=>true | Reviewed(f)=>f.origin==site and parsed_scope(batch)==Scope((f.label,f.nonce)) }) | _=>true }
  /// Schema-valid refusals and leaks must not be relabeled as unsupported or generic malformed input.
  invariant reader_disposition:bool = result=="idle" or (if(not(envelope)) result=="invalid" else if(batch==[reg]) result=="register" else if(not(shapes(batch))) result=="invalid" else if(refusal(batch)!="ok") result==refusal(batch) else if(leak) result=="leak" else Set("unsupported","invoke").contains(result))
  /// Closing a limit notice must not report a missing network service.
  invariant close_payload:bool = ((reply=="163 with no-anonymizer data")== (notice=="NoAnonymizer")) and ((reply=="163 without data")== (notice=="RecordLimit"))
  /// The single register form was recognized.
  observation registered:bool = result=="register"
  /// An invoke survived all reader checks.
  observation accepted:bool = result=="invoke"
  /// The envelope or schema was malformed.
  observation malformed:bool = result=="invalid"
  /// Schema-valid work was not representable.
  observation unsupported:bool = result=="unsupported"
  /// A batch exposed a public/private token link.
  observation linked:bool = result=="leak"
  /// Two invokes were refused.
  observation multiple:bool = result=="multiple"
  /// A selector was refused.
  observation selector_refused:bool = result=="selector"
  /// An unlistable nonce was refused.
  observation nonce_refused:bool = result=="nonce"
  /// An OPEN had no invoke.
  observation unfilled:bool = result=="alone"
  /// An OPEN appeared too late.
  observation late_open:bool = result=="late"
  /// A shadow token was repeated.
  observation duplicate_token:bool = result=="repeat"
  /// A deposit accompanied shadow settlement.
  observation mixed_subjects:bool = result=="screening"
  /// OPENs for two recipients appear in one review.
  observation grouped_settlement:bool = match facts {Absent=>false | Reviewed(f)=>f.settlements.length()==2}
  /// A directly constructed request yielded the largest representable review nonce.
  observation max_reviewed:bool = match facts {Absent=>false | Reviewed(f)=>f.nonce==MAX}
  /// An exact collection has no OPEN destinations.
  observation exact_without_settlements:bool = match facts {Absent=>false | Reviewed(f)=>f.policy==Exact(42) and f.settlements.length()==0}
  /// A network has no anonymizer.
  observation unavailable:bool = notice=="NoAnonymizer"
  /// The vault cannot admit a new scope.
  observation limit_reached:bool = notice=="RecordLimit"

  /// An admitted shadow invoke must show its parsed nonce below MAX on the invoke card.
  invariant listable_review:bool = result!="invoke" or (match display {
    InvokeCard(p) => match p._4 {
      Absent => parsed_scope(batch)==Missing
      | Reviewed(f) => f.nonce<MAX and parsed_scope(batch)==Scope((f.label,f.nonce))
    }
    | _ => true
  })
}
