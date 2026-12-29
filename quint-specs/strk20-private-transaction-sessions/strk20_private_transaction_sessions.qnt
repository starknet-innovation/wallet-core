module strk20_private_transaction_sessions {
  // One wallet account and pool. Two caller handles share the live claim and disk journal.
  type Flow = Send | Withdraw | Invoke | Sweep | Registration | Shield
  type Phase = Closed | Shadow | Scan | TokenBatch | Start | Chain | Public | Balance | Price | Quote | Review | Proving | Gate | Fee | Validity | Tip | Execute | SponsorQuote | PlanStart | PlanReview | SponsorReview | Checking
  type Result = Waiting | Submitted(int) | Unknown | Canceled | Refused(str)
  type Journal = Empty | Pending(int) | Hashed((int,int))
  type Terms = { pool:int,fee:int,asset:int,key:int,at:int,boot:int }
  type Session = {scopeKey:(int,int),serial:int,flow:Flow,p:Phase,id:int,deadline:int,gen:int,terms:Terms,token:int,amount:int,recipient:int,balance:int,other:int,nonce:int,validity:int,proofKey:int,gateFee:int,signedHash:int,offerHash:int,wall:int,approvals:int,writes:int,sponsor:bool,end:int,anchor:int,observed:int,result:Result}
  type Row = {serial:int,hash:int,wall:int,flow:Flow,sponsor:bool}
  type State = {handles:int->Session,claim:Set[int],journal:Journal,seq:int,poison:Set[int],now:int,gen:int,boot:int,grant:bool,vault:Set[int],rows:Set[Row],recorded:Set[(int,int)],reported:Set[(int,int)],released:Set[int],allowances:Set[int],priceFallback:bool,unsupported:bool,late:bool}
  var w:State
  pure val base=1099511627776
  pure val max128=340282366920938463463374607431768211455
  pure val prime=3618502788666131213697322783095070105623107215331596699973092056135872020481
  pure val idle:Session={scopeKey:(0,0),serial:0,flow:Send,p:Closed,id:base,deadline:0,gen:0,terms:{pool:0,fee:0,asset:1,key:0,at:0,boot:0},token:1,amount:0,recipient:0,balance:0,other:0,nonce:0,validity:0,proofKey:0,gateFee:0,signedHash:0,offerHash:0,wall:0,approvals:0,writes:0,sponsor:false,end:0,anchor:0,observed:0,result:Waiting}
  pure val slots=Set(0,1)
  action init=w'={handles:slots.mapBy(i=>idle),claim:Set(),journal:Empty,seq:0,poison:Set(),now:1000000,gen:0,boot:0,grant:true,vault:Set(),rows:Set(),recorded:Set(),reported:Set(),released:Set(),allowances:Set(),priceFallback:false,unsupported:false,late:false}
  pure def session_put(x:State,i:int,s:Session):State=x.with("handles",x.handles.set(i,s))
  pure def spend(f:Flow):bool=f==Send or f==Withdraw
  pure def proof(f:Flow):bool=f==Shield or f==Registration
  pure def opened(x:State,i:int,f:Flow,t:int,a:int,r:int,n:int):State={val serial=x.seq+1
    session_put({...x,seq:serial,claim:if(proof(f)) Set(serial) else x.claim},i,{...idle,serial:serial,gen:x.gen,flow:f,p:if(f==Sweep) Shadow else Start,token:t,amount:a,recipient:r,nonce:n})}
  pure def poisoned(r:int):bool=r==99 // displayed-address twin; includes concrete non-address calldata
  action WalletCore_prepare_strk20_private_send(i:int,account_id:int,token_address:int,amount:int,recipient:int,kind:Flow):bool=all {account_id==1,Set(1,2).contains(token_address),amount>0 and amount<=max128,recipient>0 and not(poisoned(recipient)),spend(kind),w'=opened(w,i,kind,token_address,amount,recipient,0)}
  action WalletCore_prepare_strk20_registration(i:int,account_id:int,activationStarted:bool):bool=all {account_id==1,activationStarted,w.claim==Set(),w'=opened(w,i,Registration,1,0,1,0)}
  action WalletCore_prepare_strk20_shield(i:int,account_id:int,token_address:int,amount:int,recipient:int):bool=all {account_id==1,Set(1,2).contains(token_address),amount>0 and amount<prime,recipient>0 and not(poisoned(recipient)),w.claim==Set(),w'=opened(w,i,Shield,token_address,amount,recipient,0)}
  // Scope identity abstracts the digest of the verified site and label.
  // Request data never provides the verified site.
  pure def scope(verified:int,label:int):(int,int)=(verified,label)
  pure def scoped(x:State,i:int,site:int,label:int):State=
    session_put(x,i,x.handles.get(i).with("scopeKey",scope(site,label)))
  action WalletCore_prepare_strk20_shadow_sweep(i:int,account_id:int,origin:int,label:int,nonce:int,preferences:int):bool=all {account_id==1,origin==1 and label==1,w.vault.contains(nonce) or nonce<16,w'=scoped(opened(w,i,Sweep,preferences,0,1,nonce),i,origin,label)}
  action PrivateInvoke_new(i:int,account:int,verifiedSite:int,recipient:int):bool=all {
    account==1,verifiedSite==1,
    w'=scoped(opened(w,i,Invoke,1,0,recipient,0),i,verifiedSite,1)}
  pure def listable(nonce:int):bool=nonce<18446744073709551615
  pure def batchOK(s:Session):bool=s.token!=3 and listable(s.nonce)
  pure def session_next(s:Session,p:Phase,x:State):Session={...s,p:p,id:s.id+1,deadline:x.now+(if(Set(Quote,Execute,SponsorQuote).contains(p)) 20000 else 30000)}
  pure def move(x:State,i:int,s:Session,p:Phase):State=session_put(x,i,session_next(s,p,x))
  pure def close(x:State,i:int,s:Session,r:Result):State=session_put(x.with("claim",x.claim.exclude(Set(s.serial))),i,{...s,p:Closed,result:r})
  pure def live(s:Session,x:State):bool=x.boot==s.terms.boot and x.now>=s.terms.at and x.now-s.terms.at<300000
  pure def offerLive(s:Session,x:State):bool=x.now>=s.observed and s.anchor+x.now-s.observed+10000<s.end
  pure def affordable(s:Session,t:Terms):bool=if(t.asset==s.token) s.balance>=s.amount+t.fee else s.balance>=s.amount and s.other>=t.fee
  pure def shortfall(s:Session,t:Terms):str=if(t.asset!=s.token and s.other<t.fee) "insufficient STRK" else if(s.token==1) "insufficient STRK" else "insufficient ETH"
  pure def dispatched(s:Session):bool=s.p==Execute
  // Fixed configured route and fee policy for the single modeled account are
  // selected on opening. The caller supplies no route or limits to advance.
  // Transport choices belong to issuance. Each reply represents one delivery
  // attempt (including failure), never permission to repeat a relay write.
  type Delivery = Begin | SameNodeRpc | OpaquePost | PrivatePost | PinnedGet | ConfirmPlan
  pure def expected(p:Phase):Delivery =
    if(Set(Start,PlanStart).contains(p)) Begin
    else if(Set(PlanReview,SponsorReview).contains(p)) ConfirmPlan
    else if(p==Price) PinnedGet
    else if(Set(Quote,Execute,SponsorQuote).contains(p)) PrivatePost
    else if(Set(Balance,Proving).contains(p)) OpaquePost
    else SameNodeRpc
  type Reply={kind:Delivery,id:int,ok:bool,v:int,key:int,bal:int,other:int,hash:int,save:bool,core:bool}
  pure def sponsorDeadline(s:Session,now:int):int={val remaining=s.end-(s.anchor+now-s.observed) now+(if(remaining<20000) remaining else 20000)}
  pure def handoff(x:State,i:int,s:Session):State={val issued=session_next({...s,writes:s.writes+1,signedHash:if(s.sponsor) s.offerHash else 0},Execute,x)
    session_put(x.with("journal",Pending(s.serial)),i,if(s.sponsor) issued.with("deadline",sponsorDeadline(s,x.now)) else issued)}
  pure def settle_relay(x:State,i:int,s:Session,r:Reply):State={val ok=r.kind==PrivatePost and r.ok and r.id==s.id
    val saved=ok and r.save and x.journal==Pending(s.serial)
    val row={serial:s.serial,hash:r.hash,flow:s.flow,sponsor:s.sponsor,wall:if(s.sponsor) s.anchor+x.now-s.observed else s.wall}
    close({...x,reported:if(ok) x.reported.union(Set((s.serial,r.hash))) else x.reported,journal:if(saved) Hashed((s.serial,r.hash)) else x.journal,recorded:if(saved) x.recorded.union(Set((s.serial,r.hash))) else x.recorded,rows:if(saved and r.core) x.rows.union(Set(row)) else x.rows,allowances:if(saved and r.core and s.sponsor) x.allowances.union(Set(s.serial)) else x.allowances,late:x.late or (ok and x.now>=s.deadline)},i,s,if(ok) Submitted(r.hash) else Unknown)}
  pure def applyReply(x:State,i:int,r:Reply):State={val s=x.handles.get(i)
    val t=s.terms
    def session_fail(why:str):State=close(x,i,s,Refused(why))
    def go(p:Phase):State=move(x,i,s,p)
    val timely=r.kind==expected(s.p) and r.id==s.id and r.ok and x.now<s.deadline
    if(s.p==Closed) x else if(x.poison.contains(s.serial)) close(x,i,s,Refused("plan closed")) else if(s.p==Execute) settle_relay(x,i,s,r)
    else if(s.gen!=x.gen) session_fail("locked") else if(s.sponsor and Set(SponsorReview,Checking,Validity,Tip).contains(s.p) and not(offerLive(s,x))) session_fail("sponsor expired") else if(s.p==Start) {if(r.kind==Begin) go(Chain) else session_fail("out of order")}
    else if(s.p==SponsorQuote) {if(r.id==s.id and r.kind==PrivatePost) go(Balance) else session_fail("out of order")}
    else if(s.p==Quote and not(timely)) session_fail("invalid quote")
    else if(Set(PlanStart,PlanReview,SponsorReview,Checking).contains(s.p) and r.kind!=expected(s.p)) session_fail("out of order")
    else if(s.p==Price and (not(timely) or r.v==0)) move(x.with("priceFallback",true),i,s.with("terms",t.with("asset",1)),Quote)
    else if(not(timely)) session_fail("service unavailable") else match s.p {
    | Chain=>go(if(s.flow==Invoke or s.flow==Sweep) Fee else Public)
    | Public=>if(s.flow==Registration and r.key==9999) session_fail("registration unchecked") else if(s.flow==Registration and r.key!=0) session_fail(if(r.key==1) "already registered" else "other wallet") else if(s.flow==Registration) go(Proving) else if(r.key==0 and s.flow==Send) session_fail("recipient unregistered") else move(x,i,s.with("terms",t.with("key",r.key)),if(s.flow==Shield and s.recipient==1) SponsorQuote else Balance)
    | Balance=>{val ns={...s,balance:r.bal,other:r.other,terms:{...t,pool:r.v,asset:s.token}}
      if(s.flow==Sweep) move(x,i,ns,Chain) else if(r.bal<s.amount) session_fail(if(s.token==1) "insufficient STRK" else "insufficient ETH") else if(s.flow==Shield) move(x,i,ns,Proving) else if(r.v==0) session_fail("invalid quote") else move(x,i,ns,if(s.token==1) Quote else Price)}
    | Price=>go(Quote)
    | Quote=>{val frozen={...t,fee:r.v,at:x.now,boot:x.boot}
      if(t.asset!=1 and r.v==0) move(x.with("unsupported",true),i,s.with("terms",t.with("asset",1)),Quote) else if((if(t.asset==1) r.v!=t.pool else r.v>2*t.pool) ) session_fail("quote refused") else if(spend(s.flow) and not(affordable(s,frozen))) session_fail(shortfall(s,frozen)) else if(s.flow==Sweep and s.other<r.v) session_fail("insufficient private balance") else move(x.with("vault",if(s.flow==Sweep) x.vault.union(Set(s.nonce)) else x.vault),i,s.with("terms",frozen),Review)}
    | Proving=>if(x.journal!=Empty) session_fail("unresolved") else go(Gate)
    | Gate=>if(s.flow!=Registration and (r.v!=t.pool or ((s.flow==Send or s.flow==Shield) and r.key!=t.key))) session_fail("terms changed") else if(proof(s.flow)) go(if(s.sponsor) SponsorReview else PlanStart) else if(not(live(s,x)) or (spend(s.flow) and not(affordable({...s,balance:r.bal,other:r.other},t)))) session_fail("review changed") else move(x,i,{...s,gateFee:r.v,proofKey:r.key},Fee)
    | Fee=>if(s.approvals==0) move(x,i,s.with("terms",{...t,pool:r.v,asset:1}),Quote) else if(r.v!=t.pool or not(live(s,x))) session_fail("review changed") else go(Validity)
    | Validity=>move(x,i,s.with("validity",r.v),Tip)
    | Tip=>if(not(x.claim.contains(s.serial)) or not(r.save) or poisoned(s.recipient) or (s.flow==Invoke and not(x.grant)) or (if(s.sponsor) not(offerLive(s,x)) else not(live(s,x))) or r.v+1<7000 or r.v+1>7000+s.validity) session_fail("dispatch refused") else handoff(x,i,s)
    | SponsorQuote=>go(Balance)
    | PlanStart=>go(PlanReview)
    | PlanReview=>go(Checking)
    | SponsorReview=>if(offerLive(s,x)) go(Checking) else session_fail("sponsor expired")
    | Checking=>if(s.flow==Shield and (t.pool!=r.v or t.key!=r.key)) session_fail("shield changed") else if(s.sponsor) go(Validity) else close(x,i,s,Submitted(r.hash))
    | _=>session_fail("out of order")}}
  // The pending journal is installed by handoff, before Execute is exposed.
  action Strk20SpendSession_advance(i:int,reply:Reply):bool=w'=applyReply(w,i,reply)
  // Gate hands a completed proof to a distinct plan, which owns confirmation.
  pure def handedOff(s:Session):bool=proof(s.flow) and Set(PlanStart,PlanReview,SponsorReview,Checking,Validity,Tip,Execute).contains(s.p)
  action Strk20ProofSession_advance(i:int,reply:Reply):bool=
    w'=if(handedOff(w.handles.get(i))) w else applyReply(w,i,reply)
  action Strk20ShieldPlan_advance(i:int,reply:Reply):bool=
    w'=if(handedOff(w.handles.get(i))) applyReply(w,i,reply) else w
  action Strk20ProofSession_answer_sponsor_quote(i:int,reply:Reply,unix_ms:int,currentWall:int):bool=all {unix_ms==currentWall,w.handles.get(i).p==SponsorQuote,w'={val s=w.handles.get(i)
    if(reply.kind!=PrivatePost or reply.id!=s.id) close(w,i,s,Refused("out of order")) else move(w,i,{...s,sponsor:reply.ok and w.now<s.deadline and unix_ms+30000<reply.v,end:reply.v,offerHash:reply.hash,anchor:unix_ms,observed:w.now},Balance)}}
  action Strk20ShadowSweep_start(i:int):bool=all {w.handles.get(i).p==Shadow,w'=move(w,i,w.handles.get(i),Scan)}
  // One window followed by a representative two-token batch. Match each
  // requested ID independently, taking its first reply. Omission is failure.
  type BatchReply={id:int,ok:bool}
  pure def usable(rs:List[BatchReply],id:int):bool={
    val found=rs.select(r=>r.id==id)
    if(found.length()==0) false else found.nth(0).ok
  }
  action Strk20ShadowSweep_answer_shadow_read(i:int,responses:List[BatchReply],delivery:bool):bool=all {
    Set(Scan,TokenBatch).contains(w.handles.get(i).p),delivery,
    w'={val s=w.handles.get(i)
      if(s.gen!=w.gen) close(w,i,s,Refused("locked"))
      else if(not(usable(responses,1)) or (s.p==TokenBatch and not(usable(responses,2)))) close(w,i,s,Refused("service unavailable"))
      else if(s.p==Scan) move(w,i,s,TokenBatch)
      else if(batchOK(s)) move(w,i,s,Balance) else close(w,i,s,Refused("batch rule"))}}
  action Strk20SpendSession_confirm(i:int,unix_ms:int,exact:bool,approved:bool,hostTime:bool):bool=all {not(w.poison.contains(w.handles.get(i).serial)),exact,approved,w.handles.get(i).flow!=Sweep or hostTime,w'={val s=w.handles.get(i)
    // A refused early/duplicate spend confirmation leaves the session alone.
    // The sweep delegates to the nested invoke and terminates on refusal.
    if(s.p!=Review) {
      if(s.flow!=Sweep or s.p==Closed) w
      else close(w,i,s,if(dispatched(s)) Unknown else Refused("out of order"))
    } else if(not(live(s,w)) or poisoned(s.recipient) or w.gen!=s.gen or w.claim!=Set()) close(w,i,s,Refused("confirmation refused")) else move(w.with("claim",Set(s.serial)),i,{...s,approvals:s.approvals+1,wall:unix_ms},Proving)}}
  // A dismissal targets the current owner. Repeating cancel is harmless.
  // An old preparation cannot cancel the plan it already handed off.
  pure def cancelReceiver(x:State,i:int,plan:bool):State={
    val s=x.handles.get(i)
    if(s.p==Closed or plan!=handedOff(s)) x
    else close(x,i,s,if(dispatched(s)) Unknown else Canceled)
  }
  action Strk20SpendSession_cancel(i:int):bool=w'=cancelReceiver(w,i,false)
  action dismiss(i:int):bool=w'=cancelReceiver(w,i,handedOff(w.handles.get(i)))
  action WalletCore_unlock_strk20_pending_write(account_id:int,acknowledged:bool):bool=all {account_id==1,acknowledged,w.claim==Set(),w'=clearJournal(w)}
  pure def clearJournal(x:State):State={val released=match x.journal { | Pending(k)=>x.released.union(Set(k)) | Hashed(pair)=>x.released.union(Set(pair._1)) | Empty=>x.released }
    {...x,journal:Empty,released:released}}
  action resolvePool(observed:bool):bool=all {observed,w.claim==Set(),w.journal!=Empty,w'=clearJournal(w)}
  action tick(delta:int,reboot:bool):bool=w'={...w,now:if(reboot) 0 else w.now+delta,boot:if(reboot) w.boot+1 else w.boot}
  action loseSession=w'=w.with("gen",w.gen+1)
  action revoke=w'=w.with("grant",false)
  action poisonMutex(i:int):bool=w'=w.with("poison",w.poison.union(Set(w.handles.get(i).serial)))
  pure def value(p:Phase,fault:int):int=if(p==Tip) 7010 else if(p==Validity) (if(fault==1) 10 else 256) else if(p==SponsorQuote) 200000 else if(fault==2) 0 else if(fault==3) 43 else 42
  action step={nondet schedule=0.to(3).oneOf() val i=if(schedule==3) 1 else 0
    val s=w.handles.get(i)
    nondet event=0.to(99).oneOf()
    any {all {s.p==Closed,nondet acct=Set(0,1).oneOf() all {acct==1,any {
      nondet k=Set(Send,Withdraw).oneOf() nondet args=Set((1,5,291),(2,5,291),(1,5,99),(0,5,291),(2,max128+1,1),(1,0,1)).oneOf() WalletCore_prepare_strk20_private_send(i,acct,args._1,args._2,args._3,k),
      all {w.claim==Set(),nondet started=Bool.oneOf() WalletCore_prepare_strk20_registration(i,acct,started)},
      all {w.claim==Set(),nondet args=Set((1,5,1),(1,5,291),(2,5,1),(1,5,99),(0,5,1),(1,prime,1),(1,max128+1,1)).oneOf() WalletCore_prepare_strk20_shield(i,acct,args._1,args._2,args._3)},
      nondet args=Set((1,1,1,1),(1,1,3,2),(1,1,16,1),(0,1,1,1),(1,0,1,1),(1,1,1,3)).oneOf() WalletCore_prepare_strk20_shadow_sweep(i,acct,args._1,args._2,args._3,args._4),
      nondet args=Set((1,1),(1,291),(1,99),(0,1)).oneOf() PrivateInvoke_new(i,acct,args._1,args._2)}}},
    Strk20ShadowSweep_start(i),all {Set(Scan,TokenBatch).contains(s.p),
      val one={id:1,ok:true}
      val two={id:2,ok:true}
      val batch=if(event==5) List() else if(event==6) List({id:1,ok:false},one,two)
        else if(s.p==Scan) List(one) else if(event==7) List(one) else List(two,{id:9,ok:false},one)
      nondet ok=Bool.oneOf() Strk20ShadowSweep_answer_shadow_read(i,batch,ok)},
    all {not(Set(Closed,Scan,TokenBatch,Shadow).contains(s.p)),event>=5,val r={kind:if(event==19) (if(expected(s.p)==Begin) SameNodeRpc else Begin) else expected(s.p),id:if(event==5) s.id-1 else s.id,ok:event!=6,v:value(s.p,event-7),key:if(event==24) 1 else if(event==25) 9999 else if(event==26) 2457 else if(event==12 or s.flow==Registration) 0 else 1110,bal:if(event==13) 46 else 100,other:if(event==14) 41 else 100,hash:if(event==15) 1911 else 2748,save:event!=16,core:event!=17}
    any {all {not(proof(s.flow)),s.p!=Review or event==18,Strk20SpendSession_advance(i,r)},all {proof(s.flow),not(handedOff(s)),Strk20ProofSession_advance(i,r)},all {handedOff(s),Strk20ShieldPlan_advance(i,r)},all {s.p==SponsorQuote,nondet wall=Set(100000,100001).oneOf() Strk20ProofSession_answer_sponsor_quote(i,r,wall,100000)}}},
    all {s.p==Review or (event==23 and not(proof(s.flow))),nondet wall=Set(100000,1700000000000).oneOf() nondet ok=Bool.oneOf() Strk20SpendSession_confirm(i,wall,event!=10,ok,event!=11)},
    all {event==0,any {dismiss(i),Strk20SpendSession_cancel(i)}},all {event==1,nondet d=Set(1,30000,300000).oneOf() nondet b=Bool.oneOf() tick(d,b)},all {event==2,loseSession},all {event==2,poisonMutex(i)},all {event==3,revoke},all {event==3,nondet observed=Bool.oneOf() resolvePool(observed)},all {event==4,nondet acct=Set(0,1).oneOf() nondet ack=Bool.oneOf() WalletCore_unlock_strk20_pending_write(acct,ack)}}}
  /// An activity entry without a journalled hash cannot identify a recorded submission.
  invariant activity_has_receipt:bool=w.rows.forall(r=>w.recorded.contains((r.serial,r.hash)))
  /// A repeated handoff or confirmation could charge the person twice.
  invariant single_use:bool=slots.forall(i=>w.handles.get(i).approvals<=1 and w.handles.get(i).writes<=1)
  /// The activity timestamp must come from the review confirmation, not the deadline clock.
  invariant approved_timestamp:bool=w.rows.forall(r=>slots.forall(i=>{val s=w.handles.get(i) (r.serial==s.serial and spend(s.flow)) implies (r.wall==s.wall and s.approvals==1)}))
  /// A live relay handoff must be backed by the matching durable claim.
  invariant handoff_is_durable:bool=slots.forall(i=>{val s=w.handles.get(i) dispatched(s) implies w.journal==Pending(s.serial)})
  /// A lost reply must not silently release the write; only explicit recovery may do so.
  invariant unknown_remains_pending:bool=slots.forall(i=>{val s=w.handles.get(i) s.result==Unknown implies (w.journal==Pending(s.serial) or w.released.contains(s.serial))})
  /// The hash returned to the caller must identify the success reported by the relay.
  invariant submitted_hash_matches:bool=slots.forall(i=>{val s=w.handles.get(i) match s.result { | Submitted(h)=> s.writes==0 or w.reported.contains((s.serial,h)) | _=>true }})
  /// A proof must use the pool fee and recipient key checked against the approved terms.
  invariant proved_review_binding:bool=slots.forall(i=>{val s=w.handles.get(i) (spend(s.flow) and s.writes>0) implies (s.gateFee==s.terms.pool and (s.flow!=Send or s.proofKey==s.terms.key))})
  /// An issued sponsor authorization must use the hash frozen at review.
  invariant sponsored_signature_binding:bool=slots.forall(i=>{val s=w.handles.get(i) (s.sponsor and s.writes>0) implies s.signedHash==s.offerHash})
  /// An RPC failed to match or arrived too late.
  observation service_refusal:bool=slots.exists(i=>w.handles.get(i).result==Refused("service unavailable"))
  /// A proof session opened with exclusive access to the maturity scope.
  observation claimed_scope:bool=w.claim.size()>0
  /// A pending request belonged to an older generation when answered.
  observation generation_refused:bool=slots.exists(i=>w.handles.get(i).result==Refused("locked"))
  /// The shadow scan rejected an unrepresentable batch.
  observation batch_refused:bool=slots.exists(i=>w.handles.get(i).result==Refused("batch rule"))
  /// A private spend is checking its fee-paying balances before requesting terms.
  observation private_balance_read:bool=slots.exists(i=>{val s=w.handles.get(i) spend(s.flow) and s.p==Balance})
  /// The wallet froze terms for approval.
  observation terms_frozen:bool=slots.exists(i=>w.handles.get(i).p==Review)
  /// The sweep has a pending shadow batch rather than a private balance snapshot.
  observation shadow_scan:bool=slots.exists(i=>w.handles.get(i).p==Scan)
  /// Proof preparation returned a self-paid plan.
  observation self_paid_plan:bool=slots.exists(i=>w.handles.get(i).p==PlanStart)
  /// A self-shield asks the sponsor for authorization before the fee read.
  observation sponsor_requested:bool=slots.exists(i=>w.handles.get(i).p==SponsorQuote)
  /// A refusal must not echo arbitrary transport text or proof contents to the user.
  invariant public_errors_only:bool=slots.forall(i=>match w.handles.get(i).result { | Refused(msg)=>Set("plan closed","locked","service unavailable","already registered","other wallet","registration unchecked","recipient unregistered","insufficient STRK","insufficient ETH","invalid quote","quote refused","insufficient private balance","unresolved","terms changed","review changed","dispatch refused","sponsor expired","shield changed","out of order","confirmation refused","batch rule").contains(msg) | _=>true })
  /// A reviewed spend must be payable from the actual balance snapshot, including its fee.
  invariant review_is_funded:bool=slots.forall(i=>{val s=w.handles.get(i) (s.p==Review and spend(s.flow)) implies (s.balance>=s.amount+(if(s.token==s.terms.asset) s.terms.fee else 0) and (s.token==s.terms.asset or s.other>=s.terms.fee))})
  /// No two concurrent proofs can hold access to the same maturity scope.
  invariant exclusive_proof:bool=slots.filter(i=>Set(Proving,Gate,Validity,Tip,Execute).contains(w.handles.get(i).p)).size()<=1
  /// The review must identify a sweep nonce that survives cancellation.
  invariant sweep_review_persisted:bool=slots.forall(i=>{val s=w.handles.get(i) (s.flow==Sweep and s.p==Review) implies w.vault.contains(s.nonce)})
  /// Every relayed spend quote respects its fee-asset-specific bound.
  invariant quote_within_bound:bool=slots.forall(i=>{val s=w.handles.get(i) (s.p==Review and spend(s.flow)) implies (if(s.terms.asset==1) s.terms.fee==s.terms.pool else s.terms.fee<=2*s.terms.pool)})
}
