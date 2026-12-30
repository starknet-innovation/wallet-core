module gasless_fee_transactions {
  // One host, wallet registry, price feed, signer and untrusted relay. Hashing is structural.
  type Amount = Missing | Units(int)
  pure def n(a:Amount):int=match a { Missing => 0 | Units(x) => x }
  pure val MAX=2^256-1
  pure val SAFE=2^53-1
  pure def sat(x:int):int=if(x>MAX) MAX else x
  type Route={net:int,on:bool,pin:Amount}
  type Policy={routes:List[Route],num:int,den:int,window:int,floor:int,cap:int,retries:int}
  pure val P={routes:List({net:1,on:true,pin:Units(9)}),num:7,den:2,window:600,floor:10,cap:3,retries:2}
  pure def ready_route(p:Policy,network:int):Amount=p.routes.foldr(Missing,(r,a)=>if(r.net!=network) a else if(r.on) r.pin else Missing)
  pure def fee_ceiling(p:Policy,x:int):int=if(p.den==0) 0 else sat((x/p.den)*p.num+((x%p.den)*p.num+p.den-1)/p.den)
  pure def window_is_live(p:Policy,a:int,b:int,t:int,f:int):bool=t<=SAFE and a<t and t<b and b-t>=f and b-t<=p.window
  pure def signs_gasless_v2(f:int,h:int,classes:Set[(int,int)]):bool=f!=3 and classes.contains((f,h))
  type Call={to:int,sel:int,data:List[int]}
  pure def transfer(t:int,r:int,x:int):Call={to:t,sel:1,data:List(r,x%(2^128),x/(2^128))}
  pure def moved(c:Call,t:int):Amount={val i=if(c.sel==1) 1 else 2 if(c.to!=t or c.sel==4) Units(0) else if(not(Set(1,2,3).contains(c.sel)) or c.data.length()<=i+1) Missing else if(c.data.nth(i)>=2^128 or c.data.nth(i+1)>=2^128) Missing else Units(c.data.nth(i)+2^128*c.data.nth(i+1))}
  pure def token_spend(calls:List[Call],t:int):Amount=calls.foldl(Units(0),(a,c)=>{val b=moved(c,t) if(a==Missing or b==Missing) Missing else Units(sat(n(a)+n(b)))})
  pure def affordability(b:Amount,s:Amount,f:int):str=if(b==Missing or s==Missing) "Unknown" else if(n(b)>=n(s)+f) "Sufficient" else "Insufficient"
  pure def strk_affordability(calls:List[Call],t:int,b:Amount,f:Amount,fri:bool):str=if(f==Missing or not(fri)) "Unknown" else affordability(b,token_spend(calls,t),n(f))
  pure def convert(f:int,x:int,y:int,d:int,e:int):Amount=if(f*x*y==0 or d>36 or e>36) Missing else {val z=f*x*10^e if(z>MAX) Missing else Units(z/(10^d)/y)}
  // Finite prices in millionths; absent and nonfinite both failedReply scaling.
  pure def scaled_price(value:Amount,scale:int):Amount={val z=(n(value)*scale+500000)/1000000 if(z<1 or z>SAFE) Missing else Units(z)}
  type Prices={usd:bool,stale:bool,asOf:Amount,x:Amount,y:Amount}
  type Asset={registry:bool,dec:int,address:int}
  pure def fee_reference(prices:Prices,strk:Asset,token:Asset,f:int,t:int):Amount=if(not(prices.usd) or prices.stale or prices.asOf==Missing or t<n(prices.asOf) or t-n(prices.asOf)>=300000) Missing else convert(f,n(scaled_price(prices.x,1000000)),n(scaled_price(prices.y,1000000)),strk.dec,token.dec)
  type Session={p:Policy,net:int,id:int,family:int,h:int,deployed:bool,deployMatches:bool,calls:List[Call]}
  pure val C=transfer(2,7,16)
  pure val S={p:P,net:1,id:5,family:1,h:4,deployed:true,deployMatches:true,calls:List(C)}
  pure def open(s:Session,classes:Set[(int,int)]):str=if(ready_route(s.p,s.net)==Missing) "Unavailable" else if(not(signs_gasless_v2(s.family,s.h,classes))) "V2Unsupported" else if(not(s.deployed) and s.net==1) "ScreeningSubjectUnverifiable" else if((not(s.deployed) and not(s.deployMatches)) or s.id==0 or s.calls.length()==0 or s.calls.indices().exists(i=>s.calls.nth(i).to*s.calls.nth(i).sel==0)) "Unavailable" else "Ready"
  type Body={shape:bool,net:int,caller:int,a:int,b:int,nonce:int,calls:List[Call],padded:bool}
  pure val B={shape:true,net:1,caller:9,a:1,b:1000,nonce:5,calls:List(C,transfer(2,9,1000)),padded:true}
  type Quote={wire:bool,invoke:bool,maximum:int,body:Body}
  pure val Q={wire:true,invoke:true,maximum:2000,body:B}
  pure def read_quote(q:Quote,s:Session):bool=q.wire and q.invoke==s.deployed
  pure def fee(b:Body):int=if(b.calls.length()==0) 0 else {val c=b.calls.nth(b.calls.length()-1) n(moved(c,c.to))}
  pure def validate_typed_data(q:Quote,s:Session,t:int,ceil:int,now:int):str={val b=q.body val r=n(ready_route(s.p,s.net)) val x=fee(b) if(r*t*s.id==0 or s.calls.length()==0 or not(b.shape) or b.net!=s.net or b.caller!=r) "Invalid" else if(not(window_is_live(s.p,b.a,b.b,now,s.p.floor))) "Window" else if(x==0 or b.calls!=s.calls.append(transfer(t,r,x))) "Invalid" else if(x>q.maximum or x>ceil) "Ceiling" else "OK"}
  type Review={selected:bool,token:int,maximum:Amount,label:str,spelling:str}
  type Ref={wallet:bool,amount:Amount}
  type Pending={session:Session,r:Review,ref:Ref,ceil:int,now:int}
  pure val R={selected:true,token:2,maximum:Units(2000),label:"USDC",spelling:"0x2"}
  pure val F={wallet:true,amount:Units(1000)}
  pure def pending(s:Session,r:Review,f:Ref,t:int):Pending={session:s,r:r,ref:f,ceil:fee_ceiling(s.p,n(f.amount)),now:t}
  pure def submit_build(p:Pending):str=if(p.r.token==0 or p.r.maximum==Missing) "Unavailable" else if(p.ref.amount==Missing) "Unverifiable" else if(p.now+p.session.p.window>SAFE) "Unavailable" else "Build"
  pure def bound(p:Pending,s:Session):bool=p.session.net==s.net and p.session.id==s.id and p.session.calls==s.calls and ready_route(p.session.p,p.session.net)==ready_route(s.p,s.net)
  pure def submitJudge(p:Pending,s:Session,q:Quote):str={val v=validate_typed_data(q,s,p.r.token,p.ceil,p.now) if(not(bound(p,s)) or not(read_quote(q,s))) "Invalid" else if(v!="OK") v else if(fee(q.body)>n(p.r.maximum)) "ReviewedFeeExceeded" else "Sign"}
  type Row={addr:int,dec:int}
  type Listed = BadList | Rows(List[Row])
  pure def read_supported_tokens(rows:List[Row]):Listed=if(rows.indices().exists(i=>rows.nth(i).addr==0 or rows.nth(i).dec>36 or rows.indices().exists(j=>rows.nth(i).addr==rows.nth(j).addr and rows.nth(i).dec!=rows.nth(j).dec))) BadList else Rows(rows.foldl(List(),(xs,r)=>if(xs.indices().exists(i=>xs.nth(i)==r)) xs else xs.append(r)))
  pure def held_for(r:Row,strk:int,held:List[Row]):bool=r.addr!=strk and held.indices().exists(i=>held.nth(i)==r)
  pure def offer_build(p:Pending):bool=p.ceil>0 and p.r.token!=0 and p.now+p.session.p.window<=SAFE and token_spend(p.session.calls,p.r.token)!=Missing
  pure def is_valid(t:int,strk:int,amount:int,dec:int,labelOK:bool):bool=t!=0 and t!=strk and amount>0 and dec<=36 and labelOK
  pure def offerJudge(p:Pending,s:Session,q:Quote,b:Amount,dec:int,labelOK:bool,spent:Amount):bool=bound(p,s) and read_quote(q,s) and validate_typed_data(q,s,p.r.token,p.ceil,p.now)=="OK" and affordability(b,spent,fee(q.body))=="Sufficient" and is_valid(p.r.token,1,fee(q.body),dec,labelOK)
  type Outcome={status:int,readable:bool,id:int,envelope:bool,error:bool,code:str,available:bool,rows:List[Row],quote:Quote,hash:Amount}
  pure val ROW={addr:2,dec:6}
  pure val GOOD={status:200,readable:true,id:1,envelope:true,error:false,code:"",available:true,rows:List(ROW,{addr:3,dec:6}),quote:Q,hash:Units(3)}
  pure def from_gateway(code:str):str=if(Set("address_not_allowed","gasless_disabled","invalid_gasless_request","invalid_screening_transaction","screening_denied","screening_pending","screening_subject_unverifiable","screening_unavailable","upstream_rejected").contains(code)) code else "Unrecognised"
  pure def classify(o:Outcome,ex:bool):str={val failedReply=if(ex) "Lost" else "Unrecognised" val c=from_gateway(o.code) if(not(o.readable)) failedReply else if(o.status>=500 and c=="screening_unavailable") "Retry" else if(o.status>=500) (if(ex) "Lost" else c) else if(o.code!="") (if(not(ex) or (o.status>=400 and Set("address_not_allowed","gasless_disabled","invalid_gasless_request","screening_denied","screening_unavailable").contains(c))) c else "Lost") else if(o.status>=400 or not(o.envelope) or o.id!=1 or o.error) failedReply else "Result"}
  pure def settle(c:str):str=if(c=="Retry") "RetryableRefusal" else c
  pure def judgeExchange(o:Outcome,ex:bool,k:int,p:Policy):str={val c=classify(o,ex) if(c=="Retry" and k<p.retries) "Repeat" else settle(c)}
  pure def read_hash(o:Outcome):Amount=if(n(o.hash)>0) o.hash else Missing
  pure def read_available(o:Outcome):bool=o.available
  pure def judge_execute(o:Outcome):str=if(read_hash(o)==Missing) "Lost" else "Submitted"
  pure def execute_request(p:Pending,b:Body,signature:List[int],now:int):str=if(not(window_is_live(p.session.p,b.a,b.b,now,p.session.p.floor))) "Window" else if(signature.length()==0) "Unavailable" else "Execute"
  type SignedFee={amount:int,label:str,spelling:str}
  // A Sign challenge is an opaque commitment to the account and normalized typed data.
  pure def message_hash(b:Body,s:Session):(int,Body)=(s.id,{...b,padded:false})
  type Params={token:int,after:int,before:int}
  pure def parameters(p:Pending):Params={token:p.r.token,after:1,before:p.now+p.session.p.window}
  type Sub={challenge:(int,Body),params:Params,postedParams:Params,inputKind:str,delay:int,userFee:SignedFee,phase:str,result:str,p:Pending,q:Quote,judging:Session,k:int,posted:Body,sig:List[int],clock:int,actual:int,reply:Outcome,old:str}
  pure def startSubmit(p:Pending):Sub={challenge:message_hash(B,p.session),params:parameters(p),postedParams:parameters(p),inputKind:"Start",delay:0,userFee:{amount:0,label:"",spelling:""},phase:submit_build(p),result:submit_build(p),p:p,q:Q,judging:p.session,k:0,posted:B,sig:List(),clock:p.now,actual:0,reply:GOOD,old:"Start"}
  pure def applyAccept(s:Sub,o:Outcome,j:Session):Sub={val ex=s.phase=="Execute" val a=judgeExchange(o,ex,s.k,s.p.session.p) val r=if(not(ex) and s.phase!="Build") "Unavailable" else if(a!="Result") a else if(ex) judge_execute(o) else submitJudge(s.p,j,o.quote)
    {...s,challenge:if(r=="Sign") message_hash(o.quote.body,j) else s.challenge,params:if(r=="Sign") parameters({...s.p,session:j}) else s.params,inputKind:"Accept",delay:if(r=="Repeat") 250*(s.k+1) else 0,userFee:if(r=="Sign") {amount:fee(o.quote.body),label:s.p.r.label,spelling:s.p.r.spelling} else s.userFee,old:s.phase,result:r,phase:if(r=="Repeat") s.phase else if(r=="Sign") r else "Over",reply:o,judging:if(s.phase=="Build") j else s.judging,k:if(r=="Repeat") s.k+1 else 0,q:if(s.phase=="Build") o.quote else s.q,actual:if(r=="Sign") fee(o.quote.body) else s.actual}}
  pure def applySigned(s:Sub,signature:List[int],now:int):Sub={val r=if(s.phase=="Sign") execute_request({...s.p,session:s.judging},s.q.body,signature,now) else "Unavailable" {...s,postedParams:s.params,inputKind:"Signed",delay:0,old:s.phase,phase:if(r=="Execute") r else "Over",result:r,sig:signature,clock:now,posted:s.q.body,k:0}}
  type Candidate={spent:Amount,p:Pending,balance:Amount,row:Row}
  type Offer={prior:str,decoded:Listed,nativeAtStart:str,phase:str,held:List[Row],balance:Amount,base:Pending,todo:List[Candidate],offers:List[(Candidate,Quote)],k:int,failed:bool,dropped:bool,cleared:bool,listed:List[Row]}
  pure def startOffer(p:Pending,held:List[Row],balance:Amount):Offer={prior:"Start",decoded:Rows(List()),nativeAtStart:"Unknown",phase:"Available",held:held,balance:balance,base:p,todo:List(),offers:List(),k:0,failed:false,dropped:false,cleared:false,listed:List()}
  pure def candidates(s:Offer,rows:List[Row]):List[Candidate]=rows.foldl(List(),(xs,r)=>{val p={...s.base,r:{...s.base.r,token:r.addr}} if(held_for(r,1,s.held) and offer_build(p)) xs.append({spent:token_spend(p.session.calls,r.addr),p:p,balance:s.balance,row:r}) else xs})
  pure def scan(s:Offer,cs:List[Candidate]):Offer={...s,todo:cs,phase:if(cs.length()>0 and s.offers.length()<s.base.session.p.cap) "Building" else "Done",k:0}
  pure def applyOffer(s:Offer,o:Outcome):Offer={val a=judgeExchange(o,false,s.k,s.base.session.p) if(s.phase=="Done") s else if(a=="Repeat") {...s,k:s.k+1} else if(a!="Result") {...s,phase:"Done",failed:true,cleared:s.offers.length()>0,offers:List()} else if(s.phase=="Available") {...s,phase:if(read_available(o)) "Tokens" else "Done",k:0} else if(s.phase=="Tokens") {val parsed=read_supported_tokens(o.rows) scan({...s,listed:o.rows,decoded:parsed},match parsed {BadList=>List() | Rows(rs)=>candidates(s,rs)})} else {val c=s.todo.nth(0) val ok=offerJudge(c.p,c.p.session,o.quote,c.balance,c.row.dec,c.p.r.label!="",c.spent) scan({...s,offers:if(ok) s.offers.append((c,o.quote)) else s.offers,dropped:s.dropped or not(ok)},s.todo.tail())}}
  type Book={prices:Prices,strk:Asset,token:Asset,f:int,t:int,ref:Amount}
  pure val AS={address:1,registry:true,dec:6}
  pure val PR={usd:true,stale:false,asOf:Units(100),x:Units(1000000),y:Units(1000000)}
  var st:{locked:bool,postedLocked:bool,strkStatus:str,s:Sub,o:Offer,book:Book,session:Session,opened:str,classes:Set[(int,int)]}
  // The host chooses only a displayed offer. It signs under the account key and
  // checks the lock before dispatching a request, including a retry.
  pure def dispatch(locked:bool,requested:bool):bool=requested and not(locked)
  pure def hostSignature(sig:List[int]):List[int]=if(sig.length()==0) sig else if(sig.head()==1) sig else List()
  action initialize(session:Session,reference:Ref,balance:Amount,reviewed:Review,now:int):bool=all{reviewed.selected,st'={locked:false,postedLocked:false,strkStatus:"Insufficient",s:startSubmit(pending(session,reviewed,reference,now)),o:{...startOffer(pending(session,R,reference,now),GOOD.rows,balance),nativeAtStart:"Insufficient"},book:{prices:PR,strk:AS,token:{...AS,address:2},f:1000,t:101,ref:Units(1000)},session:session,opened:open(session,Set((1,4))),classes:Set((1,4))}}
  action Open(session:Session,classes:Set[(int,int)]):bool=st'={...st,session:session,classes:classes,opened:open(session,classes)}
  action FeeReference(prices:Prices,strk:Asset,token:Asset,strk_fee:int,now_ms:int):bool=all{strk.registry,token.registry,st'={...st,book:{prices:prices,strk:strk,token:token,f:strk_fee,t:now_ms,ref:fee_reference(prices,strk,token,strk_fee,now_ms)}}}
  action StartSubmit(session:Session,reviewed:Review,reference:Ref,now:int):bool=all{reference.wallet,reviewed.selected,st'={...st,s:startSubmit(pending(session,reviewed,reference,now))}}
  action StartOffer(session:Session,held:List[Row],balance:Amount,reference:Ref,now:int):bool=all{reference.wallet,st.strkStatus=="Insufficient",st'={...st,o:{...startOffer(pending(session,R,reference,now),held,balance),nativeAtStart:st.strkStatus}}}
  action OfferRound_accept(outcome:Outcome):bool=all{st.o.phase!="Idle",st'={...st,o:{...applyOffer(st.o,outcome),prior:st.o.phase}}}
  val hasRound=not(Set("Idle","Unverifiable","Unavailable").contains(st.s.phase))
  action SubmitRound_accept(outcome:Outcome):bool=all{hasRound,st'={...st,s:applyAccept(st.s,outcome,st.s.p.session),postedLocked:st.postedLocked or (st.locked and dispatch(st.locked,st.s.phase=="Execute" and judgeExchange(outcome,true,st.s.k,st.s.p.session.p)=="Repeat"))}}
  action JudgePending(session:Session,result:Quote):bool=all{st.s.phase=="Build",st'={...st,s:applyAccept(st.s,{...GOOD,quote:result},session)}}
  action SubmitRound_signed(signature:List[int],now:int):bool=all{hasRound,st'={...st,s:applySigned(st.s,hostSignature(signature),now),postedLocked:st.postedLocked or (st.locked and dispatch(st.locked,st.s.phase=="Sign" and execute_request(st.s.p,st.s.q.body,hostSignature(signature),now)=="Execute"))}}
  pure val CLOCK=Set(1,500,880,990,991,399,400,1000,SAFE,SAFE+1)
  pure val Qs=Set(Q,{...Q,body:{...B,calls:List({...C,sel:9},transfer(2,9,1000))}},{...Q,body:{...B,calls:List(C,transfer(3,9,1000))}},{...Q,wire:false},{...Q,body:{...B,padded:false}},{...Q,body:{...B,calls:List(C,transfer(2,9,1001))}},{...Q,maximum:999},{...Q,body:{...B,calls:List(transfer(2,8,16),transfer(2,9,1000))}},{...Q,body:{...B,net:2}},{...Q,body:{...B,caller:8}})
  pure val Replies=Set(GOOD,{...GOOD,id:2},{...GOOD,error:true},{...GOOD,readable:false},{...GOOD,hash:Missing},{...GOOD,available:false},{...GOOD,status:503,code:"screening_unavailable"},{...GOOD,status:403,code:"screening_denied"},{...GOOD,rows:List(ROW,ROW)},{...GOOD,rows:List(ROW,{...ROW,dec:18})}).union(Qs.map(q=>{...GOOD,quote:q}))
  pure val Sessions=Set(S,{...S,p:{...P,routes:List({net:1,on:false,pin:Units(9)})}},{...S,p:{...P,routes:List({net:1,on:true,pin:Missing})}},{...S,net:2,p:{...P,routes:List({net:2,on:true,pin:Units(9)})},deployed:false,deployMatches:false},{...S,p:{...P,den:0}},{...S,p:{...P,cap:1}},{...S,p:{...P,routes:List({net:1,on:true,pin:Units(0)})}},{...S,calls:List({...C,sel:9})},{...S,id:6},{...S,net:2},{...S,deployed:false},{...S,family:3})
  val refs=Set(F,{wallet:true,amount:st.book.ref},{wallet:false,amount:Units(1000)},{wallet:true,amount:Missing},{wallet:true,amount:Units(285)})
  action init={nondet session=Set(S,{...S,p:{...P,cap:1}}).oneOf() nondet reference=Set(F,{...F,amount:Units(285)}).oneOf() nondet balance=Set(Units(1016),Units(5000)).oneOf() nondet reviewed=Set(R,{...R,selected:false},{...R,maximum:Units(999)}).oneOf() nondet now=Set(880,990).oneOf() initialize(session,reference,balance,reviewed,now)}
  action CheckStrk(calls:List[Call],strk:int,balance:Amount,feeAmount:Amount,fri:bool):bool=st'={...st,strkStatus:strk_affordability(calls,strk,balance,feeAmount,fri)}
  action WalletLock(locked:bool):bool=st'={...st,locked:locked}
  action step=any{
    nondet locked=Bool.oneOf() WalletLock(locked),
    nondet t=Set(1,2).oneOf() nondet b=Set(Missing,Units(100),Units(101)).oneOf() nondet f=Set(Missing,Units(1)).oneOf() nondet fri=Bool.oneOf() CheckStrk(st.session.calls,t,b,f,fri),
    nondet s=Sessions.oneOf() nondet cs=Set(Set((1,4)),Set((3,4)),Set()).oneOf() Open(s,cs),
    nondet x=Set(AS,{...AS,registry:false}).oneOf() all{x.registry,nondet y=Set({...AS,address:2},{...AS,address:2,registry:false},{...AS,address:2,dec:37}).oneOf() all{y.registry,nondet p=Set(PR,{...PR,x:Missing},{...PR,usd:false},{...PR,stale:true}).oneOf() nondet f=Set(0,1000,MAX).oneOf() nondet t=Set(99,101,300100).oneOf() FeeReference(p,x,y,f,t)}},
    all{st.opened=="Ready",nondet f=refs.oneOf() all{f.wallet,nondet r=Set(R,{...R,selected:false},{...R,maximum:Units(999)},{...R,label:"X",spelling:"0x002"},{...R,token:0}).oneOf() nondet t=Set(880,SAFE).oneOf() StartSubmit(st.session,r,f,t)}},
    all{st.opened=="Ready",nondet f=refs.oneOf() all{f.wallet,nondet h=Set(List(ROW),GOOD.rows,List()).oneOf() nondet b=Set(Missing,Units(1015),Units(1016),Units(5000)).oneOf() nondet t=Set(880,SAFE).oneOf() StartOffer(st.session,h,b,f,t)}},
    all{st.o.phase!="Idle",nondet o=Replies.oneOf() OfferRound_accept(o)},all{hasRound,nondet o=Replies.oneOf() SubmitRound_accept(o)},
    // A cooperative host can wait for the requested step; the arms above and below also allow misordering.
    all{st.s.phase=="Build",nondet o=Set(GOOD,{...GOOD,quote:{...Q,body:{...B,padded:false}}},{...GOOD,quote:{...Q,maximum:999}},{...GOOD,id:2}).oneOf() SubmitRound_accept(o)},
    all{st.s.phase=="Sign",nondet sig=Set(List(),List(1),List(1,2),List(2)).oneOf() nondet now=CLOCK.oneOf() SubmitRound_signed(sig,now)},
    all{st.s.phase=="Execute",nondet hash=Set(Missing,Units(0),Units(1),Units(3),Units(0x7a1ce5)).oneOf() nondet status=Set(0,200,502).oneOf() SubmitRound_accept({...GOOD,hash:hash,status:status})},
    all{st.s.phase=="Build",nondet j=Sessions.oneOf() nondet q=Qs.oneOf() JudgePending(j,q)},all{hasRound,nondet sig=Set(List(),List(1),List(1,2),List(2)).oneOf() nondet t=CLOCK.oneOf() SubmitRound_signed(sig,t)} }
  /// A locked host must not dispatch a signed request or repeat it.
  invariant locked_wallet_does_not_post:bool=not(st.postedLocked)
  /// Offer discovery should not displace a known affordable native fee.
  invariant insufficient_native:bool=st.o.phase!="Available" or st.o.nativeAtStart=="Insufficient"
  /// Even a configured route must not point the signer to the zero address.
  invariant nonzero_pin:bool=st.s.phase!="Sign" or n(ready_route(st.s.judging.p,st.s.judging.net))!=0
  /// Unreadable replies cannot yield a build or a definitive execute rejection.
  invariant unreadable_reply:bool=st.s.inputKind!="Accept" or st.s.reply.readable or (if(st.s.old=="Build") st.s.result=="Unrecognised" else if(st.s.old=="Execute") st.s.result=="Lost" else st.s.result=="Unavailable")
  /// Refusing a post-signature window must depend on both open endpoints, remaining floor and cap.
  invariant signing_clock:bool=st.s.old!="Sign" or st.s.inputKind!="Signed" or ((st.s.result!="Window")== (st.s.clock<=SAFE and st.s.q.body.a<st.s.clock and st.s.clock<st.s.q.body.b and st.s.q.body.b-st.s.clock>=st.s.p.session.p.floor and st.s.q.body.b-st.s.clock<=st.s.p.session.p.window))
  /// A wrong-order input consumes the round and returns an unavailable result.
  invariant destructive_order:bool=not((st.s.inputKind=="Signed" and st.s.old!="Sign") or (st.s.inputKind=="Accept" and Set("Sign","Over").contains(st.s.old))) or (st.s.result=="Unavailable" and st.s.phase=="Over")
  /// A release cannot require the host to infer whether a retry advances or exhausts the budget.
  invariant retries_bounded:bool=st.s.k<=st.s.p.session.p.retries and st.o.k<=st.o.base.session.p.retries and (st.s.result!="Repeat" or st.s.delay==250*st.s.k)
  /// A valid quote above the reviewed limit must be refused with the fee-specific error.
  invariant reviewed_limit:bool=st.s.inputKind!="Accept" or st.s.old!="Build" or classify(st.s.reply,false)!="Result" or not(bound(st.s.p,st.s.judging)) or not(read_quote(st.s.q,st.s.judging)) or validate_typed_data(st.s.q,st.s.judging,st.s.p.r.token,st.s.p.ceil,st.s.p.now)!="OK" or fee(st.s.q.body)<=n(st.s.p.r.maximum) or st.s.result=="ReviewedFeeExceeded"
  /// A host must not mistake a nonempty signature from an unrelated signer for an authenticated signature (symbol 2 denotes another signer).
  invariant account_signed:bool=st.s.phase!="Execute" or st.s.sig.head()==1
  /// A receipt must retain the wallet's reviewed label and address spelling.
  invariant trusted_receipt_label:bool=st.s.result!="Submitted" or (st.s.userFee.label==st.s.p.r.label and st.s.userFee.spelling==st.s.p.r.spelling)
  /// The wallet can submit only a selection from its reviewed offers.
  invariant reviewed_selection:bool=st.s.phase!="Sign" or st.s.p.r.selected
  /// An unauthorized or more expensive batch must never reach the signer.
  invariant checked_batch:bool=st.s.phase!="Sign" or (st.s.q.body.calls==st.s.p.session.calls.append(transfer(st.s.p.r.token,n(ready_route(st.s.p.session.p,st.s.p.session.net)),st.s.actual)) and st.s.actual>0 and st.s.actual<=st.s.p.ceil and st.s.actual<=st.s.q.maximum and st.s.actual<=n(st.s.p.r.maximum))
  /// A substituted session identity or unreadable quote cannot receive a signature request.
  invariant reject_mismatch:bool=st.s.inputKind!="Accept" or st.s.old!="Build" or classify(st.s.reply,false)!="Result" or (bound(st.s.p,st.s.judging) and st.s.q.wire and st.s.q.invoke==st.s.judging.deployed) or st.s.result=="Invalid"
  /// Fee rounding must neither inflate the user's margin nor silently truncate it.
  invariant tight_ceiling:bool={val p=st.s.p val z=n(p.ref.amount)*p.session.p.num val d=p.session.p.den if(d==0) p.ceil==0 else if(z>MAX*d) p.ceil==MAX else p.ceil*d>=z and (p.ceil-1)*d<z}
  /// The relay must receive the original encoding and a nonempty signature before expiry.
  invariant live_execute:bool=st.s.phase!="Execute" or (st.s.posted==st.s.q.body and st.s.postedParams.token==st.s.p.r.token and st.s.postedParams.before==st.s.p.now+st.s.judging.p.window and st.s.postedParams.after==1 and st.s.challenge==(st.s.judging.id,{...st.s.posted,padded:false}) and st.s.sig.length()>0 and st.s.clock>st.s.posted.a and st.s.posted.b>st.s.clock and st.s.posted.b-st.s.clock>=st.s.p.session.p.floor and st.s.posted.b-st.s.clock<=st.s.p.session.p.window and st.s.clock<=SAFE)
  /// A round cannot sign or post again after consuming an out-of-order input.
  invariant ordered:bool=(st.s.result!="Execute" or st.s.old=="Sign") and (st.s.result!="Sign" or st.s.old=="Build") and (st.s.result!="Submitted" or st.s.old=="Execute") and (st.s.old!="Over" or st.s.phase=="Over")
  /// An ambiguous execute reply cannot be reported as a successful transfer or a definite refusal.
  invariant lost_without_hash:bool=st.s.old!="Execute" or st.s.inputKind!="Accept" or ((st.s.result!="Submitted" or (st.s.reply.readable and n(st.s.reply.hash)>0 and st.s.reply.id==1 and not(st.s.reply.error))) and ((st.s.reply.readable and (classify(st.s.reply,true)!="Result" or n(st.s.reply.hash)>0)) or st.s.result=="Lost"))
  /// A readable successful execute reply with a usable hash is a submission, not a refusal.
  invariant accepted_hash:bool=st.s.inputKind!="Accept" or st.s.old!="Execute" or classify(st.s.reply,true)!="Result" or n(st.s.reply.hash)==0 or st.s.result=="Submitted"
  /// The receipt charges only the signed amount, not the preapproved maximum.
  invariant receipt_fee:bool=st.s.result!="Submitted" or (st.s.userFee.amount==fee(st.s.posted) and st.s.userFee.label==st.s.p.r.label and st.s.userFee.spelling==st.s.p.r.spelling)
  /// A refused exchange must erase even earlier successful offers.
  invariant no_partial:bool=not(st.o.failed) or st.o.offers.length()==0
  /// Each displayed token can cover its fee plus all spend in the same asset.
  invariant funded_offers:bool=st.o.offers.indices().forall(i=>{val entry=st.o.offers.nth(i) val c=entry._1 val spend=token_spend(c.p.session.calls,c.row.addr) c.balance!=Missing and spend!=Missing and n(c.balance)>=fee(entry._2.body)+n(spend)})
  /// The wallet must not request an offer for STRK or for a mismatched decimal count.
  invariant eligible_rows:bool=st.o.todo.indices().forall(i=>{val c=st.o.todo.nth(i) c.row.addr!=1 and st.o.held.indices().exists(j=>st.o.held.nth(j)==c.row) and c.p.now==st.o.base.now and c.p.ceil>0 and c.p.ref.amount!=Missing and token_spend(c.p.session.calls,c.row.addr)!=Missing}) and st.o.offers.length()<=st.o.base.session.p.cap
  /// Pending builds must reserve the sum of decoded token withdrawals, not approvals or calls to other assets.
  invariant reserved_spend:bool=st.o.todo.indices().forall(i=>{val c=st.o.todo.nth(i) val calls=c.p.session.calls c.spent==Units(sat(calls.foldl(0,(total,call)=>total+n(moved(call,c.row.addr)))) )})
  /// Invalid listings cannot survive parsing, while valid listings retain every first address in order.
  invariant listed_order:bool={val rs=st.o.listed val invalid=rs.indices().exists(i=>rs.nth(i).addr==0 or rs.nth(i).dec>36 or rs.indices().exists(j=>rs.nth(j).addr==rs.nth(i).addr and rs.nth(j).dec!=rs.nth(i).dec)) match st.o.decoded { BadList=>invalid | Rows(xs)=>not(invalid) and xs.indices().map(i=>xs.nth(i))==rs.indices().map(i=>rs.nth(i)) and xs.length()==rs.indices().map(i=>rs.nth(i).addr).size() and xs.indices().forall(i=>xs.indices().forall(j=>i>=j or rs.indices().exists(k=>rs.nth(k)==xs.nth(i) and rs.indices().forall(h=>rs.nth(h)!=xs.nth(j) or h>k)))) }}
  /// Requests must follow availability, listing and token order; scanning cannot start with a build.
  invariant offer_order:bool=(st.o.phase!="Tokens" or Set("Available","Tokens").contains(st.o.prior)) and (st.o.phase!="Building" or Set("Tokens","Building").contains(st.o.prior)) and (st.o.phase!="Available" or Set("Start","Available").contains(st.o.prior)) and st.o.offers.indices().forall(i=>st.o.offers.indices().forall(j=>i>=j or st.o.listed.indices().exists(k=>st.o.listed.nth(k)==st.o.offers.nth(i)._1.row and st.o.listed.indices().forall(h=>st.o.listed.nth(h)!=st.o.offers.nth(j)._1.row or h>k))))
  /// A duplicate listing must not create another build for the same address.
  invariant unique_builds:bool=st.o.todo.indices().forall(i=>st.o.todo.indices().forall(j=>i==j or st.o.todo.nth(i).row.addr!=st.o.todo.nth(j).row.addr))
  /// Missing price evidence must not authorize either spending path.
  invariant needs_reference:bool=(st.s.phase!="Build" or st.s.p.ref.amount!=Missing) and (st.o.base.ref.amount!=Missing or st.o.offers.length()==0)
  /// Invalid addresses take precedence over a missing price reference.
  invariant build_errors:bool=st.s.old!="Start" or st.s.phase=="Idle" or (if(st.s.p.r.token==0 or st.s.p.r.maximum==Missing) st.s.result=="Unavailable" else if(st.s.p.ref.amount==Missing) st.s.result=="Unverifiable" else true)
  /// Route and class eligibility must precede deployment screening.
  invariant opening_order:bool=st.opened=="Idle" or (if(ready_route(st.session.p,st.session.net)==Missing) st.opened=="Unavailable" else if(st.session.family==3 or not(st.classes.contains((st.session.family,st.session.h)))) st.opened=="V2Unsupported" else if(not(st.session.deployed) and st.session.net==1) st.opened=="ScreeningSubjectUnverifiable" else if(not(st.session.deployed) and not(st.session.deployMatches)) st.opened=="Unavailable" else st.opened!="V2Unsupported")
  /// An overflowing numerator or unusable price must not produce fee evidence.
  invariant price_bounds:bool=st.book.ref==Missing or (st.book.f>0 and st.book.prices.usd and not(st.book.prices.stale) and st.book.token.dec<=36 and st.book.strk.dec<=36 and n(st.book.prices.x)>0 and n(st.book.prices.y)>0 and st.book.f*n(st.book.prices.x)*10^st.book.token.dec<=MAX and st.book.t>=n(st.book.prices.asOf) and st.book.t-n(st.book.prices.asOf)<300000)
  /// An exchange failure erased one or more already accepted offers.
  observation accumulated_offers_cleared:bool=st.o.cleared
  /// At least one priced and funded offer survived to completion.
  observation completed_offers:bool=st.o.phase=="Done" and st.o.offers.length()>0
  /// A valid but dearer fee was refused against the prior review.
  observation exceeded_review:bool=st.s.result=="ReviewedFeeExceeded"
  /// Post-signing clock left insufficient time to execute.
  observation expired_signing:bool=st.s.old=="Sign" and st.s.result=="Window"
  /// A signature or response at the wrong stage consumed a submission.
  observation out_of_turn:bool=st.s.old=="Build" and st.s.result=="Unavailable" and st.s.phase=="Over"
  /// A screening response delayed the current exchange rather than advancing it.
  observation screening_repeat:bool=st.o.k>0 or st.s.result=="Repeat"
  /// The relay reports availability and the wallet requests its list.
  observation requesting_list:bool=st.o.phase=="Tokens"
  /// A failed exchange discarded the offer round.
  observation failed_offer:bool=st.o.failed
  /// A token's quote was dropped without an exchange failure.
  observation skipped_quote:bool=st.o.dropped
  /// A checked quote is ready for account signing.
  observation awaiting_signature:bool=st.s.phase=="Sign"
  /// A signature has been packaged with the checked body.
  observation executing:bool=st.s.phase=="Execute"
  /// A pinned zero forwarder was accepted at session opening.
  observation zero_pin_open:bool=st.opened=="Ready" and ready_route(st.session.p,st.session.net)==Units(0)
  /// A relay hash completed the submission.
  observation submitted:bool=st.s.result=="Submitted"
  /// The host cannot tell whether the relay accepted the transaction.
  observation ambiguous_execute:bool=st.s.result=="Lost"
  /// Submission stopped before posting for want of a reference.
  observation unverifiable:bool=st.s.result=="Unverifiable"
}
