module wallet_token_swap {
  // One handle, its concurrent callers and a weak wallet. Token IDs are network-scoped
  // integers; 0/1 denote mainnet/Sepolia accounts, 2 an unsupported deployment.
  // HTTP parsing, best-quote selection and route decoding live below this API.
  type Number = Absent | Num(int)
  type Fee = Unknown | Decimal(int) | InvalidText
  type Order = {account:int, sell:int, buy:int, units:int, session:int}
  type Request = {verb:str, endpoint:str, terms:Order}
  type Quote = {buy:int, usd:int, delta:Number}
  type HttpQuote = {terms:Order,matched:bool, buy:int, usd:int}
  type Build = {requested:Number,quote:Quote, slip:int, floor:int, verb:str}
  type Batch = {spender:int,chain:int,amount:int,router:int, payee:int, minimum:int, sell:int, buy:int}
  type Stage = Empty | Quoting | QuoteJudge((HttpQuote, Number)) | Quoted(Quote) | Building(Build) | BuildJudge((Build, Batch, bool)) | Prepared(Batch) | Spent
  type Line = Approval((int,int)) | Route((int,int))
  type Receipt = NoPlan | Plan((Order, Batch, Number))
  type State = {stage:Stage, origin:Order, request:Request, locked:bool, alive:bool, session:int, files:str, refused:bool, history:List[str], plan:Receipt, review:Set[Batch], source:Set[(HttpQuote,Number)], conversionOK:bool, summaries:List[Line], quotedFloor:Number, supplied:Fee}
  var s:State
  pure val blank:Order = {account:0,sell:0,buy:1,units:0,session:0}
  pure def req(o:Order):Request = {verb:"GET",endpoint:"getQuote",terms:o}
  pure def TokenSwap_quote_request(st:State):Request = st.request
  pure def tracked(n:int):Set[int] = Set(2*n,2*n+1)
  pure val policy = {defaultBps:50,maxBps:500,tolerance:1,feeCap:100,calls:4,calldata:2000,idLength:120}
  pure def router(n:int):int = if(n==0) 0x04270219d365d6b017231b52e92b3fb5d7c8378b05e9abc97724537a80e93b0f else 0x02c56e8b00dbe2a71e57472685378fc8988bba947e9a99b26a00fade2b4fe7c2
  pure def start(st:State,o:Order):State = {...st,origin:o,request:req(o),stage:Quoting}
  action WalletCore_prepare_swap(account_id:int,sell_token_id:int,buy_token_id:int,amount:int,tokens:Set[int]):bool = all {
    s.stage == Empty, s.alive, not(s.locked), account_id >= 0, account_id <= 1,
    tokens.intersect(tracked(account_id)).contains(sell_token_id), tokens.intersect(tracked(account_id)).contains(buy_token_id), sell_token_id != buy_token_id, amount > 0,
    s' = start(s,{account:account_id,sell:sell_token_id,buy:buy_token_id,units:amount,session:s.session})
  }
  // Judge variants represent the caller's local pending value; the shared slot is Spent.
  action TokenSwap_accept_quote(outcome:HttpQuote, prices:Number):bool = all {
    s.stage == Quoting, s' = {...s,stage:QuoteJudge((outcome,prices)),source:Set((outcome,prices))}
  }
  pure def quoted(st:State,h:HttpQuote,p:Number):State = if(not(h.matched) or h.terms!=st.request.terms) {...st,stage:Spent,refused:true} else
    {...st,stage:Quoted({buy:h.buy,usd:h.usd,delta:p}),history:st.history.append("quote")}
  // p abstracts the optional output of value_delta_percent on the wallet feed, not AVNU's USD.
  action finishQuote = match (s.stage) { QuoteJudge(t) => s' = quoted(s,t._1,t._2) | _ => all {false,s' = s} }
  pure def bps(v:Number):int = match (v) { Absent => policy.defaultBps | Num(n) => n }
  pure def building(st:State,q:Quote,v:Number):State = {...st,quotedFloor:Num(q.buy*(10000-bps(v))/10000),stage:Building({requested:v,quote:q,slip:bps(v),floor:q.buy*(10000-bps(v))/10000,verb:"POST"}),history:st.history.append("build")}
  action TokenSwap_build_request(slippage:Number):bool = match (s.stage) { Quoted(q) => all {
    bps(slippage) >= 0, bps(slippage) <= policy.maxBps, s' = building(s,q,slippage) } | _ => all {false,s' = s} }
  // ok abstracts successful wire decoding, call shapes, fee/size caps, and context review.
  pure def fromSend(e:str):str = if(e=="Locked" or e=="UnknownAccount") e else "Storage"
  pure val fromCore:str = "Storage"
  pure def preBuild(st:State):str = if(not(st.alive)) "Locked" else if(st.files=="allowance") fromCore else if(st.files!="readable") fromSend(st.files) else match(st.stage) { Building(_) => "Ready" | _ => "NotFound" }
  action TokenSwap_accept_build(outcome:(Batch,bool)):bool = all { s.alive, preBuild(s)=="Ready",
    match (s.stage) { Building(b) => s' = {...s,stage:BuildJudge((b,outcome._1,outcome._2))} | _ => all {false,s' = s} } }
  pure def judged(st:State,b:Build,r:Batch,ok:bool):State = if(ok and r.chain==st.origin.account and r.amount==st.origin.units and r.spender==router(st.origin.account) and r.router==router(st.origin.account) and r.payee==st.origin.account and r.sell==st.origin.sell and r.buy==st.origin.buy and r.minimum>=b.floor-b.quote.buy*policy.tolerance/10000)
    {...st,stage:Prepared(r),review:Set(r),summaries:[Approval((r.sell,r.spender)),Route((r.minimum,r.payee))],history:st.history.append("review")} else {...st,stage:Spent,refused:true}
  action finishBuild = match (s.stage) { BuildJudge(t) => s' = judged(s,t._1,t._2,t._3) | _ => all {false,s' = s} }
  pure def parsed(f:Fee):Number = match (f) { Decimal(n) => Num(n) | _ => Absent }
  // Representative host's last account-scoped STRK reading, in base units.
  pure def lastRead(o:Order):int = if(o.account==1) 100000000000000000000 else 0
  action TokenSwap_plan(fee_balance:Fee):bool = all { s.alive,
    fee_balance == Unknown or fee_balance == Decimal(lastRead(s.origin)),
    match (s.stage) { Prepared(r) => s' = (if(s.conversionOK) {...s,stage:Spent,supplied:fee_balance,plan:Plan((s.origin,r,parsed(fee_balance))),history:s.history.append("plan")} else {...s,stage:Spent}) | _ => all {false,s' = s} } }
  action environment(change:str):bool = s' = (if(change=="lock") {...s,locked:true,session:s.session+1} else if(change=="unlock") {...s,locked:false} else if(change=="destroy") {...s,alive:false} else if(Set("contacts","multisig","allowance","readable").contains(change)) {...s,files:change} else {...s,conversionOK:not(s.conversionOK)})
  action init = s' = {stage:Empty,origin:blank,request:req(blank),session:0,locked:false,alive:true,files:"readable",refused:false,history:[],plan:NoPlan,review:Set(),source:Set(),conversionOK:true,summaries:[],quotedFloor:Absent,supplied:Unknown}
  action step = any {
    all { s.stage==Empty,s.alive,not(s.locked),nondet a = (-1).to(2).oneOf()
      all {a>=0 and a<=1,nondet tokens=Set(tracked(a),Set(0,1,2,3),Set(2)).oneOf()
        nondet x=0.to(4).oneOf()
        all { tokens.intersect(tracked(a)).contains(x),nondet y=0.to(4).oneOf()
          all {tokens.intersect(tracked(a)).contains(y) and x!=y,nondet amt=Set(0,10000000000000000,1000000000000000000).oneOf()
            WalletCore_prepare_swap(a,x,y,amt,tokens)}}}},
    all { s.stage==Quoting,nondet h=Set({terms:s.origin,matched:true,buy:12500000000000000000,usd:1879},{terms:s.origin,matched:true,buy:10000,usd:0},{terms:{...s.origin,units:2*s.origin.units},matched:true,buy:12500000000000000000,usd:1879},{terms:s.origin,matched:false,buy:0,usd:0}).oneOf()
      nondet p=Set(Absent,Num(-625)).oneOf()
      TokenSwap_accept_quote(h,p)}, finishQuote,
    nondet v=Set(Absent,Num(-1),Num(0),Num(500),Num(2000)).oneOf()
    TokenSwap_build_request(v),
    match (s.stage) { Building(b) => { val r={spender:router(s.origin.account),chain:s.origin.account,amount:s.origin.units,router:router(s.origin.account),payee:s.origin.account,minimum:b.floor,sell:s.origin.sell,buy:s.origin.buy}
      nondet reply=Set((r,true),({...r,minimum:b.quote.buy},true),({...r,minimum:b.floor+1},true),({...r,minimum:b.floor/2},true),({...r,router:7},true),({...r,spender:7},true),({...r,chain:1-s.origin.account},true),({...r,payee:3},true),(r,false)).oneOf()
      TokenSwap_accept_build(reply) } | _ => all {false,s' = s} }, finishBuild,
    nondet f=Set(Unknown,Decimal(100000000000000000000),Decimal(0),InvalidText).oneOf()
    TokenSwap_plan(f),
    nondet e=Set("lock","unlock","destroy","contacts","allowance","multisig","readable","convert").oneOf()
    environment(e)
  }
  /// A request for another account or pair can obtain a misleading quote.
  invariant request_bound:bool = s.stage==Empty or (TokenSwap_quote_request(s).terms==s.origin and s.request.verb=="GET" and s.request.endpoint=="getQuote" and tracked(s.origin.account).contains(s.origin.sell) and tracked(s.origin.account).contains(s.origin.buy) and s.origin.sell!=s.origin.buy and s.origin.units>0 and s.origin.account<=1)
  /// Re-entering a consumed stage could hand out two plans for one price.
  invariant steps_once:bool = Set([], ["quote"],["quote","build"],["quote","build","review"],["quote","build","review","plan"]).contains(s.history)
  /// Refusal must not leave a usable handle or install a plan later.
  invariant refusal_final:bool = not(s.refused) or (s.stage==Spent and s.plan==NoPlan)
  /// Substituting service USD for the independent feed could mislabel an unverified price.
  invariant quote_provenance:bool = match (s.stage) { Quoted(q) => s.source.exists(t=>t._1.terms==s.origin and t._1.matched and q.buy==t._1.buy and q.usd==t._1.usd and q.delta==t._2) | _ => true }
  /// A POST at an excessive discount would authorize too little output.
  invariant build_bounded:bool = match (s.stage) { Building(b) => b.slip==(match(b.requested) { Absent => 50 | Num(n) => n }) and b.slip<=500 and b.verb=="POST" and b.floor==b.quote.buy*(10000-b.slip)/10000 | _ => true }
  /// A substituted payee, token or router would divert funds.
  invariant reviewed_binding:bool = s.review.forall(r=>r.spender==router(s.origin.account) and r.amount==s.origin.units and r.chain==s.origin.account and r.payee==s.origin.account and r.sell==s.origin.sell and r.buy==s.origin.buy and r.router==router(s.origin.account))
  /// Replacing the reviewed calls or refreshing the session would change what the user approved.
  invariant plan_frozen:bool = match (s.plan) { Plan(t) => t._1==s.origin and s.review.contains(t._2) and s.stage==Spent and (t._3==Absent or t._3==Num(lastRead(t._1))) | _ => true }
  /// An understated minimum or reordered review lines conceal what the frozen batch actually does.
  invariant review_lines:bool = s.review.forall(r=>s.summaries==[Approval((r.sell,r.spender)),Route((r.minimum,r.payee))])
  /// Paying below the agreed floor beyond policy rounding loses tokens for the account.
  invariant route_floor:bool = s.review.forall(r=>match(s.quotedFloor) { Num(n) => s.source.exists(t=>r.minimum+t._1.buy/10000>=n) | _ => false })
  /// Dropping or inventing a host balance can misstate fee affordability.
  invariant balance_forwarded:bool = match(s.plan) { Plan(t) => match(s.supplied) { Decimal(n) => t._3==Num(n) | _ => t._3==Absent } | _ => true }
  /// Context errors take precedence over a missing build; never blame storage for a readable context.
  invariant storage_origin:bool = (preBuild(s)=="Storage") == (s.alive and s.files!="readable")
  /// A retry cannot claim a different stage after successful preflight.
  invariant retry_result:bool = (s.alive and s.files=="readable" and s.stage!=Empty) implies (match(s.stage) { Building(_) => preBuild(s)=="Ready" | _ => preBuild(s)=="NotFound" })
  /// A pending request has been created.
  observation awaiting_quote:bool = s.stage==Quoting
  /// The quote is being judged outside the mutex.
  observation quote_taken:bool = match (s.stage) { QuoteJudge(_) => true | _ => false }
  /// Service figures are the only price evidence.
  observation unverified:bool = match (s.stage) { Quoted(q) => q.delta==Absent | _ => false }
  /// Wallet feed supplies an independent comparison.
  observation compared:bool = match (s.stage) { Quoted(q) => q.delta!=Absent | _ => false }
  /// The quote judge consumed a refused reply.
  observation quote_refused:bool = s.refused and s.history==[]
  /// A confirming POST uses the default discount.
  observation default_build:bool = match (s.stage) { Building(b) => b.slip==50 | _ => false }
  /// Context loading can fail before the pending build is taken.
  observation context_unavailable:bool = match(s.stage) { Building(_) => preBuild(s)=="Storage" | _ => false }
  /// A later lock invalidates the session even if the core is still live.
  observation session_changed:bool = s.stage!=Empty and s.alive and not(s.locked) and s.session!=s.origin.session
  /// The build judge holds the outstanding build locally.
  observation build_taken:bool = match (s.stage) { BuildJudge(_) => true | _ => false }
  /// An invalid build consumed the outstanding POST.
  observation build_refused:bool = s.refused and s.history==["quote","build"]
  /// A reviewed invoke is ready to consume.
  observation reviewed:bool = match (s.stage) { Prepared(_) => true | _ => false }
  /// Conversion failed after taking a reviewed invoke.
  observation conversion_failed:bool = s.stage==Spent and s.history==["quote","build","review"]
  /// A plan was issued without attaching a fee balance.
  observation unknown_balance:bool = match (s.plan) { Plan(t) => t._3==Absent | _ => false }
  /// A plan carries the host's STRK balance.
  observation known_balance:bool = match (s.plan) { Plan(t) => t._3!=Absent | _ => false }
}
