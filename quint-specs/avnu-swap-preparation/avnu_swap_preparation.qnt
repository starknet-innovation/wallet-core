module avnu_swap_preparation {
  type Account = { net:int, addr:int }
  type Token = { addr:int, raw:str, net:int, tracked:bool, decimals:int }
  type Policy = { net:int, api:str, router:int, defaultSlip:int, maxSlip:int, tol:int, fee:int, calls:int, data:int, ids:int }
  type Amount = { units:int, places:int, text:str, decimal:bool }
  type Req = { owner:Account, sell:Token, buy:Token, amount:Amount, policy:Policy, endpoint:str, sellParam:str, buyParam:str }
  type Http = { status:int, body:bool, bytes:int, json:bool, timedOut:bool }
  type Offer = { id:str, utf16:int, asciiId:bool, sell:int, buy:int, sold:int, quoted:int, grammar:bool, usd:int }
  type Reply = { http:Http, offers:List[Offer] }
  type Quote = { req:Req, first:Offer, reply:Reply }
  type Slip = DefaultSlip | Explicit(int)
  type Maybe = Missing | Units(int)
  type Build = { q:Quote, account:Account, router:int, floor:int, slip:int, supplied:Slip, endpoint:str }
  type Route = { sell:int, buy:int, sold:int, beneficiary:int, minimum:int, fee:int }
  type Call = { target:int, selector:str, spender:int, allowance:int, route:Route, layout:bool, grammar:bool, words:int }
  type Batch = { http:Http, net:int, calls:List[Call] }
  type Prep = { b:Build, batch:Batch, route:Route, minimum:int, lines:List[str], known:Set[int], poisoned:bool, sendLimit:int }
  type Price = { fresh:bool, values:str -> int }
  type Delta = Unverified | Percent((int,int))
  type RH = {id:int, v:Req}
  type QH = {id:int, v:Quote}
  type BH = {id:int, v:Build}
  type PH = {id:int, v:Prep}
  type Claim = {h:PH, by:Account, released:bool}
  type Reading = {q:Quote,p:Price,result:Delta}
  type State = {feed:Price,serial:int, requests:Set[RH], quotes:Set[QH], builds:Set[BH], preps:Set[PH], claims:Set[Claim], refused:Set[str], tokenErrors:Set[(int,int,str)]}
  var s:State
  pure val qAmount = 12500000000000000000
  pure val limit = 1048576
  pure val maxU = 2^256 - 1
  pure val main = {net:1,addr:3}
  pure val accounts = Set(main,main.with("net",2),main.with("addr",6))
  pure val eth = {addr:1,raw:"ETH",net:1,tracked:true,decimals:18}
  pure val strk = eth.with("addr",2).with("raw","STRK")
  pure val tokens = Set(eth,strk,eth.with("raw","padded ETH"),eth.with("tracked",false),strk.with("net",2),eth.with("addr",0))
  // Slippage in tenths of a basis point; decimal amounts retain their input precision.
  pure val wallet = {net:1,api:"avnu",router:4,defaultSlip:500,maxSlip:5000,tol:1,fee:100,calls:4,data:2000,ids:120}
  pure val policies = Set(wallet,wallet.with("fee",101),wallet.with("router",6).with("api","alternate"),wallet.with("tol",9950),wallet.with("tol",9949))
  pure val amounts = Set({units:10000000000000000,places:2,text:"0.01",decimal:true},{units:2000000000000000000,places:0,text:"2",decimal:true},{units:0,places:0,text:"0",decimal:true},{units:1,places:19,text:"excess precision",decimal:true},{units:maxU+1,places:0,text:"overflow",decimal:true},{units:1,places:0,text:"1e3",decimal:false})
  pure def acceptable(a:Amount,t:Token):bool = a.decimal and a.units > 0 and a.units <= maxU and a.places <= t.decimals
  pure def request(a:Account,x:Token,y:Token,n:Amount,p:Policy):Req = {owner:a,sell:x,buy:y,amount:n,policy:p,endpoint:p.api,sellParam:x.raw,buyParam:y.raw}
  pure def refuseToken(st:State,sell:Token,buy:Token,reason:str):State =
    st.with("refused",st.refused.union(Set(reason)))
      .with("tokenErrors",st.tokenErrors.union(Set((sell.addr,buy.addr,reason))))
  // Generic constructor (wallet-core/src/swap/quote.rs). TokenInfo carries no
  // registry membership or network. The caller resolves both before this action.
  action PendingQuote_new(account:Account,sell:Token,buy:Token,amount:Amount,policy:Policy):bool = all {
    if (sell.addr == 0 or buy.addr == 0)
      s' = refuseToken(s,sell,buy,"TokenUnavailable")
    else all {
      sell.addr != buy.addr, acceptable(amount,sell), policy.net == account.net,
      s' = s.with("serial",s.serial+1).with("requests",s.requests.union(Set({id:s.serial,v:request(account,sell,buy,amount,policy)})))
    }
  }
  pure val ok = {status:200,body:true,bytes:limit,json:true,timedOut:false}
  pure val exchanges = Set(ok,ok.with("status",502),ok.with("body",false),ok.with("bytes",limit+1),ok.with("json",false),ok.with("timedOut",true))
  pure def bounded(h:Http):bool = h.body and h.status >= 200 and h.status < 300 and h.bytes <= limit and h.json
  pure def best(r:Req):Offer = {id:"dae4e180-e2cb-49f4-bd91-6f3de3a0c3ca",utf16:36,asciiId:true,sell:r.sell.addr,buy:r.buy.addr,sold:r.amount.units,quoted:qAmount,grammar:true,usd:1880}
  pure def offers(r:Req):Set[List[Offer]] = { val o = best(r)
    Set([], [o], [o,o.with("grammar",false)], [o.with("grammar",false),o], [o.with("quoted",0)], [o.with("quoted",1)], [o.with("id","../evil").with("asciiId",false)], [o.with("utf16",121)], [o.with("usd",-1)], [o.with("sold",o.sold+1)]) }
  pure def quoteReplies(r:Req):Set[Reply] = offers(r).map(os=>{http:ok,offers:os}).union(exchanges.map(h=>{http:h,offers:[best(r)]}))
  pure def quoteError(r:Req,x:Reply):str = if (not(bounded(x.http))) "QuoteFailed" else if (x.offers.length()==0) "NoRoute" else {val o=x.offers.nth(0)
    if (not(o.grammar) or o.usd<0 or o.utf16<=0 or o.utf16>r.policy.ids) "InvalidQuote" else if(o.sell!=r.sell.addr or o.buy!=r.buy.addr or o.sold!=r.amount.units) "QuoteMismatch" else "ok" }
  pure def judgeQuote(st:State,h:RH,x:Reply):State = {val e=quoteError(h.v,x); val consumed=st.with("requests",st.requests.exclude(Set(h)))
    if(e!="ok") consumed.with("refused",consumed.refused.union(Set(e))) else consumed.with("quotes",consumed.quotes.union(Set({id:h.id,v:{req:h.v,first:x.offers.nth(0),reply:x}}))) }
  action PendingQuote_judge(self:RH,outcome:Reply):bool = all {s.requests.contains(self), s'=judgeQuote(s,self,outcome)}
  pure def effective(p:Policy,x:Slip):int = match x { DefaultSlip => p.defaultSlip | Explicit(n) => n }
  pure def kept(slippage:int,tolerance_bps:int):int = 10000-(slippage+9)/10-tolerance_bps
  pure def reviewed_min_buy_amount(quoted:int,slippage:int,tolerance_bps:int):Maybe = {val k=kept(slippage,tolerance_bps)
    if(quoted==0 or slippage<=0 or k<=0) Missing else Units((quoted/10000)*k+(quoted%10000)*k/10000) }
  action checkFloor(quoted:int,slippage:int,tolerance_bps:int):bool = all {reviewed_min_buy_amount(quoted,slippage,tolerance_bps)!=Missing,s'=s}
  pure def prepared(q:Quote,a:Account,x:Slip):Build = {val p=q.req.policy; val n=effective(p,x)
    {q:q,account:a,router:p.router,endpoint:p.api,slip:n,supplied:x,floor:match reviewed_min_buy_amount(q.first.quoted,n,p.tol) { Units(f) => f | Missing => 0 }} }
  action SwapQuote_prepare(self:QH,account:Account,slippage:Slip):bool = all {s.quotes.contains(self), account == self.v.req.owner, self.v.first.asciiId,
    effective(self.v.req.policy,slippage) > 0 and effective(self.v.req.policy,slippage) <= self.v.req.policy.maxSlip,
    reviewed_min_buy_amount(self.v.first.quoted,effective(self.v.req.policy,slippage),self.v.req.policy.tol)!=Missing,
    s'=s.with("serial",s.serial+1).with("builds",s.builds.union(Set({id:s.serial,v:prepared(self.v,account,slippage)}))) }
  pure def batches(b:Build):Set[List[Call]] = { val r=b.q.req; val route={sell:r.sell.addr,buy:r.buy.addr,sold:r.amount.units,beneficiary:b.account.addr,minimum:b.floor,fee:100}; val a={target:r.sell.addr,selector:"approve",spender:b.router,allowance:r.amount.units,route:route,layout:true,grammar:true,words:3}; val c=a.with("target",b.router).with("selector","multi_route_swap").with("words",12)
    Set([a,c],[c,a],[a,c.with("route",route.with("minimum",qAmount))],[a,c.with("route",route.with("fee",101))],[],[a],[c],[a,a,c],[a,c,c],[a,a,c,c,c],[a,c,a.with("selector","transfer")],[a.with("selector","increaseAllowance"),c],[a.with("target",r.buy.addr),c],[a.with("allowance",0),c],[a.with("spender",9),c],[a,c.with("grammar",false)],[a,c.with("words",2001)],[a,c.with("target",9)],[a,c.with("selector","other")],[a,c.with("layout",false)],[a,c.with("route",route.with("minimum",0))],[a,c.with("route",route.with("beneficiary",9))],[a,c.with("route",route.with("sell",0))],[a,c.with("route",route.with("buy",0))],[a,c.with("route",route.with("sold",0))]) }
  pure def buildReplies(b:Build):Set[Batch] = batches(b).map(cs=>{http:ok,net:b.account.net,calls:cs}).union(exchanges.map(h=>{http:h,net:b.account.net,calls:[]})).union(Set({http:ok,net:2,calls:[]}))
  pure def approval(c:Call):bool = Set("approve","increaseAllowance").contains(c.selector)
  pure def buildError(b:Build,x:Batch,poisoned:bool,sendLimit:int):str = { val r=b.q.req; val cs=x.calls; val aps=cs.select(c=>approval(c)); val swaps=cs.select(c=>not(approval(c)))
    if(not(bounded(x.http))) "BuildFailed" else if(x.net!=b.account.net or cs.length()==0 or cs.length()>r.policy.calls) "InvalidBuild" else if(cs.indices().exists(i=>not(cs.nth(i).grammar) or cs.nth(i).words>r.policy.data)) "InvalidCall"
    else if(aps.indices().exists(i=>aps.nth(i).selector!="approve" or aps.nth(i).target!=r.sell.addr or aps.nth(i).words!=3 or aps.nth(i).allowance!=r.amount.units or aps.nth(i).spender!=b.router)) "InvalidApproval"
    else if(aps.length()!=1) "ApprovalCount" else if(swaps.indices().exists(i=>swaps.nth(i).selector=="transfer")) "DirectTransfer" else if(swaps.length()==0) "NoSwapCall" else if(swaps.indices().exists(i=>swaps.nth(i).target!=b.router or swaps.nth(i).selector!="multi_route_swap")) "UnexpectedCall" else if(swaps.length()!=1) "MultipleSwapCalls" else {val c=swaps.nth(0); val t=c.route
    if(not(c.layout)) "UndecodableRoute" else if(t.sell!=r.sell.addr or t.buy!=r.buy.addr or t.sold!=r.amount.units or t.beneficiary!=b.account.addr) "RouteMismatch" else if(t.minimum<b.floor) "BelowMinimum" else if(t.fee>r.policy.fee) "FeeAboveCap" else if(poisoned or cs.length()>sendLimit) "InvokeRefused" else "ok" } }
  pure def freeze(b:Build,x:Batch,p:bool,n:int):Prep = {val t=x.calls.select(c=>not(approval(c))).nth(0).route
    {b:b,batch:x,route:t,minimum:t.minimum,lines:x.calls.foldl([], (ls,c)=>ls.append(if(c.selector=="multi_route_swap") "swap" else "allow")),known:Set(b.router),poisoned:p,sendLimit:n} }
  pure def judgeBuild(st:State,h:BH,x:Batch,p:bool,n:int):State = {val e=buildError(h.v,x,p,n); val consumed=st.with("builds",st.builds.exclude(Set(h)))
    if(e!="ok") consumed.with("refused",consumed.refused.union(Set(e))) else consumed.with("preps",consumed.preps.union(Set({id:h.id,v:freeze(h.v,x,p,n)}))) }
  action PendingBuild_judge(self:BH,outcome:Batch,context:bool,send_policy:int):bool = all {s.builds.contains(self),s'=judgeBuild(s,self,outcome,context,send_policy)}
  action SwapPreparation_into_invoke(self:PH,account:Account):bool = all {s.preps.contains(self),s'=s.with("preps",s.preps.exclude(Set(self))).with("claims",s.claims.union(Set({h:self,by:account,released:account==self.v.b.account})))}
  action PendingQuote_clone(self:RH):bool = all {s.requests.contains(self),s'=s.with("serial",s.serial+1).with("requests",s.requests.union(Set(self.with("id",s.serial))))}
  action SwapQuote_clone(self:QH):bool = all {s.quotes.contains(self),s'=s.with("serial",s.serial+1).with("quotes",s.quotes.union(Set(self.with("id",s.serial))))}
  action PendingBuild_clone(self:BH):bool = all {s.builds.contains(self),s'=s.with("serial",s.serial+1).with("builds",s.builds.union(Set(self.with("id",s.serial))))}
  pure def priced(q:Quote,p:Price):bool = p.fresh and p.values.get(q.req.sell.raw)>0 and p.values.get(q.req.buy.raw)>0
  pure def value_delta_percent(q:Quote,prices:Price):Delta = if(not(priced(q,prices))) Unverified else {val sell=q.req.amount.units*prices.values.get(q.req.sell.raw)*10^q.req.buy.decimals; val buy=q.first.quoted*prices.values.get(q.req.buy.raw)*10^q.req.sell.decimals; Percent(((buy-sell)*100,sell))}
  action checkPrice(self:QH,prices:Price):bool = all {s.quotes.contains(self),priced(self.v,prices),s'=s}
  pure val pricesDomain = Set(true,false).map(f=>Set(0,5,10).map(p=>{fresh:f,values:Map("ETH"->10,"STRK"->p,"padded ETH"->0)})).flatten()
  action start(prices:Price):bool = s'={feed:prices,serial:0,requests:Set(),quotes:Set(),builds:Set(),preps:Set(),claims:Set(),refused:Set(),tokenErrors:Set()}
  action init = { nondet p=pricesDomain.oneOf() start(p) }
  action step = any {
    any {
    // WalletCore::prepare_swap (bramble-core/src/send/swap.rs) resolves both IDs
    // from tokens.tracked(acting.network). Only resolved pairs reach PendingQuote_new.
    // The policy domain also exercises other Rust hosts; Bramble always uses wallet.
    nondet a=accounts.oneOf() nondet x=tokens.oneOf() all {x.tracked and x.net==a.net,nondet y=tokens.oneOf() all {y.tracked and y.net==a.net,nondet n=amounts.oneOf() nondet p=policies.oneOf() PendingQuote_new(a,x,y,n,p)}},
    nondet h=s.requests.oneOf() nondet replies=Set(quoteReplies(h.v),exchanges.map(http=>{http:http,offers:[best(h.v)]}),offers(h.v).map(os=>{http:ok,offers:os})).oneOf() nondet x=replies.oneOf() PendingQuote_judge(h,x),
    nondet h=s.quotes.oneOf() nondet a=accounts.oneOf() all {a==h.v.req.owner,nondet n=Set(DefaultSlip,Explicit(-1),Explicit(0),Explicit(501),Explicit(500),Explicit(5000),Explicit(20000)).oneOf() SwapQuote_prepare(h,a,n)},
    nondet h=s.builds.oneOf() nondet shapes=Set(buildReplies(h.v),batches(h.v).filter(cs=>cs.length()==2 and cs.nth(0).selector=="multi_route_swap").map(cs=>{http:ok,net:h.v.account.net,calls:cs}),batches(h.v).filter(cs=>cs.length()==2 and cs.nth(1).route.minimum==qAmount).map(cs=>{http:ok,net:h.v.account.net,calls:cs}),batches(h.v).filter(cs=>cs.length()==2 and cs.nth(1).route.fee==101).map(cs=>{http:ok,net:h.v.account.net,calls:cs}),batches(h.v).filter(cs=>cs.length()==1 and cs.nth(0).selector=="approve").map(cs=>{http:ok,net:h.v.account.net,calls:cs}),batches(h.v).filter(cs=>(cs.length()==2 and cs.nth(0).selector=="approve" and (cs.nth(1).route.minimum==0 or cs.nth(1).target==9 or cs.nth(1).selector=="other" or not(cs.nth(1).layout))) or (cs.length()==1 and cs.nth(0).selector=="multi_route_swap") or (cs.length()==3 and (cs.nth(1).selector=="approve" or cs.nth(2).selector=="transfer"))).map(cs=>{http:ok,net:h.v.account.net,calls:cs}).union(Set({http:ok,net:2,calls:[]})),batches(h.v).filter(cs=>cs.length()==2 and cs.nth(0).selector=="approve" and cs.nth(1).route.minimum==0).map(cs=>{http:ok,net:h.v.account.net,calls:cs})).oneOf() nondet x=shapes.oneOf() nondet review=Set({poison:false,limit:16},{poison:false,limit:1},{poison:true,limit:16}).oneOf() PendingBuild_judge(h,x,review.poison,review.limit),
    nondet h=s.preps.oneOf() nondet a=accounts.oneOf() SwapPreparation_into_invoke(h,a)
    }, any {
    nondet h=s.requests.oneOf() PendingQuote_clone(h), nondet h=s.quotes.oneOf() SwapQuote_clone(h), nondet h=s.builds.oneOf() PendingBuild_clone(h),
    nondet h=s.quotes.oneOf() nondet p=pricesDomain.oneOf() checkPrice(h,p),
    nondet q=Set(0,qAmount,maxU).oneOf() nondet n=Set(-1,0,500,501,100000).oneOf() nondet t=Set(1,9949,9950).oneOf() checkFloor(q,n,t)
    }
  }
  pure def summaries(p:Prep):List[str] = p.lines
  pure def min_buy_amount(p:Prep):int = p.minimum
  val frozen = s.preps.union(s.claims.map(c=>c.h)).map(h=>h.v)
  val built = s.builds.map(h=>h.v).union(frozen.map(p=>p.b))
  val judged = s.quotes.map(h=>h.v).union(built.map(b=>b.q))
  val requested = s.requests.map(h=>h.v).union(judged.map(q=>q.req))
  /// Feed failure is unverified, never a zero percent loss or an AVNU USD estimate.
  invariant independent_value:bool = judged.forall(q=>match value_delta_percent(q,s.feed) { Unverified => not(priced(q,s.feed)) | Percent(pair) => {val a=q.req.amount.units*s.feed.values.get(q.req.sell.raw); val b=q.first.quoted*s.feed.values.get(q.req.buy.raw); priced(q,s.feed) and pair._1*a==(b-a)*100*pair._2} })
  /// A request using another deployment or token spelling would misidentify the trade.
  invariant request_binding:bool = requested.forall(r=>r.policy.net==r.owner.net and r.endpoint==r.policy.api and r.sellParam==r.sell.raw and r.buyParam==r.buy.raw and acceptable(r.amount,r.sell))
  /// Substituting a later offer can change the pair, quantity or quote selected for review.
  invariant first_offer_bound:bool = judged.forall(q=>q.first==q.reply.offers.nth(0) and q.first.sold==q.req.amount.units and q.first.sell==q.req.sell.addr and q.first.buy==q.req.buy.addr and q.first.grammar and q.first.usd>=0 and q.first.utf16>0 and q.first.utf16<=q.req.policy.ids)
  /// An unbounded or failed exchange must not supply a reviewed object.
  invariant bounded_review:bool = judged.forall(q=>bounded(q.reply.http)) and frozen.forall(p=>bounded(p.batch.http) and p.batch.calls.length()<=p.b.q.req.policy.calls and p.batch.calls.indices().forall(i=>p.batch.calls.nth(i).words<=p.b.q.req.policy.data))
  /// A build against a different account, deployment or slippage could authorize a different trade.
  invariant build_binding:bool = built.forall(b=>b.account==b.q.req.owner and b.router==b.q.req.policy.router and b.endpoint==b.q.req.endpoint and b.slip==effective(b.q.req.policy,b.supplied) and b.slip<=b.q.req.policy.maxSlip and b.q.first.asciiId)
  /// A wrong floor can silently increase the loss authorized by the user.
  invariant reviewed_floor:bool = built.forall(b=>b.q.first.quoted>0 and b.floor==b.q.first.quoted*(10000-((b.slip+9)/10)-b.q.req.policy.tol)/10000)
  /// The approved spender and beneficiary must match the wallet's intent in the frozen calls.
  invariant reviewed_calls:bool = frozen.forall(p=>{val cs=p.batch.calls; val r=p.b.q.req; val a=cs.select(c=>c.selector=="approve"); val t=cs.select(c=>c.selector=="multi_route_swap"); cs.length()==2 and a.length()==1 and t.length()==1 and a.nth(0).target==r.sell.addr and a.nth(0).spender==p.b.router and a.nth(0).allowance==r.amount.units and t.nth(0).target==p.b.router and t.nth(0).layout and t.nth(0).route==p.route and p.route.sell==r.sell.addr and p.route.sold==r.amount.units and p.route.buy==r.buy.addr and p.route.beneficiary==r.owner.addr and min_buy_amount(p)==t.nth(0).route.minimum and p.minimum>=p.b.floor})
  /// A poisoned payment or wrong network must not escape independent batch review.
  invariant batch_review:bool = frozen.forall(p=>not(p.poisoned) and p.batch.net==p.b.account.net and p.batch.calls.length()<=p.sendLimit and p.known==Set(p.b.q.req.policy.router) and p.batch.calls.indices().forall(i=>p.batch.calls.nth(i).grammar))
  /// Misordered review lines would describe a different invocation.
  invariant ordered_review:bool = frozen.forall(p=>summaries(p).length()==p.batch.calls.length() and p.lines.indices().forall(i=>(p.lines.nth(i)=="allow")== (p.batch.calls.nth(i).selector=="approve")))
  /// A token address that is not a nonzero felt (grouped as address 0) must never reach a request.
  invariant felt_tokens:bool = requested.forall(r=>r.sell.addr!=0 and r.buy.addr!=0)
    and s.tokenErrors.forall(e=>(e._1==0 or e._2==0) and e._3=="TokenUnavailable" and s.refused.contains(e._3))
  /// PendingQuote::new returned TokenUnavailable because the sell or buy token address did not parse as a nonzero felt.
  observation refusedTokenUnavailable:bool = s.refused.contains("TokenUnavailable")
    and s.tokenErrors.exists(e => (e._1 == 0 or e._2 == 0) and e._3 == "TokenUnavailable")
  /// A build whose quote id leaves [A-Za-z0-9-] or whose slippage leaves (0, max] must have been refused.
  invariant prepare_request:bool = built.forall(b=>b.q.first.asciiId and b.slip>0 and b.slip<=b.q.req.policy.maxSlip)
  /// A consumed preparation cannot be presented again or released to another owner.
  invariant release_binding:bool = s.claims.forall(c=>not(s.preps.contains(c.h)) and (c.released==(c.by==c.h.v.b.q.req.owner)) and s.claims.filter(d=>d.h.id==c.h.id).size()==1)
  /// AVNU returned a zero quote, not a basis for a build.
  observation zero_quote:bool = judged.exists(q=>q.first.quoted==0)
  /// An ID admitted at quote time cannot be sent in a build.
  observation quote_only_id:bool = judged.exists(q=>not(q.first.asciiId))
  /// A usable response overrode the host timeout flag.
  observation timeout_ignored:bool = judged.exists(q=>q.reply.http.timedOut)
  /// The URL retained a noncanonical token spelling.
  observation retained_spelling:bool = requested.exists(r=>r.sellParam=="padded ETH")
  /// A nonzero quote rounded down to a zero floor.
  observation rounded_zero:bool = built.exists(b=>b.floor==0)
  /// The swap was admitted before the approval.
  observation reversed_order:bool = frozen.exists(p=>p.lines.nth(0)=="swap")
  /// AVNU promised a stronger minimum than the required floor.
  observation stronger_minimum:bool = frozen.exists(p=>p.minimum>p.b.floor)
  /// Two independently consumable build handles retain the same quote.
  observation parallel_builds:bool = s.builds.exists(h=>s.builds.exists(k=>k.id!=h.id and k.v.q==h.v.q))
  /// Account mismatch consumed a reviewed batch.
  observation destroyed_on_mismatch:bool = s.claims.exists(c=>not(c.released))
  /// A frozen invocation was released.
  observation released:bool = s.claims.exists(c=>c.released)
  /// A consumed handle ended in NoRoute.
  observation refusedNoRoute:bool = s.refused.contains("NoRoute")
  /// A consumed handle ended in InvalidQuote.
  observation refusedInvalidQuote:bool = s.refused.contains("InvalidQuote")
  /// A consumed handle ended in QuoteMismatch.
  observation refusedQuoteMismatch:bool = s.refused.contains("QuoteMismatch")
  /// A consumed handle ended in QuoteFailed.
  observation refusedQuoteFailed:bool = s.refused.contains("QuoteFailed")
  /// A consumed handle ended in BuildFailed.
  observation refusedBuildFailed:bool = s.refused.contains("BuildFailed")
  /// A consumed handle ended in InvalidBuild.
  observation refusedInvalidBuild:bool = s.refused.contains("InvalidBuild")
  /// A consumed handle ended in InvalidCall.
  observation refusedInvalidCall:bool = s.refused.contains("InvalidCall")
  /// A consumed handle ended in InvalidApproval.
  observation refusedInvalidApproval:bool = s.refused.contains("InvalidApproval")
  /// A consumed handle ended in ApprovalCount.
  observation refusedApprovalCount:bool = s.refused.contains("ApprovalCount")
  /// A consumed handle ended in DirectTransfer.
  observation refusedDirectTransfer:bool = s.refused.contains("DirectTransfer")
  /// A consumed handle ended in NoSwapCall.
  observation refusedNoSwapCall:bool = s.refused.contains("NoSwapCall")
  /// A consumed handle ended in UnexpectedCall.
  observation refusedUnexpectedCall:bool = s.refused.contains("UnexpectedCall")
  /// A consumed handle ended in UndecodableRoute.
  observation refusedUndecodableRoute:bool = s.refused.contains("UndecodableRoute")
  /// A consumed handle ended in RouteMismatch.
  observation refusedRouteMismatch:bool = s.refused.contains("RouteMismatch")
  /// A consumed handle ended in BelowMinimum.
  observation refusedBelowMinimum:bool = s.refused.contains("BelowMinimum")
  /// A consumed handle ended in FeeAboveCap.
  observation refusedFeeAboveCap:bool = s.refused.contains("FeeAboveCap")
  /// A consumed handle ended in InvokeRefused.
  observation refusedInvokeRefused:bool = s.refused.contains("InvokeRefused")

  /// WalletCore::prepare_swap (crates/bramble-core/src/send/swap.rs) resolves BOTH IDs via tokens.tracked(acting.network) before PendingQuote::new. This is a caller precondition, not a guard in the generic constructor.
  invariant bramble_tokens:bool = requested.forall(r=>r.sell.tracked and r.sell.net==r.owner.net and r.buy.tracked and r.buy.net==r.owner.net)

  /// Generic builds respect the caller's cap. WalletCore::prepare_swap always passes SWAP_POLICY (crates/bramble-core/src/swap.rs), with a 100 bps ceiling. Other policies exercise the generic API only.
  invariant fee_cap:bool = frozen.forall(p=>p.route.fee<=p.b.q.req.policy.fee and (p.b.q.req.policy==wallet implies p.route.fee<=100))
}
