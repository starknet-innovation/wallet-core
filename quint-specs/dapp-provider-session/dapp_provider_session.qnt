module dapp_provider_session {
  // Interned site, account and network identities; transport values classify validator results.
  type Grant = (int,int)
  type Selection = Vault | Multi(int)
  type Wallet = {active:int, network:int, unlocked:bool, epoch:int, grants:Set[Grant], side:Set[Grant], selected:Selection, readable:bool, writable:bool, sideWrite:bool, threshold:int, starkPair:bool, ledger:bool, trusted:bool, lease:int}
  type Job = {key:int, site:int, kind:str, stage:str, account:int, net:int, born:int, epoch:int, reviewed:int, rpc:int, tracked:bool, target:int, threshold:int, wait:List[(int,str)]}
  type State = {jobs:Set[Job], next:int, clock:int, wallet:Wallet, tokens:Set[(int,int)], feed:Set[int], cache:Set[int], fetched:int, fetch:bool, seen:int -> int, outcome:str, code:int, method:str, version:List[str], signed:Set[int], approved:Set[int], unsafe:bool, restarted:bool, baseLease:int, passive:bool, listing:List[(int,bool)], listedBlocked:Set[int], listedSites:int -> int, noMatch:bool, before:Set[Grant], hadRead:bool, answered:bool, viewed:Set[Grant], selection:Selection, wall:int, warnings:int -> str, priorSeen:int -> int, nav:int, navBlocked:bool, validCall:bool,balance:int,collisions:Set[int],removed:Set[int],ttlAtClaim:int,report:List[(int,str)],batch:List[(int,str)],authFault:bool}
  var s:State
  pure val initialWallet:Wallet = {active:1,network:1,unlocked:true,epoch:0,grants:Set((1,1)),side:Set(),selected:Vault,readable:true,writable:true,sideWrite:true,threshold:1,starkPair:true,ledger:false,trusted:true,lease:0}
  pure def fresh(wallet:Wallet,tokens:Set[(int,int)]):State = {jobs:Set(),next:1,clock:0,wallet:wallet,tokens:tokens,feed:Set(),cache:Set(),fetched:0,fetch:false,seen:Map(),outcome:"",code:0,method:"",version:[],signed:Set(),approved:Set(),unsafe:false,restarted:false,baseLease:0,passive:false,listing:[],listedBlocked:Set(),listedSites:Map(),noMatch:false,before:Set(),hadRead:false,answered:false,viewed:Set(),selection:Vault,wall:0,warnings:Map(),priorSeen:Map(),nav:1,navBlocked:false,validCall:false,balance:0,collisions:Set(),removed:Set(),ttlAtClaim:0,report:[],batch:[],authFault:false}
  action start(wallet:Wallet,tokens:Set[(int,int)]):bool = s'=fresh(wallet,tokens)
  action init = {nondet w=Set(initialWallet,{...initialWallet,starkPair:false},{...initialWallet,ledger:true}).oneOf() nondet tokens=Set(Set(),Set((1,1),(1,2),(1,0))).oneOf() start(w,tokens)}
  action DappSession_new(wallet:Wallet,tokens:Set[(int,int)]):bool = s' = {...fresh(wallet,tokens),cache:s.cache,fetched:s.fetched,seen:s.seen,restarted:true}
  pure def base(x:State):State = {...x,restarted:false,passive:false,noMatch:false,answered:false,method:"",outcome:"",removed:Set()}
  pure def blocked(x:State,origin:int):bool = origin > 0 and (origin == 52 or x.feed.contains(origin))
  pure def account(w:Wallet):int = match w.selected { Vault => w.active | Multi(i) => i }
  pure def connected_sites(w:Wallet):Set[Grant] = w.grants.union(if(w.readable) w.side else Set())
  pure def granted(w:Wallet,o:int):bool = w.unlocked and w.readable and (match w.selected { Vault => w.grants.contains((o,w.active)) | Multi(i) => w.side.contains((o,i)) })
  pure def selected_multisig(w:Wallet):Selection = w.selected
  action listSites = all {s.wallet.unlocked,s' = {...base(s),passive:true,baseLease:s.wallet.lease,viewed:connected_sites(s.wallet)}}
  action selectionQuery = all {s.wallet.unlocked,s.wallet.readable,s'={...base(s),selection:selected_multisig(s.wallet)}}
  pure def queued(j:Job):bool = Set("card","owner").contains(j.stage)
  pure def live(x:State,j:Job):bool = queued(j) and x.clock-j.born < 300000
  pure def expire(x:State):State = {...x,jobs:x.jobs.map(j=>if(queued(j) and not(live(x,j))) {...j,stage:"dropped"} else j)}
  pure def putJob(x:State,j:Job):State = {...x,jobs:x.jobs.filter(k=>k.key!=j.key).union(Set(j))}
  pure def endJob(x:State,j:Job,msg:str):State = {...x,jobs:x.jobs.exclude(Set(j)),batch:j.wait,report:j.wait.foldl([], (acc,w)=>acc.append((w._1,if(msg=="connected") (if(w._2=="mcConnect") "view" else "addresses") else msg))),outcome:msg}
  pure def ids(j:Job):Set[int] = j.wait.indices().map(i=>j.wait.nth(i)._1)
  pure def uniqueRequest(x:State,r:int):bool = not(x.collisions.contains(r)) and x.jobs.forall(j=>not(ids(j).contains(r)))
  pure def uniqueOwners(x:State,rs:Set[int]):bool = rs.intersect(x.collisions).size()==0 and rs.forall(r=>x.jobs.filter(j=>ids(j).contains(r)).map(j=>j.site).size()<=1)
  pure def read_page_request(method:str,params:int):str = if(params<0 or (method=="mcConnect" and params!=0)) "invalid" else if(method=="mcConnect") "connect" else method
  // Only used after a successful lookup; each lookup key identifies one job.
  pure def found(js:Set[Job]):Job = js.fold({key:0,site:0,kind:"",stage:"",account:0,net:0,born:0,epoch:0,reviewed:0,rpc:0,tracked:false,target:0,threshold:0,wait:[]},(_,j)=>j)
  pure def enqueue(prior:State,j:Job):State = {
    val x=expire(prior); val q=x.jobs.filter(k=>live(x,k)); val same=q.filter(k=>k.site==j.site and k.kind==j.kind and k.target==j.target and k.net==j.net and Set("connect","switch","watch","nft").contains(k.kind));
    if(same.size()>0) {val k=found(same); if(k.wait.length()+j.wait.length()>8) {...x,outcome:"full"} else putJob(x,{...k,wait:k.wait.concat(j.wait)})}
    else if(q.filter(k=>k.site==j.site).size()>=5) {...x,outcome:"full"} else if(q.size()>=50) {val victims=q.filter(k=>q.filter(a=>a.site==k.site).size()>1); if(victims.size()==0) {...x,outcome:"full"} else {val oldest=victims.fold(x.next,(acc,k)=>if(k.key<acc) k.key else acc); val moved=stage(x,found(victims.filter(k=>k.key==oldest)),"dropped"); putJob({...moved,next:x.next+1},j)}} else putJob({...x,next:x.next+1},j)
  }
  pure def requestResult(x:State,origin:int,method:str,params:int,shown:int,request_id:int):State = {
    val w=x.wallet; val k=read_page_request(method,params); val net=if(w.unlocked) w.network else shown;
    val j={key:x.next,site:origin,kind:k,stage:"card",account:account(w),net:net,born:x.clock,epoch:w.epoch,reviewed:account(w),rpc:1,tracked:false,target:if(Set("watch","nft","switch").contains(k)) params else 0,threshold:w.threshold,wait:[(request_id,method)]};
    if(origin==0 or k=="invalid") {...x,code:114} else if(k=="api") {...x,version:["0.10.5"]} else if(Set("declare","unsupported").contains(k) or blocked(x,origin)) {...x,code:163}
    else if(k=="connect" and granted(w,origin)) {...x,outcome:"granted"}
    else if(not(Set("watch","nft","connect").contains(k)) and not(granted(w,origin))) {...x,code:163}
    else if(k=="deployment" or (k=="watch" and not(x.jobs.exists(a=>live(x,a) and a.kind==k and a.site==origin and a.net==net and a.target==params)))) {val reads=x.jobs.filter(a=>a.stage=="rpc"); if(reads.size()>=50 or reads.filter(a=>a.site==origin).size()>=5) {...x,code:163} else putJob({...x,next:x.next+1},{...j,stage:"rpc"})}
    else if(k=="switch" and params==net and w.selected==Vault) {...x,outcome:"current"}
    else if((k=="strk" and w.selected!=Vault) or (k=="sign" and w.selected!=Vault and w.threshold!=1)) {...x,code:163} else enqueue(x,j)
  }
  action DappSession_request(origin:int,method:str,params:int,shown:int,request_id:int):bool = all {uniqueRequest(s,request_id),s'=requestResult({...expire(base(s)),method:method,validCall:origin!=0 and read_page_request(method,params)!="invalid",code:0},origin,method,params,shown,request_id)}
  pure def listed(x:State):List[(int,bool)] = range(1,x.next).foldl(List(),(acc,i)=>{val a=x.jobs.filter(j=>live(x,j) and j.stage=="card" and j.key==i); if(a.size()==0) acc else acc.append((i,blocked(x,found(a).site)))})
  action DappSession_pending_approvals(now_ms:int):bool = s'={...expire(base(s)),listing:listed(s),wall:now_ms,priorSeen:s.seen,warnings:s.jobs.map(j=>(j.site,if(not(s.seen.keys().contains(j.site))) "first" else if(now_ms-s.seen.get(j.site)<86400000) "recent" else "known")).setToMap(),listedSites:s.jobs.map(j=>(j.key,j.site)).setToMap(),listedBlocked:s.feed.union(Set(52))}
  action DappSession_settle_expired = {val x=expire(base(s)); val dropped=x.jobs.filter(j=>j.stage=="dropped"); s'={...x,jobs:x.jobs.exclude(dropped),outcome:if(dropped.size()>0) "expired" else ""}}
  pure def withdraw(x:State,rs:Set[int]):State = {...x,removed:rs,jobs:x.jobs.filter(j=>ids(j).intersect(rs).size()==0 or ids(j).exclude(rs).size()>0).map(j=>{...j,wait:j.wait.select(w=>not(rs.contains(w._1)))})}
  action DappSession_withdraw(request_ids:Set[int]):bool = all {uniqueOwners(s,request_ids),s'=withdraw(base(s),request_ids)}
  pure def byKey(x:State,i:int):Set[Job] = x.jobs.filter(j=>j.key==i)
  pure def claimable(x:State,i:int,k:str):bool = byKey(x,i).exists(j=>live(x,j) and (k=="deny" or (j.kind==k and j.stage=="card")))
  pure def authorized(x:State,j:Job):bool = granted(x.wallet,j.site) and not(blocked(x,j.site)) and j.account==account(x.wallet) and j.net==x.wallet.network
  pure def stage(x:State,j:Job,k:str):State = putJob(x,{...j,stage:k})
  pure def signDone(x:State,j:Job):State = {...endJob(x,j,"signature"),signed:x.signed.union(Set(j.key)),authFault:x.authFault or not(eligible(x,j))}
  pure def approve(x:State,j:Job,k:str,review:int,wall:int):State = {
    val w=x.wallet; val b=blocked(x,j.site); val a={...x,ttlAtClaim:x.clock-j.born,seen:if(x.seen.keys().contains(j.site)) x.seen else x.seen.put(j.site,wall),approved:if(k=="sign") x.approved.union(Set(j.key)) else x.approved,passive:k=="nft",baseLease:w.lease};
    val ok=not(b) and w.unlocked and review==account(w); val refusal=endJob(a,j,"refused"); val success={...a,unsafe:a.unsafe or b};
    if(k=="deny") endJob(a,j,if(j.kind=="watch" and j.tracked) "trackedNotice" else "denied")
    else if(k=="connect") {val g=Set((j.site,review)); if(not(ok and w.readable and (if(w.selected==Vault) w.writable else w.sideWrite))) refusal else {...endJob(success,j,"connected"),wallet:if(w.selected==Vault) {...w,grants:w.grants.union(g),lease:w.lease+1} else {...w,side:w.side.union(g),lease:w.lease+1}}}
    else if(k=="watch") {if(b or not(j.tracked or w.writable)) refusal else {...endJob(success,j,"tracked"),tokens:x.tokens.union(Set((j.net,j.target)))}}
    else if(k=="nft") {if(not(b) and w.unlocked and review==w.active and j.net==w.network) putJob(success,{...j,stage:"owner",epoch:w.epoch,reviewed:review}) else refusal}
    else if(k=="sign") {if(not(w.unlocked)) refusal else {val reviewed={...j,reviewed:review};if(w.selected!=Vault or not(w.starkPair)) putJob(a,{...reviewed,stage:"signRead"}) else if(not(eligible(a,reviewed) and w.trusted)) refusal else if(w.ledger) putJob(a,{...reviewed,stage:"device",epoch:w.epoch}) else signDone(a,reviewed)}}
    else if(not(authorized(x,j))) refusal
    else if(k=="switch") {val moved={...endJob(success,j,"switched"),wallet:{...w,network:j.target,active:j.target}}; if(granted(moved.wallet,j.site)) moved else enqueue(moved,{...j,key:x.next,kind:"connect",target:0,net:j.target,wait:[]})}
    else if(k=="strk") {if(j.epoch==w.epoch) stage(success,j,"privacy") else refusal}
    else if(w.trusted and j.threshold==w.threshold) stage(success,j,if(w.selected!=Vault and w.threshold>1) "authority" else "plan") else refusal
  }
  pure def job(x:State,id:int):Job = found(byKey(x,id))
  pure def atStage(x:State,id:int,stages:Set[str]):bool = byKey(x,id).exists(j=>stages.contains(j.stage))
  action DappSession_deny(approval_id:int,now_ms:int):bool = all {claimable(s,approval_id,"deny"),s'=approve(base(s),job(s,approval_id),"deny",account(s.wallet),now_ms)}
  action DappSession_approve_connect(approval_id:int,reviewed_account_id:int,now_ms:int):bool = all {claimable(s,approval_id,"connect"),s'=approve(base(s),job(s,approval_id),"connect",reviewed_account_id,now_ms)}
  action DappSession_approve_switch_chain(approval_id:int,now_ms:int):bool = all {claimable(s,approval_id,"switch"),s'=approve(base(s),job(s,approval_id),"switch",account(s.wallet),now_ms)}
  action DappSession_approve_watch_asset(approval_id:int,now_ms:int):bool = all {claimable(s,approval_id,"watch"),s'=approve(base(s),job(s,approval_id),"watch",account(s.wallet),now_ms)}
  action DappSession_approve_watch_nft(approval_id:int,reviewed_account_id:int,now_ms:int):bool = all {claimable(s,approval_id,"nft"),s'=approve(base(s),job(s,approval_id),"nft",reviewed_account_id,now_ms)}
  action DappSession_approve_sign_typed_data(approval_id:int,reviewed_account_id:int,now_ms:int):bool = all {claimable(s,approval_id,"sign"),s'=approve(base(s),job(s,approval_id),"sign",reviewed_account_id,now_ms)}
  action DappSession_approve_strk20(approval_id:int,now_ms:int):bool = all {claimable(s,approval_id,"strk"),s'=approve(base(s),job(s,approval_id),"strk",account(s.wallet),now_ms)}
  action DappSession_approve_invoke(approval_id:int,fee_balance:int,now_ms:int):bool = all {claimable(s,approval_id,"invoke"),s'={...approve(base(s),job(s,approval_id),"invoke",account(s.wallet),now_ms),balance:fee_balance}}
  pure def readsFor(x:State,id:int):Set[Job] = x.jobs.filter(j=>j.stage=="rpc" and ids(j).contains(id))
  pure def response(x:State,j:Job,responses:int):State = {
    val a=endJob(x,j,"refused"); if(responses!=1 or blocked(x,j.site)) a else if(j.kind=="watch") enqueue(a,{...j,key:a.next,born:x.clock,stage:"card",tracked:x.tokens.contains((j.net,j.target))}) else if(authorized(x,j)) {...a,outcome:"deployment"} else a }
  action DappSession_answer_read(request_id:int,responses:int):bool = all {readsFor(s,request_id).size()>0,s'={...response(base(s),found(readsFor(s,request_id)),responses),answered:true,hadRead:readsFor(s,request_id).size()>0}}
  pure def revoked(x:State,o:int,id:int):State = {val w=x.wallet;val g=w.grants.filter(p=>p._1!=o or (id!=0 and id!=p._2));val h=w.side.filter(p=>p._1!=o or (id!=0 and id!=p._2));val ok=g==w.grants or w.writable;val sideOK=w.readable and (w.sideWrite or h==w.side);{...x,noMatch:g==w.grants and h==w.side,before:w.grants.union(w.side),outcome:if(ok and not(sideOK) and g!=w.grants) "partial" else "revoke",wallet:{...w,lease:w.lease+1,grants:if(ok) g else w.grants,side:if(ok and sideOK) h else w.side}}}
  action DappSession_revoke_origin(origin:int,account_id:int):bool = all {origin>0,account_id>=0,s.wallet.unlocked,s'=revoked(base(s),origin,account_id)}
  action WalletCore_set_selected_multisig(multisig_id:Selection):bool = all {s.wallet.unlocked,s.wallet.sideWrite,multisig_id==Vault or (s.wallet.readable and multisig_id==Multi(3)),s'={...base(s),wallet:{...s.wallet,selected:multisig_id,lease:s.wallet.lease+1,readable:true,side:if(s.wallet.readable) s.wallet.side else Set()}}}
  action forget(multisig_id:int):bool = all {s.wallet.unlocked,s.wallet.sideWrite,s'={...base(s),wallet:{...s.wallet,readable:true,side:if(s.wallet.readable) s.wallet.side.filter(g=>g._2!=multisig_id) else Set(),selected:if(not(s.wallet.readable) or s.wallet.selected==Multi(multisig_id)) Vault else s.wallet.selected}}}
  pure def eligible(x:State,j:Job):bool = authorized(x,j) and j.reviewed==j.account and (x.wallet.selected==Vault or x.wallet.threshold==1)
  pure def signReply(x:State,j:Job,id:int,body:int):State = if(id!=j.rpc or body<0) endJob(x,j,"refused") else if(body==0) putJob(x,{...j,rpc:j.rpc+1}) else if(not(eligible(x,j) and x.wallet.trusted)) endJob(x,j,"refused") else if(x.wallet.ledger) putJob(x,{...j,stage:"device",epoch:x.wallet.epoch}) else signDone(x,j)
  action DappSession_answer_sign_read(approval_id:int,id:int,body:int):bool = all {atStage(s,approval_id,Set("signRead")),s'=signReply(base(s),job(s,approval_id),id,body)}
  pure def deviceStep(x:State,j:Job,op:str,reply:int):State = if(op=="cancel" or x.wallet.epoch!=j.epoch or not(x.wallet.unlocked)) endJob(x,j,"refused") else if(op=="retry") stage(x,j,"device") else if(reply==0) stage(x,j,"retry") else if(op=="reply" and reply==2 and eligible(x,j)) signDone(x,j) else if(op=="reply" and reply==1) stage(x,j,"device") else endJob(x,j,"refused")
  action device(approval_id:int,op:str,reply:int):bool = all {atStage(s,approval_id,Set("retry","device")),s'=deviceStep(base(s),job(s,approval_id),op,reply)}
  action DappSession_propose_invoke(approval_id:int,read:int):bool = all {atStage(s,approval_id,Set("authority")),val j=job(s,approval_id) s'=if(read==1 and authorized(s,j) and j.threshold==s.wallet.threshold) stage(base(s),j,"proposal") else endJob(base(s),j,"refused")}
  action hostPlan(approval_id:int,result:str):bool = all {atStage(s,approval_id,Set("plan","proposal")),val j=job(s,approval_id) s'=stage(base(s),j,if(result=="closed" or not(authorized(s,j))) "closed" else if(j.stage=="proposal") "saved" else "submitted")}
  action DappSession_settle_invoke(approval_id:int):bool = all {atStage(s,approval_id,Set("saved","closed","submitted")),val j=job(s,approval_id) s'=endJob(base(s),j,j.stage)}
  action privacy(approval_id:int,op:str,reply:int):bool = all {atStage(s,approval_id,Set("privacy","dispatch")),val j=job(s,approval_id) s'=if(op=="cancel" or not(authorized(s,j)) or j.epoch!=s.wallet.epoch or reply<0) endJob(base(s),j,if(j.stage=="dispatch") "unknown" else "refused") else if(reply==0) stage(base(s),j,"dispatch") else endJob(base(s),j,"shared")}
  action DappSession_answer_watch_nft_read(approval_id:int,reply:(int,int),has_next_endpoint:bool):bool = all {atStage(s,approval_id,Set("owner")),val j=job(s,approval_id) all {live(s,j),reply._1==j.rpc,val a={...base(s),passive:true,baseLease:s.wallet.lease} s'=if(blocked(s,j.site) or not(s.wallet.unlocked) or s.wallet.epoch!=j.epoch or s.wallet.active!=j.reviewed or s.wallet.network!=j.net) endJob(a,j,"refused") else if(reply._2==0 or (reply._2<0 and has_next_endpoint)) putJob(a,{...j,rpc:j.rpc+1}) else endJob(a,j,if(reply._2==1 and s.wallet.writable) "watched" else "refused")}}
  action DappSession_refresh_phishing_feed(now_ms:int):bool = s'={...base(s),feed:s.cache,fetch:s.fetched==0 or now_ms-s.fetched>=21600000}
  action DappSession_answer_phishing_feed(outcome:int,now_ms:int):bool = s'=if(outcome<0) base(s) else {...base(s),cache:Set(outcome),feed:Set(outcome),fetched:now_ms,fetch:false}
  action navigate(origin:int):bool = s'={...base(s),nav:origin,navBlocked:blocked(s,origin)}
  /// Unparseable navigation input is not a phishing match.
  invariant unreadable_not_blocked:bool = s.nav!=0 or not(s.navBlocked)
  action pageCollision(r:int):bool = s'={...base(s),collisions:if(s.collisions.contains(r)) s.collisions.exclude(Set(r)) else s.collisions.union(Set(r))}
  /// Withdrawal leaves no work that could later settle the removed IDs.
  invariant withdrawal_detaches_requests:bool = s.jobs.forall(j=>ids(j).intersect(s.removed).size()==0)
  /// Page results preserve the original order, IDs and requested connect shape.
  invariant waiter_replies_correspond:bool = s.batch.length()==s.report.length() and s.report.indices().forall(i=>{val w=s.batch.nth(i); val r=s.report.nth(i); r._1==w._1 and (s.outcome!="connected" or r._2==(if(w._2=="mcConnect") "view" else "addresses"))})
  /// Expired approval cards cannot grant or trigger work.
  invariant claim_before_expiry:bool = s.ttlAtClaim<300000
  /// A completed signature cannot use lost or changed authority.
  invariant signature_authority_current:bool = not(s.authFault)
  action tick(delta:int):bool = s'={...base(s),clock:s.clock+delta}
  action context(w:Wallet):bool = s'={...base(s),wallet:w}
  /// A completed signature must have a matching person-approved card.
  invariant approval_precedes_signature:bool = s.signed.subseteq(s.approved)
  /// A well-formed declare call cannot be admitted on mobile.
  invariant declare_refused:bool = s.method!="declare" or not(s.validCall) or s.code==163
  /// Passive wallet inspection must not extend an unlocked session.
  invariant passive_keeps_lease:bool = not(s.passive) or s.baseLease==s.wallet.lease
  /// An unrelated revocation must preserve access.
  invariant unrelated_access_preserved:bool = not(s.noMatch) or s.before==s.wallet.grants.union(s.wallet.side)
  /// A blocked page must not obtain approval.
  invariant blocked_not_approved:bool = not(s.unsafe)
  /// Queue pressure cannot exceed the card or waiter limits.
  invariant queue_bounded:bool = {val q=s.jobs.filter(j=>queued(j));q.size()<=50 and q.forall(j=>j.wait.length()<=8 and q.filter(h=>h.site==j.site).size()<=5)}
  /// A restart must not resurrect approvals.
  invariant restart_empty:bool = not(s.restarted) or s.jobs.size()==0
  /// Host responses cannot complete absent reads.
  invariant outstanding_read_required:bool = not(s.answered) or s.hadRead
  /// Cards must be presented oldest first and reflect the site's blocking status at listing time.
  invariant review_order_and_warning:bool = s.listing.indices().forall(i=>{val e=s.listing.nth(i); (i==0 or s.listing.nth(i-1)._1<e._1) and e._2==s.listedBlocked.contains(s.listedSites.get(e._1)) and (val o=s.listedSites.get(e._1) s.warnings.get(o)==(if(not(s.priorSeen.keys().contains(o))) "first" else if(s.wall-s.priorSeen.get(o)<86400000) "recent" else "known"))})
  /// Version negotiation must advertise only the stable wallet API.
  invariant stable_version:bool = s.method!="api" or not(s.validCall) or s.version==["0.10.5"]
  /// Several callers share one decision.
  observation shared_card:bool = s.jobs.exists(j=>j.wait.length()>1)
  /// A reviewed connection is persisted.
  observation access_granted:bool = s.outcome=="connected"
  /// Token metadata is outstanding.
  observation pending_metadata:bool = s.jobs.exists(j=>j.kind=="watch" and j.stage=="rpc")
  /// A hidden NFT card holds its ownership read.
  observation owner_pending:bool = s.jobs.exists(j=>j.stage=="owner")
  /// A software or device signing continuation has returned a signature.
  observation signature_returned:bool = s.signed.size()>0
  /// A claimed invoke has a host-driven transaction plan.
  observation plan_open:bool = s.jobs.exists(j=>j.stage=="plan")
  /// Denial of an already-tracked notice settled as success.
  observation tracked_notice_denied:bool = s.outcome=="trackedNotice"
  /// The timer drained expired cards.
  observation expired_refusal:bool = s.outcome=="expired"
  /// A person refused a waiting card.
  observation denied_card:bool = s.outcome=="denied"
  /// Vault revocation committed before side-file failure.
  observation partial_revoke:bool = s.outcome=="partial"
  action step = any {
    nondet r=0.to(51).oneOf() all {uniqueRequest(s,r),nondet o=0.to(52).oneOf() nondet m=Set("connect","mcConnect","sign","watch","nft","strk","switch","deployment","invoke","api","declare","unsupported").oneOf() nondet p=(-1).to(2).oneOf() nondet n=1.to(2).oneOf() DappSession_request(o,m,p,n,r)},
    nondet r=Set(0,1,2,3,7,9,99,100).oneOf() all {uniqueRequest(s,r),nondet m=Set("connect","mcConnect").oneOf() nondet o=0.to(52).oneOf() nondet p=Set(-1,0,1).oneOf() nondet n=1.to(2).oneOf() DappSession_request(o,m,p,n,r)},
    nondet o=s.wallet.grants.map(g=>g._1).union(Set(0,1,2)).oneOf() nondet m=Set("sign","invoke","strk","watch").oneOf() nondet p=(-1).to(2).oneOf() nondet n=1.to(2).oneOf() nondet r=0.to(10).oneOf() DappSession_request(o,m,p,n,r),
    all {s.jobs.exists(j=>live(s,j) and j.stage=="card"),nondet i=s.jobs.map(j=>j.key).union(Set(0)).oneOf() all {byKey(s,i).size()>0,nondet t=Set(0,1800000000000).oneOf() nondet r=Set(1,2,3,account(s.wallet)).oneOf() any {DappSession_approve_sign_typed_data(i,r,t),DappSession_approve_connect(i,r,t),DappSession_approve_watch_nft(i,r,t),DappSession_approve_watch_asset(i,t),DappSession_approve_strk20(i,t),nondet f=Set(-1,0,10000000000000000000).oneOf() DappSession_approve_invoke(i,f,t)}}},
    all {s.jobs.exists(j=>j.stage=="rpc"),nondet r=s.jobs.filter(j=>j.stage=="rpc").fold(Set(99),(acc,j)=>acc.union(ids(j))).oneOf() all {readsFor(s,r).size()>0,nondet b=Set(-1,0,1).oneOf() DappSession_answer_read(r,b)}},
    all {s.jobs.exists(j=>live(s,j)),nondet i=s.jobs.map(j=>j.key).union(Set(0)).oneOf() all {claimable(s,i,"deny"),nondet t=Set(0,1800000000000).oneOf() DappSession_deny(i,t)}},
    all {s.jobs.exists(j=>live(s,j)),nondet o=s.jobs.map(j=>j.site).union(Set(0,1,2)).oneOf() nondet m=s.jobs.map(j=>j.kind).union(Set("connect","mcConnect")).oneOf() nondet p=(-1).to(2).oneOf() nondet n=1.to(2).oneOf() nondet r=0.to(10).oneOf() DappSession_request(o,m,p,n,r)},
    all {s.jobs.size()>0,nondet i=s.jobs.map(j=>j.key).union(Set(0,s.next)).oneOf() all {byKey(s,i).size()>0,val j=job(s,i) any {
      all {live(s,j),nondet t=Set(0,1800000000000).oneOf() any {DappSession_deny(i,t),nondet r=1.to(3).oneOf() DappSession_approve_connect(i,r,t),DappSession_approve_switch_chain(i,t),DappSession_approve_watch_asset(i,t),nondet r=1.to(3).oneOf() DappSession_approve_watch_nft(i,r,t),nondet r=1.to(3).oneOf() DappSession_approve_sign_typed_data(i,r,t),DappSession_approve_strk20(i,t),nondet fee=Set(-1,0,10000000000000000000).oneOf() DappSession_approve_invoke(i,fee,t)}},
      nondet id=Set(0,j.rpc).oneOf() nondet b=(-1).to(1).oneOf() DappSession_answer_sign_read(i,id,b),
      nondet r=Set(0,j.rpc).oneOf() nondet b=(-1).to(1).oneOf() nondet n=Bool.oneOf() DappSession_answer_watch_nft_read(i,(r,b),n),
      nondet k=Set("failure","retry","cancel","reply").oneOf() nondet b=(-1).to(2).oneOf() device(i,k,b),
      nondet k=Set("advance","cancel").oneOf() nondet b=(-1).to(1).oneOf() privacy(i,k,b),
      nondet r=0.to(1).oneOf() DappSession_propose_invoke(i,r),nondet r=Set("closed","done").oneOf() hostPlan(i,r),DappSession_settle_invoke(i),
      nondet r=ids(j).union(Set(99)).oneOf() nondet b=(-1).to(1).oneOf() DappSession_answer_read(r,b)
    }}},
    nondet t=Set(0,1800000000000,1800003600000,1800090000000).oneOf() any {DappSession_pending_approvals(t),DappSession_refresh_phishing_feed(t),nondet b=(-1).to(2).oneOf() DappSession_answer_phishing_feed(b,t)},
    DappSession_settle_expired,nondet r=0.to(10).oneOf() DappSession_withdraw(Set(r)),
    nondet o=0.to(2).oneOf() nondet a=(-1).to(3).oneOf() DappSession_revoke_origin(o,a),
    nondet m=Set(Vault,Multi(3),Multi(4)).oneOf() WalletCore_set_selected_multisig(m),nondet m=2.to(4).oneOf() forget(m),
    nondet r=0.to(51).oneOf() pageCollision(r),listSites,selectionQuery,nondet o=Set(0,1,52).oneOf() navigate(o),nondet d=Set(1,299999,300000).oneOf() tick(d),
    val w=s.wallet nondet v=Set({...w,active:3-w.active},{...w,unlocked:not(w.unlocked),epoch:w.epoch+1},{...w,network:3-w.network},{...w,trusted:not(w.trusted)},{...w,ledger:not(w.ledger)},{...w,readable:not(w.readable)},{...w,writable:not(w.writable)},{...w,sideWrite:not(w.sideWrite)},{...w,threshold:3-w.threshold}).oneOf() context(v),
    nondet w=Set(s.wallet,initialWallet).oneOf() nondet t=Set(s.tokens,Set((1,1))).oneOf() DappSession_new(w,t)
  }
}
