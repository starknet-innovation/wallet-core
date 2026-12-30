module wallet_address_lookup {
  // One handle, two overlapping submissions. Bodies abstract the outcome of decoding;
  // More stands for another owner RPC, Own and Foreign for distinct public keys.
  type Body = Own | Foreign | More | Empty | Unsupported | NeedsBlock
  type Reader = Waiting(int) | Decided(Body)
  type Pair = {left: Reader, right: Reader}
  type Result = Found | Unavailable | Disagree | NoMatch | UnsupportedClass | Sentinel
  type Stage = Unstarted | Owner(Pair) | Advisory | Block | Done(Result)
  type Requests = {primary: List[int], witness: List[int]}
  type Reply = {id: int, body: Body}
  type Post = {route: str, replies: List[Reply]}
  type Ticket = {sent: Requests, p: Post, w: Post}
  type Stamp = {at:int, epoch:int, address:int, network:int}
  type Proof = Absent | Kept(Stamp)
  type Wallet = {phrase:bool, custom:bool}
  type Network = {id:int, second:bool}
  type Address = {numeric:bool, felt:int}
  type Handle = {wallet:Wallet, net:Network, input:Address, address:int, generation:int, urls:List[str], direct:str}
  type S = {stage:Stage, nextPrimary:int, h:Handle, epoch:int, unlocked:bool, tickets:Set[Ticket], proof:Proof, clock:int, agreed:int, owners:Pair, label:Body, last:Requests, emitted:Stage, poisoned:bool, recovered:bool, raced:bool, fallback:bool, immediate:bool, judged:Requests, expected:Requests, returned:str}
  var s:S
  pure val initialReaders = {left:Waiting(1), right:Waiting(1)}
  pure val noneSent = {primary:List(), witness:List()}
  pure def foundation(n:int):str = if(n==1) "FoundationMain" else "FoundationTest"
  pure def endpoints(w:Wallet):List[str] = if(w.custom) List("override","default") else List("default")
  pure def primary_rpc_urls(h:Handle):List[str] = h.urls
  pure def witness_rpc_url(h:Handle):str = h.direct
  // Representative canonicalization results, not a BigInt string parser. 3 denotes the field modulus.
  pure def valid(a:Address):bool = a.numeric and a.felt>0 and a.felt<3
  pure def handle(w:Wallet,n:Network,a:Address,e:int):Handle = {wallet:w,net:n,input:a,address:a.felt,generation:e,urls:endpoints(w),direct:foundation(n.id)}
  action init = s' = {stage:Unstarted,nextPrimary:1,h:handle({phrase:false,custom:false},{id:1,second:false},{numeric:false,felt:0},0),epoch:0,unlocked:true,tickets:Set(),proof:Absent,clock:0,agreed:0,owners:initialReaders,label:Empty,last:noneSent,emitted:Unstarted,poisoned:false,recovered:false,raced:false,fallback:false,immediate:false,judged:noneSent,expected:noneSent,returned:"none"}
  action AddressLookup_new(wallet:Wallet, network:Network, address:Address):bool = all {
    s.stage==Unstarted, s.unlocked, wallet.phrase, valid(address), network.second,
    s' = {...s,h:handle(wallet,network,address,s.epoch),stage:Owner(initialReaders)}
  }
  pure def pending(r:Reader):List[int] = match r { Waiting(i)=>List(i) | Decided(_)=>List() }
  pure def requests(st:Stage):Requests = match st {
    | Owner(o)=>{primary:pending(o.left),witness:pending(o.right)}
    | Advisory=>{primary:List(1),witness:List()}
    | Block=>{primary:List(2),witness:List()}
    | _=>noneSent
  }
  // requests uses round-local slots for the partition and routing checks. On the wire,
  // the single modeled advisory read and the block follow the primary owner IDs (#414).
  pure def wire(x:S):Requests = {
    val slots=requests(x.stage)
    if(x.stage==Advisory or x.stage==Block)
      {primary:slots.primary.foldl(List(),(ids,i)=>ids.append(x.nextPrimary+i-1)),witness:slots.witness}
    else slots
  }
  pure def emitted(x:S):S = {...x,last:requests(x.stage),emitted:x.stage,recovered:x.recovered or x.poisoned}
  action AddressLookup_requests = all {s.stage!=Unstarted,s'=emitted(s)}
  pure def routed(p:Post,h:Handle):bool = p.route==h.urls.head() or (h.urls.length()>1 and p.route=="fallback")
  action AddressLookup_submit(primary:Post,witness:Post):bool = all {
    s.stage!=Unstarted, s.epoch==s.h.generation, s.tickets.size()<2,
    requests(s.stage).primary.length()==0 or routed(primary,s.h),
    requests(s.stage).witness.length()==0 or witness.route==s.h.direct,
    s'={...emitted(s),tickets:s.tickets.union(Set({sent:wire(s),p:primary,w:witness})),fallback:s.fallback or (requests(s.stage).primary.length()>0 and primary.route=="fallback")}
  }
  pure def body(rs:List[Reply],i:int):Body = rs.foldr(Empty,(r,b)=>if(r.id==i) r.body else b)
  pure def feed(r:Reader,ids:List[int],p:Post):Reader = match r {
    | Decided(_)=>r
    | Waiting(i)=>if(ids!=List(i)) r else { val b=body(p.replies,i)
      if(b==More) Waiting(i+1) else Decided(b) }
  }
  pure def finish(x:S):S = if(x.h.generation!=x.epoch or not(x.unlocked)) {...x,stage:Done(Sentinel)} else {...x,stage:Done(Found),proof:Kept({at:x.agreed,epoch:x.epoch,address:x.h.address,network:x.h.net.id})}
  pure def judge(x:S,o:Pair,noReads:bool,err:bool):S = {
    val y = {...x,owners:o}
    if(o.left==Decided(Empty) or o.right==Decided(Empty)) {...y,stage:Done(Unavailable)}
    else if(pending(o.left)!=List() or pending(o.right)!=List()) {...y,stage:Owner(o)}
    else if(o.left!=o.right) {...y,stage:Done(Disagree)}
    else if(o.left==Decided(Unsupported)) {...y,stage:Done(UnsupportedClass)}
    else if(err or x.epoch!=x.h.generation) {...y,stage:Done(Sentinel)}
    else if(o.left!=Decided(Own)) {...y,stage:Done(NoMatch)}
    else { val z={...y,agreed:x.clock,stage:Advisory}
      if(noReads) finish({...z,immediate:true}) else z }
  }
  // One stage lock covers selecting pending reads, matching reply IDs and committing
  // the verdict. t.sent records when the caller started, never what submit judges.
  pure def consume(x:S,t:Ticket,noReads:bool,err:bool):S = match x.stage {
    | Owner(o)=>{
      val ids={primary:pending(o.left),witness:pending(o.right)}
      val nextId=match o.left { Waiting(i)=>i+1 | Decided(_)=>x.nextPrimary }
      val readers={left:feed(o.left,ids.primary,t.p),right:feed(o.right,ids.witness,t.w)}
      judge({...x,judged:ids,nextPrimary:nextId},readers,noReads,err)}
    | Advisory=>{
      val id=x.nextPrimary
      val b=body(t.p.replies,id)
      val y={...x,judged:{primary:List(id),witness:List()},label:b}
      if(err) {...y,stage:Done(Sentinel)} else if(b==NeedsBlock) {...y,stage:Block} else finish(y)}
    | Block=>{
      val id=x.nextPrimary+1
      val y={...x,judged:{primary:List(id),witness:List()}}
      if(err) {...y,stage:Done(Sentinel)} else finish({...y,label:body(t.p.replies,id)})}
    | _=>{...x,judged:noneSent}
  }
  pure def answer(st:Stage):str = match st { Done(r)=>if(r==Found) "by_address" else "InvalidInput" | _=>"None" }
  action complete(t:Ticket,noReads:bool,err:bool):bool = all {s.tickets.contains(t),
    val y=consume(s,t,noReads,err)
    s'={...y,tickets:s.tickets.exclude(Set(t)),raced:s.raced or t.sent!=wire(s),clock:s.clock+1,expected:wire(s),returned:if(y.stage==Done(Sentinel) and s.stage!=Done(Sentinel)) (if(s.epoch!=s.h.generation) "Locked" else "Internal") else answer(y.stage)}
  }
  action lockWallet = all {s.unlocked,s'={...s,epoch:s.epoch+1,unlocked:false,proof:Absent}}
  action unlockWallet = all {not(s.unlocked),s'={...s,unlocked:true}}
  action poison = all {s.stage!=Unstarted,s'={...s,poisoned:true}}
  pure def posts(ids:List[int],route:str,owner:bool):Set[Post] = {
    val i=if(ids.length()==0) 1 else ids.head()
    val bodies=if(owner) Set(Own,Foreign,More,Unsupported) else Set(Empty,Own,NeedsBlock)
    bodies.map(b=>{route:route,replies:List({id:i,body:b})}).union(Set({route:route,replies:List()}, {route:route,replies:List({id:i+1,body:Own})},{route:"wrong",replies:List()}, {route:route,replies:List({id:i,body:Own},{id:i,body:Foreign})}))
  }
  action step = any {
    all {s.stage==Unstarted,s.unlocked,
      nondet wallet=Set({phrase:false,custom:false},{phrase:true,custom:false},{phrase:true,custom:true}).oneOf()
      all {wallet.phrase,nondet network=Set({id:1,second:true},{id:2,second:true},{id:1,second:false}).oneOf()
        all {network.second,nondet a=Set({numeric:false,felt:0},{numeric:true,felt:0},{numeric:true,felt:3},{numeric:true,felt:1},{numeric:true,felt:2}).oneOf()
          AddressLookup_new(wallet,network,a)}}},
    AddressLookup_requests,
    all {s.stage!=Unstarted,s.epoch==s.h.generation,s.tickets.size()<2,
      val q=wire(s)
      nondet p=posts(q.primary,s.h.urls.head(),q.witness!=List() or match s.stage {Owner(_)=>true|_=>false}).union(posts(q.primary,"fallback",q.witness!=List())).oneOf()
      all {q.primary.length()==0 or routed(p,s.h),nondet w=posts(q.witness,s.h.direct,true).oneOf()
        AddressLookup_submit(p,w)}},
    all {nondet t=s.tickets.oneOf()
      nondet mode=0.to(5).oneOf()
      complete(t,mode==1,mode==0)},
    // Two honest services commonly have the same view. Also sample them independently above.
    all {s.stage!=Unstarted,s.epoch==s.h.generation,s.tickets.size()<2,
      val q=wire(s)
      nondet b=Set(Own,Foreign,Unsupported,More,NeedsBlock).oneOf()
      nondet url=Set(s.h.urls.head(),"fallback","wrong").oneOf()
      all {q.primary==List() or routed({route:url,replies:List()},s.h),
        nondet target=Set(s.h.direct,"wrong").oneOf()
        AddressLookup_submit({route:url,replies:q.primary.foldl(List(),(rs,i)=>rs.append({id:i,body:b}))},{route:target,replies:q.witness.foldl(List(),(rs,i)=>rs.append({id:i,body:b}))})}},
    all {nondet event=0.to(9).oneOf()
      if(event==0) lockWallet else if(event==1) unlockWallet else poison}
  }
  /// A created handle must have a phrase to search.
  invariant phrase_available = s.stage==Unstarted or s.h.wallet.phrase
  /// A single-source configuration cannot establish a second opinion.
  invariant distinct_sources = s.stage==Unstarted or (s.h.net.second and not(primary_rpc_urls(s.h).indices().exists(i=>s.h.urls.nth(i)==s.h.direct)))
  /// No invalid or substituted address can become the lookup target.
  invariant target_valid = s.stage==Unstarted or (valid(s.h.input) and s.h.address==s.h.input.felt)
  /// An override must not lose precedence to a default provider.
  invariant primary_order = s.stage==Unstarted or primary_rpc_urls(s.h)==endpoints(s.h.wallet)
  /// The independent witness must belong to this network.
  invariant witness_network = s.stage==Unstarted or witness_rpc_url(s.h)==foundation(s.h.net.id)
  /// A lock must not allow an earlier lookup to install a proof in the next session.
  invariant proof_session = match s.proof {Absent=>true | Kept(p)=>s.unlocked and p.epoch==s.epoch and p.epoch==s.h.generation}
  /// A candidate must not lose its session proof or substitute the completion time for the agreement time.
  invariant proof_retained = s.stage!=Done(Found) or s.epoch!=s.h.generation or s.proof==Kept({at:s.agreed,epoch:s.epoch,address:s.h.address,network:s.h.net.id})
  /// Neither advice nor a discovery row may be based on one source or a foreign key.
  invariant backed_by_both = not(Set(Advisory,Block,Done(Found)).contains(s.stage)) or (s.owners.left==Decided(Own) and s.owners.right==Decided(Own))
  /// Missing owner replies must not turn into a match or a pending round.
  invariant unreadable_refused = not(Set(s.owners.left,s.owners.right).contains(Decided(Empty))) or s.stage==Done(Unavailable)
  /// After ownership is decided no witness traffic should be generated.
  invariant witness_owner_only = match s.emitted {Owner(_)=>true | _=>s.last.witness==List()}
  /// Request snapshots must reflect outstanding reads on each source and end at completion.
  invariant request_partition = match s.emitted {Owner(o)=>s.last.primary==pending(o.left) and s.last.witness==pending(o.right) | Advisory=>s.last.primary==List(1) | Block=>s.last.primary==List(2) | _=>s.last==noneSent}
  /// A submit must not judge one round using a snapshot from another.
  invariant current_round_judged = s.judged==s.expected
  /// A pending submit cannot return an account and a terminal one cannot request another round.
  invariant submission_result = s.returned=="none" or (s.stage==Done(Sentinel) and Set("Internal","Locked").contains(s.returned)) or match s.stage {Done(r)=>if(r==Found) s.returned=="by_address" else s.returned=="InvalidInput" | _=>s.returned=="None"}
  /// An own account has a discovery row.
  observation own_account_found = s.stage==Done(Found)
  /// One unreadable source has ended the lookup.
  observation unreadable = s.stage==Done(Unavailable)
  /// Readable sources gave conflicting evidence.
  observation split_sources = s.stage==Done(Disagree)
  /// Both readers found an unowned key.
  observation foreign_key = s.stage==Done(NoMatch)
  /// Both sources reported an unsupported class.
  observation unsupported = s.stage==Done(UnsupportedClass)
  /// Only one source still needs another owner round.
  observation asymmetric_round = match s.stage { Owner(o)=>(pending(o.left)==List())!=(pending(o.right)==List()) | _=>false }
  /// Owner agreement scheduled advisory reads.
  observation advisory_pending = s.stage==Advisory
  /// Judging advice scheduled a latest-block read.
  observation block_pending = s.stage==Block
  /// An absent label did not prevent discovery.
  observation unlabelled_row = s.stage==Done(Found) and not(s.immediate) and s.label==Empty
  /// The matched family needed no advisory calls.
  observation direct_finish = s.immediate and s.stage==Done(Found)
  /// A fallible transition left the unavailable sentinel behind (#414).
  observation empty_refusal = s.stage==Done(Sentinel)
  /// Overlapping submissions reached the stage lock in different rounds.
  observation overlapping_rounds = s.raced
  /// An accessible wallet has invalidated its old handle.
  observation reopened = s.stage!=Unstarted and s.unlocked and s.h.generation!=s.epoch
  /// Requests remained accessible after mutex poison.
  observation recovered_mutex = s.recovered
  /// A primary post used the next endpoint.
  observation primary_fallback = s.fallback
}
