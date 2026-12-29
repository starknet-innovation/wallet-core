module wallet_transaction_send_plan {
  // One handle, abstract RPC payloads. Stage strings distinguish outstanding continuations.
  type Amount = Missing | Fee(int)
  type Mode = Transfer | Batch | Authority | Refresh | Deploy | Guardian | TwoFactor
  type Account = { address:int, deployment:int, family:str }
  type Policy = { numerator:int, denominator:int }
  type Device = NoDevice | Ledger((int,int))
  type Result = Running | Failed(str) | Disorder | Cancelled | Interrupted | Inactive | Stopped | Authorized | Signed
  type Call = {target:int, name:str, data:List[int]}
  type Context = {tokens:Set[int], trusted:Set[int], collections:Set[int]}
  type Text = NoText | Label(str)
  type Basis = {owner:int,context:Context,cardFlags:Set[str],nftStandard:Text,calls:List[Call], summary:Text, origin:Text, balance:Amount, asset:Amount, counterparty:Amount, mode:Mode, poisoned:bool,short:bool,dapp:bool,proof:bool}
  var draft:Basis
  // Structural identity of the signed payload (never an arithmetic hash surrogate).
  type Tx = {role:str,address:int,nonce:int,calls:List[Call],bounds:Bounds,proof:bool}
  type AuthorityRead = NotRead | ReadAuth({owner:List[int],guardian:int,signers:List[int],braavos:List[int],threshold:int,expiry:int,time:int,blockHash:int})
  type Sample = NoSample | Wire({stage:str,request:int,reply:Reply,parsed:bool})
  type Journal = EmptyJournal | Submitting(Tx) | Submitted(Tx)
  type State = {submitRead:AuthorityRead,revertedDeploy:bool,validSig:bool,deviceAfterStart:bool,priorSigs:int,displayOverride:bool,deployAux:List[int],previousNow:int,queryHash:Text,wire:Sample, basis:Basis, nonce:int, bounds:Bounds, journal:Journal, signed:Set[Tx], history:List[Tx], rows:Set[Tx], dropped:Set[Tx], submittedAt:int, reviewCalls:List[Call],reviewAuth:bool,submitAuth:bool,deviceSigned:bool,signCurrent:bool,approvedSession:bool,reviewRaw:Bounds,submitRaw:Bounds,feeRecorded:bool,eventsRecorded:bool,reason:Text,deployFee:Amount, stage:str, account:Account, kind:Mode, policy:Policy, deployable:bool,
    device:Device, claim:bool, id:int, now:int, fee:Amount, reviewed:Amount, actual:Amount,
    fri:bool, sameUnit:bool, deployed:bool, poisoned:bool, short:bool, dapp:bool, proof:bool,
    signatures:int, writes:List[str], pending:Set[str], accepted:bool, taken:bool,relayHash:Amount,
    confirmed:bool, result:Result, pin:int, polls:int, checkpoint:int }
  type Peer = Vacant | Parked(State)
  var peer:Peer
  var p:State
  action openSibling(kind:Basis):bool = all {peer==Vacant,peer'=Parked(p),p'=fresh(p.account,kind,p.policy),draft'=draft}
  action switchHandle = all {peer!=Vacant,peer'=Parked(p),p'=(match peer {Vacant=>p | Parked(other)=>other}),draft'=draft}
  pure def fresh(account:Account,kind:Basis,policy:Policy):State = {
    wire:NoSample,submitRead:NotRead,revertedDeploy:false,validSig:true,deviceAfterStart:false,priorSigs:0,displayOverride:false,deployAux:[],previousNow:0,queryHash:NoText,basis:kind,nonce:0,bounds:uniform(0),journal:EmptyJournal,signed:Set(),history:[],rows:Set(),dropped:Set(),submittedAt:0,reviewCalls:[],reviewAuth:false,submitAuth:false,deviceSigned:false,signCurrent:false,approvedSession:false,reviewRaw:uniform(0),submitRaw:uniform(0),feeRecorded:false,eventsRecorded:false,reason:NoText,deployFee:Missing,stage:"Fresh",account:account,kind:kind.mode,policy:policy,deployable:account.deployment==account.address,
    device:NoDevice,claim:false,id:0,now:0,fee:Missing,reviewed:Missing,actual:Missing,
    fri:false,sameUnit:false,deployed:false,poisoned:kind.poisoned,short:kind.short,dapp:kind.dapp,proof:kind.proof,
    signatures:0,writes:[],pending:Set(),accepted:false,taken:false,relayHash:Missing,confirmed:false,result:Running,pin:0,polls:0,checkpoint:0 }
  action Plan_new(account:Account,kind:Basis,policy:Policy):bool = p'=fresh(account,kind,policy)
  action Plan_with_device(device:int,ledger_index:int):bool = p'={...p,device:Ledger((device,ledger_index)),deviceAfterStart:p.deviceAfterStart or p.stage!="Fresh"}
  type Claim = { scope:int,registry:int }
  action Plan_with_scope_claim(claim:Claim):bool = all {
    claim.scope==p.account.address,
    claim.registry==1,
    p'=p.with("claim",true)
  }
  pure def closed(s:State,r:Result):State = {...s,stage:"Closed",claim:false,result:r}
  action Plan_close = p'=closed(p,Stopped)
  pure def interrupted_failure(s:State):str = if(s.writes.indices().exists(i=>s.writes.nth(i)=="invoke")) "SubmissionIndeterminate" else if(s.writes.indices().exists(i=>s.writes.nth(i)=="deploy")) (if(s.kind==Deploy) "SubmissionIndeterminate" else "DeploymentUnconfirmed") else "None"
  pure def cancelResult(s:State):Result = if(Set("Closed","Final").contains(s.stage)) Inactive else if(interrupted_failure(s)!="None") Interrupted else Cancelled
  action Plan_cancel = p'=closed(p,cancelResult(p))
  pure def rpc(s:State,continuation:str):State = {...s,stage:continuation,id:s.id+1}
  pure def exceeds_reviewed(reviewed:Amount,quoted:Amount,same:bool,policy:Policy):bool = match reviewed { Missing=>true | Fee(r)=>match quoted {Missing=>true | Fee(q)=>not(same) or policy.denominator==0 or q*policy.denominator>r*policy.numerator or q*policy.denominator>=2^256 or r*policy.numerator>=2^256}}
  pure def recovery(s:State):bool = Set(Guardian,TwoFactor).contains(s.kind)
  pure def cap(s:State):int = if(s.kind==TwoFactor) 100000000000000000000 else 5000000000000000000
  pure def signs_on_device(s:State):bool = s.device!=NoDevice
  pure def relay_device_pending(s:State):bool = s.taken and Set("Device","DeviceRetry").contains(s.stage)
  pure def relaying(s:State):bool = s.stage=="Relay" or relay_device_pending(s)
  pure def sumFee(left:Amount,right:Amount,same:bool):Amount=match left {Missing=>Missing | Fee(x)=>match right {Missing=>Missing | Fee(y)=>if(same and x+y<2^256) Fee(x+y) else Missing}}
  pure def deployment_basis(s:State):bool=s.stage=="Reviewed" and s.kind==Deploy and not(s.deployed) and s.deployable and s.deployFee!=Missing
  pure def gasless_basis(s:State,strk:bool):bool = {val total=if(s.deployed) s.fee else sumFee(s.fee,s.deployFee,true)
    s.stage=="Reviewed" and s.fri and total!=Missing and total!=Fee(0) and s.short and not(s.poisoned) and (s.kind==Transfer or (s.kind==Batch and s.deployed and s.dapp and not(s.proof) and strk))}
  action Plan_take_for_gasless(strk:bool):bool = all {gasless_basis(p,strk),p'={...p,taken:true,stage:if(signs_on_device(p)) "Relay" else "Closed"}}
  type Host = { signatureValid:bool,current:bool, persists:bool, keyOk:bool, journalOk:bool }
  action Plan_sign_relay(host:Host,quote:int):bool = all {
    p.stage=="Relay",
    p'=if(host.current) {...p,stage:"Device",relayHash:Fee(quote)} else closed(p,Failed("Locked"))}
  type Envelope={v2:bool,inner:int,within:bool,parsed:bool}
  type Lane={amount:int,price:int}
  type Bounds={l1:Lane,l2:Lane,data:Lane}
  pure def margin(x:int,percent:int):int=x+(x*percent)/100
  pure def liftLane(raw:Lane,overhead:Lane):Lane={amount:margin(raw.amount,overhead.amount),price:margin(raw.price,overhead.price)}
  pure def uniform(percent:int):Bounds={val lane={amount:percent,price:percent}
    {l1:lane,l2:lane,data:lane}}
  pure def quote_with(entry:Bounds,overhead:Bounds):Bounds={l1:liftLane(entry.l1,overhead.l1),l2:liftLane(entry.l2,overhead.l2),data:liftLane(entry.data,overhead.data)}
  pure def quote(entry:Bounds,percent:int):Bounds=quote_with(entry,uniform(percent))
  pure def maxSpend(b:Bounds):int=b.l1.amount*b.l1.price+b.l2.amount*b.l2.price+b.data.amount*b.data.price
  pure def krusty_bounds(b:Bounds):bool=Set(b.l1,b.l2,b.data).forall(l=>l.amount<2^64 and l.price<2^128)
  pure def quoteFits(b:Bounds):bool=Set(b.l1,b.l2,b.data).forall(l=>l.amount<2^128 and l.price<2^128) and maxSpend(b)<2^256
  type Receipt={own:bool,success:bool,count:int,wellFormed:bool,feeUnit:str,objectFee:bool}
  pure def receipt_events(r:Receipt):bool=r.own and r.success and r.count<=1000 and r.wellFormed
  pure def receipt_fee(r:Receipt):bool=r.objectFee and Set("FRI","WEI").contains(r.feeUnit)
  type Reply = {http:Http,expiry:int,blockTime:int,blockHash:int,owner:List[int],guardian:int,braavos:List[int],message:str,escape:List[int],period:List[int],backup:List[int],receipt:Receipt,tag:str,id:int,now:int,answer:str,value:int,env:Envelope,bounds:Bounds,entries:int,signers:List[int],threshold:int}
  pure def answer_within(r:Reply,id:int):bool=r.env.v2 and r.env.inner==id and r.env.parsed and r.env.within
  pure def sameMembers(chain:List[int],stored:List[int]):bool=chain.length()==stored.length() and stored.indices().forall(i=>chain.indices().filter(j=>chain.nth(j)==stored.nth(i)).size()==stored.indices().filter(j=>stored.nth(j)==stored.nth(i)).size())
  pure def multisigOk(r:Reply):bool=r.threshold==1 and sameMembers(r.signers,[7,9]) and r.signers.indices().exists(i=>r.signers.nth(i)==7)
  pure def estimateEntry(s:State,r:Reply):bool=r.entries>(if(s.deployed or s.kind==Deploy) 0 else 1)
  pure def quoteValue(r:Reply):Amount={val b=quote(r.bounds,50)
    if(quoteFits(b)) Fee(maxSpend(b)) else Missing}
  pure def can_confirm(s:State):bool = if(s.kind==Deploy) deployment_basis(s) else s.fee!=Missing and not(s.poisoned) and not(Set(Authority,Refresh).contains(s.kind))
  pure def exactRecovery(s:State):bool=s.basis.owner==s.account.address and not(s.proof) and s.basis.calls.length()==1 and {val c=s.basis.calls.nth(0)
    (if(s.kind==TwoFactor) c.name=="deferred_remove_signers" else Set("escape_guardian","trigger_escape_guardian").contains(c.name)) and c==recoveryCall(s.account.address,c.name)}
  pure def begin(s:State):State = if(recovery(s) and not(exactRecovery(s))) closed(s,Failed("PreparationUnavailable")) else if(s.kind==Batch and (s.account.address!=s.basis.owner or not(check(s.account.address,s.basis.calls,16)))) closed(s,Failed("PreparationUnavailable")) else if(s.kind==Batch and s.account.family=="Multisig" and s.deployable) closed(s,Failed("AccountClassUnsupported")) else if(recovery(s) and ((s.kind==TwoFactor and s.account.family!="Braavos") or (s.kind==Guardian and s.account.family!="Ready") or signs_on_device(s))) closed(s,Failed("RecoveryRefused")) else rpc({...s,fee:Missing,pin:0,priorSigs:s.signatures,deployFee:Missing,reviewed:Missing,submitAuth:false,reviewAuth:false,queryHash:NoText}, if(s.kind==Refresh) "Status" else "ReviewChain")
  pure def writeTx(s:State,h:Host):State = {
    val tx=if(s.kind==Deploy or not(s.deployed)) "deploy" else "invoke"
    val payload={role:tx,address:s.account.address,nonce:if(tx=="deploy") 0 else s.nonce,calls:if(tx=="invoke") s.basis.calls else List(),bounds:s.bounds,proof:s.proof}
    val signed={...s,validSig:signs_on_device(s) or h.signatureValid,displayOverride:s.basis.summary!=NoText,deviceSigned:signs_on_device(s),signCurrent:h.current,signatures:s.signatures+1,signed:s.signed.union(Set(payload))}
    if(s.taken) closed(s.with("signatures",s.signatures+1),Signed) else if(s.proof and not(h.journalOk)) closed(signed,Failed("PreparationUnavailable")) else rpc({...signed,journal:if(s.proof) Submitting(payload) else s.journal,history:s.history.append(payload),rows:if(h.persists) s.rows.union(Set(payload)) else s.rows,submittedAt:s.now,writes:s.writes.append(tx),pending:if(h.persists) s.pending.union(Set(tx)) else s.pending},"Write") }
  pure def braavos_params(implementation:int,network:int):List[int]=[implementation,0,0,0,0,0,0,0,0,0,network]
  pure def signTx(before:State,h:Host):State = {val s=if(before.kind==Deploy and before.account.family=="Braavos") before.with("deployAux",braavos_params(before.account.address,1)) else before
    if(not(h.current)) closed(s,Failed("Locked")) else if(signs_on_device(s)) s.with("stage","Device") else if(not(h.keyOk)) closed(s,Failed("SigningFailed")) else writeTx(s,h)}
  pure def deviceStep(s:State,h:Host,r:Reply):State = if(not((s.stage=="Device" and Set("Device","DeviceFailure").contains(r.tag)) or (s.stage=="DeviceRetry" and r.tag=="RetryDevice"))) closed(s,Disorder) else if(not(h.current)) closed(s,Failed("Locked")) else if(s.stage=="DeviceRetry" and r.tag=="RetryDevice") s.with("stage","Device") else if(s.stage=="Device" and r.tag=="DeviceFailure") s.with("stage","DeviceRetry") else if(s.stage=="Device" and r.tag=="Device") (if(r.answer=="ok") writeTx(s,h) else closed(s,Failed("DeviceRefused"))) else closed(s,Disorder)
  action Plan_advance_relay(host:Host,reply:Reply):bool = p'=if(relay_device_pending(p)) deviceStep(p,host,reply) else closed(p,Disorder)
  pure def node_reason(message:str):Text=if(Set("Insufficient balance","Fee below minimum","Invalid transaction nonce").contains(message)) Label(message) else NoText
  pure def writeAnswer(before:State,r:Reply,h:Host):State = {
    val payload=before.history.nth(before.history.length()-1)
    val s=if(before.proof) {...before,claim:false,journal:if(not(h.journalOk)) before.journal else if(r.answer=="ok") Submitted(payload) else if(Set("coded","429","gateway").contains(r.answer)) EmptyJournal else before.journal} else before
    val tx=s.writes.nth(s.writes.length()-1)
    if(r.answer=="gateway") closed({...s,pending:s.pending.exclude(Set(tx)),rows:s.rows.exclude(Set(payload)),dropped:s.dropped.union(Set(payload))},Failed("GatewayRefused"))
    else if(r.answer!="ok") closed(s.with("reason",if(r.answer=="coded") node_reason(r.message) else NoText),Failed(if(tx=="invoke" and s.writes.length()>1) "DeploymentThenInvokeUnconfirmed" else if(tx=="deploy" and s.kind!=Deploy) (if(Set("coded","429").contains(r.answer)) "AutoDeploymentFailed" else "DeploymentStatusUnknown") else if(r.answer=="mismatch") "HashMismatch" else if(Set("coded","429").contains(r.answer)) "NodeError" else "SubmissionIndeterminate"))
    else if(tx=="deploy" and s.kind!=Deploy) s.with("stage","DeployWait") else {...s,accepted:tx=="invoke",stage:"Broadcasted"} }
  pure def classValue(answer:str,hash:int):str=if(answer=="undeployed" or (answer=="ok" and hash==0)) "undeployed" else if(answer=="ok") "class" else if(answer=="coded") "node-error" else "unreadable"
  pure def judgeDeploymentStatus(answer:str,hash:int):str={val v=classValue(answer,hash)
    if(v=="class") "deployed" else if(v=="undeployed") "undeployed" else "unknown"}
  pure def call_felts(parsed:bool,values:List[int]):bool=parsed and values.indices().forall(i=>values.nth(i)>=0)
  pure def single_felt(parsed:bool,values:List[int]):Amount=if(call_felts(parsed,values) and values.length()==1) Fee(values.nth(0)) else Missing
  pure def nextArray(xs:List[int],at:int):int=if(at>=xs.length()) xs.length()+1 else at+1+xs.nth(at)
  pure def block_number(n:int):Amount=if(n>=0 and n<2^64) Fee(n) else Missing
  pure def block_timestamp(n:int):Amount=block_number(n)
  pure def braavos_signers(xs:List[int]):str={val b=nextArray(xs,0) val c=nextArray(xs,b) val end=nextArray(xs,c)
    if(end>xs.length()) "malformed" else if(xs.nth(0)==0 or xs.nth(1)!=7) "owner" else if(xs.nth(b)>0 or xs.nth(c)>0) "strong" else "ok"}
  pure def accepted_block(parsed:bool,n:int):bool=parsed and n>0
  pure def seconds(n:int):Amount=if(n<2^64) Fee(n) else Missing
  pure def first(ns:List[int],fallback:int):int=if(ns.length()>0) ns.nth(0) else fallback
  pure def guardian_backup(ns:List[int]):str=if(ns.length()==0) "unknown" else if(ns.nth(0)==0) "absent" else "present"
  pure def braavos_delay(ns:List[int]):Amount=if(first(ns,0)==0) Fee(345600) else seconds(ns.nth(0))
  pure def escape_state(escape:List[int],period:List[int]):str={
    val ready=first(escape,0)
    val timer=if(first(period,0)==0) 604800 else first(period,0)
    val status=if(escape.length()>0) escape.nth(escape.length()-1) else 0
    if(timer>=2^64 or status>3) "Status" else if(ready==0 or status==0) "None" else if(ready>=2^64 or escape.length()<2) "Escape" else if(escape.nth(1)==2) "OwnerEscape" else if(escape.nth(1)!=1) "Type" else if(escape.length()==6 and escape.nth(2)==0) "GuardianChange" else if(escape.length()!=4 or escape.nth(2)!=1 or ready+timer>=2^64) "Escape" else if(status==1) "Pending" else if(status==2) "Ready" else "Expired" }
  pure def judgeRead(s:State,h:Host,r:Reply):State = {
    val q=quoteValue(r)
    val spend=match q {Missing=>0 | Fee(n)=>n}
    val feeUsable=estimateEntry(s,r) and Set("ok","wei").contains(r.answer) and q!=Missing
    val ok=r.answer=="ok"
    val rev=s.stage=="ReviewProbe"
    if(s.stage=="Write") writeAnswer(s,r,h)
    else if(Set("ReviewChain","SubmitChain").contains(s.stage)) (if(ok) rpc(s,if(s.stage=="ReviewChain") "ReviewProbe" else "SubmitProbe") else closed(s,Failed(if(r.answer=="mismatch") "WrongChain" else "NodeError")))
    else if(rev or s.stage=="SubmitProbe") {
      val deployed=judgeDeploymentStatus(r.answer,r.value)!="undeployed"
      if(r.answer=="miss" and s.account.family!="OZ" and s.pin+1<3) rpc(s.with("pin",s.pin+1),s.stage)
      else if(not(ok) and deployed) (if(rev and s.kind!=Authority and Set("miss","absent").contains(r.answer)) s.with("stage","Reviewed") else closed(s,Failed("NodeError")))
      else if(deployed and s.account.family!="OZ" and not(accepted_block(ok,r.blockHash))) closed(s,Failed("NodeError"))
      else if(deployed and s.account.family=="Ready" and (single_felt(ok,r.owner)!=Fee(7) or r.guardian!=(if(s.kind==Guardian) 1 else 0))) closed(s,Failed("AccountOwnerMismatch"))
      else if(deployed and s.account.family=="Braavos" and (if(s.kind==TwoFactor) braavos_signers(r.braavos)!="strong" or r.expiry!=0 else braavos_signers(r.braavos)!="ok" and not(braavos_signers(r.braavos)=="strong" and r.expiry>0 and block_timestamp(r.blockTime)!=Missing and r.blockTime>r.expiry))) closed(s,Failed("BraavosStrongSigner"))
      else if(s.account.family=="Multisig" and s.kind==Batch and (not(deployed) or not(multisigOk(r)))) closed(s,Failed(if(deployed) "MultisigAuthorityChanged" else "AccountNotDeployable"))
      else if(s.kind==Authority) closed(s,if(deployed or (s.account.family=="Ready" and s.deployable)) Authorized else Failed("AccountClassUnsupported"))
      else if(not(deployed) and (recovery(s) or s.proof)) closed(s,Failed("PreparationUnavailable"))
      else if(not(deployed) and not(s.deployable)) (if(rev) s.with("stage","Reviewed") else closed(s,Failed("AccountNotDeployable")))
      else if(s.kind==Deploy and deployed) (if(rev) s.with("stage","Reviewed") else closed(s,Failed("AlreadyDeployed")))
      else rpc({...s,deployed:deployed,submitRead:if(rev or not(deployed)) s.submitRead else ReadAuth({owner:r.owner,guardian:r.guardian,signers:r.signers,braavos:r.braavos,threshold:r.threshold,expiry:r.expiry,time:r.blockTime,blockHash:r.blockHash}),reviewAuth:if(rev) (s.account.family!="Multisig" or multisigOk(r)) else s.reviewAuth,submitAuth:if(rev) s.submitAuth else (s.account.family!="Multisig" or multisigOk(r))},if(rev) "ReviewNonce" else "SubmitNonce") }
    else if(Set("ReviewNonce","SubmitNonce").contains(s.stage)) {
      val review=s.stage=="ReviewNonce"
      if(s.kind==TwoFactor and (signs_on_device(s) or not(h.keyOk))) closed(s,Failed("SigningFailed")) else if(ok or (r.answer=="coded" and not(s.deployed))) rpc({...s,nonce:if(ok) r.value else 0,queryHash:if(s.kind==TwoFactor) Label("query-v3") else s.queryHash,signatures:s.signatures+(if(s.kind==TwoFactor) 1 else 0)}, if(review) "ReviewFee" else "SubmitFee") else if(review) s.with("stage","Reviewed") else closed(s,Failed("PreparationUnavailable")) }
    else if(s.stage=="ReviewFee" and s.kind==Guardian and (guardian_backup(r.backup)!="absent" or not(Set("None","Ready","Expired","OwnerEscape","GuardianChange").contains(escape_state(r.escape,r.period))))) closed(s,Failed("RecoveryRefused"))
    else if(s.stage=="ReviewFee" and s.kind==TwoFactor and braavos_delay(r.period)==Missing) closed(s,Failed("PreparationUnavailable"))
    else if(s.stage=="ReviewFee" and recovery(s) and (not(feeUsable) or not(ok) or spend>cap(s) or s.policy.denominator==0)) closed(s,Failed("RecoveryRefused"))
    else if(s.stage=="ReviewFee") {...s,stage:"Reviewed",fee:if(feeUsable) q else Missing,fri:ok,reviewRaw:r.bounds,deployFee:if(not(s.deployed) and feeUsable) q else Missing}
    else if(s.stage=="SubmitFee") {
      val same=(ok and s.fri) or (r.answer=="wei" and not(s.fri))
      val settled={...s,submitRaw:r.bounds,bounds:quote(r.bounds,50),actual:q,sameUnit:same}
      if(not(estimateEntry(s,r))) closed(s,Failed("NodeError")) else if(not(feeUsable) or not(krusty_bounds(quote(r.bounds,50))) or exceeds_reviewed(s.reviewed,q,same,s.policy) or (recovery(s) and (not(ok) or spend>cap(s)))) closed(s,Failed("ReviewedFeeExceeded")) else if(s.kind==Deploy or not(s.deployed)) signTx(settled,h) else rpc(settled,"InvokeNonce") }
    else if(s.stage=="InvokeNonce") (if(ok) signTx(s.with("nonce",r.value),h) else closed(s,Failed(if(s.writes.indices().exists(i=>s.writes.nth(i)=="deploy")) "DeploymentThenInvokeUnconfirmed" else "PreparationUnavailable")))
    else if(s.stage=="DeployStatus" and r.answer=="rejected") closed(s,Failed("DeploymentUnconfirmed"))
    else if(s.stage=="DeployStatus" or s.stage=="DeployReceipt") (if(ok or (s.stage=="DeployStatus" and r.answer=="reverted")) (if(s.stage=="DeployStatus") rpc(s.with("revertedDeploy",r.answer=="reverted"),"DeployReceipt") else rpc(s.with("deployed",true),"InvokeNonce")) else if(s.polls+1>=200) closed(s,Failed("DeploymentUnconfirmed")) else {...s,polls:s.polls+1,stage:if(s.stage=="DeployStatus") "DeployWait" else "ReceiptWait"})
    else if(s.stage=="FeeReceipt") {...s,stage:"Final",feeRecorded:receipt_fee(r.receipt),eventsRecorded:receipt_events(r.receipt)}
    else if(s.stage=="Status") (if(ok or r.answer=="reverted") (if(h.persists) rpc(s,"FeeReceipt") else s.with("stage","Final")) else s.with("stage","Pending")) else closed(s,Disorder) }
  pure val reads=Set("ReviewChain","SubmitChain","ReviewProbe","SubmitProbe","ReviewNonce","SubmitNonce","ReviewFee","SubmitFee","InvokeNonce","Write","Status","DeployStatus","DeployReceipt","FeeReceipt")
  type Http={status:int,host:str,bytes:int,code:str,single:bool}
  pure def write_refusal(http:Http):str=if(http.status==429) "429" else if(http.host=="wallet.nodes.starknet.org" and http.bytes<=256 and http.single and ((http.status==503 and Set("screening_pending","screening_unavailable").contains(http.code)) or (http.status==403 and Set("screening_denied","address_not_allowed").contains(http.code)) or (http.status==400 and Set("transaction_rejected","invalid_screening_transaction").contains(http.code)))) "gateway" else "none"
  pure def onWire(s:State,h:Host,r:Reply):State={val parsed=r.tag=="Rpc" and answer_within(r,s.id)
    val http=write_refusal(r.http)
    val answer=if(r.tag=="Rpc" and s.stage=="Write" and http!="none") r.with("answer",http) else if(parsed and not(Set("gateway","429").contains(r.answer))) r else r.with("answer","absent")
    judgeRead({...s,now:r.now,previousNow:s.now,wire:Wire({stage:s.stage,request:s.id,reply:r,parsed:parsed})},h,answer)}
  pure def advance(s:State,h:Host,r:Reply):State = if(relaying(s)) closed(s,Disorder) else if(s.stage=="Fresh" and r.tag=="Start" or s.stage=="Reviewed" and r.tag=="RetryEstimate") begin(s) else if(s.stage=="Reviewed" and r.tag=="Confirm") (if(s.poisoned) closed(s,Failed("PoisonedRecipient")) else if(not(h.current)) closed(s,Failed("Locked")) else if(not(can_confirm(s))) closed(s,Disorder) else rpc({...s,confirmed:true,approvedSession:h.current,reviewed:s.fee,reviewCalls:s.basis.calls,claim:s.proof or s.claim,pin:0},"SubmitChain")) else if(reads.contains(s.stage) and r.id==s.id and Set("Rpc","TransportFailure").contains(r.tag)) onWire(s,h,r) else if(Set("Device","DeviceRetry").contains(s.stage)) deviceStep(s,h,r) else if(s.stage=="Broadcasted" and r.tag=="Proceed" or s.stage=="Pending" and r.tag=="CheckAgain") s.with("stage","Waiting") else if(r.tag=="WaitElapsed" and Set("Waiting","ReceiptWait","DeployWait").contains(s.stage)) rpc(s,if(s.stage=="Waiting") "Status" else if(s.stage=="DeployWait") "DeployStatus" else "DeployReceipt") else closed(s,Disorder)
  action Plan_advance(host:Host,reply:Reply):bool = all {p.stage!="Closed",p'=advance(p,host,reply)}
  action Plan_authorize(reply:Reply):bool = all {p.stage!="Closed",p'=if(p.kind==Authority) advance(p,{signatureValid:false,current:false,persists:false,keyOk:false,journalOk:false},reply) else closed(p,Failed("PreparationUnavailable"))}
  pure def blank(k:Mode):Basis = {owner:1,context:{tokens:Set(),trusted:Set(),collections:Set()},cardFlags:Set(),nftStandard:NoText,calls:[],summary:NoText,origin:NoText,balance:Missing,asset:Missing,counterparty:Missing,mode:k,poisoned:false,short:false,dapp:false,proof:false}
  pure val limb=2^128
  pure def u256at(data:List[int],i:int):Amount = if(i+1<data.length() and data.nth(i)<limb and data.nth(i+1)<limb) Fee(data.nth(i)+limb*data.nth(i+1)) else Missing
  pure def recipientIndex(name:str):Amount = if(name=="transfer") Fee(0) else if(name=="multi_route_swap") Fee(8) else if(Set("transfer_from","safe_transfer_from","safe_batch_transfer_from","transferFrom","safeTransferFrom","safeBatchTransferFrom").contains(name)) Fee(1) else Missing
  pure def slot(c:Call,i:Amount):Amount = match i {Missing=>Missing | Fee(n)=>if(n<c.data.length()) Fee(c.data.nth(n)) else Missing}
  pure def spenderIndex(name:str):Amount = if(Set("approve","increase_allowance","increaseAllowance","setApprovalForAll","set_approval_for_all").contains(name)) Fee(0) else Missing
  pure def spender(c:Call,ctx:Context):Amount = if(c.name=="approve" and c.data.length()==3 and u256at(c.data,1)==Fee(0) and ctx.tokens.contains(c.target) and not(ctx.collections.contains(c.target))) Missing else if(Set("setApprovalForAll","set_approval_for_all").contains(c.name) and c.data.length()==2 and c.data.nth(1)==0) Missing else slot(c,spenderIndex(c.name))
  // 11 and 21 represent distinct addresses sharing displayed prefix and suffix.
  pure def twin(x:int,y:int):bool = x!=y and Set(11,21).contains(x) and Set(11,21).contains(y)
  pure def poisoned(x:Amount,account:int,ctx:Context):bool = match x {Missing=>false | Fee(n)=>ctx.trusted.union(Set(account)).exists(t=>twin(n,t))}
  pure def check(sender:int,calls:List[Call],policy:int):bool = calls.length()>0 and calls.length()<=policy and calls.indices().forall(i=>{ val c=calls.nth(i)
    c.target!=0 and c.target!=sender and c.data.length()<=4096 and not(Set("","1transfer","trans-fer","0x1").contains(c.name))})
  pure def safeBatch(sender:int,calls:List[Call],ctx:Context):bool = calls.indices().forall(i=>{val c=calls.nth(i)
    not(poisoned(slot(c,recipientIndex(c.name)),sender,ctx)) and not(poisoned(spender(c,ctx),sender,ctx))})
  pure def leg(xs:List[int],pos:int):int=if(pos+2>=xs.length()) xs.length()+1 else pos+3+xs.nth(pos+2)
  pure def routeEnd(xs:List[int],pos:int):int={val start=pos+2
    if(start>=xs.length()) xs.length()+1 else if(xs.nth(start)!=0x6272616e6368) leg(xs,start) else {val alt=leg(xs,start+1)
    if(alt>=xs.length() or xs.nth(alt)>xs.length()) xs.length()+1 else 0.to(xs.nth(alt)-1).fold(alt+1,(cursor,_)=>leg(xs,cursor))}}
  pure def avnuRoute(xs:List[int]):bool=xs.length()>=12 and xs.nth(11)>0 and xs.nth(11)<=xs.length() and u256at(xs,1)!=Missing and u256at(xs,4)!=Missing and u256at(xs,6)!=Missing and 0.to(xs.nth(11)-1).fold(12,(cursor,_)=>routeEnd(xs,cursor))==xs.length()
  pure def decode_call(c:Call,ctx:Context):str=if(c.name=="multi_route_swap" and avnuRoute(c.data)) "Swap" else if(c.name=="transfer" and c.data.length()==3 and u256at(c.data,1)!=Missing) "Transfer" else if(Set("approve","increaseAllowance","increase_allowance").contains(c.name) and c.data.length()==3 and u256at(c.data,1)!=Missing) (if(ctx.collections.contains(c.target)) "NftApproval" else "Approve") else if(Set("setApprovalForAll","set_approval_for_all").contains(c.name) and c.data.length()==2) "OperatorApproval" else "Unknown"
  pure def callFlags(sender:int,c:Call,ctx:Context):Set[str]={val k=decode_call(c,ctx)
    (if(ctx.tokens.contains(c.target) or k=="NftApproval") Set() else Set("UnknownContract")).union(if(k=="OperatorApproval" and c.data.nth(1)!=0) Set("OperatorApproval") else Set()).union(if(c.name=="multi_route_swap" and k!="Swap") Set("UndecodedSwap") else Set()).union(if(c.name!="multi_route_swap" and slot(c,recipientIndex(c.name))==Fee(sender)) Set("SelfTransfer") else Set())}
  pure def verify_calls(sender:int,calls:List[Call],ctx:Context):Set[str]=calls.foldl(Set(),(flags,c)=>flags.union(callFlags(sender,c,ctx)))
  pure def verify_calls_for_card(sender:int,calls:List[Call],ctx:Context):Set[str]=calls.foldl(verify_calls(sender,calls,ctx),(flags,c)=>flags.union(if(poisoned(slot(c,recipientIndex(c.name)),sender,ctx)) Set("AddressPoisoning") else Set()).union(if(poisoned(spender(c,ctx),sender,ctx)) Set("SpenderPoisoning") else Set()))
  pure def makeBatch(sender:int,calls:List[Call],ctx:Context):Basis = {...blank(Batch),owner:sender,calls:calls,context:ctx,cardFlags:verify_calls(sender,calls,ctx)}
  action Invoke_reviewed(account:int,calls:List[Call],policy:int,context:Context):bool = all {
    policy == 16,
    check(account,calls,policy),
    safeBatch(account,calls,context),
    draft'=makeBatch(account,calls,context),p'=p }
  pure def transferCall(token:int,recipient:int,amount:int):Call={target:token,name:"transfer",data:[recipient,amount%limb,amount/limb]}
  action Transfer_new(account:int,token:int,recipient:int,amount:int,trusted:Set[int],tokens:Set[int],fee_balance:Amount):bool = all {
    recipient!=0,token!=0,amount>0,amount<limb*limb,
    draft'={...blank(Transfer),calls:[transferCall(token,recipient,amount)],counterparty:Fee(recipient),balance:fee_balance,short:fee_balance==Fee(0),poisoned:poisoned(Fee(recipient),account,{tokens:tokens,collections:Set(),trusted:trusted})},p'=p }
  pure def recoveryCall(account:int,kind:str):Call={target:account,name:kind,data:if(kind=="trigger_escape_guardian") List(1) else List()}
  action Invoke_recovery(account:Account,kind:str):bool = all {
    (if(kind=="deferred_remove_signers") account.family=="Braavos" else account.family=="Ready"),
    draft'={...blank(if(kind=="deferred_remove_signers") TwoFactor else Guardian),owner:account.address,calls:[recoveryCall(account.address,kind)]},p'=p }
  action Invoke_with_activity_summary(summary:str):bool = all {draft'=draft.with("summary",if(summary=="") NoText else Label(summary)),p'=p}
  action Invoke_with_activity_asset(asset:int):bool = all {draft'=draft.with("asset",Fee(asset)),p'=p}
  action Invoke_with_activity_counterparty(counterparty:int):bool = all {draft'=draft.with("counterparty",Fee(counterparty)),p'=p}
  action Invoke_with_fee_balance(balance:int):bool = all {draft'={...draft,balance:Fee(balance),short:balance==0},p'=p}
  action Invoke_with_proof(pool:int,submission:Call):bool = all {draft.calls.length()>0,submission.target==pool,draft.calls.nth(draft.calls.length()-1)==submission,draft'=draft.with("proof",true),p'=p}
  action Invoke_with_dapp_origin(origin:str):bool = all {draft'={...draft,dapp:true,origin:Label(origin),summary:Label(origin)},p'=p}
  type Request={network:int,contract:int,recipient:int,tokenId:int}
  pure def nftCall(standard:str,contract:int,sender:int,dest:int,id:int):Call = {val prefix=[sender,dest,id%limb,id/limb]
    {target:contract,name:if(standard=="721") "transfer_from" else "safe_transfer_from",data:if(standard=="721") prefix else prefix.concat([1,0,0])}}
  action nft_transfer_prepare_transfer(account:int,request:Request,owned:str,policy:int,review:Context):bool = {
    val calls=[nftCall(owned,request.contract,account,request.recipient,request.tokenId)]
    all {request.network==1,request.recipient!=0,account!=0,request.contract!=0,owned!="None",check(account,calls,policy),safeBatch(account,calls,review),draft'={...makeBatch(account,calls,review),counterparty:Fee(request.recipient),nftStandard:Label(owned)},p'=p}}
  pure val contexts=Set({tokens:Set(7),collections:Set(),trusted:Set(11)},{tokens:Set(),collections:Set(7),trusted:Set(11)})
  pure def erc20_approve(token:int,who:int,amount:int):Call={target:token,name:"approve",data:[who,amount%limb,amount/limb]}
  pure val sampleCalls=Set([], [erc20_approve(7,21,0)], [{target:7,name:"multi_route_swap",data:[1,5,0,2,9,0,8,0,3,0,4,1,6,7,10,11,0]}], [transferCall(7,21,5)], [transferCall(7,1,1)], [{target:7,name:"approve",data:[21,0,0]}], [{target:7,name:"mint",data:[]}], [{target:1,name:"0x1",data:[]}])
  action init = all {peer'=Vacant,draft'=blank(Transfer),{nondet a=Set({address:1,deployment:1,family:"Ready"},{address:1,deployment:2,family:"OZ"},{address:1,deployment:1,family:"Braavos"},{address:1,deployment:2,family:"Multisig"}).oneOf()
    nondet k=Set(Authority,Transfer,Batch,Deploy,Refresh,Guardian,TwoFactor).oneOf()
    nondet pol=Set({numerator:3,denominator:2},{numerator:3,denominator:0}).oneOf()
    nondet opts=Set({poisoned:false,short:false,dapp:false,proof:false},{poisoned:false,short:true,dapp:true,proof:false},{poisoned:true,short:true,dapp:false,proof:false},{poisoned:false,short:false,dapp:false,proof:true}).oneOf()
    Plan_new(a,{...blank(k),owner:a.address,calls:if(k==Guardian or k==TwoFactor) List(recoveryCall(a.address,if(k==TwoFactor) "deferred_remove_signers" else "trigger_escape_guardian")) else if(k==Batch or k==Transfer) List(transferCall(7,if(opts.poisoned and k==Transfer) 21 else 2,1)) else List(),short:opts.short,dapp:opts.dapp,mode:k,poisoned:k==Transfer and opts.poisoned,proof:k==Batch and opts.proof},pol)}}
  // A cooperative driver can answer the outstanding request; the other arm can issue any message.
  pure def expected(s:State):str = if(reads.contains(s.stage)) "Rpc" else if(s.stage=="Fresh") "Start" else if(s.stage=="Reviewed") "Confirm" else if(s.stage=="Broadcasted") "Proceed" else if(s.stage=="Pending") "CheckAgain" else if(s.stage=="DeviceRetry") "RetryDevice" else if(s.stage=="Device") "Device" else "WaitElapsed"
  pure val hosts=Set({signatureValid:true,current:true,keyOk:true,persists:true,journalOk:true},{signatureValid:true,current:false,keyOk:false,persists:true,journalOk:true},{signatureValid:false,current:true,keyOk:false,persists:true,journalOk:true},{signatureValid:false,current:true,keyOk:true,persists:true,journalOk:true},{signatureValid:true,current:true,keyOk:true,persists:false,journalOk:true},{signatureValid:true,current:true,keyOk:true,persists:true,journalOk:false})
  action step = any {switchHandle,{nondet k=Set(p.basis,draft).oneOf() openSibling(k)},all {peer'=peer,any {all {draft'=draft, any {
    all {p.stage!="Closed",nondet h=hosts.oneOf()
      nondet cooperative=Bool.oneOf()
      nondet tag=(if(cooperative) Set(expected(p)) else Set("Start","Confirm","RetryEstimate","Rpc","TransportFailure","Device","DeviceFailure","RetryDevice","WaitElapsed","Proceed","CheckAgain")).oneOf()
      nondet id=(if(cooperative) Set(p.id) else Set(0,p.id,p.id+1)).oneOf()
      nondet a=(if(cooperative) Set("ok") else Set("ok","undeployed","miss","absent","coded","mismatch","gateway","429","reverted","wei")).oneOf()
      nondet v=Set(0,1000,1500,1501).oneOf()
      nondet t=Set(0,1790000000000).oneOf()
      nondet payload=Set({n:2,env:{inner:id,v2:true,parsed:true,within:true},guids:[7,9],threshold:1},{n:1,env:{inner:id,v2:true,parsed:true,within:true},guids:[9,7],threshold:1},{n:0,env:{inner:id,v2:true,parsed:true,within:true},guids:[7,7],threshold:2},{n:2,env:{inner:0,v2:false,parsed:false,within:false},guids:[],threshold:0}).oneOf()
      val r={http:{status:if(a=="gateway") 503 else if(a=="429") 429 else 200,host:if(payload.n==1) "rpc.example" else "wallet.nodes.starknet.org",bytes:if(payload.n==0) 300 else 25,code:"screening_pending",single:payload.env.parsed},expiry:if(payload.threshold==0) 100 else 0,blockTime:v,blockHash:if(payload.env.parsed) 7 else 0,owner:if(payload.n==0) List(1) else List(7),guardian:if(payload.n==1) 1 else 0,braavos:if(payload.n==2) List(1,7,0,0) else if(payload.n==1) List(1,7,1,9,0) else List(1),message:if(payload.n==1) "Fee below minimum" else "rpc: with params",escape:if(payload.threshold==1) List(100,1,1,2) else List(),period:if(v==0) List() else List(v),backup:if(a=="ok") List(0) else List(1),receipt:{own:a!="mismatch",success:a=="ok",count:v,wellFormed:payload.env.parsed,objectFee:payload.env.v2,feeUnit:if(a=="wei") "WEI" else if(a=="ok") "FRI" else "unknown"},tag:tag,id:id,answer:a,value:v,now:t,env:payload.env,entries:payload.n,threshold:payload.threshold,signers:payload.guids,bounds:{l1:{amount:0,price:1},l2:{amount:v,price:1},data:{amount:1,price:1}}}
      any {Plan_advance(h,r),all {p.kind==Authority,Plan_authorize(r)},all {relaying(p),Plan_advance_relay(h,r)}}},
    {nondet dev=Set(0,1).oneOf() nondet idx=Set(0,1).oneOf() Plan_with_device(dev,idx)},
    {nondet c=Set({scope:1,registry:1},{scope:2,registry:1},{scope:1,registry:2}).oneOf() Plan_with_scope_claim(c)},
    Plan_close,Plan_cancel,
    all {p.stage=="Closed",nondet a=Set(p.account,{address:2,deployment:2,family:"Ready"}).oneOf() nondet pol=Set(p.policy,{numerator:3,denominator:2}).oneOf() Plan_new(a,draft,pol)},
    {nondet strk=Bool.oneOf() Plan_take_for_gasless(strk)},
    all {p.stage=="Relay",nondet h=hosts.oneOf() nondet quote=Set(1,2).oneOf() Plan_sign_relay(h,quote)} }},
    {nondet ctx=contexts.oneOf() nondet sender=Set(1,11).oneOf() nondet calls=sampleCalls.oneOf() nondet pol=Set(1,16).oneOf() Invoke_reviewed(sender,calls,pol,ctx)},
    {nondet sender=Set(1,11).oneOf() nondet token=Set(0,7).oneOf() nondet dest=Set(0,1,11,21).oneOf() nondet n=Set(0,1,1500000000000000000,limb*limb).oneOf() nondet ctx=contexts.oneOf() nondet b=Set(Missing,Fee(0)).oneOf() Transfer_new(sender,token,dest,n,ctx.trusted,ctx.tokens,b)},
    {nondet a=Set(p.account,{address:1,deployment:1,family:"Braavos"}).oneOf() nondet k=Set("trigger_escape_guardian","escape_guardian","deferred_remove_signers").oneOf() Invoke_recovery(a,k)},
    all {draft.mode==Batch,any {{nondet x=Set("","payment").oneOf() Invoke_with_activity_summary(x)}, {nondet x=Set(1,7).oneOf() Invoke_with_activity_asset(x)}, {nondet x=Set(1,21).oneOf() Invoke_with_activity_counterparty(x)}, {nondet x=Set(0,1500000000000000000).oneOf() Invoke_with_fee_balance(x)}, {nondet x=Set("https://app.example","").oneOf() Invoke_with_dapp_origin(x)}, {nondet pool=Set(1,7).oneOf() nondet c=Set(transferCall(7,1,1),transferCall(7,21,1)).oneOf() Invoke_with_proof(pool,c)}}},
    {nondet sender=Set(0,1).oneOf() nondet req=Set({network:1,contract:3,recipient:2,tokenId:342},{network:2,contract:3,recipient:2,tokenId:0},{network:1,contract:0,recipient:0,tokenId:5}).oneOf() nondet owned=Set("None","721","1155").oneOf() nondet pol=Set(0,16).oneOf() nondet ctx=contexts.oneOf() nft_transfer_prepare_transfer(sender,req,owned,pol,ctx)}
  }}}
  /// An unmatched message consumes the handle.
  observation reply_out_of_order:bool=p.result==Disorder
  /// A cancellation before the write can report that nothing was sent.
  observation cancelled_before_write:bool=p.result==Cancelled
  /// Cancellation of an inactive handle does not report a fresh cancellation.
  observation inactive_cancel:bool=p.result==Inactive
  /// An unreadable chain response refused the request.
  observation chain_read_failed:bool=p.result==Failed("NodeError")
  /// A current request is waiting for its account probe.
  observation account_probe_pending:bool=p.stage=="ReviewProbe"
  /// A refresh exhausted its single status check without finality.
  observation refresh_pending:bool=p.stage=="Pending" and p.kind==Refresh
  /// An ordinary batch was prepared with a revoke addressed to the contact twin.
  observation revoke_to_twin:bool=draft.calls.indices().exists(i=>draft.calls.nth(i)=={target:7,name:"approve",data:[21,0,0]})
  /// An ERC-1155 transfer includes one unit and an empty auxiliary span.
  observation nft_single_unit:bool=draft.calls.indices().exists(i=>draft.calls.nth(i).name=="safe_transfer_from" and draft.calls.nth(i).data.length()==7)
  /// An ERC-721 item transfer carries the two token-ID limbs without a quantity.
  observation nft_item:bool=draft.calls.indices().exists(i=>draft.calls.nth(i).name=="transfer_from" and draft.calls.nth(i).data.length()==4)
  /// A lookalike transfer is constructible even though it must not be signed.
  observation transfer_flagged:bool=draft.mode==Transfer and draft.poisoned
  /// A rejected call or failed step cannot leave a signing continuation active.
  invariant refusal_closes_handle:bool=(match p.result {Failed(_) =>true | Disorder=>true | _=>false}) implies p.stage=="Closed"
  /// Retaining an unrelated deployment could deploy the wrong account.
  invariant deployment_matches_account:bool=p.deployable implies p.account.deployment==p.account.address
  /// A lookalike recipient must not receive a signed transfer.
  invariant no_poisoned_transfer_write:bool=p.kind==Transfer and p.poisoned implies p.signatures==0 and p.writes.length()==0
  /// A recovery write cannot exceed its family cap or the approved FRI quote.
  invariant recovery_cap:bool=recovery(p) and p.writes.length()>0 implies p.fri and p.sameUnit and (match p.actual {Missing=>false | Fee(n)=>n<=cap(p)})
  /// Losing a pending row would leave the wallet unable to track a possibly submitted transaction.
  invariant pending_before_write:bool = p.history.indices().forall(i=>p.rows.union(p.dropped).contains(p.history.nth(i)))
  /// A second write for one transaction can cause an unintended resubmission.
  invariant single_write:bool=p.history.length()==p.history.indices().map(i=>p.history.nth(i)).size() and p.history.indices().forall(i=>p.signed.contains(p.history.nth(i)))
  /// Sending after a failed review would let callers bypass the fee snapshot.
  invariant review_precedes_write:bool=p.history.length()>0 implies p.confirmed and p.reviewed!=Missing
  /// A cancellation that claims an interruption must name a transaction already handed out.
  invariant interrupted_after_write:bool=p.result==Interrupted implies p.stage=="Closed" and p.history.length()>0 and interrupted_failure(p)!="None"
  /// An invalid device reply must not send a new payment.
  invariant device_exchange_is_parked:bool=p.stage=="DeviceRetry" implies signs_on_device(p) and not(p.accepted)
  /// A prepared batch must have passed the shape and non-self-call checks before it can be signed.
  invariant prepared_batch_shape:bool=draft.mode==Batch implies check(draft.owner,draft.calls,16)
  /// An approvable batch must not hide a lookalike value that the warning-only card would show.
  invariant prepared_batch_has_no_poisoning:bool=draft.mode==Batch implies verify_calls_for_card(draft.owner,draft.calls,draft.context).intersect(Set("AddressPoisoning","SpenderPoisoning")).size()==0
  /// An NFT item must use the sender and recipient supplied to the transfer builder.
  invariant nft_endpoints_valid:bool=draft.nftStandard!=NoText implies draft.calls.length()==1 and draft.calls.nth(0).target!=0 and draft.calls.nth(0).data.nth(0)!=0 and draft.calls.nth(0).data.nth(1)!=0
  /// A malformed envelope must not be interpreted as a node acknowledgment.
  invariant reply_envelope_checked:bool=match p.wire {NoSample=>true | Wire(w)=>not(w.parsed) or (w.reply.env.v2 and w.reply.env.inner==w.request and w.reply.env.within and w.reply.env.parsed)}
  /// A foreign or unusable write acknowledgment must not advance into the broadcast phase.
  invariant write_requires_matching_ack:bool=p.stage!="Broadcasted" or (match p.wire {NoSample=>false | Wire(w)=>w.stage=="Write" and w.parsed and w.reply.answer=="ok"})
  /// Missing deployed nonce data must not be silently turned into a signed zero.
  invariant nonce_read_required:bool=match p.wire {NoSample=>true | Wire(w)=>w.stage!="InvokeNonce" or (w.parsed and w.reply.answer=="ok") or not(Set("Write","Device").contains(p.stage))}
  /// A recovery signature must authorize only its family's fixed self-call.
  invariant recovery_exact_call:bool=recovery(p) and p.history.length()>0 implies exactRecovery(p) and ((p.kind==Guardian and p.account.family=="Ready") or (p.kind==TwoFactor and p.account.family=="Braavos"))
  /// Concurrent payments for different payloads must not compete for the same nonce on one account.
  invariant account_nonce_not_reused:bool=match peer {Vacant=>true | Parked(other)=>p.history.indices().forall(i=>other.history.indices().forall(j=>{val x=p.history.nth(i) val y=other.history.nth(j)
    x.role!="invoke" or y.role!="invoke" or x.address!=y.address or x.nonce!=y.nonce or x==y}))}
  /// Untrusted RPC time must not backdate the timestamp of a pending activity row.
  invariant activity_not_backdated:bool=p.stage!="Write" or p.submittedAt>=p.previousNow
  /// A signature collected during recovery review cannot stand for a broadcast.
  invariant query_signature_not_broadcast:bool=p.queryHash==NoText or p.confirmed or p.history.length()==0
  /// The signature accompanying a handed-out write must actually authorize the transaction.
  invariant handed_signature_valid:bool=p.stage!="Write" or p.validSig
  /// An invoke dependent on a reverted deployment must not leave the wallet.
  invariant invoke_requires_successful_deploy:bool=not(p.revertedDeploy) or not(p.writes.indices().exists(i=>p.writes.nth(i)=="invoke"))
  /// A retried estimate cannot erase signatures previously obtained.
  invariant review_retry_keeps_signatures:bool=p.signatures>=p.priorSigs
  /// Installing a device on a running plan must not retroactively authorize recovery with that device.
  invariant no_device_recovery_write:bool=not(recovery(p)) or p.history.length()==0 or not(p.deviceSigned)
  /// A changed owner, guardian or signer set must not authorize an ordinary account write.
  invariant live_authority_matches:bool=p.history.length()==0 or recovery(p) or (match p.submitRead {NotRead=>true | ReadAuth(a)=>if(p.account.family=="Ready") a.owner==[7] and a.guardian==0 and a.blockHash!=0 else if(p.account.family=="Braavos") (braavos_signers(a.braavos)=="ok" or (braavos_signers(a.braavos)=="strong" and a.expiry>0 and a.time>a.expiry)) else if(p.account.family=="Multisig") a.threshold==1 and sameMembers(a.signers,[7,9]) else true})
  /// A confirmed spend must have passed both the live authorization read and review-time membership checks.
  invariant multisig_membership_checked:bool=p.kind==Batch and p.account.family=="Multisig" and p.writes.length()>0 implies p.reviewAuth and p.submitAuth
  /// A signed write after lock could move funds without a current session.
  invariant approval_current_for_write:bool=p.history.length()>0 implies p.approvedSession and p.signCurrent
  /// Each signed resource limit must fit on the wire and include the reviewed per-lane margin.
  invariant signed_fee_lanes:bool=p.history.indices().forall(i=>{val b=p.history.nth(i).bounds
    krusty_bounds(b) and maxSpend(b)==maxSpend(quote(p.submitRaw,50))})
  /// A signed invoke must carry precisely the ordered calls approved by its review.
  invariant reviewed_payload:bool=p.history.indices().forall(i=>p.history.nth(i).role!="invoke" or p.history.nth(i).calls==p.reviewCalls)
  /// An unresolved proof write must remain recoverable after a transport failure.
  invariant unresolved_proof_retained:bool=p.proof and p.history.length()>0 and Set(Failed("HashMismatch"),Failed("SubmissionIndeterminate")).contains(p.result) implies p.journal==Submitting(p.history.nth(p.history.length()-1))
  /// A wallet must not spend past the quote that the user approved.
  invariant settled_within_review:bool=p.writes.length()>0 implies p.confirmed and not(exceeds_reviewed(p.reviewed,p.actual,p.sameUnit,p.policy))
  /// An authority check must not request signatures or cause a broadcast.
  invariant authority_read_only:bool=p.kind==Authority implies p.signatures==0 and p.writes.length()==0
  /// Handing off the review must disable the ordinary submission path.
  invariant relay_excludes_write:bool=p.taken implies p.writes.length()==0 and (relaying(p) or p.stage=="Closed")
}
