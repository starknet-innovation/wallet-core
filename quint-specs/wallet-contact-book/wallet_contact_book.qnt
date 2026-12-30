module wallet_contact_book {
  // Two directories; one process-wide writer lock. Files can be replaced without that lock.
  // Scale the shared 200-entry bound to two; identities abstract padded hex by numeric value.
  pure val CAP = 2
  type Net = Main | Sep
  pure def catalog(network: Net): str = if (network == Main) "SN_MAIN" else "SN_SEPOLIA"
  type MaybeNet = Known(Net) | Unknown
  pure def fromCatalog(id: str): MaybeNet = if (id == catalog(Main)) Known(Main) else if (id == catalog(Sep)) Known(Sep) else Unknown
  type Key = Absent | KeyValue(int) | InvalidKey
  type Label = {units:int, hidden:bool, padded:bool, name:int}
  pure def isLabel(value:Label):bool = value.units >= 1 and value.units <= 64 and not(value.hidden)
  type Id = (str,int)
  type Entry = {id:Id, net:str, address:int, label:Label, signer:Key, coord:Key, canonical:bool}
  type Rows = List[Entry]
  type File = Missing | BadDocument | Versioned({version:int, rows:Rows})
  type Loaded = ReadError | Entries(Rows)
  pure def valid(e:Entry):bool = fromCatalog(e.net) != Unknown and e.address > 0 and e.canonical and e.id == (e.net,e.address) and isLabel(e.label) and e.signer != InvalidKey and e.coord != InvalidKey
  pure def matchesId(xs:Rows,id:Id):Rows = xs.select(e=>e.id == id)
  pure def load(f:File):Loaded = match f {
    | Missing => Entries([]) | BadDocument => ReadError
    | Versioned(v) => if(v.version != 1) ReadError else Entries(v.rows.foldl([], (acc,e)=> if(valid(e) and acc.length()<CAP and matchesId(acc,e.id).length()==0) acc.append(e) else acc)) }
  // Post-decode layer of parse: the lexer and felt/hex conversions themselves are outside the model.
  type Parts = {units:int, prefix:bool, arity:int, net:str, address:int, signer:Key, coord:Key}
  type Parsed = Unrecognized | OtherNetwork | ValidCard({network:Net,address:int,signer:Key,coord:Key})
  pure def classify(p:Parts,network:Net):Parsed = if(p.units>512 or not(p.prefix) or p.arity!=4 or fromCatalog(p.net)==Unknown or p.address<=0 or p.signer==InvalidKey or p.coord==InvalidKey) Unrecognized else if(p.net!=catalog(network)) OtherNetwork else ValidCard({network:network,address:p.address,signer:p.signer,coord:p.coord})
  type Projection = Invisible | Public({network:Net,id:Id,address:int,label:Label,signer:Key,coord:Key})
  pure def view(entry:Entry):Projection = match fromCatalog(entry.net) { | Unknown => Invisible | Known(n) => Public({network:n,id:entry.id,address:entry.address,label:entry.label,signer:entry.signer,coord:entry.coord}) }
  type Listing = ListError | Contacts(List[Projection])
  pure def listing(f:File,network:Net):Listing = match load(f) { | ReadError => ListError | Entries(xs) => Contacts(xs.select(e=>e.net==catalog(network)).foldl([], (acc,e)=>acc.append(view(e)))) }
  pure def rows(f:File):Rows = match load(f) { | Entries(xs)=>xs | ReadError=>[] }
  pure def store(xs:Rows):File = Versioned({version:1,rows:xs})
  pure def compatible(a:Key,b:Key):bool = a==Absent or b==Absent or a==b
  pure def keep(a:Key,b:Key):Key = if(b==Absent) a else b
  pure def incoming(n:Net,l:Label,a:int,s:Key,c:Key):Entry = {net:catalog(n),id:(catalog(n),a),address:a,label:l.with("padded",false),signer:s,coord:c,canonical:true}
  pure def canSave(xs:Rows,e:Entry):bool = { val prev=matchesId(xs,e.id)
    if(prev.length()==0) xs.length()<CAP else compatible(prev.head().signer,e.signer) and compatible(prev.head().coord,e.coord) }
  pure def applySave(xs:Rows,e:Entry):Rows = { val prev=matchesId(xs,e.id)
    xs.select(x=>x.id!=e.id).append(if(prev.length()==0) e else e.with("signer",keep(prev.head().signer,e.signer)).with("coord",keep(prev.head().coord,e.coord))) }
  type Op = Save(Entry) | Remove(Id)
  type Job = {dir:int, before:Rows, after:Rows, requested:MaybeNet, op:Op}
  type Lock = Free | Writing(Job)
  type Report = Quiet | Committed(Job) | LateError(Job) | EarlyError | Miss({dir:int,raw:File})
  type Paste = NoPaste | Pasted({text:Parts,network:Net})
  // Save the call inputs separately from the result actually returned. Reads include
  // errors and invisible entries and keep their own snapshot across later writes.
  type Query = Idle | Inspect(File) | ListFor({raw:File, network:Net}) | Project(Entry)
  type Reply = NoReply | ReadBack(Loaded) | Listed(Listing) | Projected(Projection)
  var query: Query
  var reply: Reply
  var clipboard:Paste
  var parsed:Parsed
  action keepQuery = all {query'=query, reply'=reply}
  action keepCard = all {clipboard'=clipboard, parsed'=parsed}
  pure val good={units:110,prefix:true,arity:4,net:"SN_MAIN",address:291,signer:KeyValue(1110),coord:KeyValue(1)}
  pure val cards=Set(good,good.with("net","SN_SEPOLIA"),good.with("units",513),good.with("prefix",false),good.with("arity",5),good.with("net","SN_OTHER"),good.with("address",0),good.with("signer",InvalidKey),good.with("coord",InvalidKey))
  action paste(text:Parts,network:Net):bool=all {keepQuery,
    clipboard'=Pasted({text:text,network:network}),parsed'=classify(text,network),
    disk'=disk,lock'=lock,report'=report}
  var disk:int -> File
  var lock:Lock
  var report:Report
  action contacts_save(dir:int,network:Net,label:Label,address:int,public_key_x:Key,nostr_public_key:Key):bool = {
    val e=incoming(network,label,address,public_key_x,nostr_public_key)
    val xs=rows(disk.get(dir))
    all {
      lock==Free,
      valid(e),
      load(disk.get(dir))!=ReadError,
      canSave(xs,e),
      lock'=Writing({dir:dir,before:xs,after:applySave(xs,e),requested:Known(network),op:Save(e)}), keepCard,keepQuery,disk'=disk, report'=Quiet} }
  action contacts_remove(dir:int,id:Id):bool = { val xs=rows(disk.get(dir))
    val ys=xs.select(e=>e.id!=id)
    all {
      lock==Free,
      load(disk.get(dir))!=ReadError,
      keepCard,keepQuery,disk'=disk,
      lock'=if(xs.length()==ys.length()) Free else Writing({dir:dir,before:xs,after:ys,requested:Unknown,op:Remove(id)}), report'=if(xs.length()==ys.length()) Miss({dir:dir,raw:disk.get(dir)}) else Quiet} }
  type IO = Ok | BeforeRename | AfterRename
  action finish(io:IO):bool = match lock { | Free=>all {false,lock'=lock,keepCard,keepQuery,disk'=disk,report'=report} | Writing(j)=>all {lock'=Free,keepCard,keepQuery,disk'=if(io==BeforeRename) disk else disk.set(j.dir,store(j.after)),report'=if(io==Ok) Committed(j) else if(io==BeforeRename) EarlyError else LateError(j)} }
  action replace(dir:int,file:File):bool = all {keepCard,keepQuery,disk'=disk.set(dir,file),lock'=lock,report'=Quiet}
  action keepBook = all {disk'=disk, lock'=lock, report'=report, keepCard}
  action inspect(dir:int):bool = all {
    query'=Inspect(disk.get(dir)),
    reply'=ReadBack(load(disk.get(dir))),
    keepBook
  }
  action listContacts(dir:int,network:Net):bool = all {
    query'=ListFor({raw:disk.get(dir), network:network}),
    reply'=Listed(listing(disk.get(dir),network)),
    keepBook
  }
  action project(entry:Entry):bool = all {
    query'=Project(entry),
    reply'=Projected(view(entry)),
    keepBook
  }
  pure val dirs=Set(0,1)
  pure val nets=Set(Main,Sep)
  pure val ada={units:3,hidden:false,padded:true,name:1}
  pure val labels=Set(ada,ada.with("name",2),ada.with("units",0),ada.with("units",65),ada.with("hidden",true))
  pure val keyDomain=Set(Absent,InvalidKey,KeyValue(1),KeyValue(2))
  pure val first=incoming(Main,ada,291,KeyValue(1),Absent).with("label",ada)
  pure val second=incoming(Sep,ada,2748,Absent,KeyValue(2))
  pure val malformed=first.with("canonical",false)
  pure val other = incoming(Main,ada,1,Absent,Absent)
  pure val samples=Set(store([first,other]),store([first.with("label",ada.with("hidden",true)),second]),
    store([first.with("label",ada.with("units",65))]),Missing,BadDocument,Versioned({version:2,rows:[first]}),store([malformed,first,first.with("signer",KeyValue(2)),second,incoming(Main,ada,1,Absent,Absent)]),store([second]))
  action init=all {clipboard'=NoPaste,parsed'=Unrecognized,query'=Idle,reply'=NoReply,disk'=dirs.mapBy(d=>Missing),lock'=Free,report'=Quiet}
  action step={nondet d=dirs.oneOf()
    any {{nondet text=cards.oneOf()
      nondet n=nets.oneOf()
      paste(text,n)},all {lock==Free,load(disk.get(d))!=ReadError,nondet n=nets.oneOf()
      nondet l=labels.oneOf()
      all {isLabel(l),nondet a=Set(0,1,3,291,2748).oneOf()
        all {a>0,nondet s=keyDomain.oneOf()
          all {s!=InvalidKey,nondet c=keyDomain.oneOf()
            contacts_save(d,n,l,a,s,c)}}}},
      all {lock==Free,nondet id=Set(first.id,second.id,(catalog(Main),1),(catalog(Sep),3),("unknown",0)).oneOf()
        contacts_remove(d,id)},
      all {lock!=Free,nondet io=Set(Ok,BeforeRename,AfterRename).oneOf()
        finish(io)},
      {nondet f=samples.oneOf()
        replace(d,f)},inspect(d),{nondet n=nets.oneOf()
        listContacts(d,n)},{nondet e=Set(first,second,malformed,first.with("net","unknown")).oneOf()
        project(e)} } }
  pure def jobs(r:Report):Set[Job]=match r { | Committed(j)=>Set(j) | LateError(j)=>Set(j) | _=>Set() }
  /// A committed re-save cannot silently replace or erase either trusted key.
  invariant keys_persist:bool=jobs(report).forall(j=>match j.op { | Remove(_)=>true | Save(e)=>matchesId(j.before,e.id).indices().forall(i=>{ val old=matchesId(j.before,e.id).nth(i)
    val now=matchesId(rows(disk.get(j.dir)),e.id)
    now.length()==1 and (old.signer==Absent or now.head().signer==old.signer) and (old.coord==Absent or now.head().coord==old.coord) }) })
  /// A save must put the validated and trimmed entry last, not save a different identity or label.
  invariant saved_projection:bool=jobs(report).forall(j=>match j.op { | Remove(_)=>true | Save(e)=>{ val xs=rows(disk.get(j.dir))
    xs.length()>0 and { val lastEntry=xs.nth(xs.length()-1)
      valid(lastEntry) and lastEntry.id==e.id and lastEntry.label==e.label and not(lastEntry.label.padded) and (e.signer==Absent or lastEntry.signer==e.signer) and (e.coord==Absent or lastEntry.coord==e.coord) } } })
  /// Removing an identity must not leave it available to coordination.
  invariant removed_absent:bool=jobs(report).forall(j=>match j.op { | Save(_)=>true | Remove(id)=>matchesId(rows(disk.get(j.dir)),id).length()==0 })
  /// A harmless typo in an id cannot rewrite the original raw file.
  invariant miss_preserves_disk:bool=match report { | Miss(m)=>disk.get(m.dir)==m.raw | _=>true }
  /// An update must preserve the relative order and contents of all unrelated contacts.
  invariant unrelated_preserved:bool=jobs(report).forall(j=>{val id=match j.op { | Save(e)=>e.id | Remove(k)=>k }
    rows(disk.get(j.dir)).select(x=>x.id!=id)==j.before.select(x=>x.id!=id) })
  // Independent extension literals and validity rules for the expected results.
  pure def expectedNet(id:str):MaybeNet =
    if(id=="SN_MAIN") Known(Main) else if(id=="SN_SEPOLIA") Known(Sep) else Unknown
  pure def safe(l:Label):bool = not(l.hidden) and l.units>0 and l.units<=64
  pure def eligible(e:Entry):bool = and {
    expectedNet(e.net)!=Unknown, e.canonical, e.address>0, e.id==(e.net,e.address),
    safe(e.label), e.signer!=InvalidKey, e.coord!=InvalidKey
  }
  pure def reference(xs:Rows):Rows = {
    val winners=xs.indices().filter(i=>eligible(xs.nth(i)) and not(xs.indices().exists(k=>
      k<i and eligible(xs.nth(k)) and xs.nth(k).id==xs.nth(i).id)))
    range(0,xs.length()).foldl([], (acc,i)=>
      if(winners.contains(i) and winners.filter(k=>k<i).size()<CAP) acc.append(xs.nth(i)) else acc)
  }
  pure def expectedView(e:Entry):Projection = match expectedNet(e.net) {
    | Unknown=>Invisible
    | Known(n)=>Public({network:n,id:e.id,address:e.address,label:e.label,signer:e.signer,coord:e.coord})
  }
  pure def expectedList(raw:File,n:Net):Listing = match raw {
    | Missing=>Contacts([])
    | BadDocument=>ListError
    | Versioned(v)=>if(v.version!=1) ListError else Contacts(
        reference(v.rows).foldl([], (acc,e)=>
          if(expectedNet(e.net)==Known(n)) acc.append(expectedView(e)) else acc))
  }
  /// Missing storage is empty. Malformed or unsupported storage must fail the read.
  invariant unsupported_closed:bool = match query {
    | Inspect(f)=>match f {
        | Missing=>reply==ReadBack(Entries([]))
        | BadDocument=>reply==ReadBack(ReadError)
        | Versioned(v)=>v.version==1 or reply==ReadBack(ReadError)
      }
    | _=>true
  }
  /// A version-one read returns the first valid occurrence of each ID in input order.
  invariant first_valid_prefix:bool = match query {
    | Inspect(f)=>match f { | Versioned(v)=>v.version!=1 or reply==ReadBack(Entries(reference(v.rows))) | _=>true }
    | _=>true
  }
  /// Compare the returned list, including failures, with the original network and file.
  invariant network_order:bool = match query {
    | ListFor(q)=>reply==Listed(expectedList(q.raw,q.network))
    | _=>true
  }
  /// Check the installed network before filtering and the decoder against its raw input.
  invariant catalog_matches_extension:bool = and {
    jobs(report).forall(j=>match j.op {
      | Remove(_)=>true
      | Save(_)=>match disk.get(j.dir) {
          | Versioned(v)=>v.rows.length()>0 and {
              val e=v.rows.nth(v.rows.length()-1)
              expectedNet(e.net)==j.requested and e.id==(e.net,e.address)
            }
          | _=>false
        }
    }),
    match query {
      | Project(e)=>match reply {
          | Projected(p)=>match p {
              | Invisible=>expectedNet(e.net)==Unknown
              | Public(c)=>Known(c.network)==expectedNet(e.net)
            }
          | _=>false
        }
      | _=>true
    }
  }
  /// Even an unvalidated contact must project its public fields without substitution.
  invariant public_fields_preserved:bool = match query {
    | Project(e)=>reply==Projected(expectedView(e))
    | _=>true
  }
  // An external replacement may be oversized or malformed. Only constrain the raw
  // file installed by our writer, including a rename followed by a durability error.
  val installed = jobs(report).map(j=>disk.get(j.dir))
  invariant labels_safe:bool = and {
    installed.forall(f=>match f {
      | Versioned(v)=>v.rows.indices().forall(i=>safe(v.rows.nth(i).label))
      | _=>false
    }),
    match reply {
      | ReadBack(r)=>match r { | Entries(xs)=>xs.indices().forall(i=>safe(xs.nth(i).label)) | ReadError=>true }
      | _=>true
    }
  }
  /// A different-network warning is reserved for an otherwise well-formed card.
  invariant classification_order:bool = match clipboard {
    | NoPaste=>true
    | Pasted(c)=>{
        val p=c.text
        val wellFormed=p.units<=512 and p.prefix and p.arity==4 and expectedNet(p.net)!=Unknown
          and p.address>0 and p.signer!=InvalidKey and p.coord!=InvalidKey
        if(not(wellFormed)) parsed==Unrecognized
        else if(expectedNet(p.net)!=Known(c.network)) parsed==OtherNetwork
        else parsed==ValidCard({network:c.network,address:p.address,signer:p.signer,coord:p.coord})
      }
  }
  /// A pasted card is usable on this network.
  observation recognized_card:bool=match clipboard { | NoPaste=>false | Pasted(c)=>match parsed { | ValidCard(_)=>true | _=>false } }
  /// A valid card belongs to the other network.
  observation network_mismatch:bool=match clipboard { | NoPaste=>false | Pasted(c)=>parsed==OtherNetwork }
  /// A malformed card is not recognized.
  observation rejected_card:bool=match clipboard { | NoPaste=>false | Pasted(c)=>parsed==Unrecognized }
  /// The mobile bound applies to the whole loaded file, not to each network separately.
  invariant book_bounded:bool = and {
    installed.forall(f=>match f { | Versioned(v)=>v.rows.length()<=CAP | _=>false }),
    match reply { | ReadBack(r)=>match r { | Entries(xs)=>xs.length()<=CAP | ReadError=>true } | _=>true }
  }
  /// A key can be added to a previously keyless slot.
  observation key_added:bool=jobs(report).exists(j=>match j.op { | Save(e)=>matchesId(j.before,e.id).indices().exists(i=>{val old=matchesId(j.before,e.id).nth(i)
    (old.signer==Absent and e.signer!=Absent) or (old.coord==Absent and e.coord!=Absent)}) | _=>false })
  /// A known contact has a changed display label.
  observation renamed:bool=jobs(report).exists(j=>match j.op { | Save(e)=>matchesId(j.before,e.id).indices().exists(i=>matchesId(j.before,e.id).nth(i).label!=e.label) | _=>false })
  /// A saved contact inherited an omitted key.
  observation inherited_key:bool=jobs(report).exists(j=>match j.op { | Save(e)=>matchesId(j.before,e.id).indices().exists(i=>{val old=matchesId(j.before,e.id).nth(i)
    (old.signer!=Absent and e.signer==Absent) or (old.coord!=Absent and e.coord==Absent)}) | _=>false })
  /// An unknown-id removal left rejected rows on disk.
  observation dirty_miss:bool=match report { | Miss(m)=>match m.raw { | Versioned(v)=>v.rows.length()>rows(m.raw).length() | _=>false } | _=>false }
  /// The rename took effect despite a durability error.
  observation installed_on_error:bool=match report { | LateError(_)=>true | _=>false }
  /// The write failed before replacing the book.
  observation write_failed:bool=report==EarlyError
  /// A removal committed a filtered book.
  observation removal_committed:bool=jobs(report).exists(j=>match j.op { | Remove(_)=>true | _=>false })
  /// The process has read a snapshot no longer reflected on disk.
  observation stale_write_pending:bool=match lock { | Writing(j)=>load(disk.get(j.dir))!=Entries(j.before) | Free=>false }
  /// A structurally bad entry with a recognized network is projectable.
  observation unchecked_projection:bool = match query {
    | Project(e)=>not(valid(e)) and reply!=Projected(Invisible)
    | _=>false
  }
}
