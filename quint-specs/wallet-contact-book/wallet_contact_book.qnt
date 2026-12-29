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
  type Job = {dir:int, before:Rows, after:Rows, op:Op}
  type Lock = Free | Writing(Job)
  type Report = Quiet | Committed(Job) | LateError(Job) | EarlyError | Miss({dir:int,raw:File})
  type Paste = NoPaste | Pasted({text:Parts,network:Net})
  var clipboard:Paste
  pure val good={units:110,prefix:true,arity:4,net:"SN_MAIN",address:291,signer:KeyValue(1110),coord:KeyValue(1)}
  pure val cards=Set(good,good.with("units",513),good.with("prefix",false),good.with("arity",5),good.with("net","SN_OTHER"),good.with("address",0),good.with("signer",InvalidKey),good.with("coord",InvalidKey))
  action paste(text:Parts,network:Net):bool=all {clipboard'=Pasted({text:text,network:network}),disk'=disk,lock'=lock,report'=report}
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
      lock'=Writing({dir:dir,before:xs,after:applySave(xs,e),op:Save(e)}), clipboard'=clipboard,disk'=disk, report'=Quiet} }
  action contacts_remove(dir:int,id:Id):bool = { val xs=rows(disk.get(dir))
    val ys=xs.select(e=>e.id!=id)
    all {
      lock==Free,
      load(disk.get(dir))!=ReadError,
      clipboard'=clipboard,disk'=disk,
      lock'=if(xs.length()==ys.length()) Free else Writing({dir:dir,before:xs,after:ys,op:Remove(id)}), report'=if(xs.length()==ys.length()) Miss({dir:dir,raw:disk.get(dir)}) else Quiet} }
  type IO = Ok | BeforeRename | AfterRename
  action finish(io:IO):bool = match lock { | Free=>all {false,lock'=lock,clipboard'=clipboard,disk'=disk,report'=report} | Writing(j)=>all {lock'=Free,clipboard'=clipboard,disk'=if(io==BeforeRename) disk else disk.set(j.dir,store(j.after)),report'=if(io==Ok) Committed(j) else if(io==BeforeRename) EarlyError else LateError(j)} }
  action replace(dir:int,file:File):bool = all {clipboard'=clipboard,disk'=disk.set(dir,file),lock'=lock,report'=Quiet}
  action inspect(dir:int):bool = all {
    load(disk.get(dir))!=ReadError,
    clipboard'=clipboard,disk'=disk,lock'=lock,report'=report}
  action listContacts(dir:int,network:Net):bool = all {
    listing(disk.get(dir),network)!=ListError,
    clipboard'=clipboard,disk'=disk,lock'=lock,report'=report}
  action project(entry:Entry):bool = all {
    view(entry)!=Invisible,
    clipboard'=clipboard,disk'=disk,lock'=lock,report'=report}
  pure val dirs=Set(0,1)
  pure val nets=Set(Main,Sep)
  pure val ada={units:3,hidden:false,padded:true,name:1}
  pure val labels=Set(ada,ada.with("name",2),ada.with("units",0),ada.with("units",65),ada.with("hidden",true))
  pure val keyDomain=Set(Absent,InvalidKey,KeyValue(1),KeyValue(2))
  pure val first=incoming(Main,ada,291,KeyValue(1),Absent).with("label",ada)
  pure val second=incoming(Sep,ada,2748,Absent,KeyValue(2))
  pure val malformed=first.with("canonical",false)
  pure val samples=Set(Missing,BadDocument,Versioned({version:2,rows:[first]}),store([malformed,first,first.with("signer",KeyValue(2)),second,incoming(Main,ada,1,Absent,Absent)]),store([second]))
  action init=all {clipboard'=NoPaste,disk'=dirs.mapBy(d=>Missing),lock'=Free,report'=Quiet}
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
        listContacts(d,n)},{nondet e=Set(first,malformed,first.with("net","unknown")).oneOf()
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
  /// Unsupported envelopes must not yield trusted contacts.
  invariant unsupported_closed:bool=dirs.forall(d=>match disk.get(d) { | Versioned(v)=>v.version==1 or load(disk.get(d))==ReadError | BadDocument=>load(disk.get(d))==ReadError | Missing=>load(disk.get(d))==Entries([]) })
  pure def reference(xs:Rows):Rows={ val winners=xs.indices().filter(i=>valid(xs.nth(i)) and not(xs.indices().exists(k=>k<i and valid(xs.nth(k)) and xs.nth(k).id==xs.nth(i).id)))
    range(0,xs.length()).foldl([], (acc,i)=>if(winners.contains(i) and winners.filter(k=>k<i).size()<CAP) acc.append(xs.nth(i)) else acc)
  }
  /// Raw validation, first occurrence, ordering and the global cap determine the trust list.
  invariant first_valid_prefix:bool=dirs.forall(d=>match disk.get(d) { | Versioned(v)=>v.version!=1 or rows(disk.get(d))==reference(v.rows) | _=>true })
  /// Network filtering must not reorder or leak contacts from another chain.
  invariant network_order:bool=dirs.forall(d=>nets.forall(n=>match load(disk.get(d)){ | ReadError=>listing(disk.get(d),n)==ListError | Entries(xs)=>listing(disk.get(d),n)==Contacts(xs.foldl([], (acc,e)=>if(fromCatalog(e.net)==Known(n)) acc.append(view(e)) else acc)) }))
  /// A stored network must resolve to the extension's network, not route a contact to another chain.
  invariant catalog_matches_extension:bool=dirs.forall(d=>rows(disk.get(d)).indices().forall(i=>{val e=rows(disk.get(d)).nth(i)
    (e.net=="SN_MAIN" and fromCatalog(e.net)==Known(Main) and catalog(Main)==e.net) or (e.net=="SN_SEPOLIA" and fromCatalog(e.net)==Known(Sep) and catalog(Sep)==e.net) }))
  /// Projecting a known network must preserve even the unvalidated public fields verbatim.
  invariant public_fields_preserved:bool=dirs.forall(d=>match disk.get(d){ | Versioned(v)=>v.rows.indices().forall(i=>{ val e=v.rows.nth(i)
    match view(e) { | Invisible=>fromCatalog(e.net)==Unknown | Public(c)=>Known(c.network)==fromCatalog(e.net) and c.label==e.label and c.address==e.address and c.id==e.id and c.signer==e.signer and c.coord==e.coord } }) | _=>true })
  /// Unsafe or overlong display labels cannot enter the trust list.
  invariant labels_safe:bool=dirs.forall(d=>rows(disk.get(d)).indices().forall(i=>{val l=rows(disk.get(d)).nth(i).label
    not(l.hidden) and l.units>0 and l.units<=64 }))
  /// A different-network warning is reserved for an otherwise well-formed card.
  invariant classification_order:bool=match clipboard { | NoPaste=>true | Pasted(c)=>{val p=c.text
    val validParts=p.units<=512 and p.prefix and p.arity==4 and Set("SN_MAIN","SN_SEPOLIA").contains(p.net) and p.address>0 and p.signer!=InvalidKey and p.coord!=InvalidKey
    val answer=classify(p,c.network)
    (answer!=Unrecognized)==validParts and (answer==OtherNetwork)==(validParts and p.net!=catalog(c.network)) } }
  /// A pasted card is usable on this network.
  observation recognized_card:bool=match clipboard { | NoPaste=>false | Pasted(c)=>match classify(c.text,c.network) { | ValidCard(_)=>true | _=>false } }
  /// A valid card belongs to the other network.
  observation network_mismatch:bool=match clipboard { | NoPaste=>false | Pasted(c)=>classify(c.text,c.network)==OtherNetwork }
  /// A malformed card is not recognized.
  observation rejected_card:bool=match clipboard { | NoPaste=>false | Pasted(c)=>classify(c.text,c.network)==Unrecognized }
  /// The mobile bound applies to the whole loaded file, not to each network separately.
  invariant book_bounded:bool=dirs.forall(d=>rows(disk.get(d)).length()<=CAP)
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
  observation unchecked_projection:bool=dirs.exists(d=>match disk.get(d) { | Versioned(v)=>v.rows.indices().exists(i=>not(valid(v.rows.nth(i))) and view(v.rows.nth(i))!=Invisible) | _=>false })
}
