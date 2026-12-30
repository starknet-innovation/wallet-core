module wallet_javascript_regex {
  // Finite grammar slice: nested ordinary captures around literal a, empty
  // sequence, a{}, a), (?=(a))b|a and the extension prefix ^(?:send|sent)\b\s*.
  // Counts compress identical group frames and homogeneous scalar runs.
  type Pattern = Literal(int) | TrialAlt | SendPrefix | EmptyAlt | MissingDigits | ExtraClose
  type Root = Atom(int) | TrialRoot | SendRoot | Epsilon
  type Regex = {root: Root, groups: int, ic: bool}
  type Text = {header:bool,prefix: int, upper: bool, suffix: int} // emoji^prefix [aA] emoji^suffix, or send/SENT + spaces
  type Span = {start:int, end:int}
  type Result = Miss | Exhausted | Found(Span)
  type OptionSpan = Absent | Present(Span)
  pure val STEP_BUDGET = 300000
  pure val DEPTH_BUDGET = 512
  pure def scalarLen(t:Text):int = (if(t.header) 4 else t.prefix+1)+t.suffix
  pure def compile(p:Pattern,i:bool):Regex = match p {
    | TrialAlt => {root:TrialRoot,groups:1,ic:i} // (?=(a))b|a
    | SendPrefix => {root:SendRoot,groups:0,ic:i}
    | Literal(n) => {root:Atom(n),groups:n,ic:i}
    | _ => {root:Epsilon,groups:0,ic:i}
  }
  // Exact seq-call counts in this grammar. A failed literal descends n
  // groups; success additionally visits every remaining empty sequence.
  pure def scan(r:Regex,t:Text,from:int): {cost:int,peak:int,hits:bool,span:Span} = {
    if(r.root==SendRoot) {
      val ok = from==0 and t.header and (not(t.upper) or r.ic)
      val work = if(ok) 11+2*t.suffix+(if(t.upper) 4 else 0) else if(from>scalarLen(t)) 0 else scalarLen(t)-from+1+(if(from==0) 3 else 0)
      {cost:work,peak:if(ok) 10+2*t.suffix else if(from==0) 3 else if(from<=scalarLen(t)) 1 else 0,hits:ok,span:{start:0,end:scalarLen(t)}}
    } else {
    val n = match r.root { | Atom(k) => k | _ => 0 }
    val empty = r.root == Epsilon
    val hits = from <= scalarLen(t) and (empty or (not(t.header) and from <= t.prefix and (not(t.upper) or r.ic)))
    val pos = if(empty) from else t.prefix
    val misses = if(from > scalarLen(t)) 0 else if(hits) pos-from else scalarLen(t)-from+1
    val cost = if(r.root==TrialRoot) 4*misses+(if(hits) 8 else 0) else misses*(n+1) + (if(not(hits)) 0 else if(r.root == Epsilon) 1 else 2*n+2)
    val peak = if(from > scalarLen(t)) 0 else if(r.root==TrialRoot) (if(hits) 5 else 3) else if(hits) (if(r.root == Epsilon) 1 else 2*n+2) else n+1
    {cost:cost,peak:peak,hits:hits,span:{start:pos,end:if(empty) pos else pos+1}}
    }
  }
  pure def try_find_at(r:Regex,input:Text,from:int):Result = {
    val s = scan(r,input,from)
    if(s.cost > STEP_BUDGET or s.peak > DEPTH_BUDGET) Exhausted else if(s.hits) Found(s.span) else Miss
  }
  pure def flattened(v:Result):OptionSpan = match v { | Found(s) => Present(s) | _ => Absent }
  pure def find_at(r:Regex,input:Text,from:int):OptionSpan = flattened(try_find_at(r,input,from))
  pure def is_match(r:Regex,text:Text):bool = find_at(r,text,0) != Absent
  // An unmatched group still has a slot in exec's result. Only the
  // populated slots share the whole match's scalar slice in this grammar.
  type Captures = {slice:OptionSpan,slots:int,copies:int}
  pure val noCaptures = {slice:Absent,slots:0,copies:0}
  pure def captures(r:Regex,text:Text): Captures = {
    val whole = find_at(r,text,0)
    // The assertion's continuation fails on b. Its trial never commits.
    val populated = match r.root { | Atom(k) => k | _ => 0 }
    if(whole==Absent) noCaptures
    else {slice:whole,slots:r.groups+1,copies:populated+1}
  }
  var cap:Captures
  var attempted:Pattern
  var prior:Regex
  var regex:Regex
  var pattern:Pattern
  var flag:bool
  type Sample = {r:Regex,t:Text,offset:int,result:Result,visible:OptionSpan,tested:bool}
  type Log = Unsearched | Searched(Sample)
  var log:Log
  type Callback = Insert | Raise
  type Job = {r:Regex,t:Text,global:bool,f:Callback,from:int,last:int,written:int,calls:int}
  type Phase = Idle | Searching(Job) | Returned(Job) | Panicked(Job)
  var job:Phase
  action Regex_new(patternArg:Pattern,ignore_case:bool):bool = all {
    // A rejected literal fails compilation before a new regex is installed.
    val rejected = patternArg == ExtraClose or patternArg == MissingDigits
    all {
      prior'=regex, attempted'=patternArg, pattern'=if(rejected) pattern else patternArg,
      regex'=if(rejected) regex else compile(patternArg,ignore_case),
      flag'=if(rejected) flag else ignore_case, log'=log, cap'=cap, job'=job
    }
  }
  action search(input:Text,from:int):bool = all {
    log'=Searched({r:regex,t:input,offset:from,result:try_find_at(regex,input,from),
      visible:find_at(regex,input,from),tested:is_match(regex,input)}),
    cap'=captures(regex,input), prior'=prior,attempted'=attempted,
    regex'=regex,pattern'=pattern,flag'=flag,job'=job
  }
  action Regex_replace(text:Text,global:bool,f:Callback):bool = all {
    job'=Searching({r:regex,t:text,global:global,f:f,from:0,last:0,written:0,calls:0}),log'=log,cap'=cap,prior'=prior,attempted'=attempted,regex'=regex,pattern'=pattern,flag'=flag
  }
  // Output abstracted to scalar length; Insert returns one scalar, Raise
  // records its external invocation before unwinding without a return value.
  pure def finish(j:Job):Phase = Returned(j.with("written",j.written+scalarLen(j.t)-j.last))
  pure def iteration(j:Job):Phase = match find_at(j.r,j.t,j.from) {
    | Absent => finish(j)
    | Present(s) => {
      val called = j.with("calls",j.calls+1).with("written",j.written+s.start-j.last)
      val updated = called.with("written",called.written+1).with("last",s.end).with("from",if(s.start==s.end) s.end+1 else s.end)
      if(j.f==Raise) Panicked(called) else if(not(j.global)) finish(updated) else Searching(updated)
    }
  }
  action advance = all {match job { | Searching(_) => true | _ => false },job'=(match job { | Searching(j) => iteration(j) | _ => job }),regex'=regex,flag'=flag,pattern'=pattern,log'=log,cap'=cap,prior'=prior,attempted'=attempted}
  action init = all {regex'=compile(EmptyAlt,false),pattern'=EmptyAlt,flag'=false,job'=Idle,log'=Unsearched,cap'=noCaptures,prior'=compile(EmptyAlt,false),attempted'=EmptyAlt}
  pure val patterns = Set(TrialAlt,SendPrefix,EmptyAlt,ExtraClose,MissingDigits,Literal(0),Literal(1),Literal(255),Literal(256),Literal(512))
  pure val texts = Set({header:true,prefix:0,upper:true,suffix:196},{header:true,prefix:0,upper:false,suffix:1},{header:false,prefix:0,upper:false,suffix:300000},{header:false,prefix:300000,upper:false,suffix:0},{header:false,prefix:1,upper:true,suffix:2},{header:false,prefix:0,upper:false,suffix:0})
  action step = any {
    nondet p=patterns.oneOf() nondet i=Bool.oneOf() Regex_new(p,i),
    nondet t=texts.oneOf() nondet k=Set(0,1,t.prefix,scalarLen(t),scalarLen(t)+1).oneOf() search(t,k),
    nondet t=texts.oneOf() nondet g=Bool.oneOf() nondet f=Set(Insert,Raise).oneOf() Regex_replace(t,g,f), advance
  }
  /// A copied pattern must not change capture numbering or the case flag.
  invariant compilation_preserves_arguments: bool = regex.ic==flag and (match pattern { | TrialAlt => regex.root==TrialRoot and regex.groups==1 | SendPrefix => regex.root==SendRoot and regex.groups==0 | Literal(n) => regex.root==Atom(n) and regex.groups==n | _ => regex.root==Epsilon })
  /// An unsupported spelling must not silently become an accepting expression.
  invariant unsupported_not_installed: bool =
    pattern != MissingDigits and pattern != ExtraClose and
      (if(attempted==MissingDigits or attempted==ExtraClose) regex==prior
       else pattern==attempted and regex==compile(attempted,flag))
  /// A caller must not receive validation evidence after either budget runs out.
  invariant budget_errors_are_distinct: bool = match log { | Unsearched => true | Searched(q) => {
    val s=scan(q.r,q.t,q.offset)
    (q.result==Exhausted)==(s.cost>STEP_BUDGET or s.peak>DEPTH_BUDGET) and (q.result!=Exhausted or q.visible==Absent)
  } }
  /// An in-budget search cannot skip the first eligible scalar or report a phantom hit.
  invariant first_scalar_match: bool = match log { | Unsearched => true | Searched(q) => {
    val atom=q.r.root==Atom(q.r.groups) or q.r.root==TrialRoot
    val expected=if(q.r.root==SendRoot) (if(q.offset==0 and q.t.header and (not(q.t.upper) or q.r.ic)) Present({start:0,end:scalarLen(q.t)}) else Absent) else if(q.offset>scalarLen(q.t)) Absent else if(not(atom)) Present({start:q.offset,end:q.offset}) else if(not(q.t.header) and q.offset<=q.t.prefix and (not(q.t.upper) or q.r.ic)) Present({start:q.t.prefix,end:q.t.prefix+1}) else Absent
    q.visible==flattened(q.result) and (q.result==Exhausted or q.visible==expected)
  } }
  /// The test and capture wrappers search from zero even when find_at starts later.
  invariant wrappers_agree:bool = match log {
    | Unsearched => cap==noCaptures
    | Searched(q) => {
      val whole = if(q.offset==0) q.visible else flattened(try_find_at(q.r,q.t,0))
      q.tested==(whole!=Absent) and cap.slice==whole and
        (if(whole==Absent) cap==noCaptures else
          cap.slots==q.r.groups+1 and cap.copies==(if(q.r.root==TrialRoot) 1 else cap.slots))
    }
  }
  /// Returning the wrong number of scalars loses input or duplicates replacement text.
  invariant output_accounts_for_input: bool = match job { | Returned(j) => (j.global or j.calls<=1) and j.written==scalarLen(j.t)+(if(j.r.root==SendRoot) j.calls*(1-scalarLen(j.t)) else if(j.r.root==Atom(j.r.groups) or j.r.root==TrialRoot) 0 else j.calls) | _ => true }
  /// The extension prefix must decide bounded caller summaries without exhausting depth.
  invariant bounded_prefix_decides:bool = match log { | Searched(q) => q.r.root!=SendRoot or scalarLen(q.t)>200 or q.result!=Exhausted | _ => true }
  /// The extension activity prefix matched a complete action word and whitespace.
  observation activity_prefix_matched:bool = match log { | Searched(q) => q.r.root==SendRoot and q.visible!=Absent | _ => false }
  /// Failed positive-lookahead alternatives must not leak subcaptures into a later arm.
  invariant failed_branch_capture_absent:bool = match log { | Searched(q) => q.r.root!=TrialRoot or
      (if(q.tested) cap.slice!=Absent and cap.slots==2 and cap.copies==1 else cap==noCaptures) | _ => true }
  /// The later literal matched with the assertion slot left empty.
  observation abandoned_assertion_discarded:bool = match log { | Searched(q) => q.r.root==TrialRoot and cap.slice!=Absent and cap.slots==2 and cap.copies==1 | _ => false }
  /// A missing count failed to install a new pattern.
  observation missing_count_rejected: bool = attempted==MissingDigits and pattern!=MissingDigits
  /// At least one group captured the literal.
  observation group_captured: bool = match log { | Searched(q) => q.visible!=Absent and q.r.groups>0 | _ => false }
  /// The search completed without a match beyond the scalar buffer.
  observation past_end_miss: bool = match log { | Searched(q) => q.offset>scalarLen(q.t) and q.result==Miss | _ => false }
  /// Search-wide work ran out.
  observation steps_exhausted: bool = match log { | Searched(q) => q.result==Exhausted and scan(q.r,q.t,q.offset).cost>STEP_BUDGET | _ => false }
  /// The continuation chain ran out of stack allowance.
  observation depth_exhausted: bool = match log { | Searched(q) => q.result==Exhausted and scan(q.r,q.t,q.offset).peak>DEPTH_BUDGET | _ => false }
  /// A replacement preserved its earlier substitution despite a later budget error.
  observation suffix_after_exhaustion: bool = match job { | Returned(j) => j.global and j.calls>0 and try_find_at(j.r,j.t,j.from)==Exhausted | _ => false }
  /// Empty matches inserted text at multiple distinct boundaries.
  observation empty_global_finished: bool = match job { | Returned(j) => j.calls>1 and j.written>scalarLen(j.t) | _ => false }
  /// Callback failure was externally visible without returning a replacement string.
  observation callback_unwound: bool = match job { | Panicked(j) => j.calls>0 | _ => false }
}
