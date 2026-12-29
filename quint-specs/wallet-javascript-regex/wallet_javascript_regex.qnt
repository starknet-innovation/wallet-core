module wallet_javascript_regex {
  // Finite grammar slice: nested ordinary captures around literal a, empty
  // sequence, a{}, a), (?=(a))b|a and the extension prefix ^(?:send|sent)\b\s*.
  // Counts compress identical group frames and homogeneous scalar runs.
  type Pattern = Literal(int) | TrialAlt | SendPrefix | EmptyAlt | MissingDigits | ExtraClose
  type Root = Atom(int) | TrialRoot | SendRoot | Epsilon | RepeatZero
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
    | MissingDigits => {root:RepeatZero,groups:0,ic:i}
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
    val empty = r.root == Epsilon or r.root == RepeatZero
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
  // All nested captures here cover the identical scalar slice; compress the vector.
  pure def captures(r:Regex,text:Text): {slice:OptionSpan,copies:int} = {
    val whole = find_at(r,text,0)
    // In TrialAlt, alts retries the second arm with the same caps. A
    // successful positive assertion committed its trial before b failed.
    val sub = match r.root {
      | Atom(k) => k
      | TrialRoot => if(not(text.header) and (not(text.upper) or r.ic)) 1 else 0
      | _ => 0
    }
    {slice:whole,copies:if(whole==Absent) 0 else sub+1}
  }
  var regex:Regex
  var pattern:Pattern
  var flag:bool
  type Sample = {r:Regex,t:Text,offset:int,result:Result,visible:OptionSpan,tested:bool,cap:{slice:OptionSpan,copies:int}}
  type Log = Unsearched | Searched(Sample)
  var log:Log
  type Callback = Insert | Raise
  type Job = {r:Regex,t:Text,global:bool,f:Callback,from:int,last:int,written:int,calls:int}
  type Phase = Idle | Searching(Job) | Returned(Job) | Panicked(Job)
  var job:Phase
  action Regex_new(patternArg:Pattern,ignore_case:bool):bool = all {
    patternArg != ExtraClose,
    regex'=compile(patternArg,ignore_case), pattern'=patternArg,flag'=ignore_case,log'=log,job'=job
  }
  action search(input:Text,from:int):bool = all {log'=Searched({r:regex,t:input,offset:from,result:try_find_at(regex,input,from),visible:find_at(regex,input,from),tested:is_match(regex,input),cap:captures(regex,input)}),regex'=regex,pattern'=pattern,flag'=flag,job'=job}
  action Regex_replace(text:Text,global:bool,f:Callback):bool = all {
    job'=Searching({r:regex,t:text,global:global,f:f,from:0,last:0,written:0,calls:0}),log'=log,regex'=regex,pattern'=pattern,flag'=flag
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
  action advance = all {match job { | Searching(_) => true | _ => false },job'=(match job { | Searching(j) => iteration(j) | _ => job }),regex'=regex,flag'=flag,pattern'=pattern,log'=log}
  action init = all {regex'=compile(EmptyAlt,false),pattern'=EmptyAlt,flag'=false,job'=Idle,log'=Unsearched}
  pure val patterns = Set(TrialAlt,SendPrefix,EmptyAlt,ExtraClose,MissingDigits,Literal(0),Literal(1),Literal(255),Literal(256),Literal(512))
  pure val texts = Set({header:true,prefix:0,upper:true,suffix:196},{header:true,prefix:0,upper:false,suffix:1},{header:false,prefix:0,upper:false,suffix:300000},{header:false,prefix:300000,upper:false,suffix:0},{header:false,prefix:1,upper:true,suffix:2},{header:false,prefix:0,upper:false,suffix:0})
  action step = any {
    nondet p=patterns.oneOf() nondet i=Bool.oneOf() Regex_new(p,i),
    nondet t=texts.oneOf() nondet k=Set(0,1,t.prefix,scalarLen(t),scalarLen(t)+1).oneOf() search(t,k),
    nondet t=texts.oneOf() nondet g=Bool.oneOf() nondet f=Set(Insert,Raise).oneOf() Regex_replace(t,g,f), advance
  }
  /// A copied pattern must not change capture numbering or the case flag.
  invariant compilation_preserves_arguments: bool = regex.ic==flag and (match pattern { | TrialAlt => regex.root==TrialRoot and regex.groups==1 | SendPrefix => regex.root==SendRoot and regex.groups==0 | Literal(n) => regex.root==Atom(n) and regex.groups==n | MissingDigits => regex.root==RepeatZero | _ => regex.root==Epsilon })
  /// An unsupported spelling must not silently become an accepting expression.
  invariant unsupported_not_installed: bool = pattern != MissingDigits and pattern != ExtraClose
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
  /// From zero, the test and whole-match capture must agree with exec.
  invariant wrappers_agree:bool = match log { | Searched(q) => q.offset!=0 or (q.tested==(q.visible!=Absent) and q.cap.slice==q.visible and q.cap.copies==(if(q.visible==Absent) 0 else q.r.groups+1)) | _ => true }
  /// Returning the wrong number of scalars loses input or duplicates replacement text.
  invariant output_accounts_for_input: bool = match job { | Returned(j) => (j.global or j.calls<=1) and j.written==scalarLen(j.t)+(if(j.r.root==SendRoot) j.calls*(1-scalarLen(j.t)) else if(j.r.root==Atom(j.r.groups) or j.r.root==TrialRoot) 0 else j.calls) | _ => true }
  /// The extension prefix must decide bounded caller summaries without exhausting depth.
  invariant bounded_prefix_decides:bool = match log { | Searched(q) => q.r.root!=SendRoot or scalarLen(q.t)>200 or q.result!=Exhausted | _ => true }
  /// The extension activity prefix matched a complete action word and whitespace.
  observation activity_prefix_matched:bool = match log { | Searched(q) => q.r.root==SendRoot and q.visible!=Absent | _ => false }
  /// Failed positive-lookahead alternatives must not leak subcaptures into a later arm.
  invariant failed_branch_capture_absent:bool = match log { | Searched(q) => q.r.root!=TrialRoot or q.cap.slice==Absent or q.cap.copies<2 | _ => true }
  /// A later literal arm succeeded with the earlier assertion capture still installed.
  observation abandoned_assertion_capture:bool = match log { | Searched(q) => q.r.root==TrialRoot and q.cap.slice!=Absent and q.cap.copies==2 | _ => false }
  /// Missing brace digits became a zero-count repeat.
  observation missing_count_accepted: bool = pattern==MissingDigits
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
