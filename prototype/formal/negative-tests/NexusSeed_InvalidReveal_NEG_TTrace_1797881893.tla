---- MODULE NexusSeed_InvalidReveal_NEG_TTrace_1797881893 ----
EXTENDS Sequences, TLCExt, NexusSeed_InvalidReveal_NEG, Toolbox, Naturals, TLC

_expression ==
    LET NexusSeed_InvalidReveal_NEG_TEExpression == INSTANCE NexusSeed_InvalidReveal_NEG_TEExpression
    IN NexusSeed_InvalidReveal_NEG_TEExpression!expression
----

_trace ==
    LET NexusSeed_InvalidReveal_NEG_TETrace == INSTANCE NexusSeed_InvalidReveal_NEG_TETrace
    IN NexusSeed_InvalidReveal_NEG_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        validReveals = ({[from |-> "V4", r |-> "R2"]})
        /\
        commits = ({[from |-> "V4", r |-> "R1"]})
    )
----

_init ==
    /\ validReveals = _TETrace[1].validReveals
    /\ commits = _TETrace[1].commits
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ validReveals  = _TETrace[i].validReveals
        /\ validReveals' = _TETrace[j].validReveals
        /\ commits  = _TETrace[i].commits
        /\ commits' = _TETrace[j].commits

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusSeed_InvalidReveal_NEG_TTrace_1797881893.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusSeed_InvalidReveal_NEG_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusSeed_InvalidReveal_NEG_TEExpression.tla` file takes precedence 
  over the module `NexusSeed_InvalidReveal_NEG_TEExpression` below).

---- MODULE NexusSeed_InvalidReveal_NEG_TEExpression ----
EXTENDS Sequences, TLCExt, NexusSeed_InvalidReveal_NEG, Toolbox, Naturals, TLC

expression == 
    [
        \* To hide variables of the `NexusSeed_InvalidReveal_NEG` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        validReveals |-> validReveals
        ,commits |-> commits
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_validRevealsUnchanged |-> validReveals = validReveals'
        
        \* Format the `validReveals` variable as Json value.
        \* ,_validRevealsJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(validReveals)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_validRevealsModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].validReveals # _TETrace[s-1].validReveals
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE NexusSeed_InvalidReveal_NEG_TETrace ----
\*EXTENDS IOUtils, NexusSeed_InvalidReveal_NEG, TLC
\*
\*trace == IODeserialize("NexusSeed_InvalidReveal_NEG_TTrace_1797881893.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusSeed_InvalidReveal_NEG_TETrace ----
EXTENDS NexusSeed_InvalidReveal_NEG, TLC

trace == 
    <<
    ([validReveals |-> {},commits |-> {[from |-> "V4", r |-> "R1"]}]),
    ([validReveals |-> {[from |-> "V4", r |-> "R2"]},commits |-> {[from |-> "V4", r |-> "R1"]}])
    >>
----


=============================================================================

---- CONFIG NexusSeed_InvalidReveal_NEG_TTrace_1797881893 ----
CONSTANTS
    Contributors = { "V1" , "V2" , "V3" , "V4" }
    Byzantine = { "V4" }
    EntropyValues = { "R1" , "R2" }

INVARIANT
    _inv

CHECK_DEADLOCK
    \* CHECK_DEADLOCK off because of PROPERTY or INVARIANT above.
    FALSE

INIT
    _init

NEXT
    _next

CONSTANT
    _TETrace <- _trace

ALIAS
    _expression
=============================================================================
\* Generated on Mon Dec 21 20:38:14 CET 2026