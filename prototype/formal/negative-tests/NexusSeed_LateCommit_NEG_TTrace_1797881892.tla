---- MODULE NexusSeed_LateCommit_NEG_TTrace_1797881892 ----
EXTENDS NexusSeed_LateCommit_NEG, Sequences, TLCExt, Toolbox, Naturals, TLC

_expression ==
    LET NexusSeed_LateCommit_NEG_TEExpression == INSTANCE NexusSeed_LateCommit_NEG_TEExpression
    IN NexusSeed_LateCommit_NEG_TEExpression!expression
----

_trace ==
    LET NexusSeed_LateCommit_NEG_TETrace == INSTANCE NexusSeed_LateCommit_NEG_TETrace
    IN NexusSeed_LateCommit_NEG_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        phase = ("REVEAL")
        /\
        commits = ({[from |-> "V4", r |-> "R1"], [from |-> "V4", r |-> "R2"]})
    )
----

_init ==
    /\ phase = _TETrace[1].phase
    /\ commits = _TETrace[1].commits
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ phase  = _TETrace[i].phase
        /\ phase' = _TETrace[j].phase
        /\ commits  = _TETrace[i].commits
        /\ commits' = _TETrace[j].commits

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusSeed_LateCommit_NEG_TTrace_1797881892.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusSeed_LateCommit_NEG_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusSeed_LateCommit_NEG_TEExpression.tla` file takes precedence 
  over the module `NexusSeed_LateCommit_NEG_TEExpression` below).

---- MODULE NexusSeed_LateCommit_NEG_TEExpression ----
EXTENDS NexusSeed_LateCommit_NEG, Sequences, TLCExt, Toolbox, Naturals, TLC

expression == 
    [
        \* To hide variables of the `NexusSeed_LateCommit_NEG` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        phase |-> phase
        ,commits |-> commits
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_phaseUnchanged |-> phase = phase'
        
        \* Format the `phase` variable as Json value.
        \* ,_phaseJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(phase)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_phaseModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].phase # _TETrace[s-1].phase
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE NexusSeed_LateCommit_NEG_TETrace ----
\*EXTENDS NexusSeed_LateCommit_NEG, IOUtils, TLC
\*
\*trace == IODeserialize("NexusSeed_LateCommit_NEG_TTrace_1797881892.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusSeed_LateCommit_NEG_TETrace ----
EXTENDS NexusSeed_LateCommit_NEG, TLC

trace == 
    <<
    ([phase |-> "COMMIT",commits |-> {[from |-> "V4", r |-> "R1"]}]),
    ([phase |-> "REVEAL",commits |-> {[from |-> "V4", r |-> "R1"]}]),
    ([phase |-> "REVEAL",commits |-> {[from |-> "V4", r |-> "R1"], [from |-> "V4", r |-> "R2"]}])
    >>
----


=============================================================================

---- CONFIG NexusSeed_LateCommit_NEG_TTrace_1797881892 ----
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
\* Generated on Mon Dec 21 20:38:13 CET 2026