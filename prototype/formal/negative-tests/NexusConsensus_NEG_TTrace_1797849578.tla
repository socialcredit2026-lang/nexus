---- MODULE NexusConsensus_NEG_TTrace_1797849578 ----
EXTENDS NexusConsensus_NEG_TEConstants, Sequences, TLCExt, NexusConsensus_NEG, Toolbox, Naturals, TLC

_expression ==
    LET NexusConsensus_NEG_TEExpression == INSTANCE NexusConsensus_NEG_TEExpression
    IN NexusConsensus_NEG_TEExpression!expression
----

_trace ==
    LET NexusConsensus_NEG_TETrace == INSTANCE NexusConsensus_NEG_TETrace
    IN NexusConsensus_NEG_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        qcs = ({})
        /\
        highestQC = ((V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]))
        /\
        committed = ((V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}))
        /\
        round = ((V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0))
        /\
        tcs = ({})
        /\
        tcMsgs = ({})
        /\
        voteMsgs = ({[ver |-> 1, r |-> 0, ev |-> A, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1]})
        /\
        locked = ((V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]))
    )
----

_init ==
    /\ qcs = _TETrace[1].qcs
    /\ tcs = _TETrace[1].tcs
    /\ tcMsgs = _TETrace[1].tcMsgs
    /\ highestQC = _TETrace[1].highestQC
    /\ committed = _TETrace[1].committed
    /\ voteMsgs = _TETrace[1].voteMsgs
    /\ round = _TETrace[1].round
    /\ locked = _TETrace[1].locked
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ qcs  = _TETrace[i].qcs
        /\ qcs' = _TETrace[j].qcs
        /\ tcs  = _TETrace[i].tcs
        /\ tcs' = _TETrace[j].tcs
        /\ tcMsgs  = _TETrace[i].tcMsgs
        /\ tcMsgs' = _TETrace[j].tcMsgs
        /\ highestQC  = _TETrace[i].highestQC
        /\ highestQC' = _TETrace[j].highestQC
        /\ committed  = _TETrace[i].committed
        /\ committed' = _TETrace[j].committed
        /\ voteMsgs  = _TETrace[i].voteMsgs
        /\ voteMsgs' = _TETrace[j].voteMsgs
        /\ round  = _TETrace[i].round
        /\ round' = _TETrace[j].round
        /\ locked  = _TETrace[i].locked
        /\ locked' = _TETrace[j].locked

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusConsensus_NEG_TTrace_1797849578.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusConsensus_NEG_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusConsensus_NEG_TEExpression.tla` file takes precedence 
  over the module `NexusConsensus_NEG_TEExpression` below).

---- MODULE NexusConsensus_NEG_TEExpression ----
EXTENDS NexusConsensus_NEG_TEConstants, Sequences, TLCExt, NexusConsensus_NEG, Toolbox, Naturals, TLC

expression == 
    [
        \* To hide variables of the `NexusConsensus_NEG` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        qcs |-> qcs
        ,tcs |-> tcs
        ,tcMsgs |-> tcMsgs
        ,highestQC |-> highestQC
        ,committed |-> committed
        ,voteMsgs |-> voteMsgs
        ,round |-> round
        ,locked |-> locked
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_qcsUnchanged |-> qcs = qcs'
        
        \* Format the `qcs` variable as Json value.
        \* ,_qcsJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(qcs)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_qcsModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].qcs # _TETrace[s-1].qcs
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE NexusConsensus_NEG_TETrace ----
\*EXTENDS NexusConsensus_NEG_TEConstants, IOUtils, NexusConsensus_NEG, TLC
\*
\*trace == IODeserialize("NexusConsensus_NEG_TTrace_1797849578.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusConsensus_NEG_TETrace ----
EXTENDS NexusConsensus_NEG_TEConstants, NexusConsensus_NEG, TLC

trace == 
    <<
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {},locked |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V1]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])])
    >>
----


=============================================================================

---- MODULE NexusConsensus_NEG_TEConstants ----
EXTENDS NexusConsensus_NEG

CONSTANTS V1, V2, V3, V4, A, B

=============================================================================

---- CONFIG NexusConsensus_NEG_TTrace_1797849578 ----
CONSTANTS
    Validators = { V1 , V2 , V3 , V4 }
    Byzantine = { V4 }
    F = 1
    QuorumSize = 3
    Events = { A , B }
    MaxRound = 1
    MaxVersion = 1
    V1 = V1
    V2 = V2
    V3 = V3
    B = B
    V4 = V4
    A = A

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
\* Generated on Mon Dec 21 11:39:40 CET 2026