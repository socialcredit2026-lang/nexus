---- MODULE NexusConsensus_Epoch_Jump_NEG_TTrace_1797879035 ----
EXTENDS NexusConsensus_Epoch_Jump_NEG_TEConstants, NexusConsensus_Epoch_Jump_NEG, Sequences, TLCExt, Toolbox, Naturals, TLC

_expression ==
    LET NexusConsensus_Epoch_Jump_NEG_TEExpression == INSTANCE NexusConsensus_Epoch_Jump_NEG_TEExpression
    IN NexusConsensus_Epoch_Jump_NEG_TEExpression!expression
----

_trace ==
    LET NexusConsensus_Epoch_Jump_NEG_TETrace == INSTANCE NexusConsensus_Epoch_Jump_NEG_TETrace
    IN NexusConsensus_Epoch_Jump_NEG_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        etcs = ({[fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102]})
        /\
        etcMsgs = ({[from |-> V1, fromEpoch |-> 0, toEpoch |-> 1, fromHash |-> 100, toHash |-> 101], [from |-> V1, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102], [from |-> V2, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102], [from |-> V3, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102]})
        /\
        epoch = ((V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0))
    )
----

_init ==
    /\ epoch = _TETrace[1].epoch
    /\ etcMsgs = _TETrace[1].etcMsgs
    /\ etcs = _TETrace[1].etcs
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ epoch  = _TETrace[i].epoch
        /\ epoch' = _TETrace[j].epoch
        /\ etcMsgs  = _TETrace[i].etcMsgs
        /\ etcMsgs' = _TETrace[j].etcMsgs
        /\ etcs  = _TETrace[i].etcs
        /\ etcs' = _TETrace[j].etcs

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusConsensus_Epoch_Jump_NEG_TTrace_1797879035.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusConsensus_Epoch_Jump_NEG_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusConsensus_Epoch_Jump_NEG_TEExpression.tla` file takes precedence 
  over the module `NexusConsensus_Epoch_Jump_NEG_TEExpression` below).

---- MODULE NexusConsensus_Epoch_Jump_NEG_TEExpression ----
EXTENDS NexusConsensus_Epoch_Jump_NEG_TEConstants, NexusConsensus_Epoch_Jump_NEG, Sequences, TLCExt, Toolbox, Naturals, TLC

expression == 
    [
        \* To hide variables of the `NexusConsensus_Epoch_Jump_NEG` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        epoch |-> epoch
        ,etcMsgs |-> etcMsgs
        ,etcs |-> etcs
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_epochUnchanged |-> epoch = epoch'
        
        \* Format the `epoch` variable as Json value.
        \* ,_epochJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(epoch)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_epochModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].epoch # _TETrace[s-1].epoch
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE NexusConsensus_Epoch_Jump_NEG_TETrace ----
\*EXTENDS NexusConsensus_Epoch_Jump_NEG_TEConstants, NexusConsensus_Epoch_Jump_NEG, IOUtils, TLC
\*
\*trace == IODeserialize("NexusConsensus_Epoch_Jump_NEG_TTrace_1797879035.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusConsensus_Epoch_Jump_NEG_TETrace ----
EXTENDS NexusConsensus_Epoch_Jump_NEG_TEConstants, NexusConsensus_Epoch_Jump_NEG, TLC

trace == 
    <<
    ([etcs |-> {},etcMsgs |-> {},epoch |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0)]),
    ([etcs |-> {},etcMsgs |-> {[from |-> V1, fromEpoch |-> 0, toEpoch |-> 1, fromHash |-> 100, toHash |-> 101]},epoch |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0)]),
    ([etcs |-> {},etcMsgs |-> {[from |-> V1, fromEpoch |-> 0, toEpoch |-> 1, fromHash |-> 100, toHash |-> 101], [from |-> V1, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102]},epoch |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0)]),
    ([etcs |-> {},etcMsgs |-> {[from |-> V1, fromEpoch |-> 0, toEpoch |-> 1, fromHash |-> 100, toHash |-> 101], [from |-> V1, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102], [from |-> V2, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102]},epoch |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0)]),
    ([etcs |-> {},etcMsgs |-> {[from |-> V1, fromEpoch |-> 0, toEpoch |-> 1, fromHash |-> 100, toHash |-> 101], [from |-> V1, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102], [from |-> V2, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102], [from |-> V3, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102]},epoch |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0)]),
    ([etcs |-> {[fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102]},etcMsgs |-> {[from |-> V1, fromEpoch |-> 0, toEpoch |-> 1, fromHash |-> 100, toHash |-> 101], [from |-> V1, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102], [from |-> V2, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102], [from |-> V3, fromEpoch |-> 0, toEpoch |-> 2, fromHash |-> 100, toHash |-> 102]},epoch |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0)])
    >>
----


=============================================================================

---- MODULE NexusConsensus_Epoch_Jump_NEG_TEConstants ----
EXTENDS NexusConsensus_Epoch_Jump_NEG

CONSTANTS V1, V2, V3, V4, A, B

=============================================================================

---- CONFIG NexusConsensus_Epoch_Jump_NEG_TTrace_1797879035 ----
CONSTANTS
    Validators = { V1 , V2 , V3 , V4 }
    Byzantine = { V4 }
    F = 1
    QuorumSize = 3
    Events = { A , B }
    MaxEpoch = 2
    MaxRound = 0
    MaxVersion = 1
    V2 = V2
    A = A
    V3 = V3
    B = B
    V1 = V1
    V4 = V4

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
\* Generated on Mon Dec 21 19:50:35 CET 2026