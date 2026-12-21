---- MODULE NexusAdmission_Rewrite_NEG_TTrace_1797881276 ----
EXTENDS Sequences, TLCExt, Toolbox, Naturals, TLC, NexusAdmission_Rewrite_NEG, NexusAdmission_Rewrite_NEG_TEConstants

_expression ==
    LET NexusAdmission_Rewrite_NEG_TEExpression == INSTANCE NexusAdmission_Rewrite_NEG_TEExpression
    IN NexusAdmission_Rewrite_NEG_TEExpression!expression
----

_trace ==
    LET NexusAdmission_Rewrite_NEG_TETrace == INSTANCE NexusAdmission_Rewrite_NEG_TETrace
    IN NexusAdmission_Rewrite_NEG_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        finalized = ((0 :> FALSE @@ 1 :> TRUE))
        /\
        committee = ((0 :> {} @@ 1 :> {C1, C2}))
        /\
        elections = ({[epoch |-> 1, seed |-> S1, elected |-> {C1, C2}], [epoch |-> 1, seed |-> S1, elected |-> {C1, C3}]})
    )
----

_init ==
    /\ finalized = _TETrace[1].finalized
    /\ committee = _TETrace[1].committee
    /\ elections = _TETrace[1].elections
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ finalized  = _TETrace[i].finalized
        /\ finalized' = _TETrace[j].finalized
        /\ committee  = _TETrace[i].committee
        /\ committee' = _TETrace[j].committee
        /\ elections  = _TETrace[i].elections
        /\ elections' = _TETrace[j].elections

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusAdmission_Rewrite_NEG_TTrace_1797881276.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusAdmission_Rewrite_NEG_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusAdmission_Rewrite_NEG_TEExpression.tla` file takes precedence 
  over the module `NexusAdmission_Rewrite_NEG_TEExpression` below).

---- MODULE NexusAdmission_Rewrite_NEG_TEExpression ----
EXTENDS Sequences, TLCExt, Toolbox, Naturals, TLC, NexusAdmission_Rewrite_NEG, NexusAdmission_Rewrite_NEG_TEConstants

expression == 
    [
        \* To hide variables of the `NexusAdmission_Rewrite_NEG` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        finalized |-> finalized
        ,committee |-> committee
        ,elections |-> elections
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_finalizedUnchanged |-> finalized = finalized'
        
        \* Format the `finalized` variable as Json value.
        \* ,_finalizedJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(finalized)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_finalizedModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].finalized # _TETrace[s-1].finalized
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE NexusAdmission_Rewrite_NEG_TETrace ----
\*EXTENDS IOUtils, TLC, NexusAdmission_Rewrite_NEG, NexusAdmission_Rewrite_NEG_TEConstants
\*
\*trace == IODeserialize("NexusAdmission_Rewrite_NEG_TTrace_1797881276.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusAdmission_Rewrite_NEG_TETrace ----
EXTENDS TLC, NexusAdmission_Rewrite_NEG, NexusAdmission_Rewrite_NEG_TEConstants

trace == 
    <<
    ([finalized |-> (0 :> FALSE @@ 1 :> FALSE),committee |-> (0 :> {} @@ 1 :> {}),elections |-> {}]),
    ([finalized |-> (0 :> FALSE @@ 1 :> TRUE),committee |-> (0 :> {} @@ 1 :> {C1, C3}),elections |-> {[epoch |-> 1, seed |-> S1, elected |-> {C1, C3}]}]),
    ([finalized |-> (0 :> FALSE @@ 1 :> TRUE),committee |-> (0 :> {} @@ 1 :> {C1, C2}),elections |-> {[epoch |-> 1, seed |-> S1, elected |-> {C1, C2}], [epoch |-> 1, seed |-> S1, elected |-> {C1, C3}]}])
    >>
----


=============================================================================

---- MODULE NexusAdmission_Rewrite_NEG_TEConstants ----
EXTENDS NexusAdmission_Rewrite_NEG

CONSTANTS C1, C2, C3, S1, S2

=============================================================================

---- CONFIG NexusAdmission_Rewrite_NEG_TTrace_1797881276 ----
CONSTANTS
    Candidates = { C1 , C2 , C3 }
    CommitteeSize = 2
    Seeds = { S1 , S2 }
    MaxEpoch = 1
    C1 = C1
    S1 = S1
    S2 = S2
    C2 = C2
    C3 = C3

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
\* Generated on Mon Dec 21 20:27:57 CET 2026