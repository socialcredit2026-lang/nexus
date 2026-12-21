---- MODULE NexusAdmission_TTrace_1797881271 ----
EXTENDS Sequences, TLCExt, Toolbox, NexusAdmission, Naturals, TLC, NexusAdmission_TEConstants

_expression ==
    LET NexusAdmission_TEExpression == INSTANCE NexusAdmission_TEExpression
    IN NexusAdmission_TEExpression!expression
----

_trace ==
    LET NexusAdmission_TETrace == INSTANCE NexusAdmission_TETrace
    IN NexusAdmission_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        finalized = ((0 :> TRUE @@ 1 :> TRUE))
        /\
        admitted = ((0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1, C2, C3, C4}))
        /\
        govVotes = ({[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]})
        /\
        committee = ((0 :> {C1, C2, C3, C4} @@ 1 :> {C1, C2, C3, C4}))
        /\
        cutoffClosed = ((0 :> TRUE @@ 1 :> TRUE))
        /\
        epoch = (1)
        /\
        epochSeed = ((0 :> "NONE" @@ 1 :> S1))
        /\
        elections = ({[epoch |-> 1, eligible |-> {C1, C2, C3, C4}, seed |-> S1, elected |-> {C1, C2, C3, C4}]})
    )
----

_init ==
    /\ finalized = _TETrace[1].finalized
    /\ epoch = _TETrace[1].epoch
    /\ epochSeed = _TETrace[1].epochSeed
    /\ govVotes = _TETrace[1].govVotes
    /\ committee = _TETrace[1].committee
    /\ cutoffClosed = _TETrace[1].cutoffClosed
    /\ elections = _TETrace[1].elections
    /\ admitted = _TETrace[1].admitted
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ finalized  = _TETrace[i].finalized
        /\ finalized' = _TETrace[j].finalized
        /\ epoch  = _TETrace[i].epoch
        /\ epoch' = _TETrace[j].epoch
        /\ epochSeed  = _TETrace[i].epochSeed
        /\ epochSeed' = _TETrace[j].epochSeed
        /\ govVotes  = _TETrace[i].govVotes
        /\ govVotes' = _TETrace[j].govVotes
        /\ committee  = _TETrace[i].committee
        /\ committee' = _TETrace[j].committee
        /\ cutoffClosed  = _TETrace[i].cutoffClosed
        /\ cutoffClosed' = _TETrace[j].cutoffClosed
        /\ elections  = _TETrace[i].elections
        /\ elections' = _TETrace[j].elections
        /\ admitted  = _TETrace[i].admitted
        /\ admitted' = _TETrace[j].admitted

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusAdmission_TTrace_1797881271.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusAdmission_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusAdmission_TEExpression.tla` file takes precedence 
  over the module `NexusAdmission_TEExpression` below).

---- MODULE NexusAdmission_TEExpression ----
EXTENDS Sequences, TLCExt, Toolbox, NexusAdmission, Naturals, TLC, NexusAdmission_TEConstants

expression == 
    [
        \* To hide variables of the `NexusAdmission` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        finalized |-> finalized
        ,epoch |-> epoch
        ,epochSeed |-> epochSeed
        ,govVotes |-> govVotes
        ,committee |-> committee
        ,cutoffClosed |-> cutoffClosed
        ,elections |-> elections
        ,admitted |-> admitted
        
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
\*---- MODULE NexusAdmission_TETrace ----
\*EXTENDS IOUtils, NexusAdmission, TLC, NexusAdmission_TEConstants
\*
\*trace == IODeserialize("NexusAdmission_TTrace_1797881271.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusAdmission_TETrace ----
EXTENDS NexusAdmission, TLC, NexusAdmission_TEConstants

trace == 
    <<
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C1]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C1]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1, C2}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1, C2, C3}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1, C2, C3, C4}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> FALSE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1, C2, C3, C4}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> TRUE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> "NONE"),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> FALSE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1, C2, C3, C4}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {}),cutoffClosed |-> (0 :> TRUE @@ 1 :> TRUE),epoch |-> 0,epochSeed |-> (0 :> "NONE" @@ 1 :> S1),elections |-> {}]),
    ([finalized |-> (0 :> TRUE @@ 1 :> TRUE),admitted |-> (0 :> {C1, C2, C3, C4, C5} @@ 1 :> {C1, C2, C3, C4}),govVotes |-> {[epoch |-> 1, gov |-> G1, cand |-> C1], [epoch |-> 1, gov |-> G1, cand |-> C2], [epoch |-> 1, gov |-> G1, cand |-> C3], [epoch |-> 1, gov |-> G1, cand |-> C4], [epoch |-> 1, gov |-> G2, cand |-> C1], [epoch |-> 1, gov |-> G2, cand |-> C2], [epoch |-> 1, gov |-> G2, cand |-> C3], [epoch |-> 1, gov |-> G3, cand |-> C4]},committee |-> (0 :> {C1, C2, C3, C4} @@ 1 :> {C1, C2, C3, C4}),cutoffClosed |-> (0 :> TRUE @@ 1 :> TRUE),epoch |-> 1,epochSeed |-> (0 :> "NONE" @@ 1 :> S1),elections |-> {[epoch |-> 1, eligible |-> {C1, C2, C3, C4}, seed |-> S1, elected |-> {C1, C2, C3, C4}]}])
    >>
----


=============================================================================

---- MODULE NexusAdmission_TEConstants ----
EXTENDS NexusAdmission

CONSTANTS C1, C2, C3, C4, C5, G1, G2, G3, S1, S2

=============================================================================

---- CONFIG NexusAdmission_TTrace_1797881271 ----
CONSTANTS
    Candidates = { C1 , C2 , C3 , C4 , C5 }
    ByzCandidates = { C5 }
    Governance = { G1 , G2 , G3 }
    GovQuorum = 2
    CommitteeSize = 4
    MaxByzSeats = 1
    MaxChurn = 1
    Seeds = { S1 , S2 }
    MaxEpoch = 1
    C2 = C2
    S2 = S2
    C5 = C5
    C4 = C4
    C3 = C3
    S1 = S1
    G1 = G1
    C1 = C1
    G3 = G3
    G2 = G2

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
\* Generated on Mon Dec 21 20:27:55 CET 2026