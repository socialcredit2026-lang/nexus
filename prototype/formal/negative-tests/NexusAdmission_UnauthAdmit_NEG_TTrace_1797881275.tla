---- MODULE NexusAdmission_UnauthAdmit_NEG_TTrace_1797881275 ----
EXTENDS Sequences, TLCExt, NexusAdmission_UnauthAdmit_NEG_TEConstants, Toolbox, NexusAdmission_UnauthAdmit_NEG, Naturals, TLC

_expression ==
    LET NexusAdmission_UnauthAdmit_NEG_TEExpression == INSTANCE NexusAdmission_UnauthAdmit_NEG_TEExpression
    IN NexusAdmission_UnauthAdmit_NEG_TEExpression!expression
----

_trace ==
    LET NexusAdmission_UnauthAdmit_NEG_TETrace == INSTANCE NexusAdmission_UnauthAdmit_NEG_TETrace
    IN NexusAdmission_UnauthAdmit_NEG_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        admitted = ((0 :> {} @@ 1 :> {C1}))
        /\
        govVotes = ({[gov |-> G1, epoch |-> 1, cand |-> C1]})
    )
----

_init ==
    /\ govVotes = _TETrace[1].govVotes
    /\ admitted = _TETrace[1].admitted
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ govVotes  = _TETrace[i].govVotes
        /\ govVotes' = _TETrace[j].govVotes
        /\ admitted  = _TETrace[i].admitted
        /\ admitted' = _TETrace[j].admitted

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusAdmission_UnauthAdmit_NEG_TTrace_1797881275.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusAdmission_UnauthAdmit_NEG_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusAdmission_UnauthAdmit_NEG_TEExpression.tla` file takes precedence 
  over the module `NexusAdmission_UnauthAdmit_NEG_TEExpression` below).

---- MODULE NexusAdmission_UnauthAdmit_NEG_TEExpression ----
EXTENDS Sequences, TLCExt, NexusAdmission_UnauthAdmit_NEG_TEConstants, Toolbox, NexusAdmission_UnauthAdmit_NEG, Naturals, TLC

expression == 
    [
        \* To hide variables of the `NexusAdmission_UnauthAdmit_NEG` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        govVotes |-> govVotes
        ,admitted |-> admitted
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_govVotesUnchanged |-> govVotes = govVotes'
        
        \* Format the `govVotes` variable as Json value.
        \* ,_govVotesJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(govVotes)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_govVotesModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].govVotes # _TETrace[s-1].govVotes
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE NexusAdmission_UnauthAdmit_NEG_TETrace ----
\*EXTENDS IOUtils, NexusAdmission_UnauthAdmit_NEG_TEConstants, NexusAdmission_UnauthAdmit_NEG, TLC
\*
\*trace == IODeserialize("NexusAdmission_UnauthAdmit_NEG_TTrace_1797881275.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusAdmission_UnauthAdmit_NEG_TETrace ----
EXTENDS NexusAdmission_UnauthAdmit_NEG_TEConstants, NexusAdmission_UnauthAdmit_NEG, TLC

trace == 
    <<
    ([admitted |-> (0 :> {} @@ 1 :> {}),govVotes |-> {}]),
    ([admitted |-> (0 :> {} @@ 1 :> {C1}),govVotes |-> {[gov |-> G1, epoch |-> 1, cand |-> C1]}])
    >>
----


=============================================================================

---- MODULE NexusAdmission_UnauthAdmit_NEG_TEConstants ----
EXTENDS NexusAdmission_UnauthAdmit_NEG

CONSTANTS C1, C2, G1, G2, G3

=============================================================================

---- CONFIG NexusAdmission_UnauthAdmit_NEG_TTrace_1797881275 ----
CONSTANTS
    Candidates = { C1 , C2 }
    Governance = { G1 , G2 , G3 }
    GovQuorum = 2
    MaxEpoch = 1
    G3 = G3
    G2 = G2
    G1 = G1
    C2 = C2
    C1 = C1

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
\* Generated on Mon Dec 21 20:27:56 CET 2026