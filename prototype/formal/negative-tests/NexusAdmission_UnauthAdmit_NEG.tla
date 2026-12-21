------------------ MODULE NexusAdmission_UnauthAdmit_NEG ------------------
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Candidates,
    Governance,
    GovQuorum,
    MaxEpoch

VARIABLES
    govVotes,
    admitted

vars == <<govVotes, admitted>>

Init ==
    /\ govVotes = {}
    /\ admitted = [e \in 0..MaxEpoch |-> {}]

\* Buggy: allows unilateral admission with a single governance vote (ignores GovQuorum).
UnilateralAdmitBuggy(g, e, c) ==
    /\ g \in Governance
    /\ e \in 1..MaxEpoch
    /\ c \in Candidates
    /\ govVotes' = govVotes \cup {[gov |-> g, epoch |-> e, cand |-> c]}
    /\ admitted' = [admitted EXCEPT ![e] = @ \cup {c}]

Next ==
    \E g \in Governance, e \in 1..MaxEpoch, c \in Candidates : UnilateralAdmitBuggy(g, e, c)

Spec == Init /\ [][Next]_vars

NoUnauthorizedAdmission ==
    \A e \in 1..MaxEpoch :
      \A c \in admitted[e] :
        Cardinality({ m.gov : m \in { x \in govVotes : x.epoch = e /\ x.cand = c } }) >= GovQuorum

=============================================================================
