-------------------- MODULE NexusAdmission_Rewrite_NEG --------------------
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Candidates,
    CommitteeSize,
    Seeds,
    MaxEpoch

VARIABLES
    committee,
    finalized,
    elections

vars == <<committee, finalized, elections>>

Init ==
    /\ committee = [e \in 0..MaxEpoch |-> {}]
    /\ finalized = [e \in 0..MaxEpoch |-> FALSE]
    /\ elections = {}

FinalizeOnce(e, C, s) ==
    /\ e \in 1..MaxEpoch
    /\ ~finalized[e]
    /\ C \in SUBSET Candidates
    /\ Cardinality(C) = CommitteeSize
    /\ s \in Seeds
    /\ committee' = [committee EXCEPT ![e] = C]
    /\ finalized' = [finalized EXCEPT ![e] = TRUE]
    /\ elections' = elections \cup {[epoch |-> e, seed |-> s, elected |-> C]}

\* Buggy: allows rewriting an already finalized election with a different committee/seed!
RewriteElectionBuggy(e, C, s) ==
    /\ e \in 1..MaxEpoch
    /\ finalized[e]
    /\ C \in SUBSET Candidates
    /\ Cardinality(C) = CommitteeSize
    /\ C /= committee[e]
    /\ s \in Seeds
    /\ committee' = [committee EXCEPT ![e] = C]
    /\ elections' = elections \cup {[epoch |-> e, seed |-> s, elected |-> C]}
    /\ UNCHANGED finalized

Next ==
    \/ \E e \in 1..MaxEpoch, C \in SUBSET Candidates, s \in Seeds : FinalizeOnce(e, C, s)
    \/ \E e \in 1..MaxEpoch, C \in SUBSET Candidates, s \in Seeds : RewriteElectionBuggy(e, C, s)

Spec == Init /\ [][Next]_vars

NoElectionRewrite ==
    \A x \in elections : x.elected = committee[x.epoch]

ElectionUniqueness ==
    \A x, y \in elections : (x.epoch = y.epoch) => (x = y)

=============================================================================
