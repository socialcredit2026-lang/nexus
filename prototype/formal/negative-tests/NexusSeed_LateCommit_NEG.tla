-------------------- MODULE NexusSeed_LateCommit_NEG --------------------
(* Negative test: allows a Byzantine validator to replace its commitment *)
(* during REVEAL phase (post-commit grinding). MUST violate CommitUnique.  *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Contributors, Byzantine, EntropyValues

VARIABLES phase, commits

vars == <<phase, commits>>

Init ==
    /\ phase = "COMMIT"
    /\ commits = {[from |-> "V4", r |-> "R1"]}

LateReplaceBuggy(v, r) ==
    /\ v \in Byzantine
    /\ phase = "REVEAL"
    /\ r \in EntropyValues
    /\ commits' = commits \cup {[from |-> v, r |-> r]}
    /\ UNCHANGED phase

Advance ==
    /\ phase = "COMMIT"
    /\ phase' = "REVEAL"
    /\ UNCHANGED commits

Next ==
    \/ Advance
    \/ \E v \in Byzantine, r \in EntropyValues : LateReplaceBuggy(v, r)

Spec == Init /\ [][Next]_vars

CommitUnique ==
    \A c1, c2 \in commits : (c1.from = c2.from) => (c1.r = c2.r)

=============================================================================
