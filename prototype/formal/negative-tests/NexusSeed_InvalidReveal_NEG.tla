------------------ MODULE NexusSeed_InvalidReveal_NEG ------------------
(* Negative test: accepts a reveal that does NOT match its sealed commit. *)
(* MUST violate RevealMatchesCommit.                                       *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Contributors, Byzantine, EntropyValues

VARIABLES commits, validReveals

vars == <<commits, validReveals>>

Init ==
    /\ commits = {[from |-> "V4", r |-> "R1"]}
    /\ validReveals = {}

AcceptTamperedRevealBuggy(v, r) ==
    /\ v \in Byzantine
    /\ r \in EntropyValues
    /\ validReveals' = validReveals \cup {[from |-> v, r |-> r]}
    /\ UNCHANGED commits

Next ==
    \E v \in Byzantine, r \in EntropyValues : AcceptTamperedRevealBuggy(v, r)

Spec == Init /\ [][Next]_vars

RevealMatchesCommit ==
    \A rev \in validReveals : rev \in commits

=============================================================================
