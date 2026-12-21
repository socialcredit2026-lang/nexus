-------------------------- MODULE NexusSeed --------------------------
(***************************************************************************)
(* NEXUS v0.7 — Formal Specification of Election Seed Commit–Reveal        *)
(*                                                                         *)
(* Models:                                                                 *)
(*   - Immutable candidate cutoff (`CUTOFF` -> `COMMIT` -> `REVEAL` ->     *)
(*     `FINALIZED`).                                                       *)
(*   - At most one sealed commitment per contributor (`CommitUnique`).     *)
(*   - Byzantine reveal withholding and tampered reveal attempts           *)
(*     (invalid reveals are deterministically excluded).                   *)
(*   - Quorum requirement: >= QuorumSize (2f+1) commits.                   *)
(*   - Final seed derivation (`SEED_FINAL` if >= F+1 valid reveals, else   *)
(*     deterministic `SEED_FALLBACK` over sealed commitments).             *)
(*   - Guarantees >= 1 honest entropy contribution whenever `SEED_FINAL`   *)
(*     is used (`HonestEntropyIncluded`, pigeonhole with |Byz| <= F).      *)
(*                                                                         *)
(* NOTE: Plain commit–reveal does NOT eliminate the 1-bit withhold choice  *)
(* of the last Byzantine revealer; it strictly bounds manipulation to the  *)
(* already-sealed commitments.                                             *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Contributors,   \* {V1, V2, V3, V4}
    Byzantine,      \* {V4}
    F,              \* 1
    QuorumSize,     \* 3 (2*F + 1)
    EntropyValues   \* {R1, R2}

ASSUME /\ Byzantine \subseteq Contributors
       /\ Cardinality(Contributors) = 3 * F + 1
       /\ Cardinality(Byzantine) <= F
       /\ QuorumSize = 2 * F + 1

Honest == Contributors \ Byzantine

VARIABLES
    phase,          \* "CUTOFF" | "COMMIT" | "REVEAL" | "FINALIZED"
    cutoffSnapshot, \* Immutable copy of eligibleSet sealed at CloseCutoff
    commits,        \* Set of [from, r] sealed during COMMIT phase
    committers,     \* Set of contributors who sealed a commit
    validReveals,   \* Set of [from, r] accepted during REVEAL phase
    invalidReveals, \* Set of [from, r] rejected (mismatch)
    withheld,       \* Set of Byzantine contributors who chose to withhold
    finalOutcomes   \* Set of [mode, seedInputs] finalized for this epoch

vars == <<phase, cutoffSnapshot, commits, committers, validReveals,
          invalidReveals, withheld, finalOutcomes>>

-----------------------------------------------------------------------------
(* Initial state *)

Init ==
    /\ phase = "CUTOFF"
    /\ cutoffSnapshot = "OPEN"
    /\ commits = {}
    /\ committers = {}
    /\ validReveals = {}
    /\ invalidReveals = {}
    /\ withheld = {}
    /\ finalOutcomes = {}

-----------------------------------------------------------------------------
(* Protocol actions *)

CloseCutoff ==
    /\ phase = "CUTOFF"
    /\ phase' = "COMMIT"
    /\ cutoffSnapshot' = "SEALED"
    /\ UNCHANGED <<commits, committers, validReveals, invalidReveals, withheld, finalOutcomes>>

SubmitCommit(v, r) ==
    /\ phase = "COMMIT"
    /\ v \in Contributors
    /\ r \in EntropyValues
    /\ v \notin committers
    /\ commits' = commits \cup {[from |-> v, r |-> r]}
    /\ committers' = committers \cup {v}
    /\ UNCHANGED <<phase, cutoffSnapshot, validReveals, invalidReveals, withheld, finalOutcomes>>

CloseCommitPhase ==
    /\ phase = "COMMIT"
    /\ Cardinality(committers) >= QuorumSize
    /\ phase' = "REVEAL"
    /\ UNCHANGED <<cutoffSnapshot, commits, committers, validReveals, invalidReveals, withheld, finalOutcomes>>

HonestReveal(v) ==
    /\ phase = "REVEAL"
    /\ v \in Honest
    /\ v \in committers
    /\ ~\E x \in validReveals : x.from = v
    /\ LET c == CHOOSE m \in commits : m.from = v
       IN validReveals' = validReveals \cup {c}
    /\ UNCHANGED <<phase, cutoffSnapshot, commits, committers, invalidReveals, withheld, finalOutcomes>>

\* Byzantine contributor may reveal honestly, submit an invalid mismatched reveal
\* (rejected into invalidReveals), or withhold its reveal altogether.
ByzantineRevealValid(v) ==
    /\ phase = "REVEAL"
    /\ v \in Byzantine
    /\ v \in committers
    /\ v \notin withheld
    /\ ~\E x \in validReveals : x.from = v
    /\ LET c == CHOOSE m \in commits : m.from = v
       IN validReveals' = validReveals \cup {c}
    /\ UNCHANGED <<phase, cutoffSnapshot, commits, committers, invalidReveals, withheld, finalOutcomes>>

ByzantineRevealTampered(v, r) ==
    /\ phase = "REVEAL"
    /\ v \in Byzantine
    /\ v \in committers
    /\ v \notin withheld
    /\ r \in EntropyValues
    /\ \E m \in commits : m.from = v /\ m.r /= r
    /\ [from |-> v, r |-> r] \notin invalidReveals
    /\ invalidReveals' = invalidReveals \cup {[from |-> v, r |-> r]}
    /\ UNCHANGED <<phase, cutoffSnapshot, commits, committers, validReveals, withheld, finalOutcomes>>

ByzantineWithhold(v) ==
    /\ phase = "REVEAL"
    /\ v \in Byzantine
    /\ v \in committers
    /\ v \notin withheld
    /\ ~\E x \in validReveals : x.from = v
    /\ withheld' = withheld \cup {v}
    /\ UNCHANGED <<phase, cutoffSnapshot, commits, committers, validReveals, invalidReveals, finalOutcomes>>

\* Finalize seed after reveal window timeout:
\*   - If >= F + 1 valid reveals -> SEED_FINAL over validReveals
\*   - Else -> deterministic SEED_FALLBACK over sealed commits
FinalizeSeed ==
    /\ phase = "REVEAL"
    /\ LET mode == IF Cardinality(validReveals) >= F + 1
                   THEN "SEED_FINAL"
                   ELSE "SEED_FALLBACK"
           inputs == IF Cardinality(validReveals) >= F + 1
                     THEN validReveals
                     ELSE commits
       IN finalOutcomes' = finalOutcomes \cup {[mode |-> mode, inputs |-> inputs]}
    /\ phase' = "FINALIZED"
    /\ UNCHANGED <<cutoffSnapshot, commits, committers, validReveals, invalidReveals, withheld>>

Next ==
    \/ CloseCutoff
    \/ \E v \in Contributors, r \in EntropyValues : SubmitCommit(v, r)
    \/ CloseCommitPhase
    \/ \E v \in Honest : HonestReveal(v)
    \/ \E v \in Byzantine : ByzantineRevealValid(v)
    \/ \E v \in Byzantine, r \in EntropyValues : ByzantineRevealTampered(v, r)
    \/ \E v \in Byzantine : ByzantineWithhold(v)
    \/ FinalizeSeed

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

CutoffImmutable ==
    (phase /= "CUTOFF") => (cutoffSnapshot = "SEALED")

CommitUnique ==
    \A c1, c2 \in commits : (c1.from = c2.from) => (c1.r = c2.r)

RevealMatchesCommit ==
    \A rev \in validReveals : rev \in commits

NoPostCommitInjection ==
    (phase \in {"REVEAL", "FINALIZED"}) =>
      ({ c.from : c \in commits } = committers)

HonestEntropyIncluded ==
    \A out \in finalOutcomes :
      (out.mode = "SEED_FINAL") => (\E x \in out.inputs : x.from \in Honest)

SeedUniqueness ==
    Cardinality(finalOutcomes) <= 1

=============================================================================
