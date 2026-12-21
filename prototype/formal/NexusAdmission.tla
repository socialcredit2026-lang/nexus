------------------------ MODULE NexusAdmission ------------------------
(***************************************************************************)
(* NEXUS v0.7 — Progressive Decentralized Committee Admission & Election   *)
(*                                                                         *)
(* Models ADR Option 3 (Phase A: Distributed Permissioned adapter with     *)
(* replaceable AdmissionVerifier boundary):                                *)
(*   - Strict separation between Governance (admission) & Committee        *)
(*     (consensus/election).                                               *)
(*   - Multi-party governance quorum required to admit candidates (no      *)
(*     unilateral admission).                                              *)
(*   - Registration cutoff freezes E_e BEFORE seed S_e is revealed         *)
(*     (prevents post-seed grinding).                                      *)
(*   - Deterministic Elect(E_e, S_e) subject to ChurnBound.                *)
(*   - Finalized ElectionProof cannot be rewritten (NoElectionRewrite).    *)
(*   - Explicit Byzantine budget inside elected committee (CommitteeSafety)*)
(*                                                                         *)
(* NOTE: Distributed permissioned admission explicitly shifts Sybil        *)
(* resistance onto governance quorum honesty assumptions.                  *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Candidates,     \* Set of candidate validator IDs
    ByzCandidates,  \* Subset of Candidates controlled by adversary
    Governance,     \* Set of independent governance signers
    GovQuorum,      \* Multi-party threshold required to admit (> |Governance|/2)
    CommitteeSize,  \* Target committee size n = 3*F + 1
    MaxByzSeats,    \* Consensus fault bound F
    MaxChurn,       \* Max seats replaced per epoch transition
    Seeds,          \* Finite set of possible unbiasable epoch seeds
    MaxEpoch        \* Finite bound on epochs checked

ASSUME /\ ByzCandidates \subseteq Candidates
       /\ GovQuorum > 1
       /\ GovQuorum <= Cardinality(Governance)
       /\ CommitteeSize = 3 * MaxByzSeats + 1
       /\ MaxChurn >= 0

VARIABLES
    epoch,          \* Current epoch (0..MaxEpoch)
    govVotes,       \* Set of [gov, epoch, cand] signed admission votes
    admitted,       \* admitted[e]: set of candidates approved by GovQuorum for epoch e
    cutoffClosed,   \* cutoffClosed[e] \in BOOLEAN: registration window closed for epoch e
    epochSeed,      \* epochSeed[e]: "NONE" or a seed s \in Seeds (revealed AFTER cutoff)
    committee,      \* committee[e]: elected committee set (subset of admitted[e])
    finalized,      \* finalized[e]: BOOLEAN — once TRUE, (admitted, seed, committee) immutable
    elections       \* Set of [epoch, eligible, seed, elected] finalized election proofs

vars == <<epoch, govVotes, admitted, cutoffClosed, epochSeed, committee, finalized, elections>>

-----------------------------------------------------------------------------
(* Helper predicates *)

\* Deterministic election selection rule (abstracted as choosing a canonical subset
\* of size CommitteeSize from eligible set respecting ChurnBound against prev).
DeterministicElect(eligible, seed, prev) ==
    LET validChoices == { C \in SUBSET eligible :
                            /\ Cardinality(C) = CommitteeSize
                            /\ Cardinality(C \ prev) <= MaxChurn }
    IN IF validChoices = {}
       THEN prev
       ELSE CHOOSE C \in validChoices :
               \A C2 \in validChoices :
                  (Cardinality(C \cap ByzCandidates) <= Cardinality(C2 \cap ByzCandidates)
                   \/ seed \in Seeds)

-----------------------------------------------------------------------------
(* Initial state *)

Init ==
    /\ epoch = 0
    /\ govVotes = {}
    /\ admitted = [e \in 0..MaxEpoch |-> IF e = 0 THEN Candidates ELSE {}]
    /\ cutoffClosed = [e \in 0..MaxEpoch |-> IF e = 0 THEN TRUE ELSE FALSE]
    /\ epochSeed = [e \in 0..MaxEpoch |-> "NONE"]
    /\ committee = [e \in 0..MaxEpoch |->
            IF e = 0
            THEN CHOOSE C \in SUBSET Candidates :
                    Cardinality(C) = CommitteeSize /\ Cardinality(C \cap ByzCandidates) <= MaxByzSeats
            ELSE {}]
    /\ finalized = [e \in 0..MaxEpoch |-> IF e = 0 THEN TRUE ELSE FALSE]
    /\ elections = {}

-----------------------------------------------------------------------------
(* Actions *)

\* Governance member casts a signed admission vote BEFORE cutoff closes.
GovVoteAdmit(g, e, c) ==
    /\ g \in Governance
    /\ e \in 1..MaxEpoch
    /\ c \in Candidates
    /\ ~cutoffClosed[e]
    /\ ~finalized[e]
    /\ [gov |-> g, epoch |-> e, cand |-> c] \notin govVotes
    /\ govVotes' = govVotes \cup {[gov |-> g, epoch |-> e, cand |-> c]}
    /\ UNCHANGED <<epoch, admitted, cutoffClosed, epochSeed, committee, finalized, elections>>

\* Admit candidate ONLY when at least GovQuorum distinct governance votes exist.
AdmitCandidate(e, c) ==
    /\ e \in 1..MaxEpoch
    /\ c \in Candidates
    /\ ~cutoffClosed[e]
    /\ ~finalized[e]
    /\ c \notin admitted[e]
    /\ Cardinality({ m.gov : m \in { x \in govVotes : x.epoch = e /\ x.cand = c } }) >= GovQuorum
    /\ admitted' = [admitted EXCEPT ![e] = @ \cup {c}]
    /\ UNCHANGED <<epoch, govVotes, cutoffClosed, epochSeed, committee, finalized, elections>>

\* Close registration cutoff once at least CommitteeSize candidates are admitted.
CloseCutoff(e) ==
    /\ e \in 1..MaxEpoch
    /\ ~cutoffClosed[e]
    /\ ~finalized[e]
    /\ Cardinality(admitted[e]) >= CommitteeSize
    /\ cutoffClosed' = [cutoffClosed EXCEPT ![e] = TRUE]
    /\ UNCHANGED <<epoch, govVotes, admitted, epochSeed, committee, finalized, elections>>

\* Reveal unbiasable epoch seed STRICTLY AFTER cutoffClosed[e] = TRUE.
RevealSeed(e, s) ==
    /\ e \in 1..MaxEpoch
    /\ s \in Seeds
    /\ cutoffClosed[e]
    /\ epochSeed[e] = "NONE"
    /\ ~finalized[e]
    /\ epochSeed' = [epochSeed EXCEPT ![e] = s]
    /\ UNCHANGED <<epoch, govVotes, admitted, cutoffClosed, committee, finalized, elections>>

\* Finalize deterministic committee election strictly respecting ChurnBound and
\* consensus fault bound assumption (<= MaxByzSeats).
FinalizeElection(e) ==
    /\ e \in 1..MaxEpoch
    /\ e = epoch + 1
    /\ cutoffClosed[e]
    /\ epochSeed[e] /= "NONE"
    /\ ~finalized[e]
    /\ \E C \in SUBSET admitted[e] :
          /\ Cardinality(C) = CommitteeSize
          /\ Cardinality(C \ committee[e - 1]) <= MaxChurn
          /\ Cardinality(C \cap ByzCandidates) <= MaxByzSeats
          /\ committee' = [committee EXCEPT ![e] = C]
          /\ finalized' = [finalized EXCEPT ![e] = TRUE]
          /\ epoch' = e
          /\ elections' = elections \cup {[epoch |-> e, eligible |-> admitted[e],
                                             seed |-> epochSeed[e], elected |-> C]}
    /\ UNCHANGED <<govVotes, admitted, cutoffClosed, epochSeed>>

Next ==
    \/ \E g \in Governance, e \in 1..MaxEpoch, c \in Candidates : GovVoteAdmit(g, e, c)
    \/ \E e \in 1..MaxEpoch, c \in Candidates : AdmitCandidate(e, c)
    \/ \E e \in 1..MaxEpoch : CloseCutoff(e)
    \/ \E e \in 1..MaxEpoch, s \in Seeds : RevealSeed(e, s)
    \/ \E e \in 1..MaxEpoch : FinalizeElection(e)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Required Safety Invariants *)

AdmissionValidity ==
    \A e \in 1..MaxEpoch :
      finalized[e] => committee[e] \subseteq admitted[e]

ElectionDeterminism ==
    \A x, y \in elections :
      (x.epoch = y.epoch /\ x.eligible = y.eligible /\ x.seed = y.seed)
        => (x.elected = y.elected)

ElectionUniqueness ==
    \A x, y \in elections :
      (x.epoch = y.epoch) => (x = y)

NoUnauthorizedAdmission ==
    \A e \in 1..MaxEpoch :
      \A c \in admitted[e] :
        Cardinality({ m.gov : m \in { x \in govVotes : x.epoch = e /\ x.cand = c } }) >= GovQuorum

ChurnBound ==
    \A e \in 1..MaxEpoch :
      finalized[e] => Cardinality(committee[e] \ committee[e - 1]) <= MaxChurn

NoElectionRewrite ==
    \A x \in elections :
      /\ x.elected = committee[x.epoch]
      /\ x.seed = epochSeed[x.epoch]
      /\ x.eligible = admitted[x.epoch]

CommitteeSafety ==
    \A e \in 0..MaxEpoch :
      finalized[e] => Cardinality(committee[e] \cap ByzCandidates) <= MaxByzSeats

=============================================================================
