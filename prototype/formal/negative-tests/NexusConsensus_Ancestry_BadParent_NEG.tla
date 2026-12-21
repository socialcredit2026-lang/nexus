-------------------- MODULE NexusConsensus_Ancestry_BadParent_NEG --------------------
(***************************************************************************)
(* NEXUS v0.5 — Causal QC Ancestry Verification (`parent_qc_commitment`)   *)
(*                                                                         *)
(* Extends the verified single-version model to `MaxVersion = 2` with an   *)
(* explicit `parent` QC reference on every vote and Quorum Certificate.    *)
(* Verifies that:                                                          *)
(*   1. Every v2 QC descends from a valid v1 QC (`AncestryValid`).         *)
(*   2. No two incompatible commits exist at the same version              *)
(*      (`CommitSafety`), nor can two v2 commits fork off different v1     *)
(*      parents (`UniqueAncestry`).                                        *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Validators,   \* {V1, V2, V3, V4}
    Byzantine,    \* {V4}
    F,            \* 1
    QuorumSize,   \* 3
    Events,       \* {A, B}
    MaxRound,     \* 1
    MaxVersion    \* 2

ASSUME /\ Byzantine \subseteq Validators
       /\ Cardinality(Validators) = 3 * F + 1
       /\ Cardinality(Byzantine) <= F
       /\ QuorumSize = 2 * F + 1

Honest == Validators \ Byzantine
None == [ver |-> 0, r |-> -1, ev |-> "NONE"]

VARIABLES
    round,        \* round[v] \in 0..MaxRound
    locked,       \* locked[v]: [ver, r, ev, parent] or NoneRec
    highestQC,    \* highestQC[v]: [ver, r, ev, parent] or NoneRec
    committed,    \* committed[v]: set of QC records
    voteMsgs,     \* set of [from, ver, r, ev, parent]
    qcs           \* set of [ver, r, ev, parent]

NoneRec == [ver |-> 0, r |-> -1, ev |-> "NONE", parent |-> None]
vars == <<round, locked, highestQC, committed, voteMsgs, qcs>>

QuorumSet == { Q \in SUBSET Validators : Cardinality(Q) >= QuorumSize }

HasVotedAt(v, ver, r) ==
    \E m \in voteMsgs : m.from = v /\ m.ver = ver /\ m.r = r

\* A parent is valid iff it is None for genesis (ver = 1), or a valid formed QC
\* at version ver - 1 matching the validator's highest committed/known version.
ValidParent(v, ver, p) ==
    IF TRUE THEN p = None ELSE \E qc \in qcs :
            /\ qc.ver = ver - 1
            /\ p = [ver |-> qc.ver, r |-> qc.r, ev |-> qc.ev]
            /\ (highestQC[v].ver = ver - 1 =>
                    (highestQC[v].ev = qc.ev /\ highestQC[v].r = qc.r))

\* Guard against redundant no-op transitions in finite model checking
NewVote(m) == m \notin voteMsgs
NewQC(q) == q \notin qcs

SafeToVote(v, ver, r, ev, p) ==
    /\ r >= round[v]
    /\ ~HasVotedAt(v, ver, r)
    /\ ValidParent(v, ver, p)
    /\ ( IF locked[v].ver = 0
         THEN TRUE
         ELSE locked[v].ver < ver
              \/ (locked[v].ver = ver /\ locked[v].ev = ev /\ locked[v].parent = p) )

Init ==
    /\ round = [v \in Validators |-> 0]
    /\ locked = [v \in Validators |-> NoneRec]
    /\ highestQC = [v \in Validators |-> NoneRec]
    /\ committed = [v \in Validators |-> {}]
    /\ voteMsgs = {}
    /\ qcs = {}

HonestVote(v, ver, r, ev, p) ==
    /\ v \in Honest
    /\ ver \in 1..MaxVersion
    /\ r \in 0..MaxRound
    /\ SafeToVote(v, ver, r, ev, p)
    /\ NewVote([from |-> v, ver |-> ver, r |-> r, ev |-> ev, parent |-> p])
    /\ voteMsgs' = voteMsgs \cup {[from |-> v, ver |-> ver, r |-> r, ev |-> ev, parent |-> p]}
    /\ locked' = [locked EXCEPT ![v] = [ver |-> ver, r |-> r, ev |-> ev, parent |-> p]]
    /\ round' = [round EXCEPT ![v] = r]
    /\ UNCHANGED <<highestQC, committed, qcs>>

ByzantineVote(v, ver, r, ev, p) ==
    /\ v \in Byzantine
    /\ ver \in 1..MaxVersion
    /\ r \in 0..MaxRound
    /\ (p = None \/ \E qc \in qcs : p = [ver |-> qc.ver, r |-> qc.r, ev |-> qc.ev])
    /\ NewVote([from |-> v, ver |-> ver, r |-> r, ev |-> ev, parent |-> p])
    /\ voteMsgs' = voteMsgs \cup {[from |-> v, ver |-> ver, r |-> r, ev |-> ev, parent |-> p]}
    /\ UNCHANGED <<round, locked, highestQC, committed, qcs>>

FormQC(ver, r, ev, p, Q) ==
    /\ Q \in QuorumSet
    /\ \A v \in Q : [from |-> v, ver |-> ver, r |-> r, ev |-> ev, parent |-> p] \in voteMsgs
    /\ TRUE (* MUTATION: allow None on v2 *)
    /\ TRUE (* MUTATION: disable parent check *) /\ (FALSE => \E parentQC \in qcs :
            parentQC.ver = ver - 1 /\ p = [ver |-> parentQC.ver, r |-> parentQC.r, ev |-> parentQC.ev])
    /\ NewQC([ver |-> ver, r |-> r, ev |-> ev, parent |-> p])
    /\ qcs' = qcs \cup {[ver |-> ver, r |-> r, ev |-> ev, parent |-> p]}
    /\ UNCHANGED <<round, locked, highestQC, committed, voteMsgs>>

Commit(v, qc) ==
    /\ v \in Honest
    /\ qc \in qcs
    /\ qc \notin committed[v]
    /\ committed' = [committed EXCEPT ![v] = @ \cup {qc}]
    /\ highestQC' = [highestQC EXCEPT ![v] =
            IF qc.ver > @.ver \/ (qc.ver = @.ver /\ qc.r >= @.r) THEN qc ELSE @]
    /\ UNCHANGED <<round, locked, voteMsgs, qcs>>

ParentCandidates == { None } \cup { [ver |-> q.ver, r |-> q.r, ev |-> q.ev] : q \in qcs }

Next ==
    \/ \E v \in Honest, ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events, p \in ParentCandidates :
            HonestVote(v, ver, r, ev, p)
    \/ \E v \in Byzantine, ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events, p \in ParentCandidates :
            ByzantineVote(v, ver, r, ev, p)
    \/ \E ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events, p \in ParentCandidates, Q \in QuorumSet :
            FormQC(ver, r, ev, p, Q)
    \/ \E v \in Honest, qc \in qcs : Commit(v, qc)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety & Causal Ancestry Invariants *)

AncestryValid ==
    \A qc \in qcs :
      IF qc.ver = 1
      THEN qc.parent = None
      ELSE \E parentQC \in qcs :
              parentQC.ver = qc.ver - 1
              /\ qc.parent = [ver |-> parentQC.ver, r |-> parentQC.r, ev |-> parentQC.ev]

CommitSafety ==
    \A v1, v2 \in Honest :
      \A c1 \in committed[v1], c2 \in committed[v2] :
        (c1.ver = c2.ver) => (c1.ev = c2.ev /\ c1.parent = c2.parent)

UniqueAncestry ==
    \A q1, q2 \in qcs :
      (q1.ver = q2.ver) => (q1.ev = q2.ev /\ q1.parent = q2.parent)

=============================================================================

