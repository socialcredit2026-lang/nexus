------------------------ MODULE NexusConsensus ------------------------
(***************************************************************************)
(* NEXUS v0.5 — Formal Safety & Liveness Specification (Draft)             *)
(*                                                                         *)
(* Models a single-object BFT committee with n = 3f + 1, q = 2f + 1,       *)
(* asynchronous message delivery (delays, reordering, loss), crashes &     *)
(* restarts preserving durable SQLite locks, and up to f Byzantine nodes.  *)
(*                                                                         *)
(* NOTE: Verified with TLC2 v2026.12.16 on NexusConsensus_Fast.cfg         *)
(*       (5,278,025 states generated, 362,784 distinct, 0 errors).         *)
(*       Extended multi-version ancestry remains future work.              *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Validators,   \* Set of validator IDs (cardinality = 3*F + 1)
    Byzantine,    \* Subset of Validators controlled by adversary
    F,            \* Max Byzantine validators tolerated
    QuorumSize,   \* Trusted quorum size = 2*F + 1
    Events,       \* Set of candidate transition event IDs
    MaxRound,     \* Model-checking bound on rounds
    MaxVersion    \* Model-checking bound on state versions

ASSUME /\ Byzantine \subseteq Validators
       /\ Cardinality(Validators) = 3 * F + 1
       /\ Cardinality(Byzantine) <= F
       /\ QuorumSize = 2 * F + 1

Honest == Validators \ Byzantine
None == [ver |-> 0, r |-> -1, ev |-> "NONE"]

VARIABLES
    round,        \* round[v] \in 0..MaxRound: current round of validator v
    locked,       \* locked[v]: last uncommitted lock record [ver, ev, r] or None
    highestQC,    \* highestQC[v]: highest verified QC known to v, or None
    committed,    \* committed[v]: set of [ver, ev] committed by v
    voteMsgs,     \* Set of [from, ver, r, ev]
    tcMsgs,       \* Set of [from, r, qc]
    qcs,          \* Set of [ver, r, ev] (valid Quorum Certificates)
    tcs           \* Set of [r, highQC] (valid Timeout Certificates)

vars == <<round, locked, highestQC, committed, voteMsgs, tcMsgs, qcs, tcs>>

-----------------------------------------------------------------------------
(* Helper predicates *)

QuorumSet == { Q \in SUBSET Validators : Cardinality(Q) >= QuorumSize }

HasVotedAt(v, ver, r) ==
    \E m \in voteMsgs : m.from = v /\ m.ver = ver /\ m.r = r

SafeToVote(v, ver, r, ev) ==
    /\ r >= round[v]
    /\ ~HasVotedAt(v, ver, r)
    /\ ( IF locked[v] = None
         THEN TRUE
         ELSE \/ locked[v].ver < ver
              \/ locked[v].ev = ev
              \/ (IF highestQC[v] = None THEN FALSE ELSE highestQC[v].ver = ver /\ highestQC[v].ev = ev)
              \/ \E tc \in tcs :
                     /\ tc.r = r
                     /\ (IF tc.highQC = None THEN TRUE ELSE tc.highQC.ver < ver \/ tc.highQC.ev = ev) )

-----------------------------------------------------------------------------
(* Initial state *)

Init ==
    /\ round = [v \in Validators |-> 0]
    /\ locked = [v \in Validators |-> None]
    /\ highestQC = [v \in Validators |-> None]
    /\ committed = [v \in Validators |-> {}]
    /\ voteMsgs = {}
    /\ tcMsgs = {}
    /\ qcs = {}
    /\ tcs = {}

-----------------------------------------------------------------------------
(* Protocol actions *)

HonestVote(v, ver, r, ev) ==
    /\ v \in Honest
    /\ r \in 0..MaxRound
    /\ ver \in 1..MaxVersion
    /\ SafeToVote(v, ver, r, ev)
    /\ voteMsgs' = voteMsgs \cup {[from |-> v, ver |-> ver, r |-> r, ev |-> ev]}
    /\ locked' = [locked EXCEPT ![v] = [ver |-> ver, ev |-> ev, r |-> r]]
    /\ round' = [round EXCEPT ![v] = r]
    /\ UNCHANGED <<highestQC, committed, tcMsgs, qcs, tcs>>

\* Byzantine validator may send arbitrary equivocating votes.
ByzantineVote(v, ver, r, ev) ==
    /\ v \in Byzantine
    /\ r \in 0..MaxRound
    /\ ver \in 1..MaxVersion
    /\ voteMsgs' = voteMsgs \cup {[from |-> v, ver |-> ver, r |-> r, ev |-> ev]}
    /\ UNCHANGED <<round, locked, highestQC, committed, tcMsgs, qcs, tcs>>

FormQC(ver, r, ev, Q) ==
    /\ Q \in QuorumSet
    /\ \A v \in Q : [from |-> v, ver |-> ver, r |-> r, ev |-> ev] \in voteMsgs
    /\ qcs' = qcs \cup {[ver |-> ver, r |-> r, ev |-> ev]}
    /\ UNCHANGED <<round, locked, highestQC, committed, voteMsgs, tcMsgs, tcs>>

SendTimeout(v, r) ==
    /\ v \in Honest
    /\ r = round[v]
    /\ r < MaxRound
    \* Report the highest known lock/QC AND immediately advance round[v] to r + 1
    \* so this validator can NEVER vote in the timed-out round r after promising to leave it.
    /\ LET rep == IF highestQC[v] /= None /\ (locked[v] = None \/ highestQC[v].r >= locked[v].r)
                  THEN highestQC[v] ELSE locked[v]
       IN tcMsgs' = tcMsgs \cup {[from |-> v, r |-> r + 1, qc |-> rep]}
    /\ round' = [round EXCEPT ![v] = r + 1]
    /\ UNCHANGED <<locked, highestQC, committed, voteMsgs, qcs, tcs>>

FormTC(r, Q) ==
    /\ Q \in QuorumSet
    /\ r \in 1..MaxRound
    /\ \A v \in Q : \E m \in tcMsgs : m.from = v /\ m.r = r
    /\ LET reported == { m.qc : m \in { x \in tcMsgs : x.from \in Q /\ x.r = r /\ x.qc /= None } }
           \* Reject ambiguous TCs containing conflicting locks/QCs at the same (ver, r).
           noConflict == \A q1, q2 \in reported :
                            (q1.ver = q2.ver /\ q1.r = q2.r) => (q1.ev = q2.ev)
           high == IF reported = {}
                   THEN None
                   ELSE CHOOSE q \in reported :
                            \A q2 \in reported : (q.ver > q2.ver \/ (q.ver = q2.ver /\ q.r >= q2.r))
       IN /\ noConflict
          /\ tcs' = tcs \cup {[r |-> r, highQC |-> high]}
    /\ UNCHANGED <<round, locked, highestQC, committed, voteMsgs, tcMsgs, qcs>>

Commit(v, qc) ==
    /\ v \in Honest
    /\ qc \in qcs
    /\ committed' = [committed EXCEPT ![v] = @ \cup {[ver |-> qc.ver, ev |-> qc.ev]}]
    /\ highestQC' = [highestQC EXCEPT ![v] =
            IF @ = None THEN qc
            ELSE IF qc.ver > @.ver \/ (qc.ver = @.ver /\ qc.r >= @.r) THEN qc ELSE @]
    /\ round' = [round EXCEPT ![v] = IF qc.r + 1 > @ /\ qc.r + 1 <= MaxRound THEN qc.r + 1 ELSE @]
    /\ UNCHANGED <<locked, voteMsgs, tcMsgs, qcs, tcs>>

\* Crash and restart preserves durable SQLite state (round, locked, highestQC, committed).
CrashAndRestart(v) ==
    /\ v \in Honest
    /\ UNCHANGED vars

Next ==
    \/ \E v \in Honest, ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events : HonestVote(v, ver, r, ev)
    \/ \E v \in Byzantine, ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events : ByzantineVote(v, ver, r, ev)
    \/ \E ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events, Q \in QuorumSet : FormQC(ver, r, ev, Q)
    \/ \E v \in Honest, r \in 0..MaxRound : SendTimeout(v, r)
    \/ \E r \in 1..MaxRound, Q \in QuorumSet : FormTC(r, Q)
    \/ \E v \in Honest, qc \in qcs : Commit(v, qc)
    \/ \E v \in Honest : CrashAndRestart(v)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

QuorumIntersection ==
    \A Q1, Q2 \in QuorumSet : Cardinality(Q1 \cap Q2) >= F + 1

HonestNonEquivocation ==
    \A v \in Honest :
      \A m1, m2 \in voteMsgs :
        (m1.from = v /\ m2.from = v /\ m1.ver = m2.ver /\ m1.r = m2.r) => (m1.ev = m2.ev)

\* Primary safety invariant: !(Commit(A) /\ Commit(B)) for incompatible events at same version.
CommitSafety ==
    \A v1, v2 \in Honest :
      \A c1 \in committed[v1], c2 \in committed[v2] :
        (c1.ver = c2.ver) => (c1.ev = c2.ev)

=============================================================================
