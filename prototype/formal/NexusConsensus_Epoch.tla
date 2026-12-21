--------------------- MODULE NexusConsensus_Epoch ---------------------
(***************************************************************************)
(* NEXUS v0.6 — Epoch-Bound Consensus & EpochTransitionCertificate         *)
(*                                                                         *)
(* Models:                                                                 *)
(*   - Per-epoch committee binding (`committeeHash` mapped per epoch)      *)
(*   - `epoch_id` bound into votes, QCs, and commits (no cross-epoch       *)
(*     replay)                                                             *)
(*   - Explicit `EpochTransitionCertificate` (ETC) signed by a quorum of   *)
(*     `fromEpoch`'s committee enforcing strictly consecutive              *)
(*     `toEpoch = fromEpoch + 1` and matching target committee hash        *)
(*   - Byzantine validator attempting cross-epoch replay and equivocation  *)
(*   - Crash & restart preserving durable `(epoch, round, locked,          *)
(*     highestQC, committed)`                                              *)
(*                                                                         *)
(* This module extends the v0.5 specification without modifying the frozen *)
(* `NexusConsensus.tla` baseline.                                          *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Validators,   \* Set of validator IDs (cardinality = 3*F + 1)
    Byzantine,    \* Subset of Validators controlled by adversary
    F,            \* Max Byzantine validators tolerated
    QuorumSize,   \* Trusted quorum size = 2*F + 1
    Events,       \* Set of candidate transition event IDs
    MaxEpoch,     \* Model-checking bound on epoch_id (0..MaxEpoch)
    MaxRound,     \* Model-checking bound on rounds within an epoch
    MaxVersion    \* Model-checking bound on state versions within an epoch

ASSUME /\ Byzantine \subseteq Validators
       /\ Cardinality(Validators) = 3 * F + 1
       /\ Cardinality(Byzantine) <= F
       /\ QuorumSize = 2 * F + 1

Honest == Validators \ Byzantine
None == [epoch |-> -1, ver |-> 0, r |-> -1, ev |-> "NONE"]

\* Canonical committee hash abstraction: uniquely binds committee ID/keys to epoch.
CommitteeHash(e) == e + 100

VARIABLES
    epoch,        \* epoch[v] \in 0..MaxEpoch: persisted current epoch of validator v
    round,        \* round[v] \in 0..MaxRound: current round within epoch[v]
    locked,       \* locked[v]: [epoch, ver, r, ev] or None
    highestQC,    \* highestQC[v]: highest verified QC known to v, or None
    committed,    \* committed[v]: set of [epoch, ver, ev] committed by v
    voteMsgs,     \* set of [from, epoch, ver, r, ev]
    etcMsgs,      \* set of [from, fromEpoch, toEpoch, fromHash, toHash]
    qcs,          \* set of [epoch, ver, r, ev, cHash]
    etcs          \* set of [fromEpoch, toEpoch, fromHash, toHash]

vars == <<epoch, round, locked, highestQC, committed, voteMsgs, etcMsgs, qcs, etcs>>

-----------------------------------------------------------------------------
(* Helper predicates *)

QuorumSet == { Q \in SUBSET Validators : Cardinality(Q) >= QuorumSize }

HasVotedAt(v, e, ver, r) ==
    \E m \in voteMsgs : m.from = v /\ m.epoch = e /\ m.ver = ver /\ m.r = r

SafeToVote(v, e, ver, r, ev) ==
    /\ e = epoch[v]
    /\ r >= round[v]
    /\ ~HasVotedAt(v, e, ver, r)
    /\ ( IF locked[v] = None
         THEN TRUE
         ELSE \/ locked[v].epoch < e
              \/ (locked[v].epoch = e /\ locked[v].ver < ver)
              \/ (locked[v].epoch = e /\ locked[v].ver = ver /\ locked[v].ev = ev) )

-----------------------------------------------------------------------------
(* Initial state *)

Init ==
    /\ epoch = [v \in Validators |-> 0]
    /\ round = [v \in Validators |-> 0]
    /\ locked = [v \in Validators |-> None]
    /\ highestQC = [v \in Validators |-> None]
    /\ committed = [v \in Validators |-> {}]
    /\ voteMsgs = {}
    /\ etcMsgs = {}
    /\ qcs = {}
    /\ etcs = {}

-----------------------------------------------------------------------------
(* Protocol actions *)

HonestVote(v, e, ver, r, ev) ==
    /\ v \in Honest
    /\ e \in 0..MaxEpoch
    /\ ver \in 1..MaxVersion
    /\ r \in 0..MaxRound
    /\ SafeToVote(v, e, ver, r, ev)
    /\ [from |-> v, epoch |-> e, ver |-> ver, r |-> r, ev |-> ev] \notin voteMsgs
    /\ voteMsgs' = voteMsgs \cup {[from |-> v, epoch |-> e, ver |-> ver, r |-> r, ev |-> ev]}
    /\ locked' = [locked EXCEPT ![v] = [epoch |-> e, ver |-> ver, r |-> r, ev |-> ev]]
    /\ round' = [round EXCEPT ![v] = r]
    /\ UNCHANGED <<epoch, highestQC, committed, etcMsgs, qcs, etcs>>

\* Byzantine validator may equivocate and send votes for arbitrary epochs.
ByzantineVote(v, e, ver, r, ev) ==
    /\ v \in Byzantine
    /\ e \in 0..MaxEpoch
    /\ ver \in 1..MaxVersion
    /\ r \in 0..MaxRound
    /\ [from |-> v, epoch |-> e, ver |-> ver, r |-> r, ev |-> ev] \notin voteMsgs
    /\ voteMsgs' = voteMsgs \cup {[from |-> v, epoch |-> e, ver |-> ver, r |-> r, ev |-> ev]}
    /\ UNCHANGED <<epoch, round, locked, highestQC, committed, etcMsgs, qcs, etcs>>

\* Quorum Certificate binds epoch_id and canonical committee_hash.
FormQC(e, ver, r, ev, Q) ==
    /\ e \in 0..MaxEpoch
    /\ Q \in QuorumSet
    /\ \A v \in Q : [from |-> v, epoch |-> e, ver |-> ver, r |-> r, ev |-> ev] \in voteMsgs
    /\ [epoch |-> e, ver |-> ver, r |-> r, ev |-> ev, cHash |-> CommitteeHash(e)] \notin qcs
    /\ qcs' = qcs \cup {[epoch |-> e, ver |-> ver, r |-> r, ev |-> ev, cHash |-> CommitteeHash(e)]}
    /\ UNCHANGED <<epoch, round, locked, highestQC, committed, voteMsgs, etcMsgs, etcs>>

\* Commit rejects any QC whose epoch_id or committee_hash does not match validator's active epoch.
Commit(v, qc) ==
    /\ v \in Honest
    /\ qc \in qcs
    /\ qc.epoch = epoch[v]
    /\ qc.cHash = CommitteeHash(epoch[v])
    /\ [epoch |-> qc.epoch, ver |-> qc.ver, ev |-> qc.ev] \notin committed[v]
    /\ committed' = [committed EXCEPT ![v] = @ \cup {[epoch |-> qc.epoch, ver |-> qc.ver, ev |-> qc.ev]}]
    /\ highestQC' = [highestQC EXCEPT ![v] =
            IF @ = None THEN [epoch |-> qc.epoch, ver |-> qc.ver, r |-> qc.r, ev |-> qc.ev]
            ELSE IF qc.epoch > @.epoch \/ (qc.epoch = @.epoch /\ (qc.ver > @.ver \/ (qc.ver = @.ver /\ qc.r >= @.r)))
                 THEN [epoch |-> qc.epoch, ver |-> qc.ver, r |-> qc.r, ev |-> qc.ev]
                 ELSE @]
    /\ UNCHANGED <<epoch, round, locked, voteMsgs, etcMsgs, qcs, etcs>>

\* Honest validator signs an epoch transition vote for strictly consecutive epoch+1.
SendEpochTransitionVote(v) ==
    /\ v \in Honest
    /\ epoch[v] < MaxEpoch
    /\ LET fromE == epoch[v]
           toE   == epoch[v] + 1
           msg   == [from |-> v, fromEpoch |-> fromE, toEpoch |-> toE,
                     fromHash |-> CommitteeHash(fromE), toHash |-> CommitteeHash(toE)]
       IN /\ msg \notin etcMsgs
          /\ etcMsgs' = etcMsgs \cup {msg}
    /\ UNCHANGED <<epoch, round, locked, highestQC, committed, voteMsgs, qcs, etcs>>

\* Byzantine validator may attempt unauthorized epoch jumps (e.g., 0 -> 2).
ByzantineEpochTransitionVote(v, fromE, toE) ==
    /\ v \in Byzantine
    /\ fromE \in 0..MaxEpoch
    /\ toE \in 0..MaxEpoch
    /\ toE /= fromE
    /\ LET msg == [from |-> v, fromEpoch |-> fromE, toEpoch |-> toE,
                   fromHash |-> CommitteeHash(fromE), toHash |-> CommitteeHash(toE)]
       IN /\ msg \notin etcMsgs
          /\ etcMsgs' = etcMsgs \cup {msg}
    /\ UNCHANGED <<epoch, round, locked, highestQC, committed, voteMsgs, qcs, etcs>>

\* Form an EpochTransitionCertificate requiring:
\*   1. Strictly consecutive transition (toE = fromE + 1)
\*   2. Exact committee hash binding for both fromEpoch and toEpoch
\*   3. Trusted quorum (2f + 1) of votes from fromEpoch committee
FormETC(fromE, toE, Q) ==
    /\ fromE \in 0..MaxEpoch
    /\ toE \in 0..MaxEpoch
    /\ toE = fromE + 1
    /\ Q \in QuorumSet
    /\ \A v \in Q : [from |-> v, fromEpoch |-> fromE, toEpoch |-> toE,
                     fromHash |-> CommitteeHash(fromE), toHash |-> CommitteeHash(toE)] \in etcMsgs
    /\ LET cert == [fromEpoch |-> fromE, toEpoch |-> toE,
                    fromHash |-> CommitteeHash(fromE), toHash |-> CommitteeHash(toE)]
       IN /\ cert \notin etcs
          /\ etcs' = etcs \cup {cert}
    /\ UNCHANGED <<epoch, round, locked, highestQC, committed, voteMsgs, etcMsgs, qcs>>

\* Advance persisted epoch strictly via a verified EpochTransitionCertificate.
AdvanceEpoch(v, cert) ==
    /\ v \in Honest
    /\ cert \in etcs
    /\ cert.fromEpoch = epoch[v]
    /\ cert.toEpoch = epoch[v] + 1
    /\ cert.fromHash = CommitteeHash(epoch[v])
    /\ cert.toHash = CommitteeHash(epoch[v] + 1)
    /\ epoch' = [epoch EXCEPT ![v] = cert.toEpoch]
    /\ round' = [round EXCEPT ![v] = 0]
    /\ UNCHANGED <<locked, highestQC, committed, voteMsgs, etcMsgs, qcs, etcs>>

\* Crash and restart preserves durable SQLite state (including persisted epoch_id).
CrashAndRestart(v) ==
    /\ v \in Honest
    /\ UNCHANGED vars

Next ==
    \/ \E v \in Honest, e \in 0..MaxEpoch, ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events :
            HonestVote(v, e, ver, r, ev)
    \/ \E v \in Byzantine, e \in 0..MaxEpoch, ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events :
            ByzantineVote(v, e, ver, r, ev)
    \/ \E e \in 0..MaxEpoch, ver \in 1..MaxVersion, r \in 0..MaxRound, ev \in Events, Q \in QuorumSet :
            FormQC(e, ver, r, ev, Q)
    \/ \E v \in Honest, qc \in qcs : Commit(v, qc)
    \/ \E v \in Honest : SendEpochTransitionVote(v)
    \/ \E v \in Byzantine, fromE \in 0..MaxEpoch, toE \in 0..MaxEpoch :
            ByzantineEpochTransitionVote(v, fromE, toE)
    \/ \E fromE \in 0..MaxEpoch, toE \in 0..MaxEpoch, Q \in QuorumSet :
            FormETC(fromE, toE, Q)
    \/ \E v \in Honest, cert \in etcs : AdvanceEpoch(v, cert)
    \/ \E v \in Honest : CrashAndRestart(v)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

HonestNonEquivocation ==
    \A v \in Honest :
      \A m1, m2 \in voteMsgs :
        (m1.from = v /\ m2.from = v /\ m1.epoch = m2.epoch /\ m1.ver = m2.ver /\ m1.r = m2.r)
          => (m1.ev = m2.ev)

NoEpochJump ==
    \A cert \in etcs :
      /\ cert.toEpoch = cert.fromEpoch + 1
      /\ cert.fromHash = CommitteeHash(cert.fromEpoch)
      /\ cert.toHash = CommitteeHash(cert.toEpoch)

NoCrossEpochCommit ==
    \A v \in Honest :
      \A c \in committed[v] :
        \E qc \in qcs :
          /\ qc.epoch = c.epoch
          /\ qc.ver = c.ver
          /\ qc.ev = c.ev
          /\ qc.cHash = CommitteeHash(c.epoch)

CommitSafety ==
    \A v1, v2 \in Honest :
      \A c1 \in committed[v1], c2 \in committed[v2] :
        (c1.epoch = c2.epoch /\ c1.ver = c2.ver) => (c1.ev = c2.ev)

=============================================================================
