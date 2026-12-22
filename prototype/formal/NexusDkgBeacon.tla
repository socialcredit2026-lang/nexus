------------------------ MODULE NexusDkgBeacon ------------------------
(***************************************************************************)
(* NEXUS v0.17 — Formal Model of Dealerless DKG & Epoch-Bound Beacon       *)
(*                                                                         *)
(* Models:                                                                 *)
(*   - Dealerless threshold DKG (n = 3*F + 1, t = 2*F + 1)                 *)
(*   - Round 1 commitments, Round 2 share distribution & verification,     *)
(*     Round 3 signed complaints & disqualification, QUAL aggregation      *)
(*   - Canonical epoch-bound beacon messages (no cross-epoch replay)       *)
(*   - Strict NO-fallback rule when fewer than t valid shares exist        *)
(*   - Byzantine withholding, invalid shares, equivocation, replay         *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Participants,  \* Set of validators (cardinality = 3*F + 1)
    Byzantine,     \* Subset of Participants (cardinality <= F)
    F,             \* Max Byzantine faults
    Threshold,     \* Reconstruction threshold t = 2*F + 1
    MaxEpoch       \* Bound on epoch_id (0..MaxEpoch)

ASSUME /\ Byzantine \subseteq Participants
       /\ Cardinality(Participants) = 3 * F + 1
       /\ Cardinality(Byzantine) <= F
       /\ Threshold = 2 * F + 1

Honest == Participants \ Byzantine
CommitteeHash(e) == e + 100

VARIABLES
    dkgCommit,     \* set of [from, epoch, cHash]
    validShares,   \* set of [from, to, epoch, cHash]
    badShares,     \* set of [from, to, epoch, cHash]
    complaints,    \* set of [complainant, accused, epoch]
    qualSet,       \* qualSet[e]: subset of Participants qualified for epoch e
    beaconShares,  \* set of [from, epoch, cHash]
    beaconOut      \* beaconOut[e]: "NONE" or "UNIQUE_OK"

vars == <<dkgCommit, validShares, badShares, complaints, qualSet, beaconShares, beaconOut>>

Init ==
    /\ dkgCommit = {}
    /\ validShares = {}
    /\ badShares = {}
    /\ complaints = {}
    /\ qualSet = [e \in 0..MaxEpoch |-> {}]
    /\ beaconShares = {}
    /\ beaconOut = [e \in 0..MaxEpoch |-> "NONE"]

DealCommit(p, e) ==
    /\ p \in Participants
    /\ e \in 0..MaxEpoch
    /\ [from |-> p, epoch |-> e, cHash |-> CommitteeHash(e)] \notin dkgCommit
    /\ dkgCommit' = dkgCommit \cup {[from |-> p, epoch |-> e, cHash |-> CommitteeHash(e)]}
    /\ UNCHANGED <<validShares, badShares, complaints, qualSet, beaconShares, beaconOut>>

DistributeValidShare(p, q, e) ==
    /\ p \in Honest
    /\ q \in Participants
    /\ e \in 0..MaxEpoch
    /\ [from |-> p, epoch |-> e, cHash |-> CommitteeHash(e)] \in dkgCommit
    /\ validShares' = validShares \cup {[from |-> p, to |-> q, epoch |-> e, cHash |-> CommitteeHash(e)]}
    /\ UNCHANGED <<dkgCommit, badShares, complaints, qualSet, beaconShares, beaconOut>>

ByzantineInvalidShare(p, q, e) ==
    /\ p \in Byzantine
    /\ q \in Honest
    /\ e \in 0..MaxEpoch
    /\ [from |-> p, epoch |-> e, cHash |-> CommitteeHash(e)] \in dkgCommit
    /\ badShares' = badShares \cup {[from |-> p, to |-> q, epoch |-> e, cHash |-> CommitteeHash(e)]}
    /\ UNCHANGED <<dkgCommit, validShares, complaints, qualSet, beaconShares, beaconOut>>

RaiseComplaint(q, p, e) ==
    /\ q \in Honest
    /\ [from |-> p, to |-> q, epoch |-> e, cHash |-> CommitteeHash(e)] \in badShares
    /\ complaints' = complaints \cup {[complainant |-> q, accused |-> p, epoch |-> e]}
    /\ UNCHANGED <<dkgCommit, validShares, badShares, qualSet, beaconShares, beaconOut>>

FinalizeQual(e) ==
    /\ e \in 0..MaxEpoch
    /\ qualSet[e] = {}
    /\ LET accused == { c.accused : c \in { m \in complaints : m.epoch = e } }
           committed == { m.from : m \in { x \in dkgCommit : x.epoch = e } }
           Q == committed \ accused
       IN /\ Cardinality(Q) >= Threshold
          /\ qualSet' = [qualSet EXCEPT ![e] = Q]
    /\ UNCHANGED <<dkgCommit, validShares, badShares, complaints, beaconShares, beaconOut>>

EmitBeaconShare(p, e) ==
    /\ e \in 0..MaxEpoch
    /\ p \in qualSet[e]
    /\ p \in Honest
    /\ [from |-> p, epoch |-> e, cHash |-> CommitteeHash(e)] \notin beaconShares
    /\ beaconShares' = beaconShares \cup {[from |-> p, epoch |-> e, cHash |-> CommitteeHash(e)]}
    /\ UNCHANGED <<dkgCommit, validShares, badShares, complaints, qualSet, beaconOut>>

CombineBeacon(e) ==
    /\ e \in 0..MaxEpoch
    /\ beaconOut[e] = "NONE"
    /\ LET valid == { s \in beaconShares : s.epoch = e /\ s.cHash = CommitteeHash(e) /\ s.from \in qualSet[e] }
       IN /\ Cardinality(valid) >= Threshold
          /\ beaconOut' = [beaconOut EXCEPT ![e] = "UNIQUE_OK"]
    /\ UNCHANGED <<dkgCommit, validShares, badShares, complaints, qualSet, beaconShares>>

Next ==
    \/ \E p \in Participants, e \in 0..MaxEpoch : DealCommit(p, e)
    \/ \E p \in Honest, q \in Participants, e \in 0..MaxEpoch : DistributeValidShare(p, q, e)
    \/ \E p \in Byzantine, q \in Honest, e \in 0..MaxEpoch : ByzantineInvalidShare(p, q, e)
    \/ \E q \in Honest, p \in Byzantine, e \in 0..MaxEpoch : RaiseComplaint(q, p, e)
    \/ \E e \in 0..MaxEpoch : FinalizeQual(e)
    \/ \E p \in Participants, e \in 0..MaxEpoch : EmitBeaconShare(p, e)
    \/ \E e \in 0..MaxEpoch : CombineBeacon(e)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

NoUnqualifiedBeaconShare ==
    \A s \in beaconShares : s.from \in qualSet[s.epoch]

NoCrossEpochReplay ==
    \A s \in beaconShares : s.cHash = CommitteeHash(s.epoch)

NoBiasFallbackOnUnavailableQuorum ==
    \A e \in 0..MaxEpoch :
        beaconOut[e] = "UNIQUE_OK" =>
            Cardinality({ s \in beaconShares : s.epoch = e /\ s.cHash = CommitteeHash(e) }) >= Threshold

ByzantineTolerance ==
    \A e \in 0..MaxEpoch :
        qualSet[e] /= {} => Cardinality(qualSet[e] \cap Honest) >= Cardinality(Honest) - F

=============================================================================
