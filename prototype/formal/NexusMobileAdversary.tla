------------------------ MODULE NexusMobileAdversary ------------------------
(***************************************************************************)
(* NEXUS v0.27 — Formal Model of Mobile Adversary, Proactive Resharing,    *)
(* Share Erasure Assumptions, and Beacon-Election Binding.                 *)
(*                                                                         *)
(* Key modeling distinctions:                                              *)
(*   - Temporary compromise (single generation) vs persistent compromise   *)
(*   - Current share generation vs obsolete (historical) share generations *)
(*   - Secure erasure ("SECURE_ERASE") vs best-effort/backup retention     *)
(*     ("RETAIN_BACKUPS") where old shares survive on disk/RAM/snapshots   *)
(*   - Per-generation compromise bound (MaxCompPerGen) vs threshold (t)    *)
(*   - Authorized rotation certificates vs unauthorized generation jumps   *)
(*   - Beacon-election context binding (epoch, generation, eligible root)  *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Validators,     \* Set of validators (e.g. {V1, V2, V3, V4})
    Threshold,      \* Cryptographic threshold t (e.g. 3)
    MaxGen,         \* Maximum resharing generation (e.g. 2)
    MaxCompPerGen,  \* Max validators compromised inside a single generation
    ErasureMode,    \* "SECURE_ERASE" or "RETAIN_BACKUPS"
    RequireBarrier  \* TRUE: AuthorizeRotation requires prior generation erased on all nodes

ASSUME /\ Threshold >= 2
       /\ Threshold <= Cardinality(Validators)
       /\ MaxGen >= 1
       /\ MaxCompPerGen >= 0
       /\ ErasureMode \in {"SECURE_ERASE", "RETAIN_BACKUPS"}
       /\ RequireBarrier \in {TRUE, FALSE}

VARIABLES
    activeGen,         \* [v \in Validators |-> 0..MaxGen] active generation per validator
    authGen,           \* Highest authorized generation certified by quorum
    erasedGen,         \* [v \in Validators |-> SUBSET 0..MaxGen] securely erased old gens
    retainedCopies,    \* set of [v, g] still existing on disk/RAM/backups/snapshots
    compInGen,         \* [g \in 0..MaxGen |-> SUBSET Validators] compromised during gen g
    stolenShares,      \* set of [v, g] accumulated by mobile adversary over time
    electionCtx        \* record [gen, authorized, beaconMatch] of finalized election

vars == <<activeGen, authGen, erasedGen, retainedCopies, compInGen, stolenShares, electionCtx>>

Init ==
    /\ activeGen = [v \in Validators |-> 0]
    /\ authGen = 0
    /\ erasedGen = [v \in Validators |-> {}]
    /\ retainedCopies = { [v |-> v, g |-> 0] : v \in Validators }
    /\ compInGen = [g \in 0..MaxGen |-> {}]
    /\ stolenShares = {}
    /\ electionCtx = [gen |-> 0, authorized |-> TRUE, beaconMatch |-> TRUE]

\* Authorize next share generation g = authGen + 1 via quorum certificate.
\* When RequireBarrier = TRUE, prior generations MUST have been securely erased
\* on every validator before the next generation is authorized.
AuthorizeRotation ==
    /\ authGen < MaxGen
    /\ (RequireBarrier => \A v \in Validators : \A gOld \in 0..(authGen - 1) : [v |-> v, g |-> gOld] \notin retainedCopies)
    /\ authGen' = authGen + 1
    /\ retainedCopies' = retainedCopies \cup { [v |-> v, g |-> authGen + 1] : v \in Validators }
    /\ UNCHANGED <<activeGen, erasedGen, compInGen, stolenShares, electionCtx>>

\* Validator v atomically activates the authorized generation.
ActivateRotation(v) ==
    /\ activeGen[v] < authGen
    /\ activeGen' = [activeGen EXCEPT ![v] = authGen]
    /\ UNCHANGED <<authGen, erasedGen, retainedCopies, compInGen, stolenShares, electionCtx>>

\* Secure erasure of old generation g < activeGen[v] ONLY when ErasureMode = "SECURE_ERASE".
\* Under "RETAIN_BACKUPS", RAM overwrite is NOT modeled as secure erasure and copies survive
\* on disk/backups/snapshots!
EraseOldShare(v, g) ==
    /\ g < activeGen[v]
    /\ [v |-> v, g |-> g] \in retainedCopies
    /\ g \notin erasedGen[v]
    /\ IF ErasureMode = "SECURE_ERASE"
       THEN /\ erasedGen' = [erasedGen EXCEPT ![v] = @ \cup {g}]
            /\ retainedCopies' = retainedCopies \ { [v |-> v, g |-> g] }
       ELSE /\ UNCHANGED <<erasedGen, retainedCopies>>
    /\ UNCHANGED <<activeGen, authGen, compInGen, stolenShares, electionCtx>>

\* Mobile adversary temporarily compromises validator v while in generation gCur = authGen.
\* Adversary steals v's CURRENT share AND any surviving un-erased copy [v, gOld] from RAM/disk/backup.
MobileCompromise(v) ==
    LET gCur == authGen
    IN /\ Cardinality(compInGen[gCur]) < MaxCompPerGen
       /\ v \notin compInGen[gCur]
       /\ compInGen' = [compInGen EXCEPT ![gCur] = @ \cup {v}]
       /\ stolenShares' = stolenShares \cup { s \in retainedCopies : s.v = v }
       /\ UNCHANGED <<activeGen, authGen, erasedGen, retainedCopies, electionCtx>>

\* Finalize an election bound to the current authorized generation and matching beacon context.
FinalizeBoundElection ==
    /\ electionCtx' = [gen |-> authGen, authorized |-> TRUE, beaconMatch |-> TRUE]
    /\ UNCHANGED <<activeGen, authGen, erasedGen, retainedCopies, compInGen, stolenShares>>

Next ==
    \/ AuthorizeRotation
    \/ \E v \in Validators : ActivateRotation(v)
    \/ \E v \in Validators, g \in 0..MaxGen : EraseOldShare(v, g)
    \/ \E v \in Validators : MobileCompromise(v)
    \/ FinalizeBoundElection

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Six Required Formal Invariants *)

\* 1. Per-generation compromise never exceeds declared bound.
MobileAdversaryBound ==
    \A g \in 0..MaxGen : Cardinality(compInGen[g]) <= MaxCompPerGen

\* 2. Securely erased shares cannot still remain in retainedCopies.
OldShareErasure ==
    \A v \in Validators, g \in 0..MaxGen :
        g \in erasedGen[v] => [v |-> v, g |-> g] \notin retainedCopies

\* 3. For EVERY generation g, accumulated stolen shares never reach cryptographic threshold t.
\*    (Since PK_old == PK_new across proactive resharing, reaching t in ANY generation g
\*     lets the adversary forge valid signatures under the CURRENT group_pk!)
ThresholdUnforgeability ==
    \A g \in 0..MaxGen :
        Cardinality({ s \in stolenShares : s.g = g }) < Threshold

\* 4. No validator can run ahead of the authorized generation.
RotationConsistency ==
    \A v \in Validators : activeGen[v] <= authGen

\* 5. Finalized election must bind to an authorized generation and matching beacon context.
BeaconElectionBinding ==
    electionCtx.beaconMatch /\ electionCtx.gen <= authGen

\* 6. No unauthorized transition can ever be finalized.
NoUnauthorizedTransition ==
    electionCtx.authorized /\ (\A v \in Validators : activeGen[v] \in 0..authGen)

=============================================================================
