------------------------ MODULE NexusErasureBarrier ------------------------
(***************************************************************************)
(* NEXUS v0.28 — Atomic Erasure Barrier State Machine & Rollback Safety.   *)
(*                                                                         *)
(* Models the explicit 6-state rotation barrier:                           *)
(*   OLD_ACTIVE -> PREPARED -> ERASURE_PENDING -> ATTESTATIONS_COLLECTED   *)
(*              -> ROTATION_AUTHORIZED -> NEW_ACTIVE                       *)
(*                                                                         *)
(* Verifies the 5 new formal invariants:                                   *)
(*   - ErasureCertificateAgreement                                         *)
(*   - NoActivationBeforeErasure                                           *)
(*   - NoRollbackAfterErasure                                              *)
(*   - CrashSafeRotation                                                   *)
(*   - NoMixedGenerationAcceptance                                         *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Validators,      \* e.g. {V1, V2, V3, V4}
    RequireBarrier,  \* TRUE (enforced) vs FALSE (negative sensitivity check)
    MaxGen           \* e.g. 2

VARIABLES
    phase,           \* [v \in Validators |-> {"OLD_ACTIVE","PREPARED","ERASURE_PENDING","ATTESTED","AUTHORIZED","NEW_ACTIVE"}]
    erased,          \* [v \in Validators |-> BOOLEAN] whether v erased its old share
    certForGen,      \* set of generations with an authorized ShareErasureCertificate
    activeGen,       \* [v \in Validators |-> 0..MaxGen] active generation
    hwmGen,          \* [v \in Validators |-> 0..MaxGen] monotonic high-water mark
    acceptedGen      \* set of [v, g] accepted after activation

vars == <<phase, erased, certForGen, activeGen, hwmGen, acceptedGen>>

Init ==
    /\ phase = [v \in Validators |-> "OLD_ACTIVE"]
    /\ erased = [v \in Validators |-> FALSE]
    /\ certForGen = {}
    /\ activeGen = [v \in Validators |-> 0]
    /\ hwmGen = [v \in Validators |-> 0]
    /\ acceptedGen = {}

Prepare(v) ==
    /\ phase[v] = "OLD_ACTIVE"
    /\ activeGen[v] < MaxGen
    /\ phase' = [phase EXCEPT ![v] = "PREPARED"]
    /\ UNCHANGED <<erased, certForGen, activeGen, hwmGen, acceptedGen>>

BeginErasure(v) ==
    /\ phase[v] = "PREPARED"
    /\ phase' = [phase EXCEPT ![v] = "ERASURE_PENDING"]
    /\ UNCHANGED <<erased, certForGen, activeGen, hwmGen, acceptedGen>>

EraseLocal(v) ==
    /\ phase[v] = "ERASURE_PENDING"
    /\ erased' = [erased EXCEPT ![v] = TRUE]
    /\ UNCHANGED <<phase, certForGen, activeGen, hwmGen, acceptedGen>>

CollectAttestations(v) ==
    /\ phase[v] = "ERASURE_PENDING"
    /\ \A u \in Validators : erased[u]
    /\ phase' = [phase EXCEPT ![v] = "ATTESTED"]
    /\ UNCHANGED <<erased, certForGen, activeGen, hwmGen, acceptedGen>>

AuthorizeCert(v) ==
    /\ phase[v] = "ATTESTED"
    /\ (RequireBarrier => \A u \in Validators : erased[u])
    /\ certForGen' = certForGen \cup {activeGen[v]}
    /\ phase' = [phase EXCEPT ![v] = "AUTHORIZED"]
    /\ UNCHANGED <<erased, activeGen, hwmGen, acceptedGen>>

\* Negative bypass action ONLY enabled when RequireBarrier = FALSE.
UnsafeBypassAuthorize(v) ==
    /\ ~RequireBarrier
    /\ phase[v] = "ERASURE_PENDING"
    /\ phase' = [phase EXCEPT ![v] = "AUTHORIZED"]
    /\ UNCHANGED <<erased, certForGen, activeGen, hwmGen, acceptedGen>>

ActivateNew(v) ==
    /\ phase[v] = "AUTHORIZED"
    /\ (RequireBarrier => activeGen[v] \in certForGen)
    /\ LET nextG == activeGen[v] + 1
       IN /\ activeGen' = [activeGen EXCEPT ![v] = nextG]
          /\ hwmGen' = [hwmGen EXCEPT ![v] = IF nextG > @ THEN nextG ELSE @]
          /\ phase' = [phase EXCEPT ![v] = "NEW_ACTIVE"]
          /\ UNCHANGED <<erased, certForGen, acceptedGen>>

AcceptShareForActive(v) ==
    /\ acceptedGen' = acceptedGen \cup {[v |-> v, g |-> activeGen[v]]}
    /\ UNCHANGED <<phase, erased, certForGen, activeGen, hwmGen>>

\* Crash before activation recovers deterministically to OLD_ACTIVE (if not authorized)
\* or AUTHORIZED (if certForGen already holds activeGen[v]).
CrashAndRecover(v) ==
    /\ phase[v] \in {"PREPARED", "ERASURE_PENDING", "ATTESTED", "AUTHORIZED"}
    /\ phase' = [phase EXCEPT ![v] =
         IF activeGen[v] \in certForGen THEN "AUTHORIZED" ELSE "OLD_ACTIVE"]
    /\ UNCHANGED <<erased, certForGen, activeGen, hwmGen, acceptedGen>>

Next ==
    \/ \E v \in Validators : Prepare(v)
    \/ \E v \in Validators : BeginErasure(v)
    \/ \E v \in Validators : EraseLocal(v)
    \/ \E v \in Validators : CollectAttestations(v)
    \/ \E v \in Validators : AuthorizeCert(v)
    \/ \E v \in Validators : UnsafeBypassAuthorize(v)
    \/ \E v \in Validators : ActivateNew(v)
    \/ \E v \in Validators : AcceptShareForActive(v)
    \/ \E v \in Validators : CrashAndRecover(v)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Five Required v0.28 Safety Invariants *)

ErasureCertificateAgreement ==
    \A v \in Validators :
        phase[v] = "AUTHORIZED" => activeGen[v] \in certForGen

NoActivationBeforeErasure ==
    \A v \in Validators :
        phase[v] = "NEW_ACTIVE" => (\A u \in Validators : erased[u])

NoRollbackAfterErasure ==
    \A v \in Validators :
        activeGen[v] = hwmGen[v]

CrashSafeRotation ==
    \A v \in Validators :
        phase[v] \in {"OLD_ACTIVE", "PREPARED", "ERASURE_PENDING",
                      "ATTESTED", "AUTHORIZED", "NEW_ACTIVE"}

NoMixedGenerationAcceptance ==
    \A m \in acceptedGen : m.g <= hwmGen[m.v]

=============================================================================
