------------------ MODULE NexusConsensus_Epoch_Jump_NEG ------------------
(***************************************************************************)
(* NEGATIVE TEST for NexusConsensus_Epoch                                  *)
(*                                                                         *)
(* Deliberately relaxes `FormETC` to omit `toE = fromE + 1` so TLC MUST    *)
(* find a counterexample violating `NoEpochJump`.                          *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Validators,
    Byzantine,
    F,
    QuorumSize,
    Events,
    MaxEpoch,
    MaxRound,
    MaxVersion

ASSUME /\ Byzantine \subseteq Validators
       /\ Cardinality(Validators) = 3 * F + 1
       /\ Cardinality(Byzantine) <= F
       /\ QuorumSize = 2 * F + 1

Honest == Validators \ Byzantine
CommitteeHash(e) == e + 100

VARIABLES
    epoch,
    etcMsgs,
    etcs

vars == <<epoch, etcMsgs, etcs>>

QuorumSet == { Q \in SUBSET Validators : Cardinality(Q) >= QuorumSize }

Init ==
    /\ epoch = [v \in Validators |-> 0]
    /\ etcMsgs = {}
    /\ etcs = {}

\* Buggy: allows honest validators to vote for any future epoch (skipping epoch 1).
SendEpochTransitionVoteBuggy(v, toE) ==
    /\ v \in Honest
    /\ toE \in 1..MaxEpoch
    /\ toE > epoch[v]
    /\ LET msg == [from |-> v, fromEpoch |-> epoch[v], toEpoch |-> toE,
                   fromHash |-> CommitteeHash(epoch[v]), toHash |-> CommitteeHash(toE)]
       IN /\ msg \notin etcMsgs
          /\ etcMsgs' = etcMsgs \cup {msg}
    /\ UNCHANGED <<epoch, etcs>>

\* Buggy: omits `toE = fromE + 1` check!
FormETCBuggy(fromE, toE, Q) ==
    /\ fromE \in 0..MaxEpoch
    /\ toE \in 0..MaxEpoch
    /\ toE > fromE
    /\ Q \in QuorumSet
    /\ \A v \in Q : [from |-> v, fromEpoch |-> fromE, toEpoch |-> toE,
                     fromHash |-> CommitteeHash(fromE), toHash |-> CommitteeHash(toE)] \in etcMsgs
    /\ LET cert == [fromEpoch |-> fromE, toEpoch |-> toE,
                    fromHash |-> CommitteeHash(fromE), toHash |-> CommitteeHash(toE)]
       IN /\ cert \notin etcs
          /\ etcs' = etcs \cup {cert}
    /\ UNCHANGED <<epoch, etcMsgs>>

Next ==
    \/ \E v \in Honest, toE \in 1..MaxEpoch : SendEpochTransitionVoteBuggy(v, toE)
    \/ \E fromE \in 0..MaxEpoch, toE \in 0..MaxEpoch, Q \in QuorumSet : FormETCBuggy(fromE, toE, Q)

Spec == Init /\ [][Next]_vars

NoEpochJump ==
    \A cert \in etcs :
      /\ cert.toEpoch = cert.fromEpoch + 1
      /\ cert.fromHash = CommitteeHash(cert.fromEpoch)
      /\ cert.toHash = CommitteeHash(cert.toEpoch)

=============================================================================
