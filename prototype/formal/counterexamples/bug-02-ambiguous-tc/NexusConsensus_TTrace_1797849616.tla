---- MODULE NexusConsensus_TTrace_1797849616 ----
EXTENDS NexusConsensus_TEConstants, Sequences, TLCExt, Toolbox, Naturals, TLC, NexusConsensus

_expression ==
    LET NexusConsensus_TEExpression == INSTANCE NexusConsensus_TEExpression
    IN NexusConsensus_TEExpression!expression
----

_trace ==
    LET NexusConsensus_TETrace == INSTANCE NexusConsensus_TETrace
    IN NexusConsensus_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        qcs = ({[ver |-> 1, r |-> 0, ev |-> B], [ver |-> 1, r |-> 1, ev |-> A]})
        /\
        highestQC = ((V1 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]))
        /\
        committed = ((V1 :> {[ver |-> 1, ev |-> A], [ver |-> 1, ev |-> B]} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}))
        /\
        round = ((V1 :> 1 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0))
        /\
        tcs = ({[r |-> 1, highQC |-> [ver |-> 1, r |-> 0, ev |-> A]]})
        /\
        tcMsgs = ({[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]], [r |-> 1, from |-> V3, qc |-> [ver |-> 1, r |-> 0, ev |-> B]]})
        /\
        voteMsgs = ({[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V1], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]})
        /\
        locked = ((V1 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]))
    )
----

_init ==
    /\ qcs = _TETrace[1].qcs
    /\ tcs = _TETrace[1].tcs
    /\ tcMsgs = _TETrace[1].tcMsgs
    /\ highestQC = _TETrace[1].highestQC
    /\ committed = _TETrace[1].committed
    /\ voteMsgs = _TETrace[1].voteMsgs
    /\ round = _TETrace[1].round
    /\ locked = _TETrace[1].locked
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ qcs  = _TETrace[i].qcs
        /\ qcs' = _TETrace[j].qcs
        /\ tcs  = _TETrace[i].tcs
        /\ tcs' = _TETrace[j].tcs
        /\ tcMsgs  = _TETrace[i].tcMsgs
        /\ tcMsgs' = _TETrace[j].tcMsgs
        /\ highestQC  = _TETrace[i].highestQC
        /\ highestQC' = _TETrace[j].highestQC
        /\ committed  = _TETrace[i].committed
        /\ committed' = _TETrace[j].committed
        /\ voteMsgs  = _TETrace[i].voteMsgs
        /\ voteMsgs' = _TETrace[j].voteMsgs
        /\ round  = _TETrace[i].round
        /\ round' = _TETrace[j].round
        /\ locked  = _TETrace[i].locked
        /\ locked' = _TETrace[j].locked

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("NexusConsensus_TTrace_1797849616.json", _TETrace)

=============================================================================

 Note that you can extract this module `NexusConsensus_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `NexusConsensus_TEExpression.tla` file takes precedence 
  over the module `NexusConsensus_TEExpression` below).

---- MODULE NexusConsensus_TEExpression ----
EXTENDS NexusConsensus_TEConstants, Sequences, TLCExt, Toolbox, Naturals, TLC, NexusConsensus

expression == 
    [
        \* To hide variables of the `NexusConsensus` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        qcs |-> qcs
        ,tcs |-> tcs
        ,tcMsgs |-> tcMsgs
        ,highestQC |-> highestQC
        ,committed |-> committed
        ,voteMsgs |-> voteMsgs
        ,round |-> round
        ,locked |-> locked
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_qcsUnchanged |-> qcs = qcs'
        
        \* Format the `qcs` variable as Json value.
        \* ,_qcsJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(qcs)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_qcsModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].qcs # _TETrace[s-1].qcs
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE NexusConsensus_TETrace ----
\*EXTENDS NexusConsensus_TEConstants, IOUtils, TLC, NexusConsensus
\*
\*trace == IODeserialize("NexusConsensus_TTrace_1797849616.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE NexusConsensus_TETrace ----
EXTENDS NexusConsensus_TEConstants, TLC, NexusConsensus

trace == 
    <<
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {},locked |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2]},locked |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 0 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {[r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 0, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {[r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {},tcMsgs |-> {[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]], [r |-> 1, from |-> V3, qc |-> [ver |-> 1, r |-> 0, ev |-> B]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 0 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {[r |-> 1, highQC |-> [ver |-> 1, r |-> 0, ev |-> A]]},tcMsgs |-> {[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]], [r |-> 1, from |-> V3, qc |-> [ver |-> 1, r |-> 0, ev |-> B]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 1 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {[r |-> 1, highQC |-> [ver |-> 1, r |-> 0, ev |-> A]]},tcMsgs |-> {[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]], [r |-> 1, from |-> V3, qc |-> [ver |-> 1, r |-> 0, ev |-> B]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V1], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B], [ver |-> 1, r |-> 1, ev |-> A]},highestQC |-> (V1 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 1 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {[r |-> 1, highQC |-> [ver |-> 1, r |-> 0, ev |-> A]]},tcMsgs |-> {[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]], [r |-> 1, from |-> V3, qc |-> [ver |-> 1, r |-> 0, ev |-> B]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V1], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B], [ver |-> 1, r |-> 1, ev |-> A]},highestQC |-> (V1 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {[ver |-> 1, ev |-> B]} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 1 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {[r |-> 1, highQC |-> [ver |-> 1, r |-> 0, ev |-> A]]},tcMsgs |-> {[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]], [r |-> 1, from |-> V3, qc |-> [ver |-> 1, r |-> 0, ev |-> B]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V1], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])]),
    ([qcs |-> {[ver |-> 1, r |-> 0, ev |-> B], [ver |-> 1, r |-> 1, ev |-> A]},highestQC |-> (V1 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V2 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V3 :> [ver |-> 0, r |-> -1, ev |-> "NONE"] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"]),committed |-> (V1 :> {[ver |-> 1, ev |-> A], [ver |-> 1, ev |-> B]} @@ V2 :> {} @@ V3 :> {} @@ V4 :> {}),round |-> (V1 :> 1 @@ V2 :> 1 @@ V3 :> 0 @@ V4 :> 0),tcs |-> {[r |-> 1, highQC |-> [ver |-> 1, r |-> 0, ev |-> A]]},tcMsgs |-> {[r |-> 1, from |-> V1, qc |-> [ver |-> 1, r |-> 0, ev |-> B]], [r |-> 1, from |-> V2, qc |-> [ver |-> 1, r |-> 0, ev |-> A]], [r |-> 1, from |-> V3, qc |-> [ver |-> 1, r |-> 0, ev |-> B]]},voteMsgs |-> {[ver |-> 1, r |-> 0, ev |-> A, from |-> V2], [ver |-> 1, r |-> 0, ev |-> B, from |-> V1], [ver |-> 1, r |-> 0, ev |-> B, from |-> V3], [ver |-> 1, r |-> 0, ev |-> B, from |-> V4], [ver |-> 1, r |-> 1, ev |-> A, from |-> V1], [ver |-> 1, r |-> 1, ev |-> A, from |-> V2], [ver |-> 1, r |-> 1, ev |-> A, from |-> V4]},locked |-> (V1 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V2 :> [ver |-> 1, r |-> 1, ev |-> A] @@ V3 :> [ver |-> 1, r |-> 0, ev |-> B] @@ V4 :> [ver |-> 0, r |-> -1, ev |-> "NONE"])])
    >>
----


=============================================================================

---- MODULE NexusConsensus_TEConstants ----
EXTENDS NexusConsensus

CONSTANTS V1, V2, V3, V4, A, B

=============================================================================

---- CONFIG NexusConsensus_TTrace_1797849616 ----
CONSTANTS
    Validators = { V1 , V2 , V3 , V4 }
    Byzantine = { V4 }
    F = 1
    QuorumSize = 3
    Events = { A , B }
    MaxRound = 1
    MaxVersion = 1
    V2 = V2
    A = A
    V3 = V3
    V4 = V4
    V1 = V1
    B = B

INVARIANT
    _inv

CHECK_DEADLOCK
    \* CHECK_DEADLOCK off because of PROPERTY or INVARIANT above.
    FALSE

INIT
    _init

NEXT
    _next

CONSTANT
    _TETrace <- _trace

ALIAS
    _expression
=============================================================================
\* Generated on Mon Dec 21 11:40:54 CET 2026