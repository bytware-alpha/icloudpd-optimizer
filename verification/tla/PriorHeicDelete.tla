---------------------------- MODULE PriorHeicDelete ----------------------------
(* Removing one earlier HEIC copy left in iCloud by a prior upload, per asset.
   iCloud may hold the earlier copy ("old") next to the current verified
   upload ("new"). The icloudpd mirror downloads whichever copy it sees, so
   while both exist the RAW mirror gate can see "old" and refuse.

   Mirrors src/prior_heic.rs and `workflow delete-prior-heic`:
   - ProveOld: a zone record resolves by the earlier SHA-256 (hash proof).
   - RecordIntent: the gate (every link) passed; the intent is committed
     before anything is sent; an existing intent blocks a second attempt.
   - Send: one delete of the proven record; may crash or be ambiguous.
   - Confirm: the confirmed delete is recorded.
   - RawDelete: the normal RAW chain, which needs the mirror to show "new". *)
EXTENDS Naturals, FiniteSets

CONSTANTS Assets, MaxCrashes,
          RawWaitsForReconcile \* TRUE: the RAW chain also needs "no earlier
                               \* copy resolves by hash" for assets with earlier-
                               \* upload evidence. FALSE: today's monitor.

VARIABLES copies,      \* [Assets -> SUBSET {"old","new"}]: HEICs in iCloud
          newVerified, \* current HEIC verified by hash, visual checks, readback
          proven,      \* earlier copy hash-proven in this run (in memory)
          armed,       \* this run recorded the intent (in memory)
          intent,      \* intent recorded (persisted)
          sent,        \* number of earlier-copy deletes sent
          confirmed,   \* confirmed delete recorded (persisted)
          mirror,      \* what the local mirror holds: "none","old","new"
          raw,         \* "present" | "deleted"
          crashes

vars == <<copies, newVerified, proven, armed, intent, sent, confirmed, mirror, raw, crashes>>

Init ==
  /\ copies \in [Assets -> {{"new"}, {"old","new"}}]
  /\ newVerified \in [Assets -> BOOLEAN]
  /\ proven = [a \in Assets |-> FALSE]
  /\ armed = [a \in Assets |-> FALSE]
  /\ intent = [a \in Assets |-> FALSE]
  /\ sent = [a \in Assets |-> 0]
  /\ confirmed = [a \in Assets |-> FALSE]
  /\ mirror \in [Assets -> {"none","old","new"}]
  /\ raw = [a \in Assets |-> "present"]
  /\ crashes = 0

\* A hash lookup can only prove a copy that is really there.
ProveOld(a) ==
  /\ "old" \in copies[a] /\ ~proven[a]
  /\ proven' = [proven EXCEPT ![a] = TRUE]
  /\ UNCHANGED <<copies, newVerified, armed, intent, sent, confirmed, mirror, raw, crashes>>

\* prior_heic::gate: proof of exactly one earlier copy, newer verified and live
\* (the current upload resolves by hash now), no earlier intent or delete.
Gate(a) == proven[a] /\ newVerified[a] /\ "new" \in copies[a]
           /\ ~intent[a] /\ ~confirmed[a] /\ raw[a] = "present"

RecordIntent(a) ==
  /\ Gate(a)
  /\ intent' = [intent EXCEPT ![a] = TRUE]
  /\ armed' = [armed EXCEPT ![a] = TRUE]
  /\ UNCHANGED <<copies, newVerified, proven, sent, confirmed, mirror, raw, crashes>>

\* The send targets only the hash-proven record, in the same run as the proof.
Send(a) ==
  /\ intent[a] /\ armed[a] /\ proven[a] /\ sent[a] = 0
  /\ sent' = [sent EXCEPT ![a] = 1]
  /\ copies' = [copies EXCEPT ![a] = @ \ {"old"}]
  /\ UNCHANGED <<newVerified, proven, armed, intent, confirmed, mirror, raw, crashes>>

Confirm(a) ==
  /\ sent[a] = 1 /\ ~confirmed[a] /\ armed[a]
  /\ confirmed' = [confirmed EXCEPT ![a] = TRUE]
  /\ UNCHANGED <<copies, newVerified, proven, armed, intent, sent, mirror, raw, crashes>>

\* A crash loses in-memory proofs; persisted intent/confirm survive.
Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ proven' = [a \in Assets |-> FALSE]
  /\ armed' = [a \in Assets |-> FALSE]
  /\ UNCHANGED <<copies, newVerified, intent, sent, confirmed, mirror, raw>>

\* icloudpd downloads one of the copies iCloud currently holds. The mirror
\* only matters to the RAW chain, so it is not modeled after the RAW is gone.
MirrorSync(a) ==
  /\ raw[a] = "present"
  /\ \E c \in copies[a] : mirror' = [mirror EXCEPT ![a] = c]
  /\ UNCHANGED <<copies, newVerified, proven, armed, intent, sent, confirmed, raw, crashes>>

\* Normal RAW chain: newer verified, newer live in iCloud, mirror shows newer.
RawDelete(a) ==
  /\ raw[a] = "present" /\ newVerified[a] /\ "new" \in copies[a]
  /\ mirror[a] = "new"
  /\ RawWaitsForReconcile => "old" \notin copies[a]
  /\ raw' = [raw EXCEPT ![a] = "deleted"]
  /\ UNCHANGED <<copies, newVerified, proven, armed, intent, sent, confirmed, mirror, crashes>>

Next ==
  \/ \E a \in Assets : ProveOld(a) \/ RecordIntent(a) \/ Send(a) \/ Confirm(a)
                       \/ MirrorSync(a) \/ RawDelete(a)
  \/ Crash

Spec == Init /\ [][Next]_vars
        /\ \A a \in Assets : WF_vars(ProveOld(a)) /\ WF_vars(RecordIntent(a))
                             /\ WF_vars(Send(a)) /\ WF_vars(Confirm(a))
                             /\ SF_vars(MirrorSync(a) /\ mirror'[a] = "new")
                             /\ WF_vars(RawDelete(a))

TypeOK ==
  /\ \A a \in Assets : copies[a] \subseteq {"old","new"}
  /\ sent \in [Assets -> 0..1]

\* The current verified upload is never deleted.
NewNeverDeleted == \A a \in Assets : "new" \in copies[a]
\* At most one earlier-copy delete per asset, ever.
AtMostOneSend == \A a \in Assets : sent[a] <= 1
\* An earlier copy is deleted only with a recorded intent from a passed gate.
DeleteOnlyWithIntent == \A a \in Assets : sent[a] = 1 => intent[a]
\* Nothing is deleted for an unverified newer HEIC.
NoDeleteForUnverified == \A a \in Assets : ~newVerified[a] => sent[a] = 0
\* A RAW goes only while the newer HEIC is live and is what the mirror holds.
RawOnlyWithNewMirrored ==
  \A a \in Assets : raw[a] = "deleted" => ("new" \in copies[a] /\ mirror[a] = "new")
\* A crash after intent never leads to a guessed second send.
NoSendWithoutArmedRun == \A a \in Assets : (sent[a] = 1 /\ ~confirmed[a] /\ ~armed[a]) => intent[a]
\* A confirmed delete is a real delete.
ConfirmedIsReal == \A a \in Assets : confirmed[a] => "old" \notin copies[a]

\* Liveness: a verified asset ends with its RAW deleted or held on a crash
\* between intent and send (stays held for review; never guessed).
Settles == \A a \in Assets :
  newVerified[a] ~> (raw[a] = "deleted" \/ (intent[a] /\ ~confirmed[a] /\ ~armed[a]))
\* A proven duplicate is removed unless a crash interrupted it.
DuplicateRemoved == \A a \in Assets :
  (newVerified[a] /\ "old" \in copies[a]) ~> ("old" \notin copies[a] \/ (intent[a] /\ ~armed[a]))
\* Holds with RawWaitsForReconcile = TRUE (MCPriorHeic.cfg). FAILS with FALSE
\* (MCPriorHeicGap.cfg): today's RAW chain alone does not rule out a surviving
\* earlier copy when the mirror happened to fetch the newer one.
NoDuplicateAfterRawDelete == \A a \in Assets : raw[a] = "deleted" => "old" \notin copies[a]
================================================================================
