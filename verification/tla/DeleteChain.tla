---------------------------- MODULE DeleteChain ----------------------------
(***************************************************************************)
(* Per-asset lifecycle of the icloudpd-optimizer delete chain, both lanes.  *)
(*                                                                         *)
(* An asset is a RAW in iCloud with a RAW copy on the NAS. The optimizer   *)
(* converts it to HEIC, uploads the HEIC, reads it back, mirrors the HEIC  *)
(* to the NAS (a targeted pull right after readback, or the catch-up       *)
(* iCloudPD job, whichever lands first), and only then deletes the RAW     *)
(* original from iCloud. Deletes are coalesced per lane (<= Cap per       *)
(* request). The model covers: checks failing, coalesced batches, partial *)
(* and ambiguous batch outcomes (network/SSH drop, throttling), backoff,  *)
(* crash/restart at any point, readback reconcile of held deletes with    *)
(* bounded retries, the concurrent catch-up mirror job, and environment   *)
(* events (a NAS mirror file or the uploaded HEIC disappearing).          *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Assets, Lanes, LaneOf, Cap, MaxRetry, MaxCrash,
          Bad,        \* assets whose own source check fails at resolve time
          BlockOnBad  \* TRUE models the old behavior: one bad asset fails the whole batch

Checks == {"raw", "heic", "readback", "mirror", "zone", "age"}
\* Order in which the pipeline establishes the checks.
Next(c) == CASE c = {}                                   -> "raw"
             [] c = {"raw"}                              -> "heic"
             [] c = {"raw","heic"}                       -> "readback"
             [] c = {"raw","heic","readback"}            -> "mirror"
             [] c = {"raw","heic","readback","mirror"}   -> "zone"
             [] OTHER                                    -> "age"

Phases == {"pipeline", "ready", "inflight", "held", "deleted", "flagged", "settled", "noaction", "parked"}

VARIABLES
  st,          \* per-asset phase (persisted)
  chk,         \* checks passed (persisted)
  icloud,      \* "live" | "deleted": the RAW original in iCloud
  heicLive,    \* the uploaded HEIC is live in iCloud
  mirror,      \* number of HEIC copies on the NAS for this asset
  nasRaw,      \* RAW copy on the NAS (never deleted by the optimizer)
  batch,       \* per lane: assets in the request being sent (memory only)
  sent,        \* per lane: the request went out, response not yet seen
  backoff,     \* per lane: throttled, wait before the next request
  retries,     \* per asset: held -> retry releases used
  counted,     \* per asset: times counted as deleted in stats
  wrongSubmit, \* per asset: delete submitted while the original was already gone
  atDelete,    \* per asset: facts at the moment the delete took effect
  crashes

vars == <<st, chk, icloud, heicLive, mirror, nasRaw, batch, sent, backoff, retries,
          counted, wrongSubmit, atDelete, crashes>>

TypeOK ==
  /\ st \in [Assets -> Phases]
  /\ chk \in [Assets -> SUBSET Checks]
  /\ icloud \in [Assets -> {"live", "deleted"}]
  /\ heicLive \in [Assets -> BOOLEAN]
  /\ mirror \in [Assets -> 0..2]
  /\ nasRaw \in [Assets -> BOOLEAN]
  /\ batch \in [Lanes -> SUBSET Assets]
  /\ sent \in [Lanes -> BOOLEAN]
  /\ backoff \in [Lanes -> BOOLEAN]
  /\ retries \in [Assets -> 0..MaxRetry]
  /\ counted \in [Assets -> 0..2]
  /\ wrongSubmit \in [Assets -> 0..2]
  /\ atDelete \in [Assets -> [chain: BOOLEAN, heic: BOOLEAN, mirror: BOOLEAN, raw: BOOLEAN]]
  /\ crashes \in 0..MaxCrash

Init ==
  /\ st = [a \in Assets |-> "pipeline"]
  /\ chk = [a \in Assets |-> {}]
  /\ icloud = [a \in Assets |-> "live"]
  /\ heicLive = [a \in Assets |-> FALSE]
  /\ mirror = [a \in Assets |-> 0]
  /\ nasRaw = [a \in Assets |-> TRUE]
  /\ batch = [l \in Lanes |-> {}]
  /\ sent = [l \in Lanes |-> FALSE]
  /\ backoff = [l \in Lanes |-> FALSE]
  /\ retries = [a \in Assets |-> 0]
  /\ counted = [a \in Assets |-> 0]
  /\ wrongSubmit = [a \in Assets |-> 0]
  /\ atDelete = [a \in Assets |-> [chain |-> FALSE, heic |-> FALSE, mirror |-> FALSE, raw |-> FALSE]]
  /\ crashes = 0

(* ---------------------------- pipeline --------------------------------- *)
\* A check passes. "readback" means the uploaded HEIC was read back with a
\* hash match, so the HEIC is live. "mirror" needs a hash-matched NAS copy.
CheckPass(a) ==
  LET c == Next(chk[a]) IN
  /\ st[a] = "pipeline"
  /\ chk[a] # Checks
  /\ c # "raw"   \* the RAW/source check is established by the batched Resolve below
  /\ (c = "mirror") => mirror[a] >= 1
  /\ chk' = [chk EXCEPT ![a] = @ \cup {c}]
  /\ heicLive' = IF c = "readback" THEN [heicLive EXCEPT ![a] = TRUE] ELSE heicLive
  /\ st' = IF chk'[a] = Checks THEN [st EXCEPT ![a] = "ready"] ELSE st
  /\ UNCHANGED <<icloud, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

\* Batched original-asset resolution for one lane: every pending asset of the
\* lane is resolved together. An asset whose own source check fails (Bad) is
\* held for review alone (flagged) and the rest establish their RAW check in
\* the same step. With BlockOnBad (the old code) any bad asset fails the whole
\* batch and nothing in it moves.
Pending(l) == {a \in Assets : LaneOf[a] = l /\ st[a] = "pipeline" /\ chk[a] = {}}
Resolve(l) ==
  LET S == Pending(l) IN
  /\ S # {}
  /\ ~(BlockOnBad /\ (S \cap Bad) # {})
  /\ st' = [a \in Assets |-> IF a \in S \cap Bad THEN "flagged" ELSE st[a]]
  /\ chk' = [a \in Assets |-> IF a \in S \ Bad THEN chk[a] \cup {"raw"} ELSE chk[a]]
  /\ UNCHANGED <<icloud, heicLive, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

\* Any check can fail (or be unclear): the asset is held for review, never deleted.
CheckFail(a) ==
  /\ st[a] = "pipeline"
  /\ chk[a] # Checks
  /\ st' = [st EXCEPT ![a] = "flagged"]
  /\ UNCHANGED <<chk, icloud, heicLive, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

\* Targeted pull right after readback, or the catch-up iCloudPD job. Both
\* write only where iCloudPD would and never over an existing file, so a
\* second writer finds the file and skips it.
WriteMirror(a) ==
  /\ "readback" \in chk[a]
  /\ heicLive[a]
  /\ st[a] \in {"pipeline", "ready", "held"}
  /\ mirror[a] = 0
  /\ mirror' = [mirror EXCEPT ![a] = 1]
  /\ UNCHANGED <<st, chk, icloud, heicLive, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>
TargetedPull(a) == WriteMirror(a)
CatchUpMirror(a) == WriteMirror(a)

(* ---------------------------- delete ----------------------------------- *)
LiveChainOK(a) == chk[a] = Checks /\ mirror[a] >= 1 /\ heicLive[a] /\ nasRaw[a] /\ icloud[a] = "live"

\* Coalesce ready assets of one lane into one request (<= Cap), re-checking
\* every fact live first. Anything that fails the live re-check is held.
Coalesce(l, S) ==
  /\ batch[l] = {}
  /\ ~backoff[l]
  /\ S # {}
  /\ Cardinality(S) <= Cap
  /\ \A a \in S : st[a] = "ready" /\ LaneOf[a] = l
  /\ LET ok == {a \in S : LiveChainOK(a)} IN
       /\ batch' = [batch EXCEPT ![l] = ok]
       /\ st' = [a \in Assets |-> IF a \in ok THEN "inflight"
                                  ELSE IF a \in S THEN "held" ELSE st[a]]
  /\ UNCHANGED <<sent, chk, icloud, heicLive, mirror, nasRaw, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

\* Send the request. The network decides which records the delete reached
\* (all, some, none). The effect and the response are separate steps, so a
\* crash or an SSH/network drop can land between them. Nothing is counted
\* here: every asset in the request is only resolved by a readback below.
Send(l, E) ==
  /\ batch[l] # {}
  /\ ~sent[l]
  /\ E \subseteq batch[l]
  /\ icloud' = [a \in Assets |-> IF a \in E THEN "deleted" ELSE icloud[a]]
  /\ wrongSubmit' = [a \in Assets |-> IF a \in batch[l] /\ icloud[a] = "deleted"
                                      THEN wrongSubmit[a] + 1 ELSE wrongSubmit[a]]
  /\ atDelete' = [a \in Assets |-> IF a \in E /\ icloud[a] = "live"
                     THEN [chain |-> chk[a] = Checks, heic |-> heicLive[a],
                           mirror |-> mirror[a] >= 1, raw |-> nasRaw[a]]
                     ELSE atDelete[a]]
  /\ sent' = [sent EXCEPT ![l] = TRUE]
  /\ UNCHANGED <<st, chk, heicLive, mirror, nasRaw, batch, backoff, retries, counted, crashes>>

\* The response (ok, partial, error, lost, or throttled) arrives. Every asset
\* in the request goes to the readback; throttling starts a backoff.
Response(l, throttled) ==
  /\ sent[l]
  /\ backoff' = [backoff EXCEPT ![l] = throttled]
  /\ st' = [a \in Assets |-> IF a \in batch[l] THEN "held" ELSE st[a]]
  /\ batch' = [batch EXCEPT ![l] = {}]
  /\ sent' = [sent EXCEPT ![l] = FALSE]
  /\ UNCHANGED <<chk, icloud, heicLive, mirror, nasRaw, retries, counted, wrongSubmit, atDelete, crashes>>

EndBackoff(l) ==
  /\ backoff[l]
  /\ backoff' = [backoff EXCEPT ![l] = FALSE]
  /\ UNCHANGED <<st, chk, icloud, heicLive, mirror, nasRaw, batch, sent, retries, counted, wrongSubmit, atDelete, crashes>>

\* Readback of a held delete (the normal confirm step and the held-delete
\* reconcile are the same lookup). Deleted -> counted once. Still live ->
\* released for a retry (bounded), then flagged. A failed lookup changes nothing.
Reconcile(a) ==
  /\ st[a] = "held"
  /\ \A l \in Lanes : a \notin batch[l]
  /\ IF icloud[a] = "deleted"
       THEN /\ st' = [st EXCEPT ![a] = "deleted"]
            /\ counted' = [counted EXCEPT ![a] = @ + 1]
            /\ UNCHANGED retries
       ELSE IF retries[a] < MaxRetry
         THEN /\ st' = [st EXCEPT ![a] = "ready"]
              /\ retries' = [retries EXCEPT ![a] = @ + 1]
              /\ UNCHANGED counted
         ELSE /\ st' = [st EXCEPT ![a] = "flagged"]
              /\ UNCHANGED <<retries, counted>>
  /\ UNCHANGED <<chk, icloud, heicLive, mirror, nasRaw, batch, sent, backoff, wrongSubmit, atDelete, crashes>>

ReconcileLookupFails(a) ==
  /\ st[a] = "held"
  /\ UNCHANGED vars

(* ------------------------- faults and environment ---------------------- *)
\* Crash/restart (or the SSH session / process dies) at any point. Persisted
\* state survives; the in-memory request is gone and its assets are held,
\* whether or not the delete reached iCloud.
Crash ==
  /\ crashes < MaxCrash
  /\ crashes' = crashes + 1
  /\ batch' = [l \in Lanes |-> {}]
  /\ sent' = [l \in Lanes |-> FALSE]
  /\ st' = [a \in Assets |-> IF st[a] = "inflight" THEN "held" ELSE st[a]]
  /\ UNCHANGED <<chk, icloud, heicLive, mirror, nasRaw, backoff, retries, counted, wrongSubmit, atDelete>>

\* Someone removes the NAS mirror copy, or the uploaded HEIC, before the
\* delete is sent. The live re-check must catch it.
MirrorVanishes(a) ==
  /\ mirror[a] >= 1
  /\ st[a] \in {"pipeline", "ready", "held"}
  /\ mirror' = [mirror EXCEPT ![a] = 0]
  /\ UNCHANGED <<st, chk, icloud, heicLive, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

HeicVanishes(a) ==
  /\ heicLive[a]
  /\ icloud[a] = "live"
  /\ st[a] \in {"pipeline", "ready", "held"}
  /\ heicLive' = [heicLive EXCEPT ![a] = FALSE]
  /\ UNCHANGED <<st, chk, icloud, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>


\* Re-admit an incomplete NoAction record back into the pipeline. Never
\* deletes. An empty / incomplete scan must not settle or delete.
ReAdmit(a) ==
  /\ st[a] = "noaction"
  /\ retries[a] < MaxRetry
  /\ st' = [st EXCEPT ![a] = "pipeline"]
  /\ chk' = [chk EXCEPT ![a] = {}]
  /\ retries' = [retries EXCEPT ![a] = @ + 1]
  /\ UNCHANGED <<icloud, heicLive, mirror, nasRaw, batch, sent, backoff, counted, wrongSubmit, atDelete, crashes>>

\* An empty or incomplete fingerprint scan is not terminal.
EmptyScan(a) ==
  /\ st[a] = "pipeline"
  /\ chk[a] = {}
  /\ st' = [st EXCEPT ![a] = "noaction"]
  /\ UNCHANGED <<chk, icloud, heicLive, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

\* A complete fingerprint scan found no RAW in iCloud. Mark settled.
\* Never submit a delete; if the RAW is already gone we must not send again.
MarkRawGone(a) ==
  /\ a \notin Bad
  /\ st[a] = "noaction"
  /\ batch[LaneOf[a]] = {}
  /\ sent[LaneOf[a]] = FALSE
  /\ icloud' = [icloud EXCEPT ![a] = "deleted"]
  /\ st' = [st EXCEPT ![a] = "settled"]
  /\ UNCHANGED <<chk, heicLive, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

\* Re-check a held photo, up to MaxRetry times; after the cap it stays held.
RecheckHeld(a) ==
  /\ st[a] = "flagged"
  /\ retries[a] < MaxRetry
  /\ st' = [st EXCEPT ![a] = "pipeline"]
  /\ chk' = [chk EXCEPT ![a] = {}]
  /\ retries' = [retries EXCEPT ![a] = @ + 1]
  /\ UNCHANGED <<icloud, heicLive, mirror, nasRaw, batch, sent, backoff, counted, wrongSubmit, atDelete, crashes>>

\* A photo whose uploaded HEIC vanished after readback can never pass its
\* "mirror" check: it would sit in the pipeline forever. The stuck sweeper
\* notices (no transition for hours) and sends it to review instead of
\* leaving it. It never deletes.
Stalled(a) ==
  /\ st[a] = "pipeline"
  /\ chk[a] # Checks
  /\ Next(chk[a]) = "mirror"
  /\ mirror[a] = 0
  /\ ~heicLive[a]
Sweep(a) ==
  /\ Stalled(a)
  /\ st' = [st EXCEPT ![a] = "flagged"]
  /\ UNCHANGED <<chk, icloud, heicLive, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

\* Repeated failures escalate to an explicit terminal state with a reason
\* (the stuck_terminal proof): the RAW stays in iCloud, nothing is deleted,
\* and the photo is never re-admitted. A flagged photo is never silently
\* parked: it is re-checked until the retry budget is spent, then parked.
Park(a) ==
  /\ st[a] = "flagged"
  /\ retries[a] >= MaxRetry
  /\ st' = [st EXCEPT ![a] = "parked"]
  /\ UNCHANGED <<chk, icloud, heicLive, mirror, nasRaw, batch, sent, backoff, retries, counted, wrongSubmit, atDelete, crashes>>

TerminalPhases == {"deleted", "settled", "noaction", "parked"}

Done == /\ \A a \in Assets : st[a] \in TerminalPhases
        /\ UNCHANGED vars

NextStep ==
  \/ \E a \in Assets : CheckPass(a) \/ CheckFail(a) \/ TargetedPull(a) \/ CatchUpMirror(a)
                       \/ Reconcile(a) \/ ReconcileLookupFails(a)
                       \/ MirrorVanishes(a) \/ HeicVanishes(a)
                       \/ ReAdmit(a) \/ EmptyScan(a) \/ MarkRawGone(a) \/ RecheckHeld(a)
                       \/ Sweep(a) \/ Park(a)
  \/ \E l \in Lanes : Resolve(l)
  \/ \E l \in Lanes : \E S \in SUBSET Assets : Coalesce(l, S)
  \/ \E l \in Lanes : \E E \in SUBSET Assets : Send(l, E)
  \/ \E l \in Lanes : \E t \in BOOLEAN : Response(l, t)
  \/ \E l \in Lanes : EndBackoff(l)
  \/ Crash
  \/ Done

\* Fairness: the system's own steps keep running; faults and environment
\* events get none. A lookup that keeps failing forever is not assumed away
\* for safety, only for liveness (strong fairness on a successful readback).
Fairness ==
  /\ \A a \in Assets : WF_vars(CheckPass(a)) /\ WF_vars(TargetedPull(a)) /\ SF_vars(Reconcile(a))
                      /\ WF_vars(ReAdmit(a)) /\ WF_vars(RecheckHeld(a))
                      /\ WF_vars(Sweep(a)) /\ WF_vars(Park(a))
  /\ \A l \in Lanes : WF_vars(EndBackoff(l)) /\ WF_vars(Resolve(l))
                      /\ WF_vars(\E S \in SUBSET Assets : Coalesce(l, S))
                      /\ WF_vars(\E E \in SUBSET Assets : Send(l, E))
                      /\ WF_vars(\E t \in BOOLEAN : Response(l, t))

Spec == Init /\ [][NextStep]_vars /\ Fairness

(* ------------------------------ properties ----------------------------- *)
\* 1. No iCloud delete without the full chain, all of it true at that moment.
NoDeleteWithoutChain ==
  \A a \in Assets : icloud[a] = "deleted" =>
     (st[a] = "settled")
     \/ (atDelete[a].chain /\ atDelete[a].heic /\ atDelete[a].mirror /\ atDelete[a].raw)
\* 2. No double delete: never submitted for an original that is already gone.
NoDoubleDelete == \A a \in Assets : wrongSubmit[a] = 0
\* 3. No lost asset: the RAW stays on the NAS, and a deleted original always
\*    had a live HEIC in iCloud and a HEIC on the NAS when it went.
NoLostAsset == \A a \in Assets : nasRaw[a] /\ (icloud[a] = "deleted" => (st[a] = "settled" \/ (atDelete[a].heic /\ atDelete[a].mirror)))
\* 4. Stats count a delete only after a readback confirmed it, and only once.
CountOnlyConfirmed == \A a \in Assets : counted[a] <= 1 /\ (counted[a] = 1 => icloud[a] = "deleted" /\ st[a] = "deleted")
\* 5. Never two HEIC copies of one asset on the NAS (targeted pull + catch-up).
NoNasDuplicate == \A a \in Assets : mirror[a] <= 1
\* 6. Requests respect the per-request cap and stay in one lane.
BatchOK == \A l \in Lanes : Cardinality(batch[l]) <= Cap /\ \A a \in batch[l] : LaneOf[a] = l
\* 7. "deleted" in our records means deleted in iCloud.
RecordsTruthful == \A a \in Assets : st[a] = "deleted" => icloud[a] = "deleted"

\* 8. An asset that failed its own check is never deleted and never counted.
BadNeverDeleted == \A a \in Bad : icloud[a] = "live" /\ st[a] # "deleted" /\ counted[a] = 0

Safety == TypeOK /\ NoDeleteWithoutChain /\ NoDoubleDelete /\ NoLostAsset
          /\ CountOnlyConfirmed /\ NoNasDuplicate /\ BatchOK /\ RecordsTruthful
          /\ BadNeverDeleted

\* Liveness: every hold is eventually resolved: confirmed deleted, released
\* for a retry, or flagged for review.
HoldsResolve == \A a \in Assets : (st[a] = "held") ~> (st[a] \in {"deleted", "ready", "flagged"})
\* One stuck asset never blocks the others: every good asset waiting on
\* resolution gets past it (fails with BlockOnBad = TRUE).
BadDoesNotBlock == \A a \in Assets \ Bad :
  (st[a] = "pipeline" /\ chk[a] = {}) ~> (chk[a] # {} \/ st[a] # "pipeline")
\* And a deleted-in-iCloud original is eventually recorded and counted.
DeletesRecorded == \A a \in Assets : (icloud[a] = "deleted") ~> (st[a] \in {"deleted", "flagged", "settled"})

\* Environment faults are not unfair forever: the NAS mirror copy is not
\* removed again and again for ever (crashes and a vanished HEIC are already
\* bounded). Without this assumption an adversary that deletes the mirror
\* after every write starves the photo; the sweeper bounds that case in
\* practice with its schedule and the parked reason.
MirrorFaultsStop == <>[][~(\E a \in Assets : MirrorVanishes(a))]_vars

\* Nothing stays stuck: every photo ends up permanently in a terminal phase
\* (deleted, settled raw-gone, no-action, or parked with a reason). A hold,
\* a flag or a stalled pipeline photo is always re-checked or swept on the
\* way, never left non-terminal forever. (Bad photos end up parked.)
NothingStaysStuck == MirrorFaultsStop => \A a \in Assets : <>[](st[a] \in TerminalPhases)
=============================================================================
