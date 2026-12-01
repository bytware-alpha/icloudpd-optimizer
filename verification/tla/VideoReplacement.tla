-------------------------- MODULE VideoReplacement --------------------------
\* One prepared original and its candidate replacement. A readback can report
\* the same asset, a different record, or the same record name in another
\* library. A library abstracts the database, zone, and owner within one
\* authenticated backend. Replacement denotes the exact record bound to
\* this upload's operation ID. Active revisions identify immutable bytes.
Original == [library |-> "target", name |-> "original"]
Replacement == [library |-> "target", name |-> "replacement"]
OtherRecord == [library |-> "target", name |-> "other"]
OtherLibrary == [library |-> "foreign", name |-> "replacement"]
UploadKeys == {Original, Replacement, OtherRecord, OtherLibrary}

CONSTANT None
Missing == "missing"
Corrupt == "corrupt"
Ambiguous == "ambiguous"
Intact == "intact"
OriginalDigest == "original bytes"
ReplacementDigest == "replacement bytes"
Revisions == {0, 1}
OriginalReads == {OriginalDigest, Missing, Corrupt, Ambiguous}
ReplacementReads == {ReplacementDigest, Missing, Corrupt, Ambiguous}
LocalReads(digest) == {digest, Missing, Corrupt}

OriginalArchive == [key |-> Original, rev |-> 0, digest |-> OriginalDigest]
DeletedRecords == [key : {Original}, rev : Revisions]
ConfirmationReads == [key : UploadKeys, rev : Revisions]

VARIABLES archiveSeal, archiveFile, sourceRev, sourceRead,
          replacementRev, replacementRead, receipt, receiptFile,
          graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed

vars == <<archiveSeal, archiveFile, sourceRev, sourceRead,
          replacementRev, replacementRead, receipt, receiptFile,
          graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

Init ==
  /\ archiveSeal = None
  /\ archiveFile = Missing
  /\ sourceRev = 0
  /\ sourceRead = OriginalDigest
  /\ replacementRev = 0
  /\ replacementRead = Missing
  /\ receipt = None
  /\ receiptFile = Missing
  /\ graceElapsed = FALSE
  /\ pending = None
  /\ attempted = FALSE
  /\ recentlyDeleted = None
  /\ deleteEvidence = None
  /\ confirmed = None

\* The archive captures exact original bytes and seals their record and revision.
\* A file can be damaged or go missing independently of its sealed identity.
Prepare ==
  /\ recentlyDeleted = None
  /\ archiveSeal = None
  /\ sourceRev = OriginalArchive.rev
  /\ sourceRead = OriginalArchive.digest
  /\ archiveSeal' = OriginalArchive
  /\ archiveFile' = OriginalDigest
  /\ UNCHANGED <<sourceRev, sourceRead, replacementRev, replacementRead,
                 receipt, receiptFile, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

Upload ==
  /\ archiveSeal # None
  /\ recentlyDeleted = None
  /\ replacementRead = Missing
  /\ replacementRead' = ReplacementDigest
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead, replacementRev,
                 receipt, receiptFile, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

\* An ambiguous or missing lookup cannot publish a receipt. Even an exact byte
\* match can yield the wrong record, so commit must also check identity.
ReadBack(key) ==
  /\ receipt = None
  /\ recentlyDeleted = None
  /\ replacementRead = ReplacementDigest
  /\ receipt' = [key |-> key, sourceRev |-> sourceRev,
                 replacementRev |-> replacementRev, digest |-> replacementRead]
  /\ receiptFile' = Intact
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead,
                 replacementRev, replacementRead, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

ArchiveOK ==
  /\ archiveSeal = OriginalArchive
  /\ archiveFile = OriginalArchive.digest

LiveRecordsMatch(proof) ==
  /\ proof.key = Replacement
  /\ proof.sourceRev = OriginalArchive.rev
  /\ sourceRev = proof.sourceRev
  /\ sourceRead = OriginalArchive.digest
  /\ replacementRev = proof.replacementRev
  /\ replacementRead = proof.digest

\* One abstract tick represents the configured grace period after readback.
EndGrace ==
  /\ receipt # None
  /\ ~graceElapsed
  /\ graceElapsed' = TRUE
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead, replacementRev, replacementRead,
                 receipt, receiptFile, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

Authorize ==
  /\ ~attempted
  /\ graceElapsed
  /\ pending = None
  /\ ArchiveOK
  /\ receipt # None
  /\ receiptFile = Intact
  /\ LiveRecordsMatch(receipt)
  /\ pending' = receipt
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead, replacementRev, replacementRead,
                 receipt, receiptFile, graceElapsed, attempted, recentlyDeleted, deleteEvidence, confirmed>>

\* Model the local archive rehash at dispatch and the backend's atomic check
\* of both active revisions and move as one step. Faults can occur after
\* Authorize. The archive guarantee stops at dispatch. A request may be
\* lost, or may move the original and lose its response. In either case,
\* this preparation allows one send.
Dispatch(reachesServer) ==
  /\ ~attempted
  /\ graceElapsed
  /\ pending # None
  /\ ArchiveOK
  /\ receiptFile = Intact
  /\ pending = receipt
  /\ LiveRecordsMatch(pending)
  /\ attempted' = TRUE
  /\ pending' = None
  /\ IF reachesServer
        THEN /\ recentlyDeleted' = [key |-> Original, rev |-> sourceRev]
             /\ deleteEvidence' = [archive |-> archiveSeal, archiveBytes |-> archiveFile,
                                   proof |-> receipt, file |-> receiptFile, afterGrace |-> graceElapsed,
                                   sourceBytes |-> sourceRead, replacementBytes |-> replacementRead,
                                   replacementRevision |-> replacementRev]
        ELSE UNCHANGED <<recentlyDeleted, deleteEvidence>>
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead, replacementRev, replacementRead,
                 receipt, receiptFile, graceElapsed, confirmed>>

\* A separate read confirms the exact original revision. An incomplete,
\* ambiguous, or mismatched response records nothing, so it can be retried.
Confirm(result) ==
  /\ attempted
  /\ confirmed = None
  /\ confirmed' = IF result = recentlyDeleted THEN result ELSE None
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead,
                 replacementRev, replacementRead, receipt, receiptFile,
                 graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence>>

ChangeArchiveFile(observation) ==
  /\ archiveSeal # None
  /\ archiveFile' = observation
  /\ UNCHANGED <<archiveSeal, sourceRev, sourceRead, replacementRev, replacementRead,
                 receipt, receiptFile, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

ChangeReceiptFile(observation) ==
  /\ receipt # None
  /\ receiptFile' = observation
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead, replacementRev, replacementRead,
                 receipt, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

ChangeSourceRead(observation) ==
  /\ recentlyDeleted = None
  /\ sourceRead' = observation
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, replacementRev, replacementRead,
                 receipt, receiptFile, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

ChangeReplacementRead(observation) ==
  /\ replacementRead # Missing
  /\ replacementRead' = observation
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead, replacementRev,
                 receipt, receiptFile, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

AdvanceSourceRevision ==
  /\ recentlyDeleted = None
  /\ sourceRev = 0
  /\ sourceRev' = 1
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRead, replacementRev, replacementRead,
                 receipt, receiptFile, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

AdvanceReplacementRevision ==
  /\ replacementRead # Missing
  /\ replacementRev = 0
  /\ replacementRev' = 1
  /\ UNCHANGED <<archiveSeal, archiveFile, sourceRev, sourceRead, replacementRead,
                 receipt, receiptFile, graceElapsed, pending, attempted, recentlyDeleted, deleteEvidence, confirmed>>

Next ==
  \/ Prepare
  \/ Upload
  \/ \E key \in UploadKeys : ReadBack(key)
  \/ Authorize
  \/ EndGrace
  \/ \E reachesServer \in BOOLEAN : Dispatch(reachesServer)
  \/ \E result \in ConfirmationReads : Confirm(result)
  \/ \E obs \in LocalReads(OriginalDigest) : ChangeArchiveFile(obs)
  \/ \E obs \in LocalReads(Intact) : ChangeReceiptFile(obs)
  \/ \E obs \in OriginalReads : ChangeSourceRead(obs)
  \/ \E obs \in ReplacementReads : ChangeReplacementRead(obs)
  \/ AdvanceSourceRevision
  \/ AdvanceReplacementRevision

Spec == Init /\ [][Next]_vars

\* A successful move records the observations that authorized dispatch.
NoDeleteWithoutExactProof ==
  recentlyDeleted # None =>
    LET evidence == deleteEvidence IN
      /\ evidence.archive.key = recentlyDeleted.key
      /\ evidence.archive.rev = recentlyDeleted.rev
      /\ evidence.archive.digest = OriginalDigest
      /\ evidence.archiveBytes = OriginalDigest
      /\ evidence.sourceBytes = OriginalDigest
      /\ evidence.file = Intact
      /\ evidence.afterGrace
      /\ evidence.proof.key.library = recentlyDeleted.key.library
      /\ evidence.proof.key.name # recentlyDeleted.key.name
      /\ evidence.proof.key = Replacement
      /\ evidence.proof.sourceRev = recentlyDeleted.rev
      /\ evidence.proof.replacementRev = evidence.replacementRevision
      /\ evidence.proof.digest = ReplacementDigest
      /\ evidence.replacementBytes = ReplacementDigest

ConfirmedOnlyAfterExactMove ==
  confirmed # None => confirmed \in DeletedRecords /\ confirmed = recentlyDeleted

SealsStayBound == [][
  /\ (archiveSeal # None => archiveSeal' = archiveSeal)
  /\ (receipt # None => receipt' = receipt)
  /\ (attempted => attempted')
  /\ (recentlyDeleted # None => recentlyDeleted' = recentlyDeleted)
]_vars
=============================================================================
