//! Guarded removal of one earlier HEIC copy left in iCloud by a prior upload.
//!
//! Some assets were uploaded once (an earlier conversion whose upload or
//! shared-library move had an unknown outcome) and uploaded again with a new
//! conversion. iCloud can then hold two HEICs for one photo. The local mirror
//! sees the earlier bytes, so the RAW delete gate rightly refuses.
//!
//! This module decides whether exactly one earlier copy may be deleted. The
//! only decision point is [`gate`], model-checked with Kani (see
//! `kani_proofs`): it allows the delete iff every link holds. The delete
//! itself goes through the existing hash-resolved uploaded-HEIC path
//! ([`crate::upload::CloudKitDeleteClient::delete_uploaded_heic`]), whose
//! target can only be built by resolving a record by SHA-256, so this module
//! adds no new `records/modify` sender and can never name a RAW original.
//!
//! Nothing here changes the asset's state. After the earlier copy is gone, the
//! RAW still has to pass the normal delete chain, including a fresh mirror
//! proof of the kept (newer) HEIC.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

use crate::manifest::{AssetRecord, Manifest, State};

/// Archived proof of the earlier conversion (written by readmit).
pub const PRIOR_HEIC_PROOF: &str = "prior_heic";
/// Recorded before the delete is sent; makes a crash between send and record
/// visible and stops a second attempt from guessing.
pub const PRIOR_HEIC_DELETE_INTENT_PROOF: &str = "prior_heic_delete_intent";
/// Recorded after iCloud confirmed the delete of the earlier copy.
pub const PRIOR_HEIC_DELETE_PROOF: &str = "prior_heic_delete";

/// Proofs that show an earlier upload happened (outcome unknown).
pub const EARLIER_UPLOAD_EVIDENCE_PROOFS: [&str; 3] = [
    "prior_shared_move_effect_unknown",
    "prior_upload_effect_unknown",
    "prior_upload",
];

/// One link of the earlier-copy delete chain, in check order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorHeicLink {
    /// Asset is in `needs_review` or `upload_verified` and has no operation hold.
    StateAllows,
    /// No earlier-copy delete was recorded or started for this asset.
    NotAlreadyReconciled,
    /// A proof shows an earlier upload or shared move happened.
    EarlierUploadEvidence,
    /// The archived earlier conversion has a SHA-256 and a size.
    PriorProofValid,
    /// The current HEIC passed heif info, metadata, visual content and match.
    NewerVisualVerified,
    /// The current upload proof is the current HEIC (same SHA-256).
    NewerUploadMatchesHeic,
    /// The current upload was read back from iCloud with a hash match.
    NewerReadbackVerified,
    /// Earlier and current conversions differ by SHA-256.
    HashesDiffer,
    /// The target is not the current upload, its readback, or the RAW record.
    CandidateDistinct,
    /// No other asset uses the target record or the earlier SHA-256 as its
    /// current upload.
    CandidateUnreferenced,
    /// The current upload resolved live by hash moments before.
    NewerLiveNow,
    /// Exactly one earlier copy was hash-proven in the zone.
    ExactlyOnePriorCopy,
    /// The target resolved by the earlier SHA-256 and size.
    CandidateHashMatchesPrior,
}

/// Result of every link: true only when that check succeeded.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct PriorHeicChecks {
    pub state_allows: bool,
    pub not_already_reconciled: bool,
    pub earlier_upload_evidence: bool,
    pub prior_proof_valid: bool,
    pub newer_visual_verified: bool,
    pub newer_upload_matches_heic: bool,
    pub newer_readback_verified: bool,
    pub hashes_differ: bool,
    pub candidate_distinct: bool,
    pub candidate_unreferenced: bool,
    pub newer_live_now: bool,
    pub exactly_one_prior_copy: bool,
    pub candidate_hash_matches_prior: bool,
}

impl PriorHeicChecks {
    fn links(&self) -> [(PriorHeicLink, bool); 13] {
        [
            (PriorHeicLink::StateAllows, self.state_allows),
            (
                PriorHeicLink::NotAlreadyReconciled,
                self.not_already_reconciled,
            ),
            (
                PriorHeicLink::EarlierUploadEvidence,
                self.earlier_upload_evidence,
            ),
            (PriorHeicLink::PriorProofValid, self.prior_proof_valid),
            (
                PriorHeicLink::NewerVisualVerified,
                self.newer_visual_verified,
            ),
            (
                PriorHeicLink::NewerUploadMatchesHeic,
                self.newer_upload_matches_heic,
            ),
            (
                PriorHeicLink::NewerReadbackVerified,
                self.newer_readback_verified,
            ),
            (PriorHeicLink::HashesDiffer, self.hashes_differ),
            (PriorHeicLink::CandidateDistinct, self.candidate_distinct),
            (
                PriorHeicLink::CandidateUnreferenced,
                self.candidate_unreferenced,
            ),
            (PriorHeicLink::NewerLiveNow, self.newer_live_now),
            (
                PriorHeicLink::ExactlyOnePriorCopy,
                self.exactly_one_prior_copy,
            ),
            (
                PriorHeicLink::CandidateHashMatchesPrior,
                self.candidate_hash_matches_prior,
            ),
        ]
    }
}

/// The single decision point: `Ok` iff every link passed, otherwise the first
/// failing link (the reason the asset stays held).
pub fn gate(checks: &PriorHeicChecks) -> Result<(), PriorHeicLink> {
    for (link, passed) in checks.links() {
        if !passed {
            return Err(link);
        }
    }
    Ok(())
}

/// The earlier conversion's identity, from the archived `prior_heic` proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriorHeic {
    pub sha256: String,
    pub size_bytes: u64,
}

/// The current (kept) upload, from the record's own proofs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurrentUpload {
    pub uploaded_heic_asset_id: String,
    pub heic_sha256: String,
    pub size_bytes: u64,
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn str_field<'a>(proof: Option<&'a Value>, field: &str) -> Option<&'a str> {
    proof?
        .get(field)?
        .as_str()
        .filter(|value| !value.trim().is_empty())
}

fn u64_field(proof: Option<&Value>, field: &str) -> Option<u64> {
    proof?.get(field)?.as_u64()
}

fn bool_field(proof: Option<&Value>, field: &str) -> bool {
    proof
        .and_then(|proof| proof.get(field))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The archived earlier conversion, when it is well formed.
pub fn prior_heic(record: &AssetRecord) -> Option<PriorHeic> {
    let proof = record.proofs.get(PRIOR_HEIC_PROOF);
    let sha256 = str_field(proof, "heic_sha256")?;
    let size_bytes = u64_field(proof, "size_bytes")?;
    (is_sha256_hex(sha256) && size_bytes > 0).then(|| PriorHeic {
        sha256: sha256.to_ascii_lowercase(),
        size_bytes,
    })
}

/// The current upload, when the upload proof names the current HEIC.
pub fn current_upload(record: &AssetRecord) -> Option<CurrentUpload> {
    let heic = record.proofs.get("heic");
    let upload = record.proofs.get("upload");
    let heic_sha256 = str_field(heic, "heic_sha256")?;
    let uploaded_sha256 = str_field(upload, "uploaded_heic_sha256")?;
    let uploaded_heic_asset_id = str_field(upload, "uploaded_heic_asset_id")?;
    let size_bytes = u64_field(heic, "size_bytes")?;
    (is_sha256_hex(heic_sha256)
        && heic_sha256.eq_ignore_ascii_case(uploaded_sha256)
        && size_bytes > 0)
        .then(|| CurrentUpload {
            uploaded_heic_asset_id: uploaded_heic_asset_id.to_string(),
            heic_sha256: heic_sha256.to_ascii_lowercase(),
            size_bytes,
        })
}

fn record_references(record: &AssetRecord, record_name: &str) -> bool {
    ["upload", "remote_readback", "icloudpd_local_mirror"]
        .iter()
        .any(|proof| {
            str_field(record.proofs.get(*proof), "uploaded_heic_asset_id") == Some(record_name)
        })
        || str_field(record.proofs.get("original_asset"), "record_name") == Some(record_name)
}

fn record_uses_sha_as_current(record: &AssetRecord, sha256: &str) -> bool {
    record.state != State::Deleted
        && (str_field(record.proofs.get("heic"), "heic_sha256")
            .is_some_and(|value| value.eq_ignore_ascii_case(sha256))
            || str_field(record.proofs.get("upload"), "uploaded_heic_sha256")
                .is_some_and(|value| value.eq_ignore_ascii_case(sha256)))
}

/// Fills every link that the stored proofs decide. The three live links
/// (`newer_live_now`, `exactly_one_prior_copy`, `candidate_hash_matches_prior`)
/// stay false; only the caller that ran the iCloud lookups may set them.
pub fn stored_checks(
    manifest: &Manifest,
    asset_id: &str,
    candidate_record_name: &str,
) -> PriorHeicChecks {
    let Ok(record) = manifest.get(asset_id) else {
        return PriorHeicChecks::default();
    };
    let heic = record.proofs.get("heic");
    let readback = record.proofs.get("remote_readback");
    let prior = prior_heic(record);
    let current = current_upload(record);
    let candidate = candidate_record_name.trim();

    let state_allows = matches!(record.state, State::NeedsReview | State::UploadVerified)
        && !crate::operation_hold::remote_mutation_blocked(record);
    let not_already_reconciled = !record.proofs.contains_key(PRIOR_HEIC_DELETE_PROOF)
        && !record.proofs.contains_key(PRIOR_HEIC_DELETE_INTENT_PROOF);
    let earlier_upload_evidence = EARLIER_UPLOAD_EVIDENCE_PROOFS
        .iter()
        .any(|proof| record.proofs.contains_key(*proof));
    let newer_visual_verified = [
        "heif_info_ok",
        "metadata_copied",
        "visual_content_ok",
        "visual_match_ok",
    ]
    .iter()
    .all(|field| bool_field(heic, field));
    let newer_upload_matches_heic = current.is_some();
    let newer_readback_verified = current.as_ref().is_some_and(|current| {
        str_field(readback, "matched_heic_sha256")
            .is_some_and(|value| value.eq_ignore_ascii_case(&current.heic_sha256))
            && str_field(readback, "uploaded_heic_asset_id")
                == Some(current.uploaded_heic_asset_id.as_str())
            && u64_field(readback, "size_bytes") == Some(current.size_bytes)
    });
    let hashes_differ = match (&prior, &current) {
        (Some(prior), Some(current)) => prior.sha256 != current.heic_sha256,
        _ => false,
    };
    let candidate_distinct = !candidate.is_empty() && !record_references(record, candidate);
    let candidate_unreferenced = !candidate.is_empty()
        && prior.as_ref().is_some_and(|prior| {
            manifest.records().values().all(|other| {
                other.asset_id == record.asset_id
                    || (!record_references(other, candidate)
                        && !record_uses_sha_as_current(other, &prior.sha256))
            })
        });

    PriorHeicChecks {
        state_allows,
        not_already_reconciled,
        earlier_upload_evidence,
        prior_proof_valid: prior.is_some(),
        newer_visual_verified,
        newer_upload_matches_heic,
        newer_readback_verified,
        hashes_differ,
        candidate_distinct,
        candidate_unreferenced,
        newer_live_now: false,
        exactly_one_prior_copy: false,
        candidate_hash_matches_prior: false,
    }
}

/// Proof that the single-photo mirror hold was released after the earlier
/// copy was deleted (keeps the released hold inside it).
pub const PRIOR_HEIC_HOLD_RELEASE_PROOF: &str = "prior_heic_hold_release";
/// Proof that a hash check found no earlier copy in the lane zone.
pub const PRIOR_HEIC_ABSENT_PROOF: &str = "prior_heic_absent";

/// True when a proof shows an earlier upload or shared move happened.
pub fn has_earlier_upload_evidence(record: &AssetRecord) -> bool {
    EARLIER_UPLOAD_EVIDENCE_PROOFS
        .iter()
        .any(|proof| record.proofs.contains_key(*proof))
}

/// The RAW-delete link: a photo with an earlier upload of unknown outcome
/// waits until the earlier copy was deleted (confirmed) or proven absent.
/// Photos with no earlier upload pass.
pub fn earlier_copy_reconciled(record: &AssetRecord) -> bool {
    !has_earlier_upload_evidence(record)
        || record.proofs.contains_key(PRIOR_HEIC_DELETE_PROOF)
        || record.proofs.contains_key(PRIOR_HEIC_ABSENT_PROOF)
}

/// Failures recorded before the hold release were all the local-mirror
/// mismatch the earlier copy caused, so they no longer block auto approval.
pub fn failures_cleared_by_prior_heic_release(record: &AssetRecord) -> bool {
    let Some(released_at) = record
        .proofs
        .get(PRIOR_HEIC_HOLD_RELEASE_PROOF)
        .and_then(|proof| proof.get("released_at_unix_seconds"))
        .and_then(Value::as_u64)
    else {
        return false;
    };
    !record.failures.is_empty()
        && record.failures.iter().all(|failure| {
            failure.stage == "local_mirror"
                && failure
                    .recorded_at
                    .trim_end_matches('Z')
                    .parse::<f64>()
                    .is_ok_and(|recorded_at| recorded_at <= released_at as f64)
        })
}

/// The `<asset>.HEIC` next to the RAW holds exactly the earlier conversion
/// whose iCloud copy was deleted (confirmed). Read only; the file is never
/// changed. Only then may the mirror check look for the current HEIC elsewhere.
pub fn sibling_holds_reconciled_prior_copy(record: &AssetRecord, sibling: &Path) -> bool {
    if !record.proofs.contains_key(PRIOR_HEIC_DELETE_PROOF) {
        return false;
    }
    let (Some(prior), Some(current)) = (prior_heic(record), current_upload(record)) else {
        return false;
    };
    if prior.sha256.eq_ignore_ascii_case(&current.heic_sha256) {
        return false;
    }
    std::fs::symlink_metadata(sibling)
        .ok()
        .filter(|metadata| metadata.file_type().is_file())
        .filter(|metadata| metadata.len() == prior.size_bytes)
        .and_then(|_| crate::nas_index::sha256_file(sibling).ok())
        .is_some_and(|sha| sha.eq_ignore_ascii_case(&prior.sha256))
}

/// Why a hold release is refused, or `None` when the record may go back to
/// `upload_verified` for a fresh mirror check.
pub fn hold_release_refusal(record: &AssetRecord) -> Option<&'static str> {
    if record.state != State::NeedsReview {
        return Some("not needs_review");
    }
    if crate::operation_hold::remote_mutation_blocked(record) {
        return Some("operation hold");
    }
    if record.proofs.contains_key("delete") {
        return Some("delete proof present");
    }
    if !record.proofs.contains_key(PRIOR_HEIC_DELETE_PROOF) {
        return Some("earlier copy delete not confirmed");
    }
    let stage = record
        .proofs
        .get("single_asset_check_hold")
        .and_then(|hold| hold.get("stage"))
        .and_then(Value::as_str);
    if stage != Some("local_mirror") {
        return Some("no local_mirror single-photo hold");
    }
    if current_upload(record).is_none() {
        return Some("current upload proofs invalid");
    }
    None
}

/// Written before the delete is sent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PriorHeicDeleteIntent {
    pub schema_version: u8,
    pub target_record_name: String,
    pub target_record_change_tag: String,
    pub prior_heic_sha256: String,
    pub size_bytes: u64,
    pub kept_uploaded_heic_asset_id: String,
    pub kept_heic_sha256: String,
    pub started_at_unix_seconds: u64,
}

/// Written after iCloud confirmed the delete.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PriorHeicDeleteProof {
    pub schema_version: u8,
    pub deleted_record_name: String,
    pub old_record_change_tag: String,
    pub confirmed_deleted_change_tag: String,
    pub prior_heic_sha256: String,
    pub size_bytes: u64,
    pub kept_uploaded_heic_asset_id: String,
    pub kept_heic_sha256: String,
    pub deleted_at_unix_seconds: u64,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PriorHeicRecordError {
    #[error("earlier-copy delete for {asset_id} is held: {link:?}")]
    Held {
        asset_id: String,
        link: PriorHeicLink,
    },
    #[error("earlier-copy delete for {asset_id}: {reason}")]
    Mismatch {
        asset_id: String,
        reason: &'static str,
    },
    #[error("manifest error: {0}")]
    Manifest(String),
}

/// Records the intent. Re-checks every stored link against the manifest so a
/// stale plan cannot be replayed.
pub fn record_intent(
    manifest: &mut Manifest,
    asset_id: &str,
    live: &PriorHeicChecks,
    intent: &PriorHeicDeleteIntent,
) -> Result<(), PriorHeicRecordError> {
    let mut checks = stored_checks(manifest, asset_id, &intent.target_record_name);
    checks.newer_live_now = live.newer_live_now;
    checks.exactly_one_prior_copy = live.exactly_one_prior_copy;
    checks.candidate_hash_matches_prior = live.candidate_hash_matches_prior;
    gate(&checks).map_err(|link| PriorHeicRecordError::Held {
        asset_id: asset_id.to_string(),
        link,
    })?;
    let record = manifest
        .get(asset_id)
        .map_err(|error| PriorHeicRecordError::Manifest(error.to_string()))?;
    let prior = prior_heic(record).ok_or(PriorHeicRecordError::Mismatch {
        asset_id: asset_id.to_string(),
        reason: "prior proof missing",
    })?;
    let current = current_upload(record).ok_or(PriorHeicRecordError::Mismatch {
        asset_id: asset_id.to_string(),
        reason: "current upload missing",
    })?;
    if intent.prior_heic_sha256 != prior.sha256 || intent.size_bytes != prior.size_bytes {
        return Err(PriorHeicRecordError::Mismatch {
            asset_id: asset_id.to_string(),
            reason: "intent does not name the archived earlier HEIC",
        });
    }
    if intent.kept_uploaded_heic_asset_id != current.uploaded_heic_asset_id
        || intent.kept_heic_sha256 != current.heic_sha256
    {
        return Err(PriorHeicRecordError::Mismatch {
            asset_id: asset_id.to_string(),
            reason: "intent does not keep the current upload",
        });
    }
    let value = serde_json::to_value(intent)
        .map_err(|error| PriorHeicRecordError::Manifest(error.to_string()))?;
    manifest
        .record_proof(asset_id, PRIOR_HEIC_DELETE_INTENT_PROOF, value)
        .map_err(|error| PriorHeicRecordError::Manifest(error.to_string()))?;
    Ok(())
}

/// Records the confirmed delete. Requires the matching intent.
pub fn record_confirmed_delete(
    manifest: &mut Manifest,
    asset_id: &str,
    proof: &PriorHeicDeleteProof,
) -> Result<(), PriorHeicRecordError> {
    let record = manifest
        .get(asset_id)
        .map_err(|error| PriorHeicRecordError::Manifest(error.to_string()))?;
    let intent: PriorHeicDeleteIntent = record
        .proofs
        .get(PRIOR_HEIC_DELETE_INTENT_PROOF)
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or(PriorHeicRecordError::Mismatch {
            asset_id: asset_id.to_string(),
            reason: "no recorded intent",
        })?;
    if record.proofs.contains_key(PRIOR_HEIC_DELETE_PROOF) {
        return Err(PriorHeicRecordError::Mismatch {
            asset_id: asset_id.to_string(),
            reason: "delete already recorded",
        });
    }
    if proof.deleted_record_name != intent.target_record_name
        || proof.old_record_change_tag != intent.target_record_change_tag
        || proof.prior_heic_sha256 != intent.prior_heic_sha256
        || proof.size_bytes != intent.size_bytes
        || proof.kept_uploaded_heic_asset_id != intent.kept_uploaded_heic_asset_id
        || proof.kept_heic_sha256 != intent.kept_heic_sha256
        || proof.confirmed_deleted_change_tag.trim().is_empty()
    {
        return Err(PriorHeicRecordError::Mismatch {
            asset_id: asset_id.to_string(),
            reason: "confirmed delete does not match the intent",
        });
    }
    let value = serde_json::to_value(proof)
        .map_err(|error| PriorHeicRecordError::Manifest(error.to_string()))?;
    manifest
        .record_proof(asset_id, PRIOR_HEIC_DELETE_PROOF, value)
        .map_err(|error| PriorHeicRecordError::Manifest(error.to_string()))?;
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_checks() -> PriorHeicChecks {
        PriorHeicChecks {
            state_allows: kani::any(),
            not_already_reconciled: kani::any(),
            earlier_upload_evidence: kani::any(),
            prior_proof_valid: kani::any(),
            newer_visual_verified: kani::any(),
            newer_upload_matches_heic: kani::any(),
            newer_readback_verified: kani::any(),
            hashes_differ: kani::any(),
            candidate_distinct: kani::any(),
            candidate_unreferenced: kani::any(),
            newer_live_now: kani::any(),
            exactly_one_prior_copy: kani::any(),
            candidate_hash_matches_prior: kani::any(),
        }
    }

    /// All 2^13 inputs: the delete is allowed iff every link passed.
    #[kani::proof]
    fn prior_heic_gate_allows_iff_every_link_passed() {
        let c = any_checks();
        let all = c.state_allows
            && c.not_already_reconciled
            && c.earlier_upload_evidence
            && c.prior_proof_valid
            && c.newer_visual_verified
            && c.newer_upload_matches_heic
            && c.newer_readback_verified
            && c.hashes_differ
            && c.candidate_distinct
            && c.candidate_unreferenced
            && c.newer_live_now
            && c.exactly_one_prior_copy
            && c.candidate_hash_matches_prior;
        assert_eq!(gate(&c).is_ok(), all);
    }

    /// A refusal names a link that really failed.
    #[kani::proof]
    fn prior_heic_gate_refusal_names_a_failed_link() {
        let c = any_checks();
        if let Err(link) = gate(&c) {
            let failed = c
                .links()
                .iter()
                .any(|(candidate, passed)| *candidate == link && !*passed);
            assert!(failed);
        }
    }

    /// Without the live hash proofs nothing is ever allowed, whatever the
    /// stored proofs say (the stored checks alone cannot authorize).
    #[kani::proof]
    fn prior_heic_gate_needs_live_proofs() {
        let mut c = any_checks();
        let which: u8 = kani::any();
        match which % 3 {
            0 => c.newer_live_now = false,
            1 => c.exactly_one_prior_copy = false,
            _ => c.candidate_hash_matches_prior = false,
        }
        assert!(gate(&c).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NEW_SHA: &str = "e773178c4670d01b443f11c619e26719d5ed628e91a40475a0b1064d11b88585";
    const OLD_SHA: &str = "c6ef39792ae9941a718a5387aaa63825b070ed590316231776e984826fb09b40";

    fn duplicate_record(asset_id: &str, state: State) -> AssetRecord {
        let mut record = AssetRecord::new(asset_id, format!("/nas/{asset_id}.DNG"));
        record.state = state;
        record.proofs.insert(
            "heic".into(),
            json!({"heic_path": "/h.heic", "heic_sha256": NEW_SHA, "size_bytes": 2553921,
                   "heif_info_ok": true, "metadata_copied": true,
                   "visual_content_ok": true, "visual_match_ok": true}),
        );
        record.proofs.insert(
            "upload".into(),
            json!({"uploaded_heic_asset_id": "new-asset", "uploaded_heic_sha256": NEW_SHA,
                   "database_scope": "private", "zone_name": "SharedSync-X",
                   "uploaded_heic_path": "/h.heic"}),
        );
        record.proofs.insert(
            "remote_readback".into(),
            json!({"uploaded_heic_asset_id": "new-asset", "matched_heic_sha256": NEW_SHA,
                   "size_bytes": 2553921}),
        );
        record.proofs.insert(
            "original_asset".into(),
            json!({"record_name": "raw-record"}),
        );
        record.proofs.insert(
            PRIOR_HEIC_PROOF.into(),
            json!({"heic_sha256": OLD_SHA, "size_bytes": 2693561}),
        );
        record.proofs.insert(
            "prior_shared_move_effect_unknown".into(),
            json!({"checkpoint": {}}),
        );
        record
    }

    fn manifest_with(records: Vec<AssetRecord>) -> Manifest {
        let mut manifest = Manifest::new();
        for record in records {
            manifest.upsert_trusted(record);
        }
        manifest
    }

    fn live(mut checks: PriorHeicChecks) -> PriorHeicChecks {
        checks.newer_live_now = true;
        checks.exactly_one_prior_copy = true;
        checks.candidate_hash_matches_prior = true;
        checks
    }

    fn all_true() -> PriorHeicChecks {
        live(PriorHeicChecks {
            state_allows: true,
            not_already_reconciled: true,
            earlier_upload_evidence: true,
            prior_proof_valid: true,
            newer_visual_verified: true,
            newer_upload_matches_heic: true,
            newer_readback_verified: true,
            hashes_differ: true,
            candidate_distinct: true,
            candidate_unreferenced: true,
            ..PriorHeicChecks::default()
        })
    }

    #[test]
    fn proven_duplicate_passes_every_stored_link() {
        let manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview)]);
        let checks = stored_checks(&manifest, "a", "old-asset");
        assert_eq!(live(checks), all_true());
        assert_eq!(gate(&live(checks)), Ok(()));
    }

    #[test]
    fn stored_proofs_alone_never_authorize() {
        let manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview)]);
        let checks = stored_checks(&manifest, "a", "old-asset");
        assert_eq!(gate(&checks), Err(PriorHeicLink::NewerLiveNow));
    }

    #[test]
    fn every_single_failed_link_blocks() {
        let base = all_true();
        for index in 0..13 {
            let mut fields = base.links().map(|(_, passed)| passed);
            fields[index] = false;
            let checks = PriorHeicChecks {
                state_allows: fields[0],
                not_already_reconciled: fields[1],
                earlier_upload_evidence: fields[2],
                prior_proof_valid: fields[3],
                newer_visual_verified: fields[4],
                newer_upload_matches_heic: fields[5],
                newer_readback_verified: fields[6],
                hashes_differ: fields[7],
                candidate_distinct: fields[8],
                candidate_unreferenced: fields[9],
                newer_live_now: fields[10],
                exactly_one_prior_copy: fields[11],
                candidate_hash_matches_prior: fields[12],
            };
            assert_eq!(gate(&checks), Err(base.links()[index].0), "link {index}");
        }
    }

    #[test]
    fn candidate_equal_to_current_upload_or_raw_is_refused() {
        let manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview)]);
        for name in ["new-asset", "raw-record", "", "  "] {
            assert!(
                !stored_checks(&manifest, "a", name).candidate_distinct,
                "{name:?}"
            );
        }
    }

    #[test]
    fn candidate_used_by_another_asset_is_refused() {
        let mut other = duplicate_record("b", State::UploadVerified);
        other.proofs.insert(
            "upload".into(),
            json!({"uploaded_heic_asset_id": "old-asset", "uploaded_heic_sha256": NEW_SHA}),
        );
        let manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview), other]);
        assert!(!stored_checks(&manifest, "a", "old-asset").candidate_unreferenced);
    }

    #[test]
    fn prior_sha_that_is_another_assets_current_heic_is_refused() {
        let mut other = duplicate_record("b", State::UploadVerified);
        other.proofs.insert(
            "heic".into(),
            json!({"heic_sha256": OLD_SHA, "size_bytes": 2693561}),
        );
        let manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview), other]);
        assert!(!stored_checks(&manifest, "a", "old-asset").candidate_unreferenced);
    }

    #[test]
    fn same_hash_reupload_is_not_a_duplicate() {
        let mut record = duplicate_record("a", State::NeedsReview);
        record.proofs.insert(
            PRIOR_HEIC_PROOF.into(),
            json!({"heic_sha256": NEW_SHA, "size_bytes": 2553921}),
        );
        let manifest = manifest_with(vec![record]);
        assert!(!stored_checks(&manifest, "a", "old-asset").hashes_differ);
    }

    #[test]
    fn wrong_states_and_missing_evidence_are_refused() {
        for state in [
            State::Deleted,
            State::DeleteApproved,
            State::DeleteEligible,
            State::NoAction,
            State::Failed,
        ] {
            let manifest = manifest_with(vec![duplicate_record("a", state)]);
            assert!(
                !stored_checks(&manifest, "a", "old-asset").state_allows,
                "{state:?}"
            );
        }
        let mut record = duplicate_record("a", State::NeedsReview);
        record.proofs.remove("prior_shared_move_effect_unknown");
        let manifest = manifest_with(vec![record]);
        assert!(!stored_checks(&manifest, "a", "old-asset").earlier_upload_evidence);
    }

    #[test]
    fn failed_visual_or_readback_mismatch_is_refused() {
        let mut record = duplicate_record("a", State::NeedsReview);
        record.proofs.get_mut("heic").unwrap()["visual_match_ok"] = json!(false);
        let manifest = manifest_with(vec![record]);
        assert!(!stored_checks(&manifest, "a", "old-asset").newer_visual_verified);

        let mut record = duplicate_record("a", State::NeedsReview);
        record.proofs.get_mut("remote_readback").unwrap()["matched_heic_sha256"] = json!(OLD_SHA);
        let manifest = manifest_with(vec![record]);
        assert!(!stored_checks(&manifest, "a", "old-asset").newer_readback_verified);
    }

    fn intent() -> PriorHeicDeleteIntent {
        PriorHeicDeleteIntent {
            schema_version: 1,
            target_record_name: "old-asset".into(),
            target_record_change_tag: "tag1".into(),
            prior_heic_sha256: OLD_SHA.into(),
            size_bytes: 2693561,
            kept_uploaded_heic_asset_id: "new-asset".into(),
            kept_heic_sha256: NEW_SHA.into(),
            started_at_unix_seconds: 1,
        }
    }

    fn confirmed() -> PriorHeicDeleteProof {
        PriorHeicDeleteProof {
            schema_version: 1,
            deleted_record_name: "old-asset".into(),
            old_record_change_tag: "tag1".into(),
            confirmed_deleted_change_tag: "tag2".into(),
            prior_heic_sha256: OLD_SHA.into(),
            size_bytes: 2693561,
            kept_uploaded_heic_asset_id: "new-asset".into(),
            kept_heic_sha256: NEW_SHA.into(),
            deleted_at_unix_seconds: 2,
        }
    }

    #[test]
    fn intent_then_confirm_records_once_and_blocks_a_second_attempt() {
        let mut manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview)]);
        record_intent(&mut manifest, "a", &all_true(), &intent()).unwrap();
        // A second attempt is refused once an intent exists (crash safety).
        assert_eq!(
            record_intent(&mut manifest, "a", &all_true(), &intent()),
            Err(PriorHeicRecordError::Held {
                asset_id: "a".into(),
                link: PriorHeicLink::NotAlreadyReconciled
            })
        );
        record_confirmed_delete(&mut manifest, "a", &confirmed()).unwrap();
        assert!(record_confirmed_delete(&mut manifest, "a", &confirmed()).is_err());
        // State is untouched: the RAW still has to pass the normal chain.
        assert_eq!(manifest.get("a").unwrap().state, State::NeedsReview);
    }

    #[test]
    fn intent_without_live_proofs_or_naming_the_wrong_copy_is_refused() {
        let mut manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview)]);
        assert!(record_intent(&mut manifest, "a", &PriorHeicChecks::default(), &intent()).is_err());
        let mut wrong = intent();
        wrong.prior_heic_sha256 = NEW_SHA.into();
        assert!(record_intent(&mut manifest, "a", &all_true(), &wrong).is_err());
        let mut wrong = intent();
        wrong.target_record_name = "new-asset".into();
        assert!(record_intent(&mut manifest, "a", &all_true(), &wrong).is_err());
        assert!(
            !manifest
                .get("a")
                .unwrap()
                .proofs
                .contains_key(PRIOR_HEIC_DELETE_INTENT_PROOF)
        );
    }

    #[test]
    fn confirm_without_intent_or_with_mismatch_is_refused() {
        let mut manifest = manifest_with(vec![duplicate_record("a", State::NeedsReview)]);
        assert!(record_confirmed_delete(&mut manifest, "a", &confirmed()).is_err());
        record_intent(&mut manifest, "a", &all_true(), &intent()).unwrap();
        let mut wrong = confirmed();
        wrong.deleted_record_name = "new-asset".into();
        assert!(record_confirmed_delete(&mut manifest, "a", &wrong).is_err());
        let mut wrong = confirmed();
        wrong.confirmed_deleted_change_tag = String::new();
        assert!(record_confirmed_delete(&mut manifest, "a", &wrong).is_err());
    }

    fn held_after_prior_delete(asset_id: &str) -> AssetRecord {
        let mut record = duplicate_record(asset_id, State::NeedsReview);
        record.proofs.insert(
            "single_asset_check_hold".into(),
            json!({"stage": "local_mirror", "held_at_unix_seconds": 10}),
        );
        record
            .proofs
            .insert(PRIOR_HEIC_DELETE_PROOF.into(), json!({"schema_version": 1}));
        record.failures.push(crate::manifest::FailureRecord {
            stage: "local_mirror".into(),
            message: "mirror mismatch".into(),
            recorded_at: "100.5".into(),
            kind: None,
        });
        record
    }

    #[test]
    fn earlier_upload_waits_until_the_earlier_copy_is_reconciled() {
        let mut record = duplicate_record("a", State::UploadVerified);
        assert!(has_earlier_upload_evidence(&record));
        assert!(!earlier_copy_reconciled(&record));
        record
            .proofs
            .insert(PRIOR_HEIC_DELETE_PROOF.into(), json!({}));
        assert!(earlier_copy_reconciled(&record));
        let mut absent = duplicate_record("b", State::UploadVerified);
        absent
            .proofs
            .insert(PRIOR_HEIC_ABSENT_PROOF.into(), json!({}));
        assert!(earlier_copy_reconciled(&absent));
        let mut plain = duplicate_record("c", State::UploadVerified);
        for proof in EARLIER_UPLOAD_EVIDENCE_PROOFS {
            plain.proofs.remove(proof);
        }
        assert!(earlier_copy_reconciled(&plain));
    }

    #[test]
    fn hold_release_needs_the_confirmed_delete_and_a_mirror_hold() {
        let record = held_after_prior_delete("a");
        assert_eq!(hold_release_refusal(&record), None);

        let mut no_delete = held_after_prior_delete("a");
        no_delete.proofs.remove(PRIOR_HEIC_DELETE_PROOF);
        assert!(hold_release_refusal(&no_delete).is_some());

        let mut other_stage = held_after_prior_delete("a");
        other_stage.proofs.insert(
            "single_asset_check_hold".into(),
            json!({"stage": "delete_recently_deleted"}),
        );
        assert!(hold_release_refusal(&other_stage).is_some());

        let mut deleted = held_after_prior_delete("a");
        deleted.proofs.insert("delete".into(), json!({}));
        assert!(hold_release_refusal(&deleted).is_some());

        let mut wrong_state = held_after_prior_delete("a");
        wrong_state.state = State::Deleted;
        assert!(hold_release_refusal(&wrong_state).is_some());
    }

    #[test]
    fn release_returns_to_upload_verified_and_clears_only_mirror_failures() {
        let mut manifest = manifest_with(vec![held_after_prior_delete("a")]);
        let record = manifest.release_prior_heic_mirror_hold("a", 200).unwrap();
        assert_eq!(record.state, State::UploadVerified);
        assert!(!record.proofs.contains_key("single_asset_check_hold"));
        assert!(record.proofs[PRIOR_HEIC_HOLD_RELEASE_PROOF]["released_hold"].is_object());
        assert!(failures_cleared_by_prior_heic_release(record));
        assert!(earlier_copy_reconciled(record));
        // A second release is refused: the record is no longer held.
        assert!(manifest.release_prior_heic_mirror_hold("a", 300).is_err());

        let mut later = held_after_prior_delete("b");
        later.failures.push(crate::manifest::FailureRecord {
            stage: "upload".into(),
            message: "x".into(),
            recorded_at: "150".into(),
            kind: None,
        });
        let mut manifest = manifest_with(vec![later]);
        let record = manifest.release_prior_heic_mirror_hold("b", 200).unwrap();
        assert!(!failures_cleared_by_prior_heic_release(record));
    }

    #[test]
    fn sibling_is_skipped_only_when_it_is_the_deleted_earlier_copy() {
        let dir = tempfile::tempdir().unwrap();
        let old_bytes = b"earlier-conversion-bytes";
        let sibling = dir.path().join("a.HEIC");
        std::fs::write(&sibling, old_bytes).unwrap();
        let old_sha = crate::nas_index::sha256_file(&sibling).unwrap();
        let mut record = held_after_prior_delete("a");
        record.proofs.insert(
            PRIOR_HEIC_PROOF.into(),
            json!({"heic_sha256": old_sha, "size_bytes": old_bytes.len()}),
        );
        assert!(sibling_holds_reconciled_prior_copy(&record, &sibling));
        // The file is left as it was.
        assert_eq!(std::fs::read(&sibling).unwrap(), old_bytes);

        let mut unconfirmed = record.clone();
        unconfirmed.proofs.remove(PRIOR_HEIC_DELETE_PROOF);
        assert!(!sibling_holds_reconciled_prior_copy(&unconfirmed, &sibling));

        std::fs::write(&sibling, b"earlier-conversion-bytez").unwrap();
        assert!(!sibling_holds_reconciled_prior_copy(&record, &sibling));
        assert!(!sibling_holds_reconciled_prior_copy(
            &record,
            &dir.path().join("missing.HEIC")
        ));
    }
}
