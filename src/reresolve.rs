//! Re-admit incomplete NoAction photos, re-resolve them by a per-zone
//! fingerprint index, re-check held or gated assets, and report what is
//! still in iCloud.
//!
//! Safety rules this module must not weaken:
//! - A delete still requires a `DeleteAuthorized` token from the normal path.
//! - A RAW that is truly gone is marked, never deleted again.
//! - An empty or incomplete zone scan is not terminal.
//! - Same-stem suffix duplicates are not converted twice.
//! - SharedSync deletes are blocked until the destination is verified.
//! - Session cookies, tokens, and owner identifiers are never printed.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::manifest::{AssetRecord, Manifest, ManifestError, State};
use crate::upload::CloudKitDatabaseScope;

/// Retry cap for re-check / re-resolve rounds. After this, the photo stays
/// in iCloud with its reason and is never deleted by this path.
pub const RECHECK_ATTEMPT_CAP: u32 = 3;

/// Pause re-admits when the Mac's boot volume has less than this many bytes free.
pub const MIN_FREE_BYTES_FOR_READMIT: u64 = 15 * 1024 * 1024 * 1024;

/// Proof recorded when an incomplete NoAction asset is moved back to NasVerified.
pub const RERESOLVE_ADMISSION_PROOF: &str = "reresolve_admission";

/// Proof that a complete fingerprint scan found no matching RAW in the zone.
pub const RAW_GONE_PROOF: &str = "raw_gone_fingerprint";

/// Proof that a complete fingerprint scan found this NAS RAW still in the zone.
pub const RAW_PRESENT_PROOF: &str = "raw_present_fingerprint";

/// How long a persisted complete zone index may be reused for local classification.
pub const INDEX_MAX_AGE_SECONDS: u64 = 6 * 60 * 60;

/// Proof of a fresh re-check round (held, gated, or unknown-outcome).
pub const RECHECK_PROOF: &str = "recheck_attempt";

/// Proof that a complete fresh verification cleared prior failure_history.
pub const FAILURES_CLEARED_BY_RECHECK_PROOF: &str = "failures_cleared_by_recheck";

/// Proof written by the stuck sweeper when it parks a photo with an explicit
/// reason. A photo carrying it is never re-admitted into the pipeline.
pub const STUCK_TERMINAL_PROOF: &str = "stuck_terminal";

/// Lifecycle proofs from an earlier convert/verify pass. A photo that is sent
/// back to resolution starts that pass over, so these are archived under
/// `prior_<name>` instead of being left to contradict the new state.
pub const ARCHIVED_ON_RESTART_PROOFS: [&str; 3] = ["conversion", "conversion_performance", "heic"];

/// Proofs that an upload, readback, mirror or delete really happened (or may
/// have). A photo holding one must never be converted and uploaded again.
const CONFIRMED_REMOTE_EFFECT_PROOFS: [&str; 7] = [
    "upload",
    "remote_readback",
    "icloudpd_local_mirror",
    "uploaded_heic_delete",
    "delete_eligibility",
    "delete_approval",
    "delete",
];

/// Remote effect that is recorded as uncertain, not confirmed.
const UNKNOWN_REMOTE_EFFECT_PROOFS: [&str; 3] = [
    "operation_hold",
    "upload_effect_unknown",
    "shared_move_effect_unknown",
];

/// True when the record proves an upload/readback/mirror/delete step ran.
pub fn has_confirmed_remote_effect(record: &AssetRecord) -> bool {
    CONFIRMED_REMOTE_EFFECT_PROOFS
        .iter()
        .any(|key| record.proofs.contains_key(*key))
}

/// True when the record carries an uncertain remote upload/move marker.
pub fn has_unknown_remote_effect(record: &AssetRecord) -> bool {
    UNKNOWN_REMOTE_EFFECT_PROOFS
        .iter()
        .any(|key| record.proofs.contains_key(*key))
}

/// Move the named lifecycle proofs to `prior_<name>` (kept, never deleted).
pub fn archive_proofs(record: &mut AssetRecord, names: &[&str]) {
    for name in names {
        if let Some(value) = record.proofs.remove(*name) {
            record.proofs.insert(format!("prior_{name}"), value);
        }
    }
}

/// Why a stored NoAction record may be re-admitted. Absence means the
/// current evidence is not a known incomplete case (do not auto-re-admit).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncompleteNoActionReason {
    EmptyScan,
    NoDateCandidate,
    HeicOnlyWindow,
    Coexistence,
    RawPresent,
}

impl IncompleteNoActionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmptyScan => "empty_scan",
            Self::NoDateCandidate => "no_date_candidate",
            Self::HeicOnlyWindow => "heic_only_window",
            Self::Coexistence => "coexistence",
            Self::RawPresent => "raw_present",
        }
    }
}

/// Returns the incomplete-evidence reason when `NoAction` must not stay terminal.
pub fn incomplete_no_action_reason(record: &AssetRecord) -> Option<IncompleteNoActionReason> {
    if record.state != State::NoAction {
        return None;
    }
    if record.proofs.contains_key(RAW_GONE_PROOF) {
        return None;
    }
    let resolution = record.proofs.get("original_asset_resolution")?;
    let disposition = resolution
        .get("disposition")
        .and_then(Value::as_str)
        .unwrap_or("");
    let records_scanned = resolution
        .get("inventory")
        .and_then(|inventory| inventory.get("records_scanned"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let observations = resolution.get("observations");
    let date_candidates = observations
        .and_then(|value| value.get("date_candidates"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let raw_resources = observations
        .and_then(|value| value.get("raw_resources"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    if records_scanned == 0 {
        return Some(IncompleteNoActionReason::EmptyScan);
    }
    match disposition {
        "no_date_candidate" => Some(IncompleteNoActionReason::NoDateCandidate),
        "no_raw_resource" => Some(IncompleteNoActionReason::HeicOnlyWindow),
        "replacement_present" if raw_resources == 0 => {
            Some(IncompleteNoActionReason::HeicOnlyWindow)
        }
        "coexistence" => Some(IncompleteNoActionReason::Coexistence),
        _ if date_candidates > 0 && raw_resources == 0 => {
            Some(IncompleteNoActionReason::HeicOnlyWindow)
        }
        _ => None,
    }
}

pub fn no_action_is_incomplete(record: &AssetRecord) -> bool {
    incomplete_no_action_reason(record).is_some()
}

pub fn reresolve_attempts(record: &AssetRecord) -> u32 {
    record
        .proofs
        .get(RERESOLVE_ADMISSION_PROOF)
        .and_then(|proof| proof.get("attempts"))
        .and_then(Value::as_u64)
        .or_else(|| {
            record
                .proofs
                .get(RECHECK_PROOF)
                .and_then(|proof| proof.get("attempts"))
                .and_then(Value::as_u64)
        })
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32
}

pub fn recheck_attempts_exhausted(record: &AssetRecord) -> bool {
    reresolve_attempts(record) >= RECHECK_ATTEMPT_CAP
}

/// Move an incomplete NoAction record back to NasVerified so the normal
/// convert/upload/verify/delete path can run. Refuses settled or capped
/// records. Does not delete anything.
pub fn readmit_incomplete_no_action(
    manifest: &mut Manifest,
    asset_id: &str,
    now_unix_seconds: u64,
) -> Result<IncompleteNoActionReason, ManifestError> {
    let record = manifest.get(asset_id)?;
    if record.state != State::NoAction {
        return Err(ManifestError::InvalidTransition {
            asset_id: asset_id.to_string(),
            from: record.state,
            to: State::NasVerified,
        });
    }
    let Some(reason) = admission_reason(record) else {
        return Err(ManifestError::InvalidTransition {
            asset_id: asset_id.to_string(),
            from: State::NoAction,
            to: State::NasVerified,
        });
    };
    if recheck_attempts_exhausted(record) {
        return Err(ManifestError::InvalidTransition {
            asset_id: asset_id.to_string(),
            from: State::NoAction,
            to: State::NasVerified,
        });
    }
    let attempts = reresolve_attempts(record).saturating_add(1);
    let prior = record.proofs.get("original_asset_resolution").cloned();
    let record = manifest
        .records_mut_for_reresolve(asset_id)
        .ok_or_else(|| ManifestError::UnknownAsset {
            asset_id: asset_id.to_string(),
        })?;
    record.state = State::NasVerified;
    record.updated_at = crate::manifest::current_timestamp();
    if let Some(prior) = prior {
        record
            .proofs
            .insert("prior_original_asset_resolution".to_string(), prior);
    }
    // Archived above; the readmitted photo is resolved afresh. Leaving the
    // NoAction-shaped proof on a NasVerified record makes every later batch
    // reject it as malformed during duplicate detection.
    record.proofs.remove("original_asset_resolution");
    record.proofs.remove("original_asset");
    record.proofs.remove("delete_eligibility");
    record.proofs.remove("delete_approval");
    // The conversion/verification proofs describe an earlier pass. Left on a
    // NasVerified record they contradict its state, and the resolver then
    // holds the photo ("state does not match the lifecycle proof chain").
    archive_proofs(record, &ARCHIVED_ON_RESTART_PROOFS);
    record.proofs.insert(
        RERESOLVE_ADMISSION_PROOF.to_string(),
        json!({
            "schema_version": 1,
            "reason": reason.as_str(),
            "attempts": attempts,
            "admitted_at_unix_seconds": now_unix_seconds,
        }),
    );
    Ok(reason)
}

/// Readmitted photos from builds before the fix above still carry a copy of
/// the archived resolution proof. Remove that copy only when it is byte-equal
/// to `prior_original_asset_resolution` on a readmitted `NasVerified` record
/// that holds no original-asset or delete proofs. The archived copy is kept,
/// nothing is deleted, and the photo is simply resolved again from scratch.
pub fn repair_stale_readmit_resolution(manifest: &mut Manifest) -> Vec<String> {
    let stale: Vec<String> = manifest
        .records()
        .values()
        .filter(|record| stale_readmit_resolution(record))
        .map(|record| record.asset_id.clone())
        .collect();
    for asset_id in &stale {
        if let Some(record) = manifest.records_mut_for_reresolve(asset_id) {
            record.proofs.remove("original_asset_resolution");
            record.updated_at = crate::manifest::current_timestamp();
        }
    }
    stale
}

/// Readmitted photos from earlier builds kept their old conversion proofs, so
/// the lifecycle history says "converted" while the state says `nas_verified`
/// (or the photo was then held for review for exactly that mismatch). Archive
/// those proofs and put the photo back to `nas_verified` so it is converted
/// afresh. Refuses any record with a confirmed upload/mirror/delete step.
pub fn repair_history_state_mismatch(manifest: &mut Manifest) -> Vec<String> {
    let stale: Vec<String> = manifest
        .records()
        .values()
        .filter(|record| history_state_mismatch(record))
        .map(|record| record.asset_id.clone())
        .collect();
    for asset_id in &stale {
        let Some(record) = manifest.records_mut_for_reresolve(asset_id) else {
            continue;
        };
        archive_proofs(record, &ARCHIVED_ON_RESTART_PROOFS);
        if record.state == State::NeedsReview {
            if !record.failures.is_empty() {
                let failures = serde_json::to_value(&record.failures).unwrap_or(Value::Null);
                record.proofs.insert("prior_failures".to_string(), failures);
                record.failures.clear();
            }
            record.proofs.remove("single_asset_check_hold");
            record.state = State::NasVerified;
        }
        record.updated_at = crate::manifest::current_timestamp();
    }
    stale
}

const SOURCE_AGE_HOLD_TEXT: &str = "source-age proofs are inconsistent";

/// Photos admitted under an older, shorter minimum NAS age carry a
/// `source_age` proof below today's floor, so the resolver can never accept
/// them and holds them forever. Lists the not-yet-resolved ones (waiting at
/// `nas_verified`, or held for exactly that reason) that have no confirmed
/// remote effect and no original-asset or delete proof.
pub fn stale_source_age_candidates(manifest: &Manifest, floor_seconds: u64) -> Vec<String> {
    manifest
        .records()
        .values()
        .filter(|record| {
            let waiting = match record.state {
                State::NasVerified => true,
                State::NeedsReview => record
                    .failures
                    .last()
                    .is_some_and(|failure| failure.message.contains(SOURCE_AGE_HOLD_TEXT)),
                _ => false,
            };
            waiting
                && !has_confirmed_remote_effect(record)
                && !["original_asset", "delete_eligibility", "delete_approval"]
                    .iter()
                    .any(|key| record.proofs.contains_key(*key))
                && record.proofs.contains_key("nas")
                && record
                    .proofs
                    .get("source_age")
                    .and_then(|proof| proof.get("min_age_seconds"))
                    .and_then(Value::as_u64)
                    .is_some_and(|min_age| min_age < floor_seconds)
        })
        .map(|record| record.asset_id.clone())
        .collect()
}

/// Replace a stale NAS/source-age proof pair with one freshly proven against
/// the same NAS file. Refuses unless the freshly hashed file is byte-for-byte
/// the file the old proof described (same path, size and sha256), so the
/// photo can never be re-bound to different bytes. A held photo goes back to
/// `nas_verified` to be resolved afresh. Nothing is deleted anywhere.
pub fn refresh_source_age_proofs(
    manifest: &mut Manifest,
    asset_id: &str,
    fresh_nas: Value,
    fresh_source_age: Value,
) -> Result<(), ReresolveError> {
    let record = manifest
        .get(asset_id)
        .map_err(|_| ReresolveError::UnknownAsset)?;
    if !matches!(record.state, State::NasVerified | State::NeedsReview)
        || has_confirmed_remote_effect(record)
    {
        return Err(ReresolveError::NotEligible);
    }
    let old = record
        .proofs
        .get("nas")
        .ok_or(ReresolveError::NotEligible)?;
    for field in ["sha256", "size_bytes", "canonical_path"] {
        if old.get(field).is_none() || old.get(field) != fresh_nas.get(field) {
            return Err(ReresolveError::SourceChanged);
        }
    }
    if fresh_nas.get("canonical_path").and_then(Value::as_str) != record.raw_path.to_str() {
        return Err(ReresolveError::SourceChanged);
    }
    let record = manifest
        .records_mut_for_reresolve(asset_id)
        .ok_or(ReresolveError::UnknownAsset)?;
    archive_proofs(record, &["nas", "source_age"]);
    record.proofs.insert("nas".to_string(), fresh_nas);
    record
        .proofs
        .insert("source_age".to_string(), fresh_source_age);
    if record.state == State::NeedsReview {
        if !record.failures.is_empty() {
            let failures = serde_json::to_value(&record.failures).unwrap_or(Value::Null);
            record.proofs.insert("prior_failures".to_string(), failures);
            record.failures.clear();
        }
        record.proofs.remove("single_asset_check_hold");
        record.state = State::NasVerified;
    }
    record.updated_at = crate::manifest::current_timestamp();
    Ok(())
}

const LIFECYCLE_MISMATCH_TEXT: &str = "state does not match the lifecycle proof chain";

fn history_state_mismatch(record: &AssetRecord) -> bool {
    if !record.proofs.contains_key(RERESOLVE_ADMISSION_PROOF)
        || has_confirmed_remote_effect(record)
        || record.proofs.contains_key("original_asset")
        || !ARCHIVED_ON_RESTART_PROOFS
            .iter()
            .any(|key| record.proofs.contains_key(*key))
    {
        return false;
    }
    match record.state {
        State::NasVerified => true,
        State::NeedsReview => record
            .failures
            .last()
            .is_some_and(|failure| failure.message.contains(LIFECYCLE_MISMATCH_TEXT)),
        _ => false,
    }
}

fn stale_readmit_resolution(record: &AssetRecord) -> bool {
    record.state == State::NasVerified
        && record.proofs.contains_key(RERESOLVE_ADMISSION_PROOF)
        && record
            .proofs
            .get("original_asset_resolution")
            .is_some_and(|current| {
                record.proofs.get("prior_original_asset_resolution") == Some(current)
            })
        && ![
            "original_asset",
            "delete_eligibility",
            "delete_approval",
            "delete",
            "uploaded_heic_delete",
        ]
        .iter()
        .any(|key| record.proofs.contains_key(*key))
}

/// Mark a NoAction (or just-resolved) asset as already optimized after a
/// *complete* fingerprint scan found no matching RAW. Never issues a delete.
pub fn mark_raw_gone_after_complete_scan(
    manifest: &mut Manifest,
    asset_id: &str,
    index: &ZoneFingerprintIndex,
    nas_sha256: &str,
    nas_size_bytes: u64,
    now_unix_seconds: u64,
) -> Result<(), ReresolveError> {
    if !index.complete {
        return Err(ReresolveError::IncompleteIndex);
    }
    match index.lookup_raw(nas_sha256, nas_size_bytes) {
        FingerprintLookup::UniqueRaw { .. } | FingerprintLookup::Coexistence { .. } => {
            Err(ReresolveError::RawStillPresent)
        }
        FingerprintLookup::Ambiguous { .. } => Err(ReresolveError::Ambiguous),
        FingerprintLookup::Incomplete => Err(ReresolveError::IncompleteIndex),
        FingerprintLookup::RawGone { replacement } => {
            let replacement_present = replacement.is_some();
            mark_raw_gone_record(
                manifest,
                asset_id,
                index,
                nas_size_bytes,
                now_unix_seconds,
                replacement_present,
            )
        }
        FingerprintLookup::Absent => mark_raw_gone_record(
            manifest,
            asset_id,
            index,
            nas_size_bytes,
            now_unix_seconds,
            false,
        ),
    }
}

fn mark_raw_gone_record(
    manifest: &mut Manifest,
    asset_id: &str,
    index: &ZoneFingerprintIndex,
    nas_size_bytes: u64,
    now_unix_seconds: u64,
    replacement_present: bool,
) -> Result<(), ReresolveError> {
    let record = manifest
        .get(asset_id)
        .map_err(|_| ReresolveError::UnknownAsset)?;
    if matches!(
        record.state,
        State::Deleted | State::DeleteApproved | State::DeleteEligible
    ) {
        return Err(ReresolveError::NotEligible);
    }
    let record = manifest
        .records_mut_for_reresolve(asset_id)
        .ok_or(ReresolveError::UnknownAsset)?;
    record.state = State::NoAction;
    record.updated_at = crate::manifest::current_timestamp();
    record.proofs.remove(RAW_PRESENT_PROOF);
    record.proofs.insert(
        RAW_GONE_PROOF.to_string(),
        json!({
            "schema_version": 1,
            "marked_at_unix_seconds": now_unix_seconds,
            "index_complete": true,
            "records_scanned": index.records_scanned,
            "nas_size_bytes": nas_size_bytes,
            "replacement_present": replacement_present,
        }),
    );
    Ok(())
}

/// Whether a complete fresh verification may clear `failure_history`.
pub fn failures_cleared_by_recheck(record: &AssetRecord) -> bool {
    record
        .proofs
        .get(FAILURES_CLEARED_BY_RECHECK_PROOF)
        .and_then(|proof| proof.get("cleared_at_unix_seconds"))
        .and_then(Value::as_u64)
        .is_some()
}

pub fn record_failures_cleared_by_recheck(
    manifest: &mut Manifest,
    asset_id: &str,
    now_unix_seconds: u64,
) -> Result<(), ManifestError> {
    let record = manifest
        .records_mut_for_reresolve(asset_id)
        .ok_or_else(|| ManifestError::UnknownAsset {
            asset_id: asset_id.to_string(),
        })?;
    record.updated_at = crate::manifest::current_timestamp();
    record.proofs.insert(
        FAILURES_CLEARED_BY_RECHECK_PROOF.to_string(),
        json!({
            "schema_version": 1,
            "cleared_at_unix_seconds": now_unix_seconds,
        }),
    );
    Ok(())
}

pub fn bump_recheck_attempt(
    manifest: &mut Manifest,
    asset_id: &str,
    reason: &str,
    now_unix_seconds: u64,
) -> Result<u32, ManifestError> {
    let current = reresolve_attempts(manifest.get(asset_id)?);
    if current >= RECHECK_ATTEMPT_CAP {
        return Ok(current);
    }
    let attempts = current.saturating_add(1);
    let record = manifest
        .records_mut_for_reresolve(asset_id)
        .ok_or_else(|| ManifestError::UnknownAsset {
            asset_id: asset_id.to_string(),
        })?;
    record.updated_at = crate::manifest::current_timestamp();
    record.proofs.insert(
        RECHECK_PROOF.to_string(),
        json!({
            "schema_version": 1,
            "reason": reason,
            "attempts": attempts,
            "attempted_at_unix_seconds": now_unix_seconds,
        }),
    );
    Ok(attempts)
}

/// Record names / change tags only. Never includes cookies or download URLs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndexedResource {
    pub record_name: String,
    pub record_change_tag: String,
    pub size_bytes: u64,
    pub kind: IndexedResourceKind,
    /// Confirmed SHA-256 after a local NAS match or a prior proof. Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_sha256: Option<String>,
    /// CloudKit resource fileChecksum, used as a metadata fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_checksum: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexedResourceKind {
    Raw,
    Heic,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZoneFingerprintIndex {
    pub schema_version: u64,
    pub complete: bool,
    pub records_scanned: u64,
    pub resources: Vec<IndexedResource>,
}

impl ZoneFingerprintIndex {
    pub fn new_complete(resources: Vec<IndexedResource>) -> Self {
        let records_scanned = resources
            .iter()
            .map(|resource| resource.record_name.as_str())
            .collect::<BTreeSet<_>>()
            .len() as u64;
        Self {
            schema_version: 1,
            complete: true,
            records_scanned,
            resources,
        }
    }

    pub fn incomplete(resources: Vec<IndexedResource>) -> Self {
        let mut index = Self::new_complete(resources);
        index.complete = false;
        index
    }

    pub fn from_scanned(
        complete: bool,
        records_scanned: u64,
        resources: Vec<IndexedResource>,
    ) -> Self {
        Self {
            schema_version: 1,
            complete,
            records_scanned,
            resources,
        }
    }

    pub fn confirm_raw(&mut self, record_name: &str, size_bytes: u64, sha256: &str) {
        for resource in &mut self.resources {
            if resource.kind == IndexedResourceKind::Raw
                && resource.record_name == record_name
                && resource.size_bytes == size_bytes
            {
                resource.confirmed_sha256 = Some(sha256.to_string());
            }
        }
    }

    pub fn inventory_sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"fingerprint-zone-v1");
        hasher.update([u8::from(self.complete)]);
        hasher.update(self.records_scanned.to_le_bytes());
        for resource in &self.resources {
            hasher.update(resource.record_name.as_bytes());
            hasher.update([0]);
            hasher.update(resource.record_change_tag.as_bytes());
            hasher.update([0]);
            hasher.update(resource.size_bytes.to_le_bytes());
            hasher.update([match resource.kind {
                IndexedResourceKind::Raw => 1,
                IndexedResourceKind::Heic => 2,
            }]);
            if let Some(checksum) = &resource.file_checksum {
                hasher.update(checksum.as_bytes());
            }
            hasher.update([0]);
        }
        format!("{:x}", hasher.finalize())
    }

    pub fn lookup_raw(&self, nas_sha256: &str, nas_size_bytes: u64) -> FingerprintLookup<'_> {
        let raw: Vec<&IndexedResource> = self
            .resources
            .iter()
            .filter(|resource| {
                resource.kind == IndexedResourceKind::Raw && resource.size_bytes == nas_size_bytes
            })
            .collect();
        let hash_matches: Vec<&IndexedResource> = raw
            .iter()
            .copied()
            .filter(|resource| {
                resource
                    .confirmed_sha256
                    .as_deref()
                    .is_some_and(|sha| sha == nas_sha256)
            })
            .collect();
        // A unique confirmed hash wins over size-only candidates.
        match hash_matches.len() {
            1 => {
                let raw_hit = hash_matches[0];
                if let Some(heic) = self.resources.iter().find(|resource| {
                    resource.kind == IndexedResourceKind::Heic
                        && resource.record_name == raw_hit.record_name
                }) {
                    return FingerprintLookup::Coexistence {
                        raw: raw_hit,
                        replacement: heic,
                    };
                }
                // Distinct HEIC record with a confirmed hash is coexistence too
                // only when it is a replacement for this RAW; size-only HEICs
                // on other records are ignored here.
                FingerprintLookup::UniqueRaw { raw: raw_hit }
            }
            n if n > 1 => FingerprintLookup::Ambiguous { count: n },
            _ => {
                // No confirmed hash. Incomplete scans must never report RAW
                // gone; a confirmed hash (handled above) may still resolve.
                if !self.complete {
                    return FingerprintLookup::Incomplete;
                }
                // If no RAW even has this size in a complete scan, the RAW is
                // gone. Size-only RAW hits need a later hash confirm; treat
                // multiple as ambiguous, a single one as a unique candidate
                // the caller must confirm against the NAS (never by re-deleting).
                if raw.is_empty() {
                    let replacement = self
                        .resources
                        .iter()
                        .find(|resource| resource.kind == IndexedResourceKind::Heic);
                    if replacement.is_some() || self.records_scanned > 0 {
                        FingerprintLookup::RawGone { replacement }
                    } else {
                        FingerprintLookup::Absent
                    }
                } else if raw.len() == 1 && raw[0].confirmed_sha256.is_none() {
                    FingerprintLookup::UniqueRaw { raw: raw[0] }
                } else if raw
                    .iter()
                    .any(|resource| resource.confirmed_sha256.is_some())
                {
                    // Confirmed hashes exist but none matched: this size is
                    // occupied by other RAWs, so this NAS DNG is gone/absent
                    // from the zone.
                    FingerprintLookup::RawGone {
                        replacement: self
                            .resources
                            .iter()
                            .find(|resource| resource.kind == IndexedResourceKind::Heic),
                    }
                } else {
                    FingerprintLookup::Ambiguous { count: raw.len() }
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FingerprintLookup<'a> {
    UniqueRaw {
        raw: &'a IndexedResource,
    },
    Coexistence {
        raw: &'a IndexedResource,
        replacement: &'a IndexedResource,
    },
    RawGone {
        replacement: Option<&'a IndexedResource>,
    },
    Absent,
    Ambiguous {
        count: usize,
    },
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReresolveError {
    IncompleteIndex,
    RawStillPresent,
    Ambiguous,
    UnknownAsset,
    NotEligible,
    /// The NAS file no longer matches the proof it was admitted under.
    SourceChanged,
}

/// icloudpd collision names: `IMG_1234.DNG` and `IMG_1234-18877997.DNG` share a stem.
pub fn dng_collision_stem(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    if name.starts_with("._") {
        return None;
    }
    let stem = Path::new(name).file_stem()?.to_str()?.to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(OsStr::to_str)
        .map(|ext| ext.to_ascii_lowercase());
    if ext.as_deref() != Some("dng") {
        return Some(stem);
    }
    if let Some((prefix, suffix)) = stem.rsplit_once('-')
        && !suffix.is_empty()
        && suffix.chars().all(|ch| ch.is_ascii_digit())
    {
        return Some(prefix.to_string());
    }
    Some(stem)
}

/// True when `candidate` is a same-stem suffix duplicate of an already tracked DNG.
pub fn is_same_stem_suffix_dupe(
    candidate: &Path,
    tracked_paths: impl IntoIterator<Item = PathBuf>,
) -> bool {
    let Some(candidate_stem) = dng_collision_stem(candidate) else {
        return false;
    };
    let candidate_name = candidate
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    tracked_paths.into_iter().any(|tracked| {
        let tracked_name = tracked
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if tracked_name == candidate_name {
            return false;
        }
        dng_collision_stem(&tracked).as_deref() == Some(candidate_stem.as_str())
    })
}

/// Index of tracked RAW names by collision stem. `is_same_stem_suffix_dupe`
/// rebuilt and scanned every tracked path for each untracked file (thousands
/// of untracked files times ~12k records, minutes per discovery walk). This
/// answers the same question with one hash lookup.
#[derive(Debug, Default, Clone)]
pub struct TrackedStemIndex {
    names_by_stem: std::collections::HashMap<String, std::collections::HashSet<String>>,
}

impl TrackedStemIndex {
    pub fn from_paths<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Self {
        let mut index = Self::default();
        for path in paths {
            index.insert(path);
        }
        index
    }

    pub fn from_manifest(manifest: &Manifest) -> Self {
        Self::from_paths(
            manifest
                .records()
                .values()
                .map(|record| record.raw_path.as_path()),
        )
    }

    pub fn insert(&mut self, path: &Path) {
        let Some(stem) = dng_collision_stem(path) else {
            return;
        };
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        self.names_by_stem.entry(stem).or_default().insert(name);
    }

    /// Same answer as `is_same_stem_suffix_dupe` over the indexed paths.
    pub fn is_same_stem_suffix_dupe(&self, candidate: &Path) -> bool {
        let Some(stem) = dng_collision_stem(candidate) else {
            return false;
        };
        let candidate_name = candidate
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        self.names_by_stem
            .get(&stem)
            .is_some_and(|names| names.iter().any(|name| *name != candidate_name))
    }
}

pub fn tracked_raw_paths(manifest: &Manifest) -> Vec<PathBuf> {
    manifest
        .records()
        .values()
        .map(|record| record.raw_path.clone())
        .collect()
}

/// Pick a NAS DNG to reuse for an untracked iCloud RAW of this size.
/// Prefers a unique candidate; if several exist, the one under `download_root`.
/// Skips same-stem suffix duplicates. Never deletes from the NAS.
pub fn choose_nas_file_for_untracked_raw(
    candidates: &[PathBuf],
    download_root: &Path,
    tracked_paths: &[PathBuf],
) -> Option<PathBuf> {
    let eligible: Vec<&PathBuf> = candidates
        .iter()
        .filter(|path| !is_same_stem_suffix_dupe(path, tracked_paths.iter().cloned()))
        .collect();
    match eligible.as_slice() {
        [path] => Some((*path).clone()),
        _ => {
            let in_root: Vec<&PathBuf> = eligible
                .iter()
                .copied()
                .filter(|path| path.starts_with(download_root))
                .collect();
            if let [path] = in_root.as_slice() {
                Some((*path).clone())
            } else {
                None
            }
        }
    }
}

/// File next to the zone index that remembers why an untracked iCloud RAW was
/// not admitted. Each entry is an explicit, visible reason with an expiry, so
/// no RAW sits in iCloud unexplained and nothing is re-hashed every scan.
pub const ADMISSION_LEDGER_FILE: &str = "untracked-admission-ledger.json";
/// Reasons that needed NAS hashing are kept this long before a fresh look.
pub const LEDGER_HASHED_TTL_SECONDS: u64 = 72 * 60 * 60;
/// "No NAS copy" is cheap to re-check and a copy may arrive, so look sooner.
pub const LEDGER_NO_COPY_TTL_SECONDS: u64 = 6 * 60 * 60;

pub const REASON_NO_NAS_COPY: &str = "no_nas_copy";
pub const REASON_CONTENT_MATCHES_TRACKED: &str = "content_matches_tracked_photo";
pub const REASON_AMBIGUOUS_CONTENT: &str = "ambiguous_nas_content";
pub const REASON_NAS_COPY_TRACKED: &str = "nas_copy_already_tracked";
pub const REASON_OUTSIDE_LANE_ROOT: &str = "nas_copy_outside_lane_root";
pub const REASON_IDENTICAL_IN_ICLOUD: &str = "identical_content_in_icloud_twice";

pub fn admission_ledger_path(manifest_path: &Path) -> PathBuf {
    fingerprint_index_path(manifest_path).with_file_name(ADMISSION_LEDGER_FILE)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdmissionLedgerEntry {
    pub reason: String,
    pub size_bytes: u64,
    pub decided_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdmissionLedger {
    #[serde(default)]
    pub schema_version: u64,
    #[serde(default)]
    pub entries: BTreeMap<String, AdmissionLedgerEntry>,
}

impl AdmissionLedger {
    /// A missing or unreadable ledger is simply empty: every RAW is looked at
    /// again, which is slower but never unsafe.
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec(self).map_err(std::io::Error::other)?,
        )?;
        std::fs::rename(&tmp, path)
    }

    fn ttl(reason: &str) -> u64 {
        if reason == REASON_NO_NAS_COPY {
            LEDGER_NO_COPY_TTL_SECONDS
        } else {
            LEDGER_HASHED_TTL_SECONDS
        }
    }

    /// The reason a RAW was set aside, while that decision is still current
    /// for the same size.
    pub fn fresh_reason(&self, record_name: &str, size_bytes: u64, now: u64) -> Option<&str> {
        let entry = self.entries.get(record_name)?;
        (entry.size_bytes == size_bytes
            && now.saturating_sub(entry.decided_at_unix_seconds) < Self::ttl(&entry.reason))
        .then_some(entry.reason.as_str())
    }

    pub fn record(&mut self, record_name: &str, size_bytes: u64, reason: &str, now: u64) {
        self.schema_version = 1;
        self.entries.insert(
            record_name.to_string(),
            AdmissionLedgerEntry {
                reason: reason.to_string(),
                size_bytes,
                decided_at_unix_seconds: now,
            },
        );
    }

    /// Forget RAWs that left iCloud or were admitted since.
    pub fn retain_only(&mut self, still_untracked: &BTreeSet<&str>) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|name, _| still_untracked.contains(name.as_str()));
        self.entries.len() != before
    }

    pub fn reason_counts(&self, now: u64) -> BTreeMap<String, u64> {
        let mut counts = BTreeMap::new();
        for (name, entry) in &self.entries {
            if self.fresh_reason(name, entry.size_bytes, now).is_some() {
                *counts.entry(entry.reason.clone()).or_default() += 1;
            }
        }
        counts
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UntrackedNasVerdict {
    /// Exactly one distinct NAS content, not already a tracked photo.
    Admit(PathBuf),
    NoNasCopy,
    /// Every NAS candidate is byte-identical to a photo already tracked.
    ContentMatchesTracked,
    /// More than one distinct NAS content has this size, so the NAS side
    /// cannot say which one is the iCloud RAW. Never guessed.
    AmbiguousContent,
}

/// Decide from the SHA-256 of every NAS file of the iCloud RAW's size. NAS
/// copies with identical bytes count once; the copy under the lane's download
/// root is preferred. The exact iCloud-side byte match still happens later in
/// the resolver, which hashes the downloaded RAW and needs a unique hit.
pub fn decide_untracked_nas_content(
    hashed: &[(PathBuf, String)],
    download_root: &Path,
    tracked_shas: &BTreeSet<String>,
) -> UntrackedNasVerdict {
    if hashed.is_empty() {
        return UntrackedNasVerdict::NoNasCopy;
    }
    let fresh: Vec<&(PathBuf, String)> = hashed
        .iter()
        .filter(|(_, sha)| !tracked_shas.contains(sha))
        .collect();
    if fresh.is_empty() {
        return UntrackedNasVerdict::ContentMatchesTracked;
    }
    let distinct: BTreeSet<&str> = fresh.iter().map(|(_, sha)| sha.as_str()).collect();
    if distinct.len() > 1 {
        return UntrackedNasVerdict::AmbiguousContent;
    }
    let mut paths: Vec<&PathBuf> = fresh.iter().map(|(path, _)| path).collect();
    paths.sort();
    let chosen = paths
        .iter()
        .find(|path| path.starts_with(download_root))
        .or_else(|| paths.first())
        .expect("fresh is non-empty");
    UntrackedNasVerdict::Admit((**chosen).clone())
}

/// SharedSync deletes may run only after this check passes. Never includes
/// owner identifiers or session material in the reason string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedDeleteScopeStatus {
    /// Documented SharedSync setup: database_scope=shared, SharedSync zone, owner bound.
    VerifiedSharedScope,
    /// Existing owner-private path, only when the caller already proved ownership
    /// (owned SharedSync in the private database). Still allowed so a working
    /// lane is not frozen, but is not the preferred setup.
    VerifiedOwnedPrivateSharedSync,
    Blocked,
}

pub fn verify_shared_delete_destination(
    zone_name: &str,
    database_scope: CloudKitDatabaseScope,
    owner_record_name_present: bool,
    owned_private_shared_sync: bool,
) -> SharedDeleteScopeStatus {
    let shared_zone = zone_name.starts_with("SharedSync-");
    if !shared_zone {
        // PrimarySync is not a shared destination; this helper is not a gate for it.
        return SharedDeleteScopeStatus::Blocked;
    }
    if database_scope == CloudKitDatabaseScope::Shared && owner_record_name_present {
        return SharedDeleteScopeStatus::VerifiedSharedScope;
    }
    if owned_private_shared_sync && owner_record_name_present {
        return SharedDeleteScopeStatus::VerifiedOwnedPrivateSharedSync;
    }
    SharedDeleteScopeStatus::Blocked
}

pub fn shared_delete_blocked(status: SharedDeleteScopeStatus) -> bool {
    status == SharedDeleteScopeStatus::Blocked
}

/// What is still in iCloud: every non-deleted asset, including NoAction.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct LeftInIcloudStats {
    pub total: u64,
    pub by_state: BTreeMap<String, u64>,
    pub no_action_incomplete: u64,
    pub no_action_raw_gone: u64,
    /// NoAction rows parked by the stuck sweeper with an explicit reason.
    pub kept_with_reason: u64,
    /// Non-deleted assets minus NoAction rows proven raw_gone.
    pub raws_still_in_icloud: u64,
    pub needs_review: u64,
    pub in_queue: u64,
}

pub fn left_in_icloud_stats(manifest: &Manifest) -> LeftInIcloudStats {
    let mut stats = LeftInIcloudStats::default();
    for record in manifest.records().values() {
        if record.state == State::Deleted {
            continue;
        }
        stats.total = stats.total.saturating_add(1);
        *stats
            .by_state
            .entry(record.state.as_str().to_string())
            .or_default() += 1;
        match record.state {
            State::NoAction if record.proofs.contains_key(RAW_GONE_PROOF) => {
                stats.no_action_raw_gone = stats.no_action_raw_gone.saturating_add(1);
            }
            State::NoAction if record.proofs.contains_key(STUCK_TERMINAL_PROOF) => {
                stats.kept_with_reason = stats.kept_with_reason.saturating_add(1);
            }
            State::NoAction => {
                stats.no_action_incomplete = stats.no_action_incomplete.saturating_add(1);
            }
            State::NeedsReview => {
                stats.needs_review = stats.needs_review.saturating_add(1);
            }
            State::NasVerified
            | State::Converted
            | State::ConversionVerified
            | State::UploadVerified
            | State::DeleteEligible
            | State::DeleteApproved
            | State::Discovered
            | State::Failed => {
                stats.in_queue = stats.in_queue.saturating_add(1);
            }
            State::Deleted => {}
        }
    }
    stats.raws_still_in_icloud = stats.total.saturating_sub(stats.no_action_raw_gone);
    stats
}

pub fn readmit_should_pause(free_bytes: u64) -> bool {
    free_bytes < MIN_FREE_BYTES_FOR_READMIT
}

/// Hard cap so a quiet lane does not re-admit its entire leftover lifecycle
/// budget in one pass (main's budget is 400). Classification is uncapped.
/// Leftover capacity still applies.
pub const MAX_READMIT_PER_SCAN: usize = 32;

/// Why a NoAction row may enter the convert/upload/delete path.
pub fn admission_reason(record: &AssetRecord) -> Option<IncompleteNoActionReason> {
    if record.proofs.contains_key(RAW_GONE_PROOF)
        || record.proofs.contains_key(STUCK_TERMINAL_PROOF)
        || has_confirmed_remote_effect(record)
    {
        return None;
    }
    if record.proofs.contains_key(RAW_PRESENT_PROOF) {
        return Some(IncompleteNoActionReason::RawPresent);
    }
    incomplete_no_action_reason(record)
}

pub fn nas_sha_and_size(record: &AssetRecord) -> Option<(String, u64)> {
    let nas = record.proofs.get("nas")?;
    let sha = nas.get("sha256").and_then(Value::as_str)?.trim();
    if sha.is_empty() {
        return None;
    }
    let size = nas.get("size_bytes").and_then(Value::as_u64)?;
    Some((sha.to_string(), size))
}

pub fn no_action_needs_classification(record: &AssetRecord) -> bool {
    record.state == State::NoAction
        && !record.proofs.contains_key(RAW_GONE_PROOF)
        && nas_sha_and_size(record).is_some()
}

pub fn leftover_no_action_unclassified(manifest: &Manifest) -> bool {
    manifest.records().values().any(|record| {
        no_action_needs_classification(record) && !record.proofs.contains_key(RAW_PRESENT_PROOF)
    })
}

fn already_classified_against(record: &AssetRecord, inventory_sha: &str) -> bool {
    record
        .proofs
        .get(RAW_PRESENT_PROOF)
        .and_then(|proof| proof.get("inventory_sha256"))
        .and_then(Value::as_str)
        == Some(inventory_sha)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClassifyNoActionStats {
    pub considered: u64,
    pub raw_gone: u64,
    pub raw_present: u64,
    pub ambiguous: u64,
    pub skipped: u64,
}

impl ClassifyNoActionStats {
    pub fn changed(&self) -> bool {
        self.raw_gone > 0 || self.raw_present > 0
    }
}

/// Classify every leftover NoAction row against a complete zone index.
/// This step is local and is not capped by `MAX_READMIT_PER_SCAN`.
/// It never deletes and never admits into the lifecycle.
pub fn classify_no_action_against_index(
    manifest: &mut Manifest,
    index: &ZoneFingerprintIndex,
    now_unix_seconds: u64,
) -> ClassifyNoActionStats {
    let mut stats = ClassifyNoActionStats::default();
    if !index.complete {
        return stats;
    }
    let inventory_sha = index.inventory_sha256();
    let asset_ids: Vec<String> = manifest
        .records()
        .iter()
        .filter(|(_, record)| {
            no_action_needs_classification(record)
                && !already_classified_against(record, &inventory_sha)
        })
        .map(|(asset_id, _)| asset_id.clone())
        .collect();
    for asset_id in asset_ids {
        stats.considered = stats.considered.saturating_add(1);
        let Some(record) = manifest.get(&asset_id).ok() else {
            stats.skipped = stats.skipped.saturating_add(1);
            continue;
        };
        let Some((sha, size)) = nas_sha_and_size(record) else {
            stats.skipped = stats.skipped.saturating_add(1);
            continue;
        };
        match index.lookup_raw(&sha, size) {
            FingerprintLookup::RawGone { .. } | FingerprintLookup::Absent => {
                if mark_raw_gone_after_complete_scan(
                    manifest,
                    &asset_id,
                    index,
                    &sha,
                    size,
                    now_unix_seconds,
                )
                .is_ok()
                {
                    stats.raw_gone = stats.raw_gone.saturating_add(1);
                } else {
                    stats.skipped = stats.skipped.saturating_add(1);
                }
            }
            FingerprintLookup::UniqueRaw { raw } => {
                let evidence = RawPresentEvidence {
                    record_name: raw.record_name.as_str(),
                    size_bytes: raw.size_bytes,
                    confirmed: raw
                        .confirmed_sha256
                        .as_deref()
                        .is_some_and(|value| value == sha),
                    coexistence: false,
                };
                if record_raw_present(manifest, &asset_id, index, evidence, now_unix_seconds)
                    .is_ok()
                {
                    stats.raw_present = stats.raw_present.saturating_add(1);
                } else {
                    stats.skipped = stats.skipped.saturating_add(1);
                }
            }
            FingerprintLookup::Coexistence { raw, .. } => {
                let evidence = RawPresentEvidence {
                    record_name: raw.record_name.as_str(),
                    size_bytes: raw.size_bytes,
                    confirmed: raw
                        .confirmed_sha256
                        .as_deref()
                        .is_some_and(|value| value == sha),
                    coexistence: true,
                };
                if record_raw_present(manifest, &asset_id, index, evidence, now_unix_seconds)
                    .is_ok()
                {
                    stats.raw_present = stats.raw_present.saturating_add(1);
                } else {
                    stats.skipped = stats.skipped.saturating_add(1);
                }
            }
            FingerprintLookup::Ambiguous { .. } => {
                stats.ambiguous = stats.ambiguous.saturating_add(1);
            }
            FingerprintLookup::Incomplete => {
                stats.skipped = stats.skipped.saturating_add(1);
            }
        }
    }
    stats
}

struct RawPresentEvidence<'a> {
    record_name: &'a str,
    size_bytes: u64,
    confirmed: bool,
    coexistence: bool,
}

fn record_raw_present(
    manifest: &mut Manifest,
    asset_id: &str,
    index: &ZoneFingerprintIndex,
    evidence: RawPresentEvidence<'_>,
    now_unix_seconds: u64,
) -> Result<(), ManifestError> {
    let record = manifest
        .records_mut_for_reresolve(asset_id)
        .ok_or_else(|| ManifestError::UnknownAsset {
            asset_id: asset_id.to_string(),
        })?;
    if record.state != State::NoAction || record.proofs.contains_key(RAW_GONE_PROOF) {
        return Err(ManifestError::InvalidTransition {
            asset_id: asset_id.to_string(),
            from: record.state,
            to: State::NoAction,
        });
    }
    record.updated_at = crate::manifest::current_timestamp();
    record.proofs.insert(
        RAW_PRESENT_PROOF.to_string(),
        json!({
            "schema_version": 1,
            "marked_at_unix_seconds": now_unix_seconds,
            "index_complete": true,
            "records_scanned": index.records_scanned,
            "inventory_sha256": index.inventory_sha256(),
            "icloud_record_present": true,
            "size_bytes": evidence.size_bytes,
            "hash_confirmed": evidence.confirmed,
            "coexistence": evidence.coexistence,
            "record_name": evidence.record_name,
        }),
    );
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedZoneFingerprintIndex {
    schema_version: u64,
    scanned_at_unix_seconds: u64,
    inventory_sha256: String,
    index: ZoneFingerprintIndex,
}

pub fn fingerprint_index_path(manifest_path: &Path) -> PathBuf {
    manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("zone-fingerprint-index.json")
}

pub fn load_fresh_fingerprint_index(
    path: &Path,
    now_unix_seconds: u64,
) -> Option<ZoneFingerprintIndex> {
    let raw = std::fs::read_to_string(path).ok()?;
    let persisted: PersistedZoneFingerprintIndex = serde_json::from_str(&raw).ok()?;
    if persisted.schema_version != 1 {
        return None;
    }
    if !persisted.index.complete || persisted.index.records_scanned == 0 {
        return None;
    }
    if now_unix_seconds.saturating_sub(persisted.scanned_at_unix_seconds) > INDEX_MAX_AGE_SECONDS {
        return None;
    }
    if persisted.inventory_sha256 != persisted.index.inventory_sha256() {
        return None;
    }
    Some(persisted.index)
}

pub fn save_fingerprint_index(
    path: &Path,
    index: &ZoneFingerprintIndex,
    scanned_at_unix_seconds: u64,
) -> Result<(), String> {
    if !index.complete {
        return Err("refusing to persist an incomplete fingerprint index".to_string());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let persisted = PersistedZoneFingerprintIndex {
        schema_version: 1,
        scanned_at_unix_seconds,
        inventory_sha256: index.inventory_sha256(),
        index: index.clone(),
    };
    let body = serde_json::to_vec_pretty(&persisted).map_err(|error| error.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body).map_err(|error| error.to_string())?;
    std::fs::rename(&tmp, path).map_err(|error| error.to_string())
}

/// Bounded set of classified RAW-present NoAction ids that may be re-admitted
/// this pass. Classification itself is not limited by this cap.
pub fn select_readmit_batch(manifest: &Manifest, capacity: usize, free_bytes: u64) -> Vec<&str> {
    if capacity == 0 || readmit_should_pause(free_bytes) {
        return Vec::new();
    }
    let limit = capacity.min(MAX_READMIT_PER_SCAN);
    let mut selected = Vec::new();
    for (asset_id, record) in manifest.records() {
        if selected.len() >= limit {
            break;
        }
        if record.state == State::NoAction
            && record.proofs.contains_key(RAW_PRESENT_PROOF)
            && admission_reason(record).is_some()
            && !recheck_attempts_exhausted(record)
        {
            selected.push(asset_id.as_str());
        }
    }
    selected
}

/// An unknown-outcome delete must be re-queried. This helper never says "resend".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownDeleteOutcomeAction {
    RecordDeleted,
    StillPresentReverify,
    StayHeld,
}

pub fn unknown_delete_follow_up(
    icloud_still_has_original: Option<bool>,
) -> UnknownDeleteOutcomeAction {
    match icloud_still_has_original {
        Some(false) => UnknownDeleteOutcomeAction::RecordDeleted,
        Some(true) => UnknownDeleteOutcomeAction::StillPresentReverify,
        None => UnknownDeleteOutcomeAction::StayHeld,
    }
}

/// Whether a re-resolved NoAction/held photo may enter the normal delete path.
/// The actual delete still needs every typestate check and DeleteAuthorized.
pub fn may_enter_normal_delete_path(
    fingerprint: &FingerprintLookup<'_>,
    all_existing_checks_passed: bool,
    unknown_delete_outcome: Option<UnknownDeleteOutcomeAction>,
) -> bool {
    if !all_existing_checks_passed {
        return false;
    }
    if matches!(
        unknown_delete_outcome,
        Some(UnknownDeleteOutcomeAction::StayHeld)
            | Some(UnknownDeleteOutcomeAction::RecordDeleted)
    ) {
        return false;
    }
    match fingerprint {
        FingerprintLookup::UniqueRaw { raw } => raw
            .confirmed_sha256
            .as_ref()
            .is_some_and(|sha| !sha.is_empty()),
        FingerprintLookup::Coexistence { raw, .. } => raw
            .confirmed_sha256
            .as_ref()
            .is_some_and(|sha| !sha.is_empty()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::AssetRecord;
    use serde_json::json;

    fn no_action_record(
        disposition: &str,
        records_scanned: u64,
        raw_resources: u64,
    ) -> AssetRecord {
        let mut record = AssetRecord::new("raw-test", "/library/IMG_0001.DNG");
        record.state = State::NoAction;
        record.proofs.insert(
            "nas".to_string(),
            json!({"sha256": "abc", "size_bytes": 10, "relative_path": "IMG_0001.DNG"}),
        );
        record.proofs.insert(
            "original_asset_resolution".to_string(),
            json!({
                "disposition": disposition,
                "inventory": {"records_scanned": records_scanned, "resolver_version": "v", "sha256": "0".repeat(64)},
                "observations": {
                    "date_candidates": if disposition == "no_date_candidate" { 0 } else { 1 },
                    "raw_resources": raw_resources,
                    "raw_hash_matches": 0,
                    "replacement_resource_matches": if disposition == "replacement_present" { 1 } else { 0 }
                }
            }),
        );
        record
    }

    #[test]
    fn empty_scans_are_not_terminal() {
        let record = no_action_record("no_date_candidate", 0, 0);
        assert_eq!(
            incomplete_no_action_reason(&record),
            Some(IncompleteNoActionReason::EmptyScan)
        );
        assert!(no_action_is_incomplete(&record));
    }

    #[test]
    fn heic_only_window_is_incomplete() {
        let record = no_action_record("no_raw_resource", 28, 0);
        assert_eq!(
            incomplete_no_action_reason(&record),
            Some(IncompleteNoActionReason::HeicOnlyWindow)
        );
        let replacement = no_action_record("replacement_present", 1607, 0);
        assert_eq!(
            incomplete_no_action_reason(&replacement),
            Some(IncompleteNoActionReason::HeicOnlyWindow)
        );
    }

    #[test]
    fn coexistence_is_incomplete() {
        let record = no_action_record("coexistence", 2817, 1);
        assert_eq!(
            incomplete_no_action_reason(&record),
            Some(IncompleteNoActionReason::Coexistence)
        );
    }

    #[test]
    fn raw_gone_proof_is_settled() {
        let mut record = no_action_record("no_raw_resource", 28, 0);
        record
            .proofs
            .insert(RAW_GONE_PROOF.to_string(), json!({"schema_version": 1}));
        assert_eq!(incomplete_no_action_reason(&record), None);
    }

    #[test]
    fn readmit_moves_incomplete_no_action_to_nas_verified() {
        let mut manifest = Manifest::new();
        let mut record = no_action_record("no_date_candidate", 0, 0);
        record.updated_at = "1.000000000Z".to_string();
        let original_updated_at = record.updated_at.clone();
        manifest.upsert(record);
        let reason = readmit_incomplete_no_action(&mut manifest, "raw-test", 1).unwrap();
        assert_eq!(reason, IncompleteNoActionReason::EmptyScan);
        let record = manifest.get("raw-test").unwrap();
        assert_eq!(record.state, State::NasVerified);
        assert_ne!(
            record.updated_at, original_updated_at,
            "readmit must stamp a newer updated_at so the durable CAS accepts the write"
        );
        assert!(record.updated_at > original_updated_at);
        assert_eq!(reresolve_attempts(record), 1);
        assert!(
            record
                .proofs
                .contains_key("prior_original_asset_resolution")
        );
        assert!(!record.proofs.contains_key("original_asset"));
        assert!(
            !record.proofs.contains_key("original_asset_resolution"),
            "the archived resolution must not stay on the readmitted record"
        );
    }

    #[test]
    fn repair_removes_only_the_exact_stale_copy_on_readmitted_records() {
        let mut manifest = Manifest::new();
        let resolution = json!({"schema_version": 1, "disposition": "no_action"});
        let readmitted = |id: &str| {
            let mut record =
                AssetRecord::new(id.to_string(), PathBuf::from(format!("/n/{id}.DNG")));
            record.state = State::NasVerified;
            record.updated_at = "1.000000000Z".to_string();
            record.proofs.insert(
                RERESOLVE_ADMISSION_PROOF.to_string(),
                json!({"schema_version": 1}),
            );
            record
                .proofs
                .insert("original_asset_resolution".to_string(), resolution.clone());
            record.proofs.insert(
                "prior_original_asset_resolution".to_string(),
                resolution.clone(),
            );
            record
        };
        manifest.upsert(readmitted("raw-stale"));
        let mut differs = readmitted("raw-differs");
        differs.proofs.insert(
            "original_asset_resolution".to_string(),
            json!({"schema_version": 1, "disposition": "exact_original"}),
        );
        manifest.upsert(differs);
        let mut deleting = readmitted("raw-deleting");
        deleting
            .proofs
            .insert("delete_eligibility".to_string(), json!({}));
        manifest.upsert(deleting);
        let mut no_action = readmitted("raw-no-action");
        no_action.state = State::NoAction;
        manifest.upsert(no_action);

        let repaired = repair_stale_readmit_resolution(&mut manifest);
        assert_eq!(repaired, vec!["raw-stale".to_string()]);
        let fixed = manifest.get("raw-stale").unwrap();
        assert!(!fixed.proofs.contains_key("original_asset_resolution"));
        assert!(fixed.proofs.contains_key("prior_original_asset_resolution"));
        assert!(fixed.updated_at.as_str() > "1.000000000Z");
        for untouched in ["raw-differs", "raw-deleting", "raw-no-action"] {
            assert!(
                manifest
                    .get(untouched)
                    .unwrap()
                    .proofs
                    .contains_key("original_asset_resolution"),
                "{untouched} must be left alone"
            );
        }
        assert!(repair_stale_readmit_resolution(&mut manifest).is_empty());
    }

    #[test]
    fn readmit_archives_old_conversion_proofs_and_refuses_confirmed_uploads() {
        let mut manifest = Manifest::new();
        let mut record = no_action_record("no_date_candidate", 0, 0);
        record
            .proofs
            .insert("conversion".to_string(), json!({"c": 1}));
        record
            .proofs
            .insert("conversion_performance".to_string(), json!({"p": 1}));
        manifest.upsert(record);
        readmit_incomplete_no_action(&mut manifest, "raw-test", 1).unwrap();
        let record = manifest.get("raw-test").unwrap();
        assert_eq!(record.state, State::NasVerified);
        assert!(!record.proofs.contains_key("conversion"));
        assert!(!record.proofs.contains_key("conversion_performance"));
        assert_eq!(record.proofs["prior_conversion"]["c"], 1);

        let mut uploaded = no_action_record("no_date_candidate", 0, 0);
        uploaded.asset_id = "raw-uploaded".to_string();
        uploaded.proofs.insert("upload".to_string(), json!({}));
        manifest.upsert(uploaded);
        assert!(readmit_incomplete_no_action(&mut manifest, "raw-uploaded", 1).is_err());
        assert_eq!(manifest.get("raw-uploaded").unwrap().state, State::NoAction);
    }

    #[test]
    fn stale_source_age_proofs_refresh_only_for_the_same_nas_bytes() {
        let floor = 30 * 86_400;
        let old_nas = json!({
            "canonical_path": "/n/a.DNG", "relative_path": "a.DNG", "size_bytes": 10,
            "modified_unix_seconds": 100, "age_seconds": 86_400, "sha256": "ab".repeat(32)
        });
        let mut manifest = Manifest::new();
        let make = |id: &str, state: State, min_age: u64| {
            let mut record =
                AssetRecord::new(id.to_string(), PathBuf::from(format!("/n/{id}.DNG")));
            record.state = state;
            record.updated_at = "1.000000000Z".to_string();
            let mut nas = old_nas.clone();
            nas["canonical_path"] = json!(format!("/n/{id}.DNG"));
            record.proofs.insert("nas".to_string(), nas);
            record.proofs.insert(
                "source_age".to_string(),
                json!({"source_captured_unix_seconds": 100, "verified_at_unix_seconds": 86_600, "min_age_seconds": min_age}),
            );
            record
        };
        manifest.upsert(make("raw-nas", State::NasVerified, 86_400));
        let mut held = make("raw-held", State::NeedsReview, 86_400);
        held.proofs
            .insert("single_asset_check_hold".to_string(), json!({}));
        held.failures.push(
            serde_json::from_value(json!({
                "stage": "original_asset_resolve",
                "message": "original asset resolution source for raw-held is invalid: NAS and source-age proofs are inconsistent",
                "recorded_at": "1.000000000Z"
            }))
            .unwrap(),
        );
        manifest.upsert(held);
        manifest.upsert(make("raw-current", State::NasVerified, floor));
        let mut uploaded = make("raw-uploaded", State::NasVerified, 86_400);
        uploaded.proofs.insert("upload".to_string(), json!({}));
        manifest.upsert(uploaded);
        let mut other = make("raw-other", State::NeedsReview, 86_400);
        other.failures.push(
            serde_json::from_value(json!({
                "stage": "heic_verify", "message": "visual check failed", "recorded_at": "1.000000000Z"
            }))
            .unwrap(),
        );
        manifest.upsert(other);

        let mut found = stale_source_age_candidates(&manifest, floor);
        found.sort();
        assert_eq!(found, vec!["raw-held".to_string(), "raw-nas".to_string()]);

        let fresh = |id: &str, sha: &str| {
            json!({
                "canonical_path": format!("/n/{id}.DNG"), "relative_path": "a.DNG", "size_bytes": 10,
                "modified_unix_seconds": 100, "age_seconds": 40 * 86_400, "sha256": sha
            })
        };
        let new_age = json!({"source_captured_unix_seconds": 100, "verified_at_unix_seconds": 9_000_000, "min_age_seconds": floor});
        // Different bytes on the NAS: refused, nothing changes.
        assert!(matches!(
            refresh_source_age_proofs(
                &mut manifest,
                "raw-nas",
                fresh("raw-nas", &"cd".repeat(32)),
                new_age.clone()
            ),
            Err(ReresolveError::SourceChanged)
        ));
        assert_eq!(
            manifest.get("raw-nas").unwrap().proofs["source_age"]["min_age_seconds"],
            86_400
        );
        // Unchanged bytes: refreshed, held photo returns to nas_verified.
        for id in ["raw-nas", "raw-held"] {
            refresh_source_age_proofs(
                &mut manifest,
                id,
                fresh(id, &"ab".repeat(32)),
                new_age.clone(),
            )
            .unwrap();
            let record = manifest.get(id).unwrap();
            assert_eq!(record.state, State::NasVerified, "{id}");
            assert_eq!(record.proofs["source_age"]["min_age_seconds"], floor);
            assert!(record.proofs.contains_key("prior_source_age"));
            assert!(record.failures.is_empty());
            assert!(!record.proofs.contains_key("single_asset_check_hold"));
        }
        // Confirmed-effect photos are never touched.
        assert!(matches!(
            refresh_source_age_proofs(
                &mut manifest,
                "raw-uploaded",
                fresh("raw-uploaded", &"ab".repeat(32)),
                new_age
            ),
            Err(ReresolveError::NotEligible)
        ));
        assert!(stale_source_age_candidates(&manifest, floor).is_empty());
    }

    #[test]
    fn untracked_nas_content_decision_never_guesses() {
        let root = Path::new("/n/lane");
        let h = |p: &str, sha: &str| (PathBuf::from(p), sha.to_string());
        let none = BTreeSet::new();
        assert_eq!(
            decide_untracked_nas_content(&[], root, &none),
            UntrackedNasVerdict::NoNasCopy
        );
        // One content: admitted.
        assert_eq!(
            decide_untracked_nas_content(&[h("/n/lane/a.DNG", "aa")], root, &none),
            UntrackedNasVerdict::Admit(PathBuf::from("/n/lane/a.DNG"))
        );
        // Byte-identical NAS copies count once; the lane copy wins.
        assert_eq!(
            decide_untracked_nas_content(
                &[h("/n/other/a.DNG", "aa"), h("/n/lane/a-9.DNG", "aa")],
                root,
                &none
            ),
            UntrackedNasVerdict::Admit(PathBuf::from("/n/lane/a-9.DNG"))
        );
        // Two different contents of the same size: ambiguous, not guessed.
        assert_eq!(
            decide_untracked_nas_content(
                &[h("/n/lane/a.DNG", "aa"), h("/n/lane/b.DNG", "bb")],
                root,
                &none
            ),
            UntrackedNasVerdict::AmbiguousContent
        );
        // Bytes already tracked: not admitted again; a different one still is.
        let tracked: BTreeSet<String> = ["aa".to_string()].into();
        assert_eq!(
            decide_untracked_nas_content(&[h("/n/lane/a.DNG", "aa")], root, &tracked),
            UntrackedNasVerdict::ContentMatchesTracked
        );
        assert_eq!(
            decide_untracked_nas_content(
                &[h("/n/lane/a.DNG", "aa"), h("/n/lane/b.DNG", "bb")],
                root,
                &tracked
            ),
            UntrackedNasVerdict::Admit(PathBuf::from("/n/lane/b.DNG"))
        );
    }

    #[test]
    fn admission_ledger_expires_and_forgets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(ADMISSION_LEDGER_FILE);
        let mut ledger = AdmissionLedger::load(&path);
        assert!(ledger.entries.is_empty());
        ledger.record("rec-a", 10, REASON_AMBIGUOUS_CONTENT, 1_000);
        ledger.record("rec-b", 20, REASON_NO_NAS_COPY, 1_000);
        ledger.save(&path).unwrap();
        let ledger = AdmissionLedger::load(&path);
        assert_eq!(
            ledger.fresh_reason("rec-a", 10, 2_000),
            Some(REASON_AMBIGUOUS_CONTENT)
        );
        // A different size is a different photo.
        assert_eq!(ledger.fresh_reason("rec-a", 11, 2_000), None);
        // "no copy" is looked at again sooner than hashed reasons.
        let later = 1_000 + LEDGER_NO_COPY_TTL_SECONDS + 1;
        assert_eq!(ledger.fresh_reason("rec-b", 20, later), None);
        assert_eq!(
            ledger.fresh_reason("rec-a", 10, later),
            Some(REASON_AMBIGUOUS_CONTENT)
        );
        assert_eq!(
            ledger.fresh_reason("rec-a", 10, 1_000 + LEDGER_HASHED_TTL_SECONDS + 1),
            None
        );
        assert_eq!(ledger.reason_counts(2_000).len(), 2);
        let mut ledger = ledger;
        let keep: BTreeSet<&str> = ["rec-a"].into();
        assert!(ledger.retain_only(&keep));
        assert!(ledger.entries.contains_key("rec-a") && !ledger.entries.contains_key("rec-b"));
    }

    #[test]
    fn history_state_mismatch_repair_fixes_held_and_stale_readmits_only() {
        let mut manifest = Manifest::new();
        let readmitted = |id: &str, state: State| {
            let mut record =
                AssetRecord::new(id.to_string(), PathBuf::from(format!("/n/{id}.DNG")));
            record.state = state;
            record.updated_at = "1.000000000Z".to_string();
            record.proofs.insert(
                RERESOLVE_ADMISSION_PROOF.to_string(),
                json!({"schema_version": 1}),
            );
            record
                .proofs
                .insert("conversion".to_string(), json!({"c": 1}));
            record
                .proofs
                .insert("conversion_performance".to_string(), json!({"p": 1}));
            record
        };
        manifest.upsert(readmitted("raw-nas", State::NasVerified));
        let mut held = readmitted("raw-held", State::NeedsReview);
        held.proofs
            .insert("single_asset_check_hold".to_string(), json!({}));
        held.failures.push(
            serde_json::from_value(json!({
                "stage": "original_asset_resolve",
                "message": "original asset resolution source for raw-held is invalid: state does not match the lifecycle proof chain",
                "recorded_at": "1.000000000Z"
            }))
            .unwrap(),
        );
        manifest.upsert(held);
        let mut other_failure = readmitted("raw-other", State::NeedsReview);
        other_failure.failures.push(
            serde_json::from_value(json!({
                "stage": "heic_verify",
                "message": "visual check failed",
                "recorded_at": "1.000000000Z"
            }))
            .unwrap(),
        );
        manifest.upsert(other_failure);
        let mut uploaded = readmitted("raw-uploaded", State::NasVerified);
        uploaded.proofs.insert("upload".to_string(), json!({}));
        manifest.upsert(uploaded);

        let mut repaired = repair_history_state_mismatch(&mut manifest);
        repaired.sort();
        assert_eq!(
            repaired,
            vec!["raw-held".to_string(), "raw-nas".to_string()]
        );
        for id in ["raw-held", "raw-nas"] {
            let fixed = manifest.get(id).unwrap();
            assert_eq!(fixed.state, State::NasVerified, "{id}");
            assert!(!fixed.proofs.contains_key("conversion"), "{id}");
            assert!(fixed.proofs.contains_key("prior_conversion"), "{id}");
            assert!(
                !fixed.proofs.contains_key("single_asset_check_hold"),
                "{id}"
            );
            assert!(fixed.failures.is_empty(), "{id}");
        }
        assert!(
            manifest
                .get("raw-held")
                .unwrap()
                .proofs
                .contains_key("prior_failures")
        );
        assert_eq!(manifest.get("raw-other").unwrap().state, State::NeedsReview);
        assert!(
            manifest
                .get("raw-uploaded")
                .unwrap()
                .proofs
                .contains_key("conversion")
        );
        assert!(repair_history_state_mismatch(&mut manifest).is_empty());
    }

    #[test]
    fn stuck_terminal_photos_are_counted_as_kept_not_incomplete() {
        let mut manifest = Manifest::new();
        let mut kept = no_action_record("coexistence", 10, 1);
        kept.proofs
            .insert(STUCK_TERMINAL_PROOF.to_string(), json!({"reason": "x"}));
        manifest.upsert(kept);
        let stats = left_in_icloud_stats(&manifest);
        assert_eq!(stats.kept_with_reason, 1);
        assert_eq!(stats.no_action_incomplete, 0);
        assert_eq!(stats.raws_still_in_icloud, 1);
    }

    #[test]
    fn readmit_refuses_settled_raw_gone() {
        let mut manifest = Manifest::new();
        let mut record = no_action_record("no_raw_resource", 28, 0);
        record
            .proofs
            .insert(RAW_GONE_PROOF.to_string(), json!({"schema_version": 1}));
        manifest.upsert(record);
        assert!(readmit_incomplete_no_action(&mut manifest, "raw-test", 1).is_err());
        assert_eq!(manifest.get("raw-test").unwrap().state, State::NoAction);
    }

    #[test]
    fn readmit_stops_after_attempt_cap() {
        let mut manifest = Manifest::new();
        let mut record = no_action_record("no_date_candidate", 2, 0);
        record.proofs.insert(
            RERESOLVE_ADMISSION_PROOF.to_string(),
            json!({"attempts": RECHECK_ATTEMPT_CAP, "reason": "no_date_candidate"}),
        );
        manifest.upsert(record);
        assert!(readmit_incomplete_no_action(&mut manifest, "raw-test", 1).is_err());
        assert_eq!(manifest.get("raw-test").unwrap().state, State::NoAction);
    }

    fn raw_resource(name: &str, size: u64, sha: Option<&str>) -> IndexedResource {
        IndexedResource {
            record_name: name.to_string(),
            record_change_tag: "tag".to_string(),
            size_bytes: size,
            kind: IndexedResourceKind::Raw,
            confirmed_sha256: sha.map(str::to_string),
            file_checksum: None,
        }
    }

    fn heic_resource(name: &str, size: u64, sha: Option<&str>) -> IndexedResource {
        IndexedResource {
            record_name: name.to_string(),
            record_change_tag: "tag".to_string(),
            size_bytes: size,
            kind: IndexedResourceKind::Heic,
            confirmed_sha256: sha.map(str::to_string),
            file_checksum: None,
        }
    }

    #[test]
    fn truly_gone_raws_are_marked_not_deleted() {
        let index =
            ZoneFingerprintIndex::new_complete(vec![heic_resource("heic-1", 1_000, Some("heic"))]);
        let mut manifest = Manifest::new();
        let mut record = no_action_record("no_raw_resource", 28, 0);
        record.state = State::NasVerified;
        manifest.upsert(record);
        mark_raw_gone_after_complete_scan(&mut manifest, "raw-test", &index, "abc", 10, 9).unwrap();
        let record = manifest.get("raw-test").unwrap();
        assert_eq!(record.state, State::NoAction);
        assert!(record.proofs.contains_key(RAW_GONE_PROOF));
        assert!(!record.proofs.contains_key("delete"));
        assert!(!record.proofs.contains_key("delete_approval"));
    }

    #[test]
    fn incomplete_index_does_not_mark_raw_gone() {
        let index = ZoneFingerprintIndex::incomplete(vec![]);
        let mut manifest = Manifest::new();
        manifest.upsert(no_action_record("no_date_candidate", 0, 0));
        assert_eq!(
            mark_raw_gone_after_complete_scan(&mut manifest, "raw-test", &index, "abc", 10, 9),
            Err(ReresolveError::IncompleteIndex)
        );
        assert!(
            !manifest
                .get("raw-test")
                .unwrap()
                .proofs
                .contains_key(RAW_GONE_PROOF)
        );
    }

    #[test]
    fn reresolved_photo_enters_delete_path_only_after_full_pass() {
        let raw = raw_resource("raw-1", 10, Some("abc"));
        let index = ZoneFingerprintIndex::new_complete(vec![raw.clone()]);
        let lookup = index.lookup_raw("abc", 10);
        assert!(!may_enter_normal_delete_path(&lookup, false, None));
        assert!(may_enter_normal_delete_path(&lookup, true, None));
        assert!(!may_enter_normal_delete_path(
            &lookup,
            true,
            Some(UnknownDeleteOutcomeAction::StayHeld)
        ));
        assert!(!may_enter_normal_delete_path(
            &lookup,
            true,
            Some(UnknownDeleteOutcomeAction::RecordDeleted)
        ));
        let gone = ZoneFingerprintIndex::new_complete(vec![heic_resource("h", 1, None)]);
        assert!(!may_enter_normal_delete_path(
            &gone.lookup_raw("abc", 10),
            true,
            None
        ));
    }

    #[test]
    fn stem_index_matches_the_linear_suffix_dupe_check() {
        let tracked = vec![
            PathBuf::from("/library/IMG_1234.DNG"),
            PathBuf::from("/library/IMG_9999-111.DNG"),
            PathBuf::from("/library/._IMG_7777.DNG"),
            PathBuf::from("/library/shot.CR2"),
        ];
        let index = TrackedStemIndex::from_paths(tracked.iter().map(PathBuf::as_path));
        for candidate in [
            "/library/IMG_1234-18877997.DNG",
            "/library/IMG_1234.DNG",
            "/library/IMG_5555.DNG",
            "/library/IMG_9999.DNG",
            "/library/IMG_9999-111.DNG",
            "/library/IMG_9999-222.DNG",
            "/library/._IMG_7777-5.DNG",
            "/library/shot-9.CR2",
            "/library/SHOT.cr2",
        ] {
            assert_eq!(
                index.is_same_stem_suffix_dupe(Path::new(candidate)),
                is_same_stem_suffix_dupe(Path::new(candidate), tracked.clone()),
                "{candidate}"
            );
        }
        let mut grown = TrackedStemIndex::default();
        assert!(!grown.is_same_stem_suffix_dupe(Path::new("/library/A-5.DNG")));
        grown.insert(Path::new("/library/A.DNG"));
        assert!(grown.is_same_stem_suffix_dupe(Path::new("/library/A-5.DNG")));
        assert!(!grown.is_same_stem_suffix_dupe(Path::new("/library/A.DNG")));
    }

    #[test]
    fn suffix_dupes_are_not_double_converted() {
        let tracked = vec![
            PathBuf::from("/library/IMG_1234.DNG"),
            PathBuf::from("/library/IMG_9999-111.DNG"),
        ];
        assert!(is_same_stem_suffix_dupe(
            Path::new("/library/IMG_1234-18877997.DNG"),
            tracked.clone()
        ));
        assert!(!is_same_stem_suffix_dupe(
            Path::new("/library/IMG_1234.DNG"),
            tracked.clone()
        ));
        assert!(!is_same_stem_suffix_dupe(
            Path::new("/library/IMG_5555.DNG"),
            tracked
        ));
    }

    #[test]
    fn shared_deletes_are_blocked_until_scope_is_verified() {
        assert!(shared_delete_blocked(verify_shared_delete_destination(
            "SharedSync-family",
            CloudKitDatabaseScope::Private,
            false,
            false,
        )));
        assert_eq!(
            verify_shared_delete_destination(
                "SharedSync-family",
                CloudKitDatabaseScope::Shared,
                true,
                false,
            ),
            SharedDeleteScopeStatus::VerifiedSharedScope
        );
        assert!(!shared_delete_blocked(
            SharedDeleteScopeStatus::VerifiedSharedScope
        ));
        assert_eq!(
            verify_shared_delete_destination(
                "SharedSync-family",
                CloudKitDatabaseScope::Private,
                true,
                true,
            ),
            SharedDeleteScopeStatus::VerifiedOwnedPrivateSharedSync
        );
        assert!(shared_delete_blocked(verify_shared_delete_destination(
            "PrimarySync",
            CloudKitDatabaseScope::Private,
            false,
            false,
        )));
    }

    #[test]
    fn leftover_stats_include_no_action() {
        let mut manifest = Manifest::new();
        manifest.upsert(no_action_record("no_date_candidate", 0, 0));
        let mut deleted = AssetRecord::new("gone", "/library/IMG_0002.DNG");
        deleted.state = State::Deleted;
        manifest.upsert(deleted);
        let mut queued = AssetRecord::new("q", "/library/IMG_0003.DNG");
        queued.state = State::NasVerified;
        manifest.upsert(queued);
        let stats = left_in_icloud_stats(&manifest);
        assert_eq!(stats.total, 2);
        assert_eq!(stats.no_action_incomplete, 1);
        assert_eq!(stats.raws_still_in_icloud, 2);
        assert_eq!(stats.in_queue, 1);
        assert_eq!(stats.by_state.get("no_action").copied(), Some(1));
    }

    #[test]
    fn unknown_delete_is_never_resent_blindly() {
        assert_eq!(
            unknown_delete_follow_up(None),
            UnknownDeleteOutcomeAction::StayHeld
        );
        assert_eq!(
            unknown_delete_follow_up(Some(false)),
            UnknownDeleteOutcomeAction::RecordDeleted
        );
        assert_eq!(
            unknown_delete_follow_up(Some(true)),
            UnknownDeleteOutcomeAction::StillPresentReverify
        );
    }

    #[test]
    fn readmit_pauses_below_disk_floor() {
        assert!(readmit_should_pause(MIN_FREE_BYTES_FOR_READMIT - 1));
        assert!(!readmit_should_pause(MIN_FREE_BYTES_FOR_READMIT));
        let mut manifest = Manifest::new();
        let mut record = no_action_record("no_date_candidate", 0, 0);
        record
            .proofs
            .insert(RAW_PRESENT_PROOF.to_string(), json!({"schema_version": 1}));
        manifest.upsert(record);
        assert!(select_readmit_batch(&manifest, 10, MIN_FREE_BYTES_FOR_READMIT - 1).is_empty());
        assert_eq!(
            select_readmit_batch(&manifest, 10, MIN_FREE_BYTES_FOR_READMIT).len(),
            1
        );
    }

    #[test]
    fn readmit_batch_is_capped_below_lifecycle_capacity() {
        let mut manifest = Manifest::new();
        for index in 0..(MAX_READMIT_PER_SCAN + 8) {
            let mut record = no_action_record("no_date_candidate", 0, 0);
            record.asset_id = format!("raw-{index:04}");
            record.raw_path = format!("/nas/{index}.dng").into();
            record
                .proofs
                .insert(RAW_PRESENT_PROOF.to_string(), json!({"schema_version": 1}));
            manifest.upsert(record);
        }
        assert_eq!(
            select_readmit_batch(&manifest, 400, MIN_FREE_BYTES_FOR_READMIT).len(),
            MAX_READMIT_PER_SCAN
        );
    }

    #[test]
    fn incomplete_index_can_resolve_confirmed_hash_but_never_raw_gone() {
        let mut index = ZoneFingerprintIndex::from_scanned(
            false,
            2,
            vec![raw_resource("asset-1", 100, Some("abc"))],
        );
        match index.lookup_raw("abc", 100) {
            FingerprintLookup::UniqueRaw { raw } => {
                assert_eq!(raw.record_name, "asset-1");
            }
            other => panic!("expected unique confirmed raw, got {other:?}"),
        }
        assert_eq!(
            index.lookup_raw("missing", 100),
            FingerprintLookup::Incomplete
        );
        index.complete = true;
        assert!(matches!(
            index.lookup_raw("missing", 100),
            FingerprintLookup::RawGone { .. }
        ));
    }

    #[test]
    fn classify_batch_is_not_capped_by_readmit_limit() {
        let mut manifest = Manifest::new();
        let mut resources = vec![heic_resource("heic-1", 5, None)];
        for index in 0..(MAX_READMIT_PER_SCAN + 16) {
            let mut record = no_action_record("no_raw_resource", 28, 0);
            record.asset_id = format!("raw-gone-{index:04}");
            record.raw_path = format!("/nas/gone-{index}.dng").into();
            record.proofs.insert(
                "nas".to_string(),
                json!({"sha256": format!("gone{index:04}"), "size_bytes": 1000 + index as u64}),
            );
            manifest.upsert(record);
        }
        for index in 0..8 {
            let mut record = no_action_record("no_date_candidate", 0, 0);
            record.asset_id = format!("raw-here-{index:04}");
            record.raw_path = format!("/nas/here-{index}.dng").into();
            let size = 5000 + index as u64;
            record.proofs.insert(
                "nas".to_string(),
                json!({"sha256": format!("here{index:04}"), "size_bytes": size}),
            );
            resources.push(raw_resource(&format!("icloud-{index}"), size, None));
            manifest.upsert(record);
        }
        let index = ZoneFingerprintIndex::from_scanned(true, 40, resources);
        let stats = classify_no_action_against_index(&mut manifest, &index, 10);
        assert_eq!(stats.raw_gone, (MAX_READMIT_PER_SCAN + 16) as u64);
        assert_eq!(stats.raw_present, 8);
        assert!(stats.raw_gone > MAX_READMIT_PER_SCAN as u64);
        assert_eq!(
            select_readmit_batch(&manifest, 400, MIN_FREE_BYTES_FOR_READMIT).len(),
            8
        );
        assert_eq!(left_in_icloud_stats(&manifest).raws_still_in_icloud, 8);
        assert_eq!(
            left_in_icloud_stats(&manifest).no_action_raw_gone,
            stats.raw_gone
        );
    }

    #[test]
    fn classify_does_not_mark_raw_gone_on_incomplete_index() {
        let mut manifest = Manifest::new();
        manifest.upsert(no_action_record("no_raw_resource", 28, 0));
        let index = ZoneFingerprintIndex::from_scanned(false, 0, Vec::new());
        let stats = classify_no_action_against_index(&mut manifest, &index, 10);
        assert_eq!(stats, ClassifyNoActionStats::default());
        assert!(
            !manifest
                .get("raw-test")
                .unwrap()
                .proofs
                .contains_key(RAW_GONE_PROOF)
        );
    }

    #[test]
    fn readmit_accepts_raw_present_proof_and_refuses_raw_gone() {
        let mut manifest = Manifest::new();
        let mut record = no_action_record("replacement_present", 1607, 1);
        record.updated_at = "1.000000000Z".to_string();
        record
            .proofs
            .insert(RAW_PRESENT_PROOF.to_string(), json!({"schema_version": 1}));
        manifest.upsert(record);
        let reason = readmit_incomplete_no_action(&mut manifest, "raw-test", 9).unwrap();
        assert_eq!(reason, IncompleteNoActionReason::RawPresent);
        assert_eq!(manifest.get("raw-test").unwrap().state, State::NasVerified);
    }

    #[test]
    fn fingerprint_index_roundtrip_rejects_stale_and_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zone-fingerprint-index.json");
        let index = ZoneFingerprintIndex::from_scanned(
            true,
            2,
            vec![
                raw_resource("asset-1", 10, None),
                heic_resource("h", 2, None),
            ],
        );
        save_fingerprint_index(&path, &index, 1_000).unwrap();
        assert!(load_fresh_fingerprint_index(&path, 1_000 + 60).is_some());
        assert!(load_fresh_fingerprint_index(&path, 1_000 + INDEX_MAX_AGE_SECONDS + 1).is_none());
        let incomplete = ZoneFingerprintIndex::from_scanned(false, 2, Vec::new());
        assert!(save_fingerprint_index(&path, &incomplete, 1_000).is_err());
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            !body.contains("http"),
            "persisted index must not include URLs"
        );
    }

    #[test]
    fn unclassified_incomplete_is_not_admitted_after_classify_path() {
        let mut manifest = Manifest::new();
        manifest.upsert(no_action_record("no_date_candidate", 0, 0));
        assert!(
            select_readmit_batch(&manifest, 10, MIN_FREE_BYTES_FOR_READMIT).is_empty(),
            "admission requires a raw_present classification"
        );
    }

    #[test]
    fn untracked_raw_prefers_unique_and_download_root_and_skips_suffix_dupes() {
        let root = PathBuf::from("/nas/iCloud/SharedSync");
        let unique = PathBuf::from("/nas/iCloud/SharedSync/IMG_0001.DNG");
        assert_eq!(
            choose_nas_file_for_untracked_raw(std::slice::from_ref(&unique), &root, &[]),
            Some(unique.clone())
        );
        let other = PathBuf::from("/nas/Pictures/IMG_0001.DNG");
        assert_eq!(
            choose_nas_file_for_untracked_raw(&[other.clone(), unique.clone()], &root, &[]),
            Some(unique.clone())
        );
        let dupe = PathBuf::from("/nas/iCloud/SharedSync/IMG_0001-18877997.DNG");
        let tracked = vec![PathBuf::from("/already/IMG_0001.DNG")];
        assert_eq!(
            choose_nas_file_for_untracked_raw(&[dupe], &root, &tracked),
            None
        );
        let a = PathBuf::from("/nas/iCloud/SharedSync/IMG_A.DNG");
        let b = PathBuf::from("/nas/iCloud/SharedSync/IMG_B.DNG");
        assert_eq!(choose_nas_file_for_untracked_raw(&[a, b], &root, &[]), None);
    }
}
