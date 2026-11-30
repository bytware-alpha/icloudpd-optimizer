//! Upload-then-move placement for an owned SharedSync library.
//!
//! Photos refuses `createUploadUrl` for a SharedSync zone, so a shared HEIC is
//! uploaded into PrimarySync, read back there, moved with the Shared Library
//! service, and read back again in SharedSync. Every run starts by looking for
//! the exact HEIC (downloaded SHA-256) in both zones, so a retry after a crash
//! at any step adopts or finishes the earlier effect instead of uploading a
//! second copy. Anything unclear is a hold: an error that changes nothing.

use crate::upload::{
    CloudKitDeleteClient, CloudKitDeleteSession, CloudKitLibraryDestination,
    CloudKitOriginalAssetBatchResolveRequest, CloudKitOriginalAssetResolveDisposition,
    CloudKitOriginalAssetResolveTarget, CloudKitUploadedHeicAsset, CloudKitUploadedHeicReadClient,
    CloudKitUploadedHeicResolveRequest, IcloudUploadOutcome, IcloudUploadResponse,
    ReqwestCloudKitReadTransport, ReqwestPhotosUploadTransport, SharedLibraryMoveOutcome,
    SharedLibraryMoveRequest, UploadError, UploadSession, UploadTimings, VerifiedUploadSource,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// An upload that may have been accepted gets this long to become visible
/// before its absence from both zones counts as proof it never landed.
pub const IN_FLIGHT_VISIBILITY_GRACE_SECONDS: u64 = 3600;
const RESOLVE_PAGE_SIZE: u64 = 200;
const RESOLVE_MAX_PAGES: u64 = 2000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeicPresence {
    Absent,
    Present { record_name: String },
    Unclear,
}

/// Remote steps, behind a trait so the decision logic is tested offline.
pub trait SharedPlacementOps {
    fn find_heic(&mut self, zone: &CloudKitLibraryDestination)
    -> Result<HeicPresence, UploadError>;
    fn verify_heic(
        &mut self,
        zone: &CloudKitLibraryDestination,
        record_name: &str,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError>;
    fn upload_to_primary(&mut self) -> Result<IcloudUploadOutcome, UploadError>;
    fn move_to_shared(
        &mut self,
        origin_master: &str,
        origin_asset: &str,
    ) -> Result<SharedLibraryMoveOutcome, UploadError>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PlacementJournal {
    pub phase: String,
    pub at_unix_seconds: u64,
}

pub struct PlacementPlan<'a> {
    pub asset_id: &'a str,
    pub expected_heic_sha256: &'a str,
    pub expected_size_bytes: u64,
    pub primary: CloudKitLibraryDestination,
    pub shared: CloudKitLibraryDestination,
    pub journal_dir: &'a Path,
    pub now_unix_seconds: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum PlacementPath {
    AdoptedExistingShared,
    MovedExistingPrimary,
    UploadedAndMoved,
}

#[derive(Debug)]
pub struct PlacementResult {
    pub outcome: IcloudUploadOutcome,
    pub path: PlacementPath,
}

fn hold(reason: &'static str) -> UploadError {
    UploadError::InvalidPhotosUploadResponse(reason)
}

fn journal_path(plan: &PlacementPlan<'_>) -> Result<PathBuf, UploadError> {
    if plan.asset_id.is_empty()
        || plan.asset_id.contains(['/', '\\'])
        || plan.asset_id.starts_with('.')
    {
        return Err(hold("shared placement hold: invalid asset id"));
    }
    Ok(plan.journal_dir.join(format!("{}.json", plan.asset_id)))
}

fn read_journal(plan: &PlacementPlan<'_>) -> Result<Option<PlacementJournal>, UploadError> {
    let path = journal_path(plan)?;
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| hold("shared placement hold: unreadable placement journal")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(hold("shared placement hold: unreadable placement journal")),
    }
}

fn write_journal(plan: &PlacementPlan<'_>, phase: &str) -> Result<(), UploadError> {
    let path = journal_path(plan)?;
    let write = || -> std::io::Result<()> {
        fs::create_dir_all(plan.journal_dir)?;
        let tmp = path.with_extension("json.tmp");
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&serde_json::to_vec(&PlacementJournal {
            phase: phase.to_string(),
            at_unix_seconds: plan.now_unix_seconds,
        })?)?;
        file.sync_all()?;
        fs::rename(&tmp, &path)
    };
    write().map_err(|_| hold("shared placement hold: placement journal not writable"))
}

fn clear_journal(plan: &PlacementPlan<'_>) -> Result<(), UploadError> {
    match fs::remove_file(journal_path(plan)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(hold(
            "shared placement hold: placement journal not removable",
        )),
    }
}

fn check_verified(
    asset: &CloudKitUploadedHeicAsset,
    plan: &PlacementPlan<'_>,
) -> Result<(), UploadError> {
    if asset.matched_heic_sha256 != plan.expected_heic_sha256
        || asset.size_bytes != plan.expected_size_bytes
    {
        return Err(hold(
            "shared placement hold: readback does not match the verified HEIC",
        ));
    }
    if asset.initial_remote_state == crate::upload::CloudKitUploadedHeicInitialState::AlreadyDeleted
    {
        return Err(hold(
            "shared placement hold: readback found a deleted HEIC record",
        ));
    }
    Ok(())
}

/// Places the verified HEIC in the owned SharedSync zone exactly once.
pub fn place_heic_in_owned_shared_sync<O: SharedPlacementOps>(
    ops: &mut O,
    plan: &PlacementPlan<'_>,
) -> Result<PlacementResult, UploadError> {
    let shared = ops.find_heic(&plan.shared)?;
    let primary = ops.find_heic(&plan.primary)?;
    let journal = read_journal(plan)?;
    let mut timings = UploadTimings::default();
    let path = match (shared, primary) {
        (HeicPresence::Unclear, _) | (_, HeicPresence::Unclear) => {
            return Err(hold("shared placement hold: HEIC presence is unclear"));
        }
        (HeicPresence::Present { .. }, HeicPresence::Present { .. }) => {
            return Err(hold(
                "shared placement hold: HEIC present in both PrimarySync and SharedSync",
            ));
        }
        (HeicPresence::Present { record_name }, HeicPresence::Absent) => {
            return finish(
                ops,
                plan,
                &record_name,
                timings,
                PlacementPath::AdoptedExistingShared,
            );
        }
        (HeicPresence::Absent, HeicPresence::Present { record_name }) => {
            let origin = ops.verify_heic(&plan.primary, &record_name)?;
            check_verified(&origin, plan)?;
            write_journal(plan, "moving")?;
            let moved = ops.move_to_shared(&origin.master_record_name, &origin.record_name)?;
            (moved, PlacementPath::MovedExistingPrimary)
        }
        (HeicPresence::Absent, HeicPresence::Absent) => {
            if let Some(journal) = journal {
                if journal.phase != "uploading" {
                    return Err(hold(
                        "shared placement hold: earlier placement is not visible in either zone",
                    ));
                }
                if plan
                    .now_unix_seconds
                    .saturating_sub(journal.at_unix_seconds)
                    < IN_FLIGHT_VISIBILITY_GRACE_SECONDS
                {
                    return Err(hold(
                        "shared placement hold: recent in-flight upload is not visible yet",
                    ));
                }
            }
            write_journal(plan, "uploading")?;
            let uploaded = ops.upload_to_primary()?;
            if uploaded.streamed_heic_sha256 != plan.expected_heic_sha256
                || uploaded.streamed_size_bytes != plan.expected_size_bytes
                || uploaded.response.zone_name != plan.primary.zone_name
            {
                return Err(hold(
                    "shared placement hold: PrimarySync upload does not match the verified HEIC",
                ));
            }
            timings = uploaded.timings.clone();
            write_journal(plan, "uploaded")?;
            let origin = ops.verify_heic(&plan.primary, &uploaded.response.asset_id)?;
            check_verified(&origin, plan)?;
            write_journal(plan, "moving")?;
            let moved = ops.move_to_shared(&origin.master_record_name, &origin.record_name)?;
            (moved, PlacementPath::UploadedAndMoved)
        }
    };
    let (moved, path) = path;
    write_journal(plan, "moved")?;
    finish(ops, plan, &moved.target_cpl_asset, timings, path)
}

fn finish<O: SharedPlacementOps>(
    ops: &mut O,
    plan: &PlacementPlan<'_>,
    shared_record: &str,
    timings: UploadTimings,
    path: PlacementPath,
) -> Result<PlacementResult, UploadError> {
    let placed = ops.verify_heic(&plan.shared, shared_record)?;
    check_verified(&placed, plan)?;
    // The search must see it in SharedSync and no longer in PrimarySync, so a
    // later retry can never mistake this placement for an absence.
    match ops.find_heic(&plan.shared)? {
        HeicPresence::Present { record_name } if record_name == placed.record_name => {}
        _ => {
            return Err(hold(
                "shared placement hold: SharedSync search does not see the placed HEIC yet",
            ));
        }
    }
    if ops.find_heic(&plan.primary)? != HeicPresence::Absent {
        return Err(hold(
            "shared placement hold: HEIC still visible in PrimarySync after the move",
        ));
    }
    clear_journal(plan)?;
    Ok(PlacementResult {
        outcome: IcloudUploadOutcome {
            response: IcloudUploadResponse {
                asset_id: placed.record_name.clone(),
                filename: None,
                master_id: Some(placed.master_record_name.clone()),
                database_scope: plan.shared.database_scope,
                zone_name: plan.shared.zone_name.clone(),
                owner_record_name: plan.shared.owner_record_name.clone(),
            },
            streamed_heic_sha256: placed.matched_heic_sha256.clone(),
            streamed_size_bytes: placed.size_bytes,
            timings,
        },
        path,
    })
}

/// Live implementation over the CloudKit read session and the Photos upload
/// session. `primary_session` is the account's own PrimarySync session.
pub struct LiveSharedPlacementOps<'a> {
    pub upload_session_path: &'a Path,
    pub upload_session: UploadSession,
    pub heic_source: &'a VerifiedUploadSource,
    pub primary_session: CloudKitDeleteSession,
    pub shared_session: CloudKitDeleteSession,
    pub target: CloudKitOriginalAssetResolveTarget,
    pub expected_heic_sha256: String,
    pub expected_size_bytes: u64,
    pub combiner_dir: PathBuf,
}

/// Batched presence scans over the two sessions a placement holds.
struct LiveBatchPresenceSearcher<'a> {
    primary_session: &'a CloudKitDeleteSession,
    shared_session: &'a CloudKitDeleteSession,
}

impl crate::shared_search::BatchPresenceSearcher for LiveBatchPresenceSearcher<'_> {
    fn can_search(&self, zone: &CloudKitLibraryDestination) -> bool {
        *zone == self.primary_session.zone || *zone == self.shared_session.zone
    }

    fn search(
        &mut self,
        zone: &CloudKitLibraryDestination,
        targets: &[crate::shared_search::SearchTarget],
    ) -> Result<std::collections::BTreeMap<String, HeicPresence>, UploadError> {
        let session = if *zone == self.shared_session.zone {
            self.shared_session
        } else {
            self.primary_session
        };
        let outcome = CloudKitDeleteClient::new(ReqwestCloudKitReadTransport::new()?)
            .resolve_original_assets_batch_outcome(
                session,
                &CloudKitOriginalAssetBatchResolveRequest {
                    targets: targets
                        .iter()
                        .map(|target| target.resolve_target())
                        .collect(),
                    start_rank: 0,
                    page_size: RESOLVE_PAGE_SIZE,
                    max_pages: RESOLVE_MAX_PAGES,
                },
            )?;
        Ok(targets
            .iter()
            .map(|target| {
                (
                    target.asset_id.clone(),
                    presence_from_resolution(outcome.resolutions.get(&target.asset_id)),
                )
            })
            .collect())
    }
}

impl LiveSharedPlacementOps<'_> {
    fn session_for(&self, zone: &CloudKitLibraryDestination) -> &CloudKitDeleteSession {
        if zone.zone_name == self.shared_session.zone.zone_name {
            &self.shared_session
        } else {
            &self.primary_session
        }
    }
}

impl SharedPlacementOps for LiveSharedPlacementOps<'_> {
    fn find_heic(
        &mut self,
        zone: &CloudKitLibraryDestination,
    ) -> Result<HeicPresence, UploadError> {
        // Concurrent placements share one paged scan per zone and capture
        // cluster; every answer still comes from a scan that started after
        // this call (see `shared_search`).
        let target = crate::shared_search::SearchTarget::from_resolve_target(
            &self.target,
            &self.expected_heic_sha256,
            self.expected_size_bytes,
        );
        let mut searcher = LiveBatchPresenceSearcher {
            primary_session: &self.primary_session,
            shared_session: &self.shared_session,
        };
        let mut sleep = |duration: std::time::Duration| std::thread::sleep(duration);
        let mut combiner = crate::shared_search::Combiner {
            dir: self.combiner_dir.clone(),
            backoff: &crate::shared_search::RETRY_BACKOFF,
            sleep: &mut sleep,
            poll_interval: std::time::Duration::from_millis(250),
            wait_timeout: crate::shared_search::WAIT_TIMEOUT,
        };
        combiner.find(&mut searcher, zone, &target)
    }

    fn verify_heic(
        &mut self,
        zone: &CloudKitLibraryDestination,
        record_name: &str,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        let session = self.session_for(zone).clone();
        let request = CloudKitUploadedHeicResolveRequest {
            uploaded_asset_id: record_name.to_string(),
            expected_heic_sha256: self.expected_heic_sha256.clone(),
            expected_size_bytes: self.expected_size_bytes,
            database_scope: session.zone.database_scope,
            zone_name: session.zone.zone_name.clone(),
            owner_record_name: session.zone.owner_record_name.clone(),
        };
        // Read-only: a transient HTTP error is retried with backoff.
        let mut sleep = |duration: std::time::Duration| std::thread::sleep(duration);
        crate::shared_search::retry_read(&crate::shared_search::RETRY_BACKOFF, &mut sleep, || {
            CloudKitUploadedHeicReadClient::new(ReqwestCloudKitReadTransport::new()?)
                .resolve_uploaded_heic_asset(&session, &request)
        })
    }

    fn upload_to_primary(&mut self) -> Result<IcloudUploadOutcome, UploadError> {
        crate::upload::run_icloud_upload_with_verified_source(
            self.upload_session_path,
            self.heic_source,
            &self.primary_session.zone,
        )
    }

    fn move_to_shared(
        &mut self,
        origin_master: &str,
        origin_asset: &str,
    ) -> Result<SharedLibraryMoveOutcome, UploadError> {
        ReqwestPhotosUploadTransport::new()?.post_shared_library_move(
            &self.upload_session,
            &SharedLibraryMoveRequest {
                origin_destination: self.primary_session.zone.clone(),
                target_destination: self.shared_session.zone.clone(),
                origin_cpl_master: origin_master.to_string(),
                origin_cpl_asset: origin_asset.to_string(),
            },
        )
    }
}

/// Reads one resolver result as presence of the exact HEIC. Only a complete,
/// unambiguous scan with zero or one SHA-256 match is an answer.
pub fn presence_from_resolution(
    resolution: Option<&crate::upload::CloudKitOriginalAssetResolution>,
) -> HeicPresence {
    let Some(resolution) = resolution else {
        return HeicPresence::Unclear;
    };
    match &resolution.disposition {
        CloudKitOriginalAssetResolveDisposition::IncompleteTransient
        | CloudKitOriginalAssetResolveDisposition::Ambiguous => return HeicPresence::Unclear,
        _ => {}
    }
    if resolution.observations.ambiguity_evidence != 0
        || resolution.observations.download_size_mismatches != 0
    {
        return HeicPresence::Unclear;
    }
    match (
        resolution.observations.replacement_resource_matches,
        &resolution.disposition,
    ) {
        (0, _) => HeicPresence::Absent,
        (1, CloudKitOriginalAssetResolveDisposition::ReplacementPresent { proof }) => {
            HeicPresence::Present {
                record_name: proof.record_name.clone(),
            }
        }
        (
            1,
            CloudKitOriginalAssetResolveDisposition::Coexistence {
                replacement_proof, ..
            },
        ) => HeicPresence::Present {
            record_name: replacement_proof.record_name.clone(),
        },
        _ => HeicPresence::Unclear,
    }
}

/// Where a lane keeps placement journals and its capture-time tolerance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedPlacementLane {
    pub journal_dir: PathBuf,
    pub capture_tolerance_seconds: u64,
}

static SHARED_PLACEMENT_LANE: std::sync::OnceLock<SharedPlacementLane> = std::sync::OnceLock::new();

pub fn register_shared_placement_lane(lane: SharedPlacementLane) -> Result<(), UploadError> {
    let registered = SHARED_PLACEMENT_LANE.get_or_init(|| lane.clone());
    if *registered != lane {
        return Err(hold(
            "shared placement lane is already registered differently",
        ));
    }
    Ok(())
}

pub fn shared_placement_lane() -> Option<SharedPlacementLane> {
    SHARED_PLACEMENT_LANE.get().cloned()
}

fn decode<T: serde::de::DeserializeOwned>(
    manifest: &crate::manifest::Manifest,
    asset_id: &str,
    key: &str,
) -> Result<T, UploadError> {
    let record = manifest
        .get(asset_id)
        .map_err(|_| hold("shared placement hold: asset is not in the manifest"))?;
    let value = record.proofs.get(key).ok_or(hold(
        "shared placement hold: asset is missing a source proof",
    ))?;
    serde_json::from_value(value.clone())
        .map_err(|_| hold("shared placement hold: asset source proof is unreadable"))
}

/// The same capture-window target the monitor resolves for this asset.
pub fn resolve_target_for_asset(
    manifest: &crate::manifest::Manifest,
    asset_id: &str,
    capture_tolerance_seconds: u64,
) -> Result<CloudKitOriginalAssetResolveTarget, UploadError> {
    let nas: crate::proof::NasRawProof = decode(manifest, asset_id, "nas")?;
    let age: crate::workflow::SourceAgeProof = decode(manifest, asset_id, "source_age")?;
    let record = manifest
        .get(asset_id)
        .map_err(|_| hold("shared placement hold: asset is not in the manifest"))?;
    let filename = record
        .raw_path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.trim().is_empty())
        .ok_or(hold("shared placement hold: RAW filename is missing"))?
        .to_string();
    Ok(CloudKitOriginalAssetResolveTarget {
        asset_id: asset_id.to_string(),
        raw_size_bytes: nas.size_bytes,
        source_captured_unix_seconds: age.source_captured_unix_seconds,
        capture_tolerance_seconds,
        filename,
        matched_raw_sha256: nas.sha256,
        replacement_candidate: None,
    })
}

fn now_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn append_placement_ledger(journal_dir: &Path, asset_id: &str, result: &PlacementResult) {
    let line = serde_json::json!({
        "at_unix_seconds": now_unix_seconds(),
        "asset_id": asset_id,
        "path": result.path,
        "shared_record_name": result.outcome.response.asset_id,
        "heic_sha256": result.outcome.streamed_heic_sha256,
        "size_bytes": result.outcome.streamed_size_bytes,
    });
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_dir.join("placements.jsonl"))
    {
        let _ = writeln!(file, "{line}");
    }
}

/// Uploads the verified HEIC to `destination`. An owned private SharedSync
/// destination goes through upload-then-move; anything else uploads directly.
pub fn upload_verified_heic_for_destination(
    manifest: &crate::manifest::Manifest,
    asset_id: &str,
    heic: &crate::workflow::VerifiedHeic,
    heic_source: &VerifiedUploadSource,
    session_path: &Path,
    destination: &CloudKitLibraryDestination,
) -> Result<IcloudUploadOutcome, UploadError> {
    if !crate::upload::owned_shared_sync_in_private_scope(destination) {
        return crate::upload::run_icloud_upload_with_verified_source(
            session_path,
            heic_source,
            destination,
        );
    }
    let own = crate::upload::own_account_session_path().ok_or(hold(
        "shared placement hold: no own-account PrimarySync session",
    ))?;
    let lane = shared_placement_lane().ok_or(hold(
        "shared placement hold: no placement journal registered",
    ))?;
    let primary_session = crate::upload::load_cloudkit_delete_session(&own)?;
    if primary_session.zone.zone_name != "PrimarySync" {
        return Err(hold(
            "shared placement hold: own-account session is not PrimarySync",
        ));
    }
    let shared_session = primary_session.bound_to(destination)?;
    let upload_session = crate::upload::load_upload_session(session_path)?;
    if upload_session.sharedlibrary_url.is_none() {
        return Err(hold(
            "shared placement hold: upload session has no Shared Library service",
        ));
    }
    let target = resolve_target_for_asset(manifest, asset_id, lane.capture_tolerance_seconds)?;
    let plan = PlacementPlan {
        asset_id,
        expected_heic_sha256: &heic.heic_sha256,
        expected_size_bytes: heic.size_bytes,
        primary: primary_session.zone.clone(),
        shared: shared_session.zone.clone(),
        journal_dir: &lane.journal_dir,
        now_unix_seconds: now_unix_seconds(),
    };
    let mut ops = LiveSharedPlacementOps {
        upload_session_path: session_path,
        upload_session,
        heic_source,
        primary_session,
        shared_session,
        target,
        expected_heic_sha256: heic.heic_sha256.clone(),
        expected_size_bytes: heic.size_bytes,
        combiner_dir: lane.journal_dir.join("search-combiner"),
    };
    let result = place_heic_in_owned_shared_sync(&mut ops, &plan)?;
    append_placement_ledger(&lane.journal_dir, asset_id, &result);
    Ok(result.outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upload::{
        CloudKitDatabaseScope, CloudKitUploadedHeicInitialState,
        CloudKitUploadedHeicInitialStateLookupMode,
    };
    use std::collections::BTreeMap;

    const SHA: &str = "aa11";
    const SIZE: u64 = 4242;

    fn primary() -> CloudKitLibraryDestination {
        CloudKitLibraryDestination::primary_sync()
    }

    fn shared() -> CloudKitLibraryDestination {
        CloudKitLibraryDestination {
            database_scope: CloudKitDatabaseScope::Private,
            zone_name: "SharedSync-ABC".to_string(),
            owner_record_name: Some("_owner".to_string()),
        }
    }

    /// A two-zone library: zone name -> (record name -> (master, sha)).
    #[derive(Default)]
    struct FakeLibrary {
        zones: BTreeMap<String, BTreeMap<String, (String, String)>>,
        unclear: Option<String>,
        uploads: u32,
        moves: u32,
        fail_move: bool,
        move_leaves_origin: bool,
        hide_shared_after_move: bool,
        next: u32,
    }

    impl FakeLibrary {
        fn put(&mut self, zone: &CloudKitLibraryDestination, record: &str, sha: &str) {
            self.zones
                .entry(zone.zone_name.clone())
                .or_default()
                .insert(
                    record.to_string(),
                    (format!("{record}-master"), sha.to_string()),
                );
        }
        fn count(&self, zone: &CloudKitLibraryDestination) -> usize {
            self.zones.get(&zone.zone_name).map_or(0, |records| {
                records.values().filter(|(_, sha)| sha == SHA).count()
            })
        }
    }

    impl SharedPlacementOps for FakeLibrary {
        fn find_heic(
            &mut self,
            zone: &CloudKitLibraryDestination,
        ) -> Result<HeicPresence, UploadError> {
            if self.unclear.as_deref() == Some(zone.zone_name.as_str()) {
                return Ok(HeicPresence::Unclear);
            }
            let matches: Vec<_> = self
                .zones
                .get(&zone.zone_name)
                .map(|records| {
                    records
                        .iter()
                        .filter(|(_, (_, sha))| sha == SHA)
                        .map(|(name, _)| name.clone())
                        .collect()
                })
                .unwrap_or_default();
            Ok(match matches.as_slice() {
                [] => HeicPresence::Absent,
                [one] => HeicPresence::Present {
                    record_name: one.clone(),
                },
                _ => HeicPresence::Unclear,
            })
        }
        fn verify_heic(
            &mut self,
            zone: &CloudKitLibraryDestination,
            record_name: &str,
        ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
            let (master, sha) = self
                .zones
                .get(&zone.zone_name)
                .and_then(|records| records.get(record_name))
                .cloned()
                .ok_or(hold("fake: record not found"))?;
            Ok(CloudKitUploadedHeicAsset {
                record_name: record_name.to_string(),
                record_change_tag: "tag".to_string(),
                master_record_name: master,
                owner_record_name_sha256: "owner".to_string(),
                initial_remote_state: CloudKitUploadedHeicInitialState::Active,
                initial_state_lookup_mode: CloudKitUploadedHeicInitialStateLookupMode::FullFields,
                matched_heic_sha256: sha,
                size_bytes: SIZE,
            })
        }
        fn upload_to_primary(&mut self) -> Result<IcloudUploadOutcome, UploadError> {
            self.uploads += 1;
            self.next += 1;
            let record = format!("primary-{}", self.next);
            self.put(&primary(), &record, SHA);
            Ok(IcloudUploadOutcome {
                response: IcloudUploadResponse {
                    asset_id: record,
                    filename: None,
                    master_id: None,
                    database_scope: CloudKitDatabaseScope::Private,
                    zone_name: "PrimarySync".to_string(),
                    owner_record_name: None,
                },
                streamed_heic_sha256: SHA.to_string(),
                streamed_size_bytes: SIZE,
                timings: UploadTimings::default(),
            })
        }
        fn move_to_shared(
            &mut self,
            _origin_master: &str,
            origin_asset: &str,
        ) -> Result<SharedLibraryMoveOutcome, UploadError> {
            self.moves += 1;
            if self.fail_move {
                return Err(hold("fake: move transport failed"));
            }
            let origin = if self.move_leaves_origin {
                self.zones["PrimarySync"][origin_asset].clone()
            } else {
                self.zones
                    .get_mut("PrimarySync")
                    .and_then(|records| records.remove(origin_asset))
                    .ok_or(hold("fake: origin missing"))?
            };
            self.next += 1;
            let record = format!("shared-{}", self.next);
            if !self.hide_shared_after_move {
                self.put(&shared(), &record, &origin.1);
            }
            Ok(SharedLibraryMoveOutcome {
                target_cpl_master: format!("{record}-master"),
                target_cpl_asset: record,
            })
        }
    }

    fn plan<'a>(dir: &'a Path, now: u64) -> PlacementPlan<'a> {
        PlacementPlan {
            asset_id: "asset-1",
            expected_heic_sha256: SHA,
            expected_size_bytes: SIZE,
            primary: primary(),
            shared: shared(),
            journal_dir: dir,
            now_unix_seconds: now,
        }
    }

    fn journal(dir: &Path, phase: &str, at: u64) {
        fs::write(
            dir.join("asset-1.json"),
            serde_json::to_vec(&PlacementJournal {
                phase: phase.to_string(),
                at_unix_seconds: at,
            })
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn fresh_asset_uploads_once_moves_and_returns_the_shared_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut library = FakeLibrary::default();
        let result =
            place_heic_in_owned_shared_sync(&mut library, &plan(dir.path(), 10_000)).unwrap();
        assert_eq!(result.path, PlacementPath::UploadedAndMoved);
        assert_eq!((library.uploads, library.moves), (1, 1));
        assert_eq!(
            (library.count(&primary()), library.count(&shared())),
            (0, 1)
        );
        assert_eq!(result.outcome.response.zone_name, "SharedSync-ABC");
        assert_eq!(
            result.outcome.response.owner_record_name.as_deref(),
            Some("_owner")
        );
        assert_eq!(
            result.outcome.response.database_scope,
            CloudKitDatabaseScope::Private
        );
        assert_eq!(result.outcome.streamed_heic_sha256, SHA);
        assert!(!dir.path().join("asset-1.json").exists());

        // A retry after success adopts the placed HEIC and uploads nothing.
        let again =
            place_heic_in_owned_shared_sync(&mut library, &plan(dir.path(), 10_100)).unwrap();
        assert_eq!(again.path, PlacementPath::AdoptedExistingShared);
        assert_eq!(
            again.outcome.response.asset_id,
            result.outcome.response.asset_id
        );
        assert_eq!((library.uploads, library.moves), (1, 1));
        assert_eq!(library.count(&shared()), 1);
    }

    #[test]
    fn a_crash_after_upload_moves_the_existing_primary_copy_instead_of_uploading_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut library = FakeLibrary {
            fail_move: true,
            ..FakeLibrary::default()
        };
        place_heic_in_owned_shared_sync(&mut library, &plan(dir.path(), 10_000)).unwrap_err();
        assert_eq!((library.uploads, library.count(&primary())), (1, 1));
        library.fail_move = false;
        let result =
            place_heic_in_owned_shared_sync(&mut library, &plan(dir.path(), 10_060)).unwrap();
        assert_eq!(result.path, PlacementPath::MovedExistingPrimary);
        assert_eq!(library.uploads, 1);
        assert_eq!(
            (library.count(&primary()), library.count(&shared())),
            (0, 1)
        );
    }

    #[test]
    fn presence_in_both_zones_or_an_unclear_scan_holds_without_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut both = FakeLibrary::default();
        both.put(&primary(), "p", SHA);
        both.put(&shared(), "s", SHA);
        place_heic_in_owned_shared_sync(&mut both, &plan(dir.path(), 1)).unwrap_err();
        assert_eq!((both.uploads, both.moves), (0, 0));

        for zone in ["PrimarySync", "SharedSync-ABC"] {
            let mut unclear = FakeLibrary {
                unclear: Some(zone.to_string()),
                ..FakeLibrary::default()
            };
            place_heic_in_owned_shared_sync(&mut unclear, &plan(dir.path(), 1)).unwrap_err();
            assert_eq!((unclear.uploads, unclear.moves), (0, 0));
        }
        let mut twice = FakeLibrary::default();
        twice.put(&shared(), "s1", SHA);
        twice.put(&shared(), "s2", SHA);
        place_heic_in_owned_shared_sync(&mut twice, &plan(dir.path(), 1)).unwrap_err();
        assert_eq!((twice.uploads, twice.moves), (0, 0));
    }

    #[test]
    fn an_invisible_earlier_attempt_holds_until_it_can_be_proven_absent() {
        let dir = tempfile::tempdir().unwrap();
        let mut library = FakeLibrary::default();
        journal(dir.path(), "uploading", 10_000);
        place_heic_in_owned_shared_sync(&mut library, &plan(dir.path(), 10_000 + 600)).unwrap_err();
        assert_eq!(library.uploads, 0);
        let result = place_heic_in_owned_shared_sync(
            &mut library,
            &plan(dir.path(), 10_000 + IN_FLIGHT_VISIBILITY_GRACE_SECONDS),
        )
        .unwrap();
        assert_eq!(result.path, PlacementPath::UploadedAndMoved);
        assert_eq!(library.uploads, 1);

        for phase in ["uploaded", "moving", "moved"] {
            let dir = tempfile::tempdir().unwrap();
            let mut library = FakeLibrary::default();
            journal(dir.path(), phase, 0);
            place_heic_in_owned_shared_sync(&mut library, &plan(dir.path(), 1_000_000))
                .unwrap_err();
            assert_eq!((library.uploads, library.moves), (0, 0), "{phase}");
        }
    }

    #[test]
    fn a_move_that_leaves_the_origin_or_is_not_searchable_is_not_success() {
        let dir = tempfile::tempdir().unwrap();
        let mut leaves = FakeLibrary {
            move_leaves_origin: true,
            ..FakeLibrary::default()
        };
        place_heic_in_owned_shared_sync(&mut leaves, &plan(dir.path(), 1)).unwrap_err();
        assert!(dir.path().join("asset-1.json").exists());
        // The retry sees the HEIC in both zones and holds.
        place_heic_in_owned_shared_sync(&mut leaves, &plan(dir.path(), 2)).unwrap_err();
        assert_eq!((leaves.uploads, leaves.moves), (1, 1));

        let dir = tempfile::tempdir().unwrap();
        let mut hidden = FakeLibrary {
            hide_shared_after_move: true,
            ..FakeLibrary::default()
        };
        place_heic_in_owned_shared_sync(&mut hidden, &plan(dir.path(), 1)).unwrap_err();
        // Neither zone shows it now, and the journal says a move was sent.
        place_heic_in_owned_shared_sync(&mut hidden, &plan(dir.path(), 1_000_000)).unwrap_err();
        assert_eq!((hidden.uploads, hidden.moves), (1, 1));
    }

    #[test]
    fn a_wrong_hash_in_the_other_zone_is_never_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let mut library = FakeLibrary::default();
        library.put(&shared(), "other", "bb22");
        let result = place_heic_in_owned_shared_sync(&mut library, &plan(dir.path(), 1)).unwrap();
        assert_eq!(result.path, PlacementPath::UploadedAndMoved);
        assert_ne!(result.outcome.response.asset_id, "other");
    }
}
