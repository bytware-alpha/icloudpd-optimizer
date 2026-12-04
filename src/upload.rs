use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::adjusted_source::{
    AdjustedSourceError, CloudKitAdjustedSourceDownload, CloudKitAdjustedSourceTransport,
    MAX_ADJUSTED_SOURCE_ENCODED_BYTES,
};
use crate::workflow::{OriginalAssetProof, UploadProof, VerifiedHeic};

const HASH_BUFFER_BYTES: usize = 1024 * 1024;
const MAX_UPLOAD_RESPONSE_BYTES: u64 = 1024 * 1024;
const MAX_UPLOAD_ERROR_DETAIL_CHARS: usize = 2048;
const PRIMARY_SYNC_ZONE: &str = "PrimarySync";
pub const CLOUDKIT_RECORDS_MODIFY_MAX_OPERATIONS: usize = 200;
const SHARED_SYNC_ZONE_PREFIX: &str = "SharedSync-";

/// The account's own identity, taken from its PrimarySync delete session: the
/// dsid and the PrimarySync zone owner record (the account's user record).
/// A SharedSync zone is reached through the private database only by the
/// library owner, so private scope on a SharedSync zone is allowed only when
/// the zone owner is this registered account and the session dsid matches.
static OWN_ACCOUNT: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();

/// Registers the account identity from a PrimarySync private delete session.
/// Fails closed if the session is not PrimarySync/private, has no owner, or a
/// different identity was already registered in this process.
pub fn register_own_account_from_primary_session(path: &Path) -> Result<(), UploadError> {
    let session = load_cloudkit_delete_session(path)?;
    let owner = own_account_from_session(&session)?;
    register_own_account(owner)?;
    let _ = OWN_ACCOUNT_SESSION_PATH.set(path.to_path_buf());
    Ok(())
}

/// Path of the session the own account was registered from, so child
/// processes (which start with an empty registration) can register the same
/// identity before validating an owned private SharedSync destination.
static OWN_ACCOUNT_SESSION_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub fn own_account_session_path() -> Option<PathBuf> {
    OWN_ACCOUNT_SESSION_PATH.get().cloned()
}

fn own_account_from_session(
    session: &CloudKitDeleteSession,
) -> Result<(String, String), UploadError> {
    if session.database_scope != CloudKitDatabaseScope::Private
        || session.zone.zone_name != PRIMARY_SYNC_ZONE
    {
        return Err(UploadError::InvalidSession(
            "own-account session must be the private PrimarySync session".to_string(),
        ));
    }
    let owner = session.zone.owner_record_name.clone().ok_or_else(|| {
        UploadError::InvalidSession("own-account session needs owner_record_name".to_string())
    })?;
    Ok((session.dsid.clone(), owner))
}

fn register_own_account(identity: (String, String)) -> Result<(), UploadError> {
    match OWN_ACCOUNT.get() {
        Some(existing) if existing != &identity => Err(UploadError::InvalidSession(
            "a different own-account identity is already registered".to_string(),
        )),
        Some(_) => Ok(()),
        None => {
            let _ = OWN_ACCOUNT.set(identity.clone());
            if OWN_ACCOUNT.get() == Some(&identity) {
                Ok(())
            } else {
                Err(UploadError::InvalidSession(
                    "a different own-account identity is already registered".to_string(),
                ))
            }
        }
    }
}

/// True only for a private-scope SharedSync zone owned by the registered account.
pub(crate) fn owned_shared_sync_in_private_scope(destination: &CloudKitLibraryDestination) -> bool {
    destination.database_scope == CloudKitDatabaseScope::Private
        && destination.zone_name.starts_with(SHARED_SYNC_ZONE_PREFIX)
        && matches!(
            (OWN_ACCOUNT.get(), destination.owner_record_name.as_deref()),
            (Some((_, own)), Some(owner)) if own == owner
        )
}
const DEFAULT_LOCAL_TIME_ZONE_ID: &str = "UTC";
const DEFAULT_UPLOAD_STATUS_POLLS: usize = 120;
const DEFAULT_UPLOAD_STATUS_POLL_DELAY: Duration = Duration::from_secs(1);
const REQUIRED_CLOUDKIT_QUERY_PARAM_NAMES: [&str; 6] = [
    "clientBuildNumber",
    "clientMasteringNumber",
    "clientId",
    "dsid",
    "remapEnums",
    "getCurrentSyncToken",
];

pub struct IcloudUploadRequest {
    pub session_path: PathBuf,
    pub heic_source: VerifiedUploadSource,
    pub destination: CloudKitLibraryDestination,
}

#[derive(Debug)]
pub struct VerifiedUploadSource {
    path: PathBuf,
    filename: String,
    size_bytes: u64,
    last_modified_millis: u64,
    identity: UploadFileIdentity,
    file: File,
    _sequential_only: PhantomData<Cell<()>>,
}

#[derive(Debug, Eq, PartialEq)]
struct UploadFileIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

fn upload_file_identity(metadata: &std::fs::Metadata) -> UploadFileIdentity {
    UploadFileIdentity {
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
    }
}

impl VerifiedUploadSource {
    pub fn from_verified_heic(proof: &VerifiedHeic) -> Result<Self, UploadError> {
        let mut source = Self::open_candidate(&proof.heic_path)?;
        if source.size_bytes != proof.size_bytes {
            return Err(UploadError::HeicSizeMismatch {
                path: proof.heic_path.clone(),
                expected: proof.size_bytes,
                actual: source.size_bytes,
            });
        }
        let actual = hash_open_heic_file(&mut source.file, &source.path)?;
        if actual != proof.heic_sha256 {
            return Err(UploadError::HeicHashMismatch {
                path: proof.heic_path.clone(),
                expected: proof.heic_sha256.clone(),
                actual,
            });
        }
        source.rewind()?;
        Ok(source)
    }

    pub fn open_candidate(path: &Path) -> Result<Self, UploadError> {
        let filename = heic_filename(path)?;
        validate_heic_extension(path)?;
        if std::fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(UploadError::UnsafeHeicSource {
                path: path.to_path_buf(),
                reason: "symbolic link",
            });
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW);
        let file = options.open(path).map_err(|source| UploadError::ReadHeic {
            path: path.to_path_buf(),
            source,
        })?;
        let metadata = file.metadata().map_err(|source| UploadError::ReadHeic {
            path: path.to_path_buf(),
            source,
        })?;
        if !metadata.file_type().is_file() {
            return Err(UploadError::UnsafeHeicSource {
                path: path.to_path_buf(),
                reason: "not a regular file",
            });
        }
        if metadata.len() == 0 {
            return Err(UploadError::EmptyHeic {
                path: path.to_path_buf(),
            });
        }
        let last_modified_millis = metadata
            .modified()
            .ok()
            .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0);
        Ok(Self {
            path: path.to_path_buf(),
            filename,
            size_bytes: metadata.len(),
            last_modified_millis,
            identity: upload_file_identity(&metadata),
            file,
            _sequential_only: PhantomData,
        })
    }

    /// Photos dates the new asset from `lastModDate`. Send the original's
    /// capture time instead of the HEIC's encode time.
    pub fn with_capture_time(mut self, capture_unix_seconds: Option<u64>) -> Self {
        if let Some(seconds) = capture_unix_seconds {
            self.last_modified_millis = seconds.saturating_mul(1000);
        }
        self
    }

    pub(crate) fn held_file(&self) -> Result<File, UploadError> {
        let mut file = self
            .file
            .try_clone()
            .map_err(|source| UploadError::ReadHeic {
                path: self.path.clone(),
                source,
            })?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| UploadError::ReadHeic {
                path: self.path.clone(),
                source,
            })?;
        let metadata = file.metadata().map_err(|source| UploadError::ReadHeic {
            path: self.path.clone(),
            source,
        })?;
        if upload_file_identity(&metadata) != self.identity || metadata.len() != self.size_bytes {
            return Err(UploadError::UnsafeHeicSource {
                path: self.path.clone(),
                reason: "held descriptor identity changed",
            });
        }
        Ok(file)
    }

    pub(crate) fn sealed_path(&self) -> &Path {
        &self.path
    }

    fn rewind(&mut self) -> Result<(), UploadError> {
        self.file
            .seek(SeekFrom::Start(0))
            .map(|_| ())
            .map_err(|source| UploadError::ReadHeic {
                path: self.path.clone(),
                source,
            })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IcloudUploadResponse {
    pub asset_id: String,
    pub filename: Option<String>,
    pub master_id: Option<String>,
    pub database_scope: CloudKitDatabaseScope,
    pub zone_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_record_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IcloudUploadOutcome {
    pub response: IcloudUploadResponse,
    pub streamed_heic_sha256: String,
    pub streamed_size_bytes: u64,
    pub timings: UploadTimings,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct UploadTimings {
    pub create_upload_url_wall_time_millis: u64,
    pub signed_upload_wall_time_millis: u64,
    pub put_asset_wall_time_millis: u64,
    pub upload_status_wall_time_millis: u64,
    pub upload_status_polls: usize,
    pub total_wall_time_millis: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UploadCookie {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UploadSession {
    pub dsid: String,
    pub photosupload_url: Url,
    /// Shared Library service, used only to move an uploaded PrimarySync
    /// HEIC into an owned SharedSync zone.
    pub sharedlibrary_url: Option<Url>,
    pub cookies: Vec<UploadCookie>,
    pub local_time_zone_id: String,
    pub time_zone_offset_minutes: i32,
}

impl UploadSession {
    pub fn from_json(json: &str) -> Result<Self, UploadError> {
        let raw: RawUploadSession = serde_json::from_str(json)
            .map_err(|source| UploadError::DecodeSession { path: None, source })?;
        raw.validate()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitDeleteSession {
    pub dsid: String,
    pub ckdatabasews_url: Url,
    pub cloudkit_query_params: Vec<CloudKitQueryParam>,
    pub cookies: Vec<UploadCookie>,
    pub database_scope: CloudKitDatabaseScope,
    pub zone: CloudKitLibraryDestination,
}

impl CloudKitDeleteSession {
    pub fn from_json(json: &str) -> Result<Self, UploadError> {
        let raw: RawCloudKitDeleteSession = serde_json::from_str(json)
            .map_err(|source| UploadError::DecodeSession { path: None, source })?;
        raw.validate()
    }

    /// Returns this account session addressed to `destination`.
    ///
    /// Authentication (cookies, DSID, service URL, query params) is
    /// account-wide; the library zone is per request. Every lane derives its
    /// zone-bound session from the one consolidated account session instead
    /// of keeping its own snapshot file.
    pub fn bound_to(&self, destination: &CloudKitLibraryDestination) -> Result<Self, UploadError> {
        validate_library_destination(destination)?;
        if owned_shared_sync_in_private_scope(destination)
            && OWN_ACCOUNT.get().map(|(own_dsid, _)| own_dsid.as_str()) != Some(self.dsid.as_str())
        {
            return Err(UploadError::InvalidSession(
                "SharedSync zones must use the shared CloudKit database scope".to_string(),
            ));
        }
        let mut bound = self.clone();
        bound.database_scope = destination.database_scope;
        bound.zone = destination.clone();
        bound.validate()?;
        Ok(bound)
    }

    fn validate(&self) -> Result<(), UploadError> {
        validate_dsid_value(&self.dsid)?;
        validate_ckdatabasews_url(self.ckdatabasews_url.as_str())?;
        validate_cloudkit_query_param_values(&self.cloudkit_query_params, &self.dsid)?;
        if self.database_scope != self.zone.database_scope {
            return Err(UploadError::InvalidSession(
                "CloudKit session database scope must match its zone".to_string(),
            ));
        }
        validate_library_destination(&self.zone)?;
        validate_cloudkit_cookies(&self.cookies)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitQueryParam {
    pub name: String,
    pub value: String,
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CloudKitDatabaseScope {
    #[default]
    Private,
    Shared,
}

impl CloudKitDatabaseScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Shared => "shared",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CloudKitLibraryDestination {
    #[serde(default)]
    pub database_scope: CloudKitDatabaseScope,
    #[serde(default = "primary_sync_zone_name")]
    pub zone_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_record_name: Option<String>,
}

impl CloudKitLibraryDestination {
    pub fn primary_sync() -> Self {
        Self {
            database_scope: CloudKitDatabaseScope::Private,
            zone_name: primary_sync_zone_name(),
            owner_record_name: None,
        }
    }

    pub(crate) fn zone_id_payload(&self) -> Value {
        let mut zone_id = Map::from_iter([("zoneName".to_string(), json!(self.zone_name))]);
        if let Some(owner_record_name) = &self.owner_record_name {
            zone_id.insert("ownerRecordName".to_string(), json!(owner_record_name));
        }
        Value::Object(zone_id)
    }
}

fn primary_sync_zone_name() -> String {
    PRIMARY_SYNC_ZONE.to_string()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitDeleteRequest {
    pub record_name: String,
    pub record_change_tag: String,
    pub database_scope: CloudKitDatabaseScope,
    pub zone_name: String,
    pub owner_record_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitDeleteBatchRequest {
    pub requests: Vec<CloudKitDeleteRequest>,
}

#[derive(Debug, Error)]
pub enum CloudKitDeleteBatchSendError<E> {
    #[error("CloudKit batch delete request was rejected before transport: {0}")]
    InvalidRequest(#[source] UploadError),
    #[error("CloudKit batch delete preflight was rejected before transport")]
    Preflight(E),
    #[error("CloudKit batch delete remote result is ambiguous: {0}")]
    Remote(#[source] UploadError),
}

impl<E> CloudKitDeleteBatchSendError<E> {
    pub fn transport_was_called(&self) -> bool {
        matches!(self, Self::Remote(_))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitDeleteOutcome {
    pub record_name: String,
    pub record_change_tag: String,
}

pub const CLOUDKIT_RECENTLY_DELETED_QUERY_RECORD_TYPE: &str =
    "CPLAssetAndMasterDeletedByExpungedDate";

/// Independent, read-only proof that a CPLAsset is present in Photos' Recently
/// Deleted index.  The destination is retained so callers cannot accidentally
/// use a proof from another CloudKit library or zone.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CloudKitRecentlyDeletedProof {
    pub record_name: String,
    pub record_change_tag: String,
    pub database_scope: CloudKitDatabaseScope,
    pub zone_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_record_name: Option<String>,
    pub query_record_type: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitRecentlyDeletedLookupResult {
    pub confirmed: Vec<CloudKitRecentlyDeletedProof>,
    /// Assets that were not independently proven.  This includes assets that
    /// were absent from the fully scanned query and assets whose marker was
    /// false or missing.
    pub unconfirmed: Vec<CloudKitDeleteRequest>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitDeleteStateLookupResult {
    pub confirmed_deleted: Vec<CloudKitDeleteOutcome>,
    pub unconfirmed: Vec<CloudKitDeleteRequest>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitUploadedHeicResolveRequest {
    pub uploaded_asset_id: String,
    pub expected_heic_sha256: String,
    pub expected_size_bytes: u64,
    pub database_scope: CloudKitDatabaseScope,
    pub zone_name: String,
    pub owner_record_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitActiveAssetReadRequest {
    pub record_name: String,
    pub record_change_tag: String,
    pub database_scope: CloudKitDatabaseScope,
    pub zone_name: String,
    pub owner_record_name: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudKitActiveAssetRemoteState {
    Active,
    ActiveUnmarked,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudKitActiveAssetLookupMode {
    FullFields,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CloudKitActiveAssetValidation {
    pub remote_state: CloudKitActiveAssetRemoteState,
    pub lookup_mode: CloudKitActiveAssetLookupMode,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudKitUploadedHeicInitialState {
    Active,
    ActiveUnmarked,
    AlreadyDeleted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudKitUploadedHeicInitialStateLookupMode {
    FilteredMarker,
    FullFields,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CloudKitUploadedHeicAsset {
    pub record_name: String,
    pub record_change_tag: String,
    pub master_record_name: String,
    pub owner_record_name_sha256: String,
    pub initial_remote_state: CloudKitUploadedHeicInitialState,
    pub initial_state_lookup_mode: CloudKitUploadedHeicInitialStateLookupMode,
    pub matched_heic_sha256: String,
    pub size_bytes: u64,
}

/// Our uploaded HEIC record, resolved by its SHA-256, ready to delete.
#[derive(Debug)]
pub struct UploadedHeicDeleteTarget {
    request: CloudKitDeleteRequest,
    resolved: CloudKitUploadedHeicAsset,
}

impl UploadedHeicDeleteTarget {
    /// For crate code that already resolved our uploaded HEIC by hash (the
    /// legacy migration). Grep-checked by `tools/check-delete-paths.sh`.
    pub(crate) fn from_hash_resolved_uploaded_heic(
        resolved: &CloudKitUploadedHeicAsset,
        destination: &CloudKitLibraryDestination,
    ) -> Self {
        Self {
            request: CloudKitDeleteRequest {
                record_name: resolved.record_name.clone(),
                record_change_tag: resolved.record_change_tag.clone(),
                database_scope: destination.database_scope,
                zone_name: destination.zone_name.clone(),
                owner_record_name: destination.owner_record_name.clone(),
            },
            resolved: resolved.clone(),
        }
    }

    pub fn resolved(&self) -> &CloudKitUploadedHeicAsset {
        &self.resolved
    }

    pub fn into_resolved(self) -> CloudKitUploadedHeicAsset {
        self.resolved
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitResourceDownload {
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitOriginalAssetResolveRequest {
    pub raw_size_bytes: u64,
    pub source_captured_unix_seconds: u64,
    pub capture_tolerance_seconds: u64,
    pub filename: String,
    pub matched_raw_sha256: String,
    pub start_rank: u64,
    pub page_size: u64,
    pub max_pages: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitOriginalAssetResolveTarget {
    pub asset_id: String,
    pub raw_size_bytes: u64,
    pub source_captured_unix_seconds: u64,
    pub capture_tolerance_seconds: u64,
    pub filename: String,
    pub matched_raw_sha256: String,
    pub replacement_candidate: Option<CloudKitLocalReplacementCandidate>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CloudKitLocalReplacementCandidate {
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudKitOriginalAssetBatchResolveRequest {
    pub targets: Vec<CloudKitOriginalAssetResolveTarget>,
    pub start_rank: u64,
    pub page_size: u64,
    pub max_pages: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CloudKitOriginalAssetResolveObservations {
    pub date_candidates: u64,
    pub raw_resources: u64,
    pub raw_size_matches: u64,
    pub raw_hash_matches: u64,
    pub replacement_resource_matches: u64,
    pub download_size_mismatches: u64,
    pub ambiguity_evidence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CloudKitReplacementResourceProof {
    pub record_name: String,
    pub record_change_tag: String,
    pub record_type: String,
    pub database_scope: CloudKitDatabaseScope,
    pub zone_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_record_name: Option<String>,
    pub resource_field: String,
    pub size_bytes: u64,
    pub matched_heic_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum CloudKitOriginalAssetResolveDisposition {
    ExactOriginal {
        proof: OriginalAssetProof,
    },
    ReplacementPresent {
        proof: CloudKitReplacementResourceProof,
    },
    /// The uniquely resolved CloudKit asset carries both the exact original RAW resource and
    /// the exact HEIC replacement resource.  Both proofs are retained because neither resource
    /// alone is sufficient to describe the coexistence state.
    Coexistence {
        original_proof: OriginalAssetProof,
        replacement_proof: CloudKitReplacementResourceProof,
    },
    NoDateCandidate,
    NoRawResource,
    RawSizeMismatch,
    RawHashMismatch,
    Ambiguous,
    IncompleteTransient,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CloudKitOriginalAssetResolution {
    pub observations: CloudKitOriginalAssetResolveObservations,
    #[serde(flatten)]
    pub disposition: CloudKitOriginalAssetResolveDisposition,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CloudKitOriginalAssetInventoryFingerprint {
    pub resolver_version: String,
    pub sha256: String,
    /// Unique normalized CPLAsset inventory identities scanned in the proven date window.
    pub records_scanned: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CloudKitOriginalAssetBatchResolveOutcome {
    pub resolutions: BTreeMap<String, CloudKitOriginalAssetResolution>,
    pub inventory: Option<CloudKitOriginalAssetInventoryFingerprint>,
}

impl CloudKitOriginalAssetBatchResolveOutcome {
    pub fn exact_original_proofs(&self) -> BTreeMap<String, OriginalAssetProof> {
        self.resolutions
            .iter()
            .filter_map(|(asset_id, resolution)| match &resolution.disposition {
                CloudKitOriginalAssetResolveDisposition::ExactOriginal { proof } => {
                    Some((asset_id.clone(), proof.clone()))
                }
                _ => None,
            })
            .collect()
    }

    pub fn non_exact_asset_ids(&self) -> Vec<String> {
        self.resolutions
            .iter()
            .filter(|(_, resolution)| {
                !matches!(
                    resolution.disposition,
                    CloudKitOriginalAssetResolveDisposition::ExactOriginal { .. }
                )
            })
            .map(|(asset_id, _)| asset_id.clone())
            .collect()
    }
}

pub fn load_upload_session(path: &Path) -> Result<UploadSession, UploadError> {
    let json = std::fs::read_to_string(path).map_err(|source| UploadError::ReadSession {
        path: path.to_path_buf(),
        source,
    })?;
    let raw: RawUploadSession =
        serde_json::from_str(&json).map_err(|source| UploadError::DecodeSession {
            path: Some(path.to_path_buf()),
            source,
        })?;
    raw.validate()
}

pub const PROVIDER_SESSION_SUPPORTED_REQUIREMENT: &str = "The optimizer does not create Apple sessions and has no supported provider setup or credential handoff. It only reads an externally prepared session JSON file. Apple ID, password, MFA, an icloudpd or docker-icloudpd keyring, and cookie directories are not session sources. A cookiejar path in the JSON is ignored. A file that matches this schema is not authenticated. Authentication rejection is only an HTTP 401 or 403 from CloudKit or Photos after a request is sent. A CloudKit read session needs dsid, ckdatabasews_url or webservices.ckdatabasews.url, cloudkit_query_params clientBuildNumber, clientMasteringNumber, clientId, dsid, remapEnums=True, and getCurrentSyncToken=True, plus cookies including X-APPLE-WEBAUTH-TOKEN. SharedSync zones require database_scope \"shared\", a zone name starting with SharedSync-, and owner_record_name. An explicit private scope on a SharedSync zone is a local misconfiguration and is not rewritten. An upload session needs dsid, photosupload_url or webservices.photosupload.url, and cookies including X-APPLE-WEBAUTH-TOKEN.";

/// There is no supported producer of an optimizer session file in this
/// repository or in the documented upstream tools checked for this diagnosis.
pub const MISSING_UPSTREAM_PROVIDER_CAPABILITY: &str = "Missing upstream capability: this repository has no provider setup or session handoff. icloudpd and docker-icloudpd cookies and keyrings are not an upload-session source. pyicloud's documented normal-auth CLI persists pyicloud's own session and has no documented export into this optimizer schema. pyicloud's documented Photos upload accepts JPEG (image/jpeg) and rejects unsupported media with HTTP 415; its documented Shared Library operations are reads and favorite mutation, not HEIC upload into a Shared library. No supported command produces an optimizer session file. Local diagnosis does not restore the upload pipeline.";

/// Apple's documented placement path. Diagnosis does not perform it.
pub const DOCUMENTED_USER_MEDIATED_IMPORT: &str = "Documented user-mediated path: published Photos import adds a file to the personal library. Shared placement is a later Photos menu: View > Personal Library, select the imported HEIC replacements, then Image > Move [n] Photos to Shared Library. That menu is documented UI. Apple's Shortcuts guide documents Save to Photo Album and does not document a per-item Shared Library move. This diagnosis does not run Photos, does not query the Photos library, does not move originals, does not verify the signed-in account or system library, and does not record upload or remote readback.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSessionRole {
    Upload,
    CloudKitRead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSessionDiagnosticClass {
    LocalConfigurationValid,
    LocalMisconfiguration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderTransportFailureClass {
    LocalMisconfiguration,
    AuthRejection,
    RemoteFailure,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProviderSessionDiagnostic {
    pub role: ProviderSessionRole,
    pub class: ProviderSessionDiagnosticClass,
    pub code: &'static str,
    pub message: String,
    pub network_contacted: bool,
    pub authenticated: bool,
    /// Always false. A local schema match is not an upload-pipeline restore.
    pub restores_upload_pipeline: bool,
    pub missing_upstream_capability: &'static str,
    pub documented_user_mediated_import: &'static str,
    pub supported_requirement: &'static str,
}

impl ProviderSessionDiagnostic {
    pub fn local(
        role: ProviderSessionRole,
        class: ProviderSessionDiagnosticClass,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            role,
            class,
            code,
            message: message.into(),
            network_contacted: false,
            authenticated: false,
            restores_upload_pipeline: false,
            missing_upstream_capability: MISSING_UPSTREAM_PROVIDER_CAPABILITY,
            documented_user_mediated_import: DOCUMENTED_USER_MEDIATED_IMPORT,
            supported_requirement: PROVIDER_SESSION_SUPPORTED_REQUIREMENT,
        }
    }
}

/// Validates a session file locally. This never contacts Apple and never
/// reports authentication success or an authentication rejection.
pub fn diagnose_provider_session(
    role: ProviderSessionRole,
    json: &str,
) -> ProviderSessionDiagnostic {
    let result = match role {
        ProviderSessionRole::Upload => UploadSession::from_json(json).map(|_| ()),
        ProviderSessionRole::CloudKitRead => CloudKitDeleteSession::from_json(json).map(|_| ()),
    };
    match result {
        Ok(()) => ProviderSessionDiagnostic::local(
            role,
            ProviderSessionDiagnosticClass::LocalConfigurationValid,
            "local_configuration_valid",
            "session file matches the supported local schema; this check did not authenticate and does not restore the upload pipeline",
        ),
        Err(error) => ProviderSessionDiagnostic::local(
            role,
            ProviderSessionDiagnosticClass::LocalMisconfiguration,
            local_session_diagnostic_code(&error),
            local_session_diagnostic_message(&error),
        ),
    }
}

pub fn classify_provider_transport_failure(error: &UploadError) -> ProviderTransportFailureClass {
    match error {
        UploadError::ReadSession { .. }
        | UploadError::DecodeSession { .. }
        | UploadError::InvalidSession(_) => ProviderTransportFailureClass::LocalMisconfiguration,
        UploadError::UploadHttpStatus { status, .. }
        | UploadError::PhotosPutAssetRejected { status, .. }
            if matches!(*status, 401 | 403) =>
        {
            ProviderTransportFailureClass::AuthRejection
        }
        _ => ProviderTransportFailureClass::RemoteFailure,
    }
}

fn local_session_diagnostic_code(error: &UploadError) -> &'static str {
    match error {
        UploadError::ReadSession { .. } => "session_unreadable",
        UploadError::DecodeSession { .. } => "session_undecodable",
        UploadError::InvalidSession(message)
            if message.contains("SharedSync zones must use the shared CloudKit database scope") =>
        {
            "shared_sync_requires_shared_scope"
        }
        UploadError::InvalidSession(_) => "local_session_invalid",
        _ => "local_session_invalid",
    }
}

fn local_session_diagnostic_message(error: &UploadError) -> String {
    match error {
        UploadError::ReadSession { .. } => "session file could not be read".to_string(),
        UploadError::DecodeSession { .. } => "session JSON could not be decoded".to_string(),
        UploadError::InvalidSession(message) => message.clone(),
        _ => "session file is not locally valid".to_string(),
    }
}

/// Reads only the optional `expires_at_unix_seconds` field of a session file.
///
/// The refresh tooling records the earliest Apple auth-cookie expiry there so
/// the monitor can warn ahead of time and stop network stages once it lapses.
/// No credential value is decoded or returned.
pub fn read_session_expiry(path: &Path) -> Result<Option<u64>, UploadError> {
    #[derive(Deserialize)]
    struct ExpiryOnly {
        #[serde(default)]
        expires_at_unix_seconds: Option<u64>,
    }
    let json = std::fs::read_to_string(path).map_err(|source| UploadError::ReadSession {
        path: path.to_path_buf(),
        source,
    })?;
    let expiry: ExpiryOnly =
        serde_json::from_str(&json).map_err(|source| UploadError::DecodeSession {
            path: Some(path.to_path_buf()),
            source,
        })?;
    Ok(expiry.expires_at_unix_seconds)
}

pub fn load_cloudkit_delete_session(path: &Path) -> Result<CloudKitDeleteSession, UploadError> {
    let json = std::fs::read_to_string(path).map_err(|source| UploadError::ReadSession {
        path: path.to_path_buf(),
        source,
    })?;
    let raw: RawCloudKitDeleteSession =
        serde_json::from_str(&json).map_err(|source| UploadError::DecodeSession {
            path: Some(path.to_path_buf()),
            source,
        })?;
    raw.validate()
}

pub fn run_icloud_upload(
    request: &IcloudUploadRequest,
) -> Result<IcloudUploadOutcome, UploadError> {
    run_icloud_upload_with_verified_source(
        &request.session_path,
        &request.heic_source,
        &request.destination,
    )
}

pub(crate) fn run_icloud_upload_with_verified_source(
    session_path: &Path,
    heic_source: &VerifiedUploadSource,
    destination: &CloudKitLibraryDestination,
) -> Result<IcloudUploadOutcome, UploadError> {
    let session = load_upload_session(session_path)?;
    let transport = ReqwestPhotosUploadTransport::new()?;
    PhotosUploadClient::new(transport).upload_verified_source_to_library(
        &session,
        heic_source,
        destination,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhotosUploadEndpoint {
    CreateUploadUrl,
    PutAsset,
    UploadStatus,
}

impl PhotosUploadEndpoint {
    fn as_str(self) -> &'static str {
        match self {
            Self::CreateUploadUrl => "createUploadUrl",
            Self::PutAsset => "putAsset",
            Self::UploadStatus => "uploadStatus",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SingleFileUploadRequest {
    pub file_checksum: String,
    #[serde(rename = "size")]
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrapping_key: Option<String>,
    pub reference_checksum: String,
    pub receipt: String,
}

pub trait PhotosUploadTransport {
    fn post_service_json(
        &mut self,
        session: &UploadSession,
        endpoint: PhotosUploadEndpoint,
        payload: Value,
    ) -> Result<Value, UploadError>;

    fn post_signed_upload(
        &mut self,
        session: &UploadSession,
        upload_url: &Url,
        heic_file: File,
        heic_size: u64,
    ) -> Result<(SingleFileUploadRequest, String, u64), UploadError>;
}

pub trait CloudKitDeleteTransport {
    fn post_records_modify(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError>;

    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError>;
}

pub trait CloudKitOriginalAssetReadTransport {
    fn post_records_query(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError>;

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError>;
}

impl<T: CloudKitDeleteTransport + ?Sized> CloudKitDeleteTransport for &mut T {
    fn post_records_modify(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        (**self).post_records_modify(session, payload)
    }

    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        (**self).post_records_lookup(session, payload)
    }
}

impl<T: CloudKitOriginalAssetReadTransport + ?Sized> CloudKitOriginalAssetReadTransport for &mut T {
    fn post_records_query(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        (**self).post_records_query(session, payload)
    }

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        (**self).download_resource(session, download_url, expected_size_bytes)
    }
}

impl<T: PhotosUploadTransport + ?Sized> PhotosUploadTransport for &mut T {
    fn post_service_json(
        &mut self,
        session: &UploadSession,
        endpoint: PhotosUploadEndpoint,
        payload: Value,
    ) -> Result<Value, UploadError> {
        (**self).post_service_json(session, endpoint, payload)
    }

    fn post_signed_upload(
        &mut self,
        session: &UploadSession,
        upload_url: &Url,
        heic_file: File,
        heic_size: u64,
    ) -> Result<(SingleFileUploadRequest, String, u64), UploadError> {
        (**self).post_signed_upload(session, upload_url, heic_file, heic_size)
    }
}

pub struct PhotosUploadClient<T> {
    transport: T,
    status_poll_delay: Duration,
    max_status_polls: usize,
}

impl<T: PhotosUploadTransport> PhotosUploadClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            status_poll_delay: DEFAULT_UPLOAD_STATUS_POLL_DELAY,
            max_status_polls: DEFAULT_UPLOAD_STATUS_POLLS,
        }
    }

    pub fn with_status_poll_delay(mut self, delay: Duration) -> Self {
        self.status_poll_delay = delay;
        self
    }

    pub fn with_max_status_polls(mut self, max_status_polls: usize) -> Self {
        self.max_status_polls = max_status_polls;
        self
    }

    pub fn upload_heic(
        &mut self,
        session: &UploadSession,
        heic_path: &Path,
    ) -> Result<IcloudUploadOutcome, UploadError> {
        self.upload_heic_to_library(
            session,
            heic_path,
            &CloudKitLibraryDestination::primary_sync(),
        )
    }

    pub fn upload_heic_to_library(
        &mut self,
        session: &UploadSession,
        heic_path: &Path,
        destination: &CloudKitLibraryDestination,
    ) -> Result<IcloudUploadOutcome, UploadError> {
        let source = VerifiedUploadSource::open_candidate(heic_path)?;
        self.upload_verified_source_to_library(session, &source, destination)
    }

    pub fn upload_verified_source_to_library(
        &mut self,
        session: &UploadSession,
        source: &VerifiedUploadSource,
        destination: &CloudKitLibraryDestination,
    ) -> Result<IcloudUploadOutcome, UploadError> {
        let total_started = Instant::now();
        validate_library_destination(destination)?;
        let heic_size = source.size_bytes;

        let create_started = Instant::now();
        let create_response = self.transport.post_service_json(
            session,
            PhotosUploadEndpoint::CreateUploadUrl,
            create_upload_url_payload(heic_size, destination),
        )?;
        let create_upload_url_wall_time_millis = create_started.elapsed().as_millis() as u64;
        let upload_url = parse_create_upload_url_response(create_response)?;
        let signed_upload_started = Instant::now();
        let (single_file, streamed_heic_sha256, streamed_size_bytes) = self
            .transport
            .post_signed_upload(session, &upload_url, source.held_file()?, heic_size)?;
        let signed_upload_wall_time_millis = signed_upload_started.elapsed().as_millis() as u64;
        validate_single_file_upload_request(&single_file)?;
        if single_file.size_bytes != heic_size {
            return Err(UploadError::SignedUploadSizeMismatch {
                expected: heic_size,
                actual: single_file.size_bytes,
            });
        }
        if streamed_size_bytes != heic_size {
            return Err(UploadError::StreamedHeicSizeMismatch {
                expected: heic_size,
                actual: streamed_size_bytes,
            });
        }

        let put_asset_started = Instant::now();
        let put_response = self.transport.post_service_json(
            session,
            PhotosUploadEndpoint::PutAsset,
            put_asset_payload(
                &source.filename,
                source.last_modified_millis,
                session.time_zone_offset_minutes,
                &session.local_time_zone_id,
                &single_file,
                destination,
            ),
        )?;
        let put_asset_wall_time_millis = put_asset_started.elapsed().as_millis() as u64;
        let put_asset = parse_put_asset_response(put_response)?;
        let upload_status_started = Instant::now();
        let upload_status_polls = if let Some(upload_job_id) = put_asset.upload_job_id.as_deref() {
            self.poll_until_upload_complete(session, upload_job_id)?
        } else {
            0
        };
        let upload_status_wall_time_millis = upload_status_started.elapsed().as_millis() as u64;
        let total_wall_time_millis = total_started.elapsed().as_millis() as u64;

        Ok(IcloudUploadOutcome {
            response: IcloudUploadResponse {
                asset_id: put_asset.cpl_asset,
                filename: Some(source.filename.clone()),
                master_id: Some(put_asset.cpl_master),
                database_scope: destination.database_scope,
                zone_name: destination.zone_name.clone(),
                owner_record_name: destination.owner_record_name.clone(),
            },
            streamed_heic_sha256,
            streamed_size_bytes,
            timings: UploadTimings {
                create_upload_url_wall_time_millis,
                signed_upload_wall_time_millis,
                put_asset_wall_time_millis,
                upload_status_wall_time_millis,
                upload_status_polls,
                total_wall_time_millis,
            },
        })
    }

    fn poll_until_upload_complete(
        &mut self,
        session: &UploadSession,
        upload_job_id: &str,
    ) -> Result<usize, UploadError> {
        if self.max_status_polls == 0 {
            return Err(UploadError::PhotosUploadStatusTimedOut);
        }

        for attempt in 0..self.max_status_polls {
            let response = self.transport.post_service_json(
                session,
                PhotosUploadEndpoint::UploadStatus,
                json!({ "uploadJobIds": [upload_job_id] }),
            )?;
            match parse_upload_status_response(response, upload_job_id)? {
                UploadStatusState::Complete => return Ok(attempt + 1),
                UploadStatusState::InProgress => {
                    if attempt + 1 < self.max_status_polls && !self.status_poll_delay.is_zero() {
                        sleep(self.status_poll_delay);
                    }
                }
            }
        }

        Err(UploadError::PhotosUploadStatusTimedOut)
    }
}

pub struct CloudKitDeleteClient<T> {
    transport: T,
}

impl<T> CloudKitDeleteClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }
}

impl<T: CloudKitDeleteTransport> CloudKitDeleteClient<T> {
    /// Read-only: look up each requested original with the same
    /// `records/lookup` payload the delete reconciliation uses and describe
    /// the raw response per record without judging it. Owner record names are
    /// reported only as their relation to the requested owner.
    pub fn describe_delete_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitDeleteBatchRequest,
    ) -> Result<Vec<Value>, UploadError> {
        validate_cloudkit_delete_batch_request(request)?;
        let destination = cloudkit_delete_batch_destination(request)?;
        validate_session_destination(session, &destination)?;
        let record_names: Vec<&str> = request
            .requests
            .iter()
            .map(|request| request.record_name.as_str())
            .collect();
        let response = self.transport.post_records_lookup(
            session,
            cloudkit_records_lookup_payload(&record_names, &["isDeleted"], &destination),
        )?;
        let records = response.get("records").and_then(Value::as_array).ok_or(
            UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup response must include records",
            ),
        )?;
        let mut described = Vec::with_capacity(request.requests.len());
        for item in &request.requests {
            let record = records.iter().find(|record| {
                record.get("recordName").and_then(Value::as_str) == Some(item.record_name.as_str())
            });
            described.push(describe_delete_lookup_record(record, item));
        }
        Ok(described)
    }

    /// Deletes our own uploaded HEIC record. The target can only come from
    /// [`Self::resolve_uploaded_heic_delete_target`], which found the record
    /// by the uploaded HEIC's SHA-256, so it can never name a RAW original.
    pub fn delete_uploaded_heic(
        &mut self,
        session: &CloudKitDeleteSession,
        target: &UploadedHeicDeleteTarget,
    ) -> Result<CloudKitDeleteOutcome, UploadError> {
        self.delete_single_record_unchecked(session, &target.request)
    }

    /// Sends one iCloud delete of RAW originals. The only way to delete an
    /// original: the batch can only be built from `DeleteAuthorized` tokens.
    pub fn delete_originals_batch_with_preflight<E, F>(
        &mut self,
        session: &CloudKitDeleteSession,
        batch: &crate::delete_authority::AuthorizedDeleteBatch,
        preflight: F,
    ) -> Result<Vec<CloudKitDeleteOutcome>, CloudKitDeleteBatchSendError<E>>
    where
        F: FnOnce(&Value) -> Result<(), E>,
    {
        self.send_delete_batch_with_preflight_unchecked(session, batch.request(), preflight)
    }

    fn delete_single_record_unchecked(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitDeleteRequest,
    ) -> Result<CloudKitDeleteOutcome, UploadError> {
        validate_cloudkit_delete_request(request)?;
        validate_session_destination(
            session,
            &CloudKitLibraryDestination {
                database_scope: request.database_scope,
                zone_name: request.zone_name.clone(),
                owner_record_name: request.owner_record_name.clone(),
            },
        )?;
        let response = self
            .transport
            .post_records_modify(session, cloudkit_delete_payload(request))?;
        parse_cloudkit_delete_response(response, request)
    }

    #[cfg(test)]
    fn send_delete_batch_unchecked(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitDeleteBatchRequest,
    ) -> Result<Vec<CloudKitDeleteOutcome>, UploadError> {
        validate_cloudkit_delete_batch_request(request)?;
        validate_session_destination(session, &cloudkit_delete_batch_destination(request)?)?;
        let response = self
            .transport
            .post_records_modify(session, cloudkit_delete_batch_payload(request))?;
        parse_cloudkit_delete_batch_response(response, request)
    }

    fn send_delete_batch_with_preflight_unchecked<E, F>(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitDeleteBatchRequest,
        preflight: F,
    ) -> Result<Vec<CloudKitDeleteOutcome>, CloudKitDeleteBatchSendError<E>>
    where
        F: FnOnce(&Value) -> Result<(), E>,
    {
        validate_cloudkit_delete_batch_request(request)
            .map_err(CloudKitDeleteBatchSendError::InvalidRequest)?;
        let destination = cloudkit_delete_batch_destination(request)
            .map_err(CloudKitDeleteBatchSendError::InvalidRequest)?;
        validate_session_destination(session, &destination)
            .map_err(CloudKitDeleteBatchSendError::InvalidRequest)?;
        let payload = cloudkit_delete_batch_payload(request);
        preflight(&payload).map_err(CloudKitDeleteBatchSendError::Preflight)?;
        let response = self
            .transport
            .post_records_modify(session, payload)
            .map_err(CloudKitDeleteBatchSendError::Remote)?;
        parse_cloudkit_delete_batch_response(response, request)
            .map_err(CloudKitDeleteBatchSendError::Remote)
    }

    pub fn lookup_delete_states(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitDeleteBatchRequest,
    ) -> Result<CloudKitDeleteStateLookupResult, UploadError> {
        validate_cloudkit_delete_batch_request(request)?;
        let first = request
            .requests
            .first()
            .ok_or(UploadError::InvalidCloudKitDeleteRequest(
                "at least one original asset delete request is required",
            ))?;
        let destination = CloudKitLibraryDestination {
            database_scope: first.database_scope,
            zone_name: first.zone_name.clone(),
            owner_record_name: first.owner_record_name.clone(),
        };
        validate_session_destination(session, &destination)?;
        let record_names: Vec<&str> = request
            .requests
            .iter()
            .map(|request| request.record_name.as_str())
            .collect();
        let response = self.transport.post_records_lookup(
            session,
            cloudkit_records_lookup_payload(&record_names, &["isDeleted"], &destination),
        )?;
        parse_cloudkit_delete_state_lookup_response(response, request)
    }

    pub fn validate_active_asset_identity(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitActiveAssetReadRequest,
    ) -> Result<CloudKitActiveAssetValidation, UploadError> {
        validate_active_asset_read_request(request)?;
        let destination = CloudKitLibraryDestination {
            database_scope: request.database_scope,
            zone_name: request.zone_name.clone(),
            owner_record_name: request.owner_record_name.clone(),
        };
        validate_session_destination(session, &destination)?;
        let response = self.transport.post_records_lookup(
            session,
            cloudkit_records_lookup_all_fields_payload(
                &[request.record_name.as_str()],
                &destination,
            ),
        )?;
        validate_active_asset_lookup_response(response, request)
    }
}

impl<T: CloudKitDeleteTransport + CloudKitOriginalAssetReadTransport> CloudKitDeleteClient<T> {
    pub fn resolve_uploaded_heic_asset(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        self.resolve_uploaded_heic_asset_with_mode(
            session,
            request,
            UploadedHeicInitialStateMode::RequireActive,
        )
    }

    /// Resolves our uploaded HEIC by hash and returns the only value
    /// [`CloudKitDeleteClient::delete_uploaded_heic`] accepts.
    pub fn resolve_uploaded_heic_delete_target(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
    ) -> Result<UploadedHeicDeleteTarget, UploadError> {
        let resolved = self.resolve_uploaded_heic_asset(session, request)?;
        Ok(UploadedHeicDeleteTarget {
            request: CloudKitDeleteRequest {
                record_name: resolved.record_name.clone(),
                record_change_tag: resolved.record_change_tag.clone(),
                database_scope: request.database_scope,
                zone_name: request.zone_name.clone(),
                owner_record_name: request.owner_record_name.clone(),
            },
            resolved,
        })
    }

    pub fn inspect_uploaded_heic_asset_initial_state(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        self.resolve_uploaded_heic_asset_with_mode(
            session,
            request,
            UploadedHeicInitialStateMode::ObserveExact,
        )
    }

    pub fn inspect_uploaded_heic_asset_initial_state_full_fields(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        self.resolve_uploaded_heic_asset_with_mode(
            session,
            request,
            UploadedHeicInitialStateMode::ObserveExactFullFields,
        )
    }

    fn resolve_uploaded_heic_asset_with_mode(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
        mode: UploadedHeicInitialStateMode,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        validate_uploaded_heic_resolve_request(request)?;
        let destination = CloudKitLibraryDestination {
            database_scope: request.database_scope,
            zone_name: request.zone_name.clone(),
            owner_record_name: request.owner_record_name.clone(),
        };
        validate_session_destination(session, &destination)?;
        let asset_payload = match mode {
            UploadedHeicInitialStateMode::ObserveExactFullFields => {
                cloudkit_records_lookup_all_fields_payload(
                    &[request.uploaded_asset_id.as_str()],
                    &destination,
                )
            }
            UploadedHeicInitialStateMode::RequireActive
            | UploadedHeicInitialStateMode::ObserveExact => cloudkit_records_lookup_payload(
                &[request.uploaded_asset_id.as_str()],
                &["masterRef", "isDeleted"],
                &destination,
            ),
        };
        let asset_response = self.transport.post_records_lookup(session, asset_payload)?;
        let asset = parse_uploaded_heic_asset_lookup_response(asset_response, request, mode)?;
        let master_response = self.transport.post_records_lookup(
            session,
            cloudkit_records_lookup_payload(
                &[asset.master_record_name.as_str()],
                &[
                    "resOriginalRes",
                    "resOriginalFileType",
                    "resOriginalAltRes",
                    "resOriginalAltFileType",
                    "resSidecarRes",
                    "resSidecarFileType",
                    "resOriginalVidComplRes",
                    "resOriginalVidComplFileType",
                ],
                &destination,
            ),
        )?;
        let download_url = parse_uploaded_heic_master_lookup_response(
            master_response,
            &asset.master_record_name,
            request.expected_size_bytes,
            request,
            &asset.owner_record_name,
        )?;
        let download = self.transport.download_resource(
            session,
            &download_url,
            request.expected_size_bytes,
        )?;
        if download.sha256 != request.expected_heic_sha256 {
            return Err(UploadError::CloudKitUploadedHeicDownloadHashMismatch {
                expected: request.expected_heic_sha256.clone(),
                actual: download.sha256,
            });
        }
        Ok(CloudKitUploadedHeicAsset {
            record_name: asset.record_name,
            record_change_tag: asset.record_change_tag,
            master_record_name: asset.master_record_name,
            owner_record_name_sha256: format!(
                "{:x}",
                Sha256::digest(asset.owner_record_name.as_bytes())
            ),
            initial_remote_state: asset.initial_remote_state,
            initial_state_lookup_mode: mode.lookup_mode(),
            matched_heic_sha256: request.expected_heic_sha256.clone(),
            size_bytes: download.size_bytes,
        })
    }
}

/// A deliberately narrow capability for the audit path: CloudKit
/// `records/lookup` plus resource download, with no records/modify, upload,
/// or delete operation in its API.
pub trait CloudKitUploadedHeicReadTransport {
    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError>;

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError>;

    /// Same download, also writing every byte to `sink` (a create-new temp
    /// file the caller owns). The hash covers exactly the bytes written.
    /// Transports that cannot write a copy refuse, so nothing is pulled.
    fn download_resource_into(
        &mut self,
        _session: &CloudKitDeleteSession,
        _download_url: &Url,
        _expected_size_bytes: u64,
        _sink: &mut File,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        Err(UploadError::InvalidCloudKitDeleteRequest(
            "this transport cannot write a targeted HEIC pull",
        ))
    }
}

impl<T: CloudKitUploadedHeicReadTransport + ?Sized> CloudKitUploadedHeicReadTransport for &mut T {
    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        (**self).post_records_lookup(session, payload)
    }

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        (**self).download_resource(session, download_url, expected_size_bytes)
    }

    fn download_resource_into(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
        sink: &mut File,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        (**self).download_resource_into(session, download_url, expected_size_bytes, sink)
    }
}

pub struct CloudKitUploadedHeicReadClient<T> {
    transport: T,
}

impl<T> CloudKitUploadedHeicReadClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }
}

impl<T: CloudKitUploadedHeicReadTransport> CloudKitUploadedHeicReadClient<T> {
    /// Readback that also writes the downloaded bytes to `sink`. Succeeds only
    /// if the bytes hash to the uploaded HEIC's SHA-256 and size.
    pub fn resolve_uploaded_heic_asset_into(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
        sink: &mut File,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        resolve_uploaded_heic_asset_with_transport_into(
            &mut self.transport,
            session,
            request,
            UploadedHeicInitialStateMode::RequireActive,
            Some(sink),
        )
    }

    pub fn resolve_uploaded_heic_asset(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        resolve_uploaded_heic_asset_with_transport(
            &mut self.transport,
            session,
            request,
            UploadedHeicInitialStateMode::RequireActive,
        )
    }

    pub fn inspect_uploaded_heic_asset_initial_state(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        resolve_uploaded_heic_asset_with_transport(
            &mut self.transport,
            session,
            request,
            UploadedHeicInitialStateMode::ObserveExact,
        )
    }

    pub fn inspect_uploaded_heic_asset_initial_state_full_fields(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitUploadedHeicResolveRequest,
    ) -> Result<CloudKitUploadedHeicAsset, UploadError> {
        resolve_uploaded_heic_asset_with_transport(
            &mut self.transport,
            session,
            request,
            UploadedHeicInitialStateMode::ObserveExactFullFields,
        )
    }

    pub fn validate_active_asset_identity(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitActiveAssetReadRequest,
    ) -> Result<CloudKitActiveAssetValidation, UploadError> {
        validate_active_asset_read_request(request)?;
        let destination = CloudKitLibraryDestination {
            database_scope: request.database_scope,
            zone_name: request.zone_name.clone(),
            owner_record_name: request.owner_record_name.clone(),
        };
        validate_session_destination(session, &destination)?;
        let response = self.transport.post_records_lookup(
            session,
            cloudkit_records_lookup_all_fields_payload(
                &[request.record_name.as_str()],
                &destination,
            ),
        )?;
        validate_active_asset_lookup_response(response, request)
    }
}

#[derive(Clone, Copy)]
enum UploadedHeicInitialStateMode {
    RequireActive,
    ObserveExact,
    ObserveExactFullFields,
}

impl UploadedHeicInitialStateMode {
    fn lookup_mode(self) -> CloudKitUploadedHeicInitialStateLookupMode {
        match self {
            Self::RequireActive | Self::ObserveExact => {
                CloudKitUploadedHeicInitialStateLookupMode::FilteredMarker
            }
            Self::ObserveExactFullFields => CloudKitUploadedHeicInitialStateLookupMode::FullFields,
        }
    }
}

fn resolve_uploaded_heic_asset_with_transport<T: CloudKitUploadedHeicReadTransport>(
    transport: &mut T,
    session: &CloudKitDeleteSession,
    request: &CloudKitUploadedHeicResolveRequest,
    mode: UploadedHeicInitialStateMode,
) -> Result<CloudKitUploadedHeicAsset, UploadError> {
    resolve_uploaded_heic_asset_with_transport_into(transport, session, request, mode, None)
}

fn resolve_uploaded_heic_asset_with_transport_into<T: CloudKitUploadedHeicReadTransport>(
    transport: &mut T,
    session: &CloudKitDeleteSession,
    request: &CloudKitUploadedHeicResolveRequest,
    mode: UploadedHeicInitialStateMode,
    sink: Option<&mut File>,
) -> Result<CloudKitUploadedHeicAsset, UploadError> {
    validate_uploaded_heic_resolve_request(request)?;
    let destination = CloudKitLibraryDestination {
        database_scope: request.database_scope,
        zone_name: request.zone_name.clone(),
        owner_record_name: request.owner_record_name.clone(),
    };
    validate_session_destination(session, &destination)?;
    let asset_payload = match mode {
        UploadedHeicInitialStateMode::ObserveExactFullFields => {
            cloudkit_records_lookup_all_fields_payload(
                &[request.uploaded_asset_id.as_str()],
                &destination,
            )
        }
        UploadedHeicInitialStateMode::RequireActive
        | UploadedHeicInitialStateMode::ObserveExact => cloudkit_records_lookup_payload(
            &[request.uploaded_asset_id.as_str()],
            &["masterRef", "isDeleted"],
            &destination,
        ),
    };
    let asset_response = transport.post_records_lookup(session, asset_payload)?;
    let asset = parse_uploaded_heic_asset_lookup_response(asset_response, request, mode)?;
    let master_response = transport.post_records_lookup(
        session,
        cloudkit_records_lookup_payload(
            &[asset.master_record_name.as_str()],
            &[
                "resOriginalRes",
                "resOriginalFileType",
                "resOriginalAltRes",
                "resOriginalAltFileType",
                "resSidecarRes",
                "resSidecarFileType",
                "resOriginalVidComplRes",
                "resOriginalVidComplFileType",
            ],
            &destination,
        ),
    )?;
    let download_url = parse_uploaded_heic_master_lookup_response(
        master_response,
        &asset.master_record_name,
        request.expected_size_bytes,
        request,
        &asset.owner_record_name,
    )?;
    let download = match sink {
        Some(sink) => transport.download_resource_into(
            session,
            &download_url,
            request.expected_size_bytes,
            sink,
        )?,
        None => transport.download_resource(session, &download_url, request.expected_size_bytes)?,
    };
    if download.sha256 != request.expected_heic_sha256 {
        return Err(UploadError::CloudKitUploadedHeicDownloadHashMismatch {
            expected: request.expected_heic_sha256.clone(),
            actual: download.sha256,
        });
    }
    Ok(CloudKitUploadedHeicAsset {
        record_name: asset.record_name,
        record_change_tag: asset.record_change_tag,
        master_record_name: asset.master_record_name,
        owner_record_name_sha256: format!(
            "{:x}",
            Sha256::digest(asset.owner_record_name.as_bytes())
        ),
        initial_remote_state: asset.initial_remote_state,
        initial_state_lookup_mode: mode.lookup_mode(),
        matched_heic_sha256: request.expected_heic_sha256.clone(),
        size_bytes: download.size_bytes,
    })
}

impl<T: CloudKitOriginalAssetReadTransport> CloudKitDeleteClient<T> {
    /// Query the authoritative Photos Recently Deleted index and prove each
    /// requested CPLAsset in the exact database/zone/owner destination.
    ///
    /// The query is deliberately exhaustive (subject to `max_pages`) and
    /// read-only.  A continuation marker that cannot be exhausted is an
    /// error, never a negative proof.  The caller must keep unconfirmed
    /// requests out of the Deleted state.
    pub fn lookup_recently_deleted(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitDeleteBatchRequest,
        start_rank: u64,
        page_size: u64,
        max_pages: u64,
    ) -> Result<CloudKitRecentlyDeletedLookupResult, UploadError> {
        validate_cloudkit_delete_batch_request(request)?;
        if max_pages == 0 {
            return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted query max_pages must be greater than zero",
            ));
        }
        let first = request
            .requests
            .first()
            .ok_or(UploadError::InvalidCloudKitDeleteRequest(
                "at least one original asset delete request is required",
            ))?;
        let destination = CloudKitLibraryDestination {
            database_scope: first.database_scope,
            zone_name: first.zone_name.clone(),
            owner_record_name: first.owner_record_name.clone(),
        };
        if request.requests.iter().any(|item| {
            item.database_scope != destination.database_scope
                || item.zone_name != destination.zone_name
                || item.owner_record_name != destination.owner_record_name
        }) {
            return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted request mixes database or zone destinations",
            ));
        }
        validate_session_destination(session, &destination)?;

        let requested = request
            .requests
            .iter()
            .map(|item| item.record_name.clone())
            .collect::<BTreeSet<_>>();
        let mut confirmed = BTreeMap::new();
        let mut seen_record_names = BTreeSet::new();
        let mut continuation_marker = None;
        let mut pages_read = 0_u64;

        loop {
            if pages_read >= max_pages {
                if continuation_marker.is_some() {
                    return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                        "Recently Deleted query reached max_pages before exhaustion",
                    ));
                }
                break;
            }
            let payload = cloudkit_recently_deleted_query_payload(
                start_rank,
                page_size,
                continuation_marker.as_deref(),
                &destination,
            );
            let response = self.transport.post_records_query(session, payload)?;
            pages_read = pages_read.saturating_add(1);
            let page =
                parse_cloudkit_recently_deleted_query_response(response, &destination, &requested)?;
            for record_name in page.unconfirmed {
                if !seen_record_names.insert(record_name) {
                    return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                        "Recently Deleted query returned duplicate CPLAsset recordName",
                    ));
                }
            }
            for (record_name, proof) in page.confirmed {
                if !seen_record_names.insert(record_name.clone())
                    || confirmed.insert(record_name, proof).is_some()
                {
                    return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                        "Recently Deleted query returned duplicate CPLAsset recordName",
                    ));
                }
            }
            continuation_marker = page.continuation_marker;
            if continuation_marker.is_none() {
                break;
            }
        }

        let mut confirmed_proofs = Vec::new();
        let mut unconfirmed_requests = Vec::new();
        for item in &request.requests {
            if let Some(proof) = confirmed.remove(&item.record_name) {
                confirmed_proofs.push(proof);
            } else {
                // A false/missing marker is intentionally indistinguishable
                // from an absent record to the state machine: neither is a
                // Recently Deleted proof.
                unconfirmed_requests.push(item.clone());
            }
        }
        if !confirmed.is_empty() {
            return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted query returned an unrequested CPLAsset",
            ));
        }
        Ok(CloudKitRecentlyDeletedLookupResult {
            confirmed: confirmed_proofs,
            unconfirmed: unconfirmed_requests,
        })
    }

    pub fn resolve_original_asset(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitOriginalAssetResolveRequest,
    ) -> Result<OriginalAssetProof, UploadError> {
        validate_original_asset_resolve_request(request)?;
        validate_original_asset_pagination_range(request)?;
        let target_window = OriginalAssetDateWindow::new(
            request.source_captured_unix_seconds,
            request.capture_tolerance_seconds,
        );
        let mut matches = Vec::new();
        let mut exhausted = false;
        let seek_result = seek_original_asset_query_page(
            request.start_rank,
            request.page_size,
            request.max_pages,
            &target_window,
            |start_rank| {
                let payload = cloudkit_original_asset_query_payload(
                    start_rank,
                    request.page_size,
                    None,
                    &session.zone,
                );
                let response = self.transport.post_records_query(session, payload)?;
                parse_original_asset_query_response(response, request, &session.zone)
            },
        )?;
        let mut pages_read = seek_result.pages_read;
        let mut next_page = Some(seek_result.page);

        while let Some(positioned_page) = next_page.take() {
            match positioned_page.page.position_against(&target_window) {
                OriginalAssetPagePosition::TooNew => {
                    return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                        "records/query returned non-monotonic assetDate pages",
                    ));
                }
                OriginalAssetPagePosition::Empty
                    if positioned_page.page.continuation_marker.is_some() => {}
                OriginalAssetPagePosition::TooOld | OriginalAssetPagePosition::Empty => {
                    exhausted = true;
                    break;
                }
                OriginalAssetPagePosition::Overlaps => {}
            }

            let continuation_marker = positioned_page.page.continuation_marker.clone();
            for candidate in positioned_page.page.matches {
                let download = self.transport.download_resource(
                    session,
                    &candidate.download_url,
                    request.raw_size_bytes,
                )?;
                if download.size_bytes != request.raw_size_bytes {
                    return Err(UploadError::CloudKitOriginalAssetDownloadSizeMismatch {
                        expected: request.raw_size_bytes,
                        actual: download.size_bytes,
                    });
                }
                if download.sha256 == request.matched_raw_sha256 {
                    matches.push(candidate.proof);
                }
            }
            if matches.len() > 1 {
                return Err(UploadError::OriginalAssetResolveNotUnique {
                    matches: matches.len(),
                });
            }

            let Some(marker) = continuation_marker else {
                exhausted = true;
                break;
            };
            if pages_read >= request.max_pages {
                break;
            }
            let payload = cloudkit_original_asset_query_payload(
                positioned_page.start_rank,
                request.page_size,
                Some(&marker),
                &session.zone,
            );
            let response = self.transport.post_records_query(session, payload)?;
            pages_read = pages_read.saturating_add(1);
            next_page = Some(PositionedOriginalAssetQueryPage {
                start_rank: positioned_page.start_rank,
                page: parse_original_asset_query_response(response, request, &session.zone)?,
            });
        }
        if !exhausted {
            return Err(UploadError::OriginalAssetResolveIncomplete {
                matches: matches.len(),
            });
        }
        match matches.len() {
            1 => Ok(matches.remove(0)),
            count => Err(UploadError::OriginalAssetResolveNotUnique { matches: count }),
        }
    }

    pub fn resolve_original_assets_batch(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitOriginalAssetBatchResolveRequest,
    ) -> Result<BTreeMap<String, OriginalAssetProof>, UploadError> {
        let outcome = self.resolve_original_assets_batch_outcome(session, request)?;
        let proofs = outcome.exact_original_proofs();
        if proofs.len() != outcome.resolutions.len() {
            return Err(UploadError::OriginalAssetResolveNotUnique { matches: 0 });
        }
        Ok(proofs)
    }

    pub fn resolve_original_assets_batch_outcome(
        &mut self,
        session: &CloudKitDeleteSession,
        request: &CloudKitOriginalAssetBatchResolveRequest,
    ) -> Result<CloudKitOriginalAssetBatchResolveOutcome, UploadError> {
        validate_original_asset_batch_resolve_request(request)?;
        validate_original_asset_batch_pagination_range(request)?;
        let target_index = OriginalAssetTargetIndex::new(&request.targets);
        let mut cohort_work =
            vec![OriginalAssetCohortResolutionWork::default(); target_index.cohort_count()];
        let target_window = target_index.date_window();
        let mut download_cache: BTreeMap<(String, u64), CachedCloudKitResourceDownload> =
            BTreeMap::new();
        let mut inventory_records = BTreeSet::new();
        let mut exhausted = false;
        let seek_result = match seek_original_asset_query_page(
            request.start_rank,
            request.page_size,
            request.max_pages,
            &target_window,
            |start_rank| {
                let payload = cloudkit_original_asset_query_payload(
                    start_rank,
                    request.page_size,
                    None,
                    &session.zone,
                );
                let response = self.transport.post_records_query(session, payload)?;
                parse_original_asset_batch_query_response(response, &target_index, &session.zone)
            },
        ) {
            Ok(result) => result,
            Err(UploadError::OriginalAssetResolveIncomplete { .. }) => {
                return Ok(build_batch_resolve_outcome(
                    request,
                    &target_index,
                    &target_window,
                    &session.zone,
                    OriginalAssetBatchResolveScanEvidence {
                        cohort_work,
                        inventory_records,
                        complete: false,
                        force_transient: true,
                    },
                ));
            }
            Err(error) => return Err(error),
        };
        let mut pages_read = seek_result.pages_read;
        let mut next_page = Some(seek_result.page);

        while let Some(positioned_page) = next_page.take() {
            match positioned_page.page.position_against(&target_window) {
                OriginalAssetPagePosition::TooNew => {
                    return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                        "records/query returned non-monotonic assetDate pages",
                    ));
                }
                OriginalAssetPagePosition::Empty
                    if positioned_page.page.continuation_marker.is_some() => {}
                OriginalAssetPagePosition::TooOld | OriginalAssetPagePosition::Empty => {
                    exhausted = true;
                    break;
                }
                OriginalAssetPagePosition::Overlaps => {}
            }

            let continuation_marker = positioned_page.page.continuation_marker.clone();
            inventory_records.extend(positioned_page.page.inventory_records.iter().cloned());
            for increment in &positioned_page.page.observation_increments {
                let work = cohort_work.get_mut(increment.cohort_index).ok_or(
                    UploadError::InvalidCloudKitOriginalAssetResponse(
                        "records/query observed an unknown target cohort",
                    ),
                )?;
                work.observations.date_candidates = work
                    .observations
                    .date_candidates
                    .saturating_add(increment.date_candidates);
                work.observations.raw_resources = work
                    .observations
                    .raw_resources
                    .saturating_add(increment.raw_resources);
                for (size_bytes, matches) in &increment.raw_size_matches {
                    *work.raw_size_matches.entry(*size_bytes).or_default() = work
                        .raw_size_matches
                        .get(size_bytes)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(*matches);
                }
            }
            for candidate in positioned_page.page.matches {
                let cache_key = (
                    candidate.resource.download_url.as_str().to_string(),
                    candidate.resource.size_bytes,
                );
                let download = if let Some(download) = download_cache.get(&cache_key) {
                    download.clone()
                } else {
                    let download = match self.transport.download_resource(
                        session,
                        &candidate.resource.download_url,
                        candidate.resource.size_bytes,
                    ) {
                        Ok(download) if download.size_bytes == candidate.resource.size_bytes => {
                            CachedCloudKitResourceDownload::Downloaded(download)
                        }
                        Ok(_)
                        | Err(UploadError::CloudKitOriginalAssetDownloadSizeMismatch { .. }) => {
                            CachedCloudKitResourceDownload::SizeMismatch
                        }
                        Err(error) => return Err(error),
                    };
                    download_cache.insert(cache_key, download.clone());
                    download
                };
                let CachedCloudKitResourceDownload::Downloaded(download) = download else {
                    for cohort_index in &candidate.cohort_indexes {
                        let cohort = &target_index.cohorts[*cohort_index];
                        let work = &mut cohort_work[*cohort_index];
                        match candidate.resource.kind {
                            CloudKitOriginalAssetCandidateKind::Raw
                                if cohort
                                    .raw_target_sizes
                                    .contains(&candidate.resource.size_bytes) =>
                            {
                                let count = work
                                    .incomplete_raw_sizes
                                    .entry(candidate.resource.size_bytes)
                                    .or_default();
                                *count = count.saturating_add(1);
                            }
                            CloudKitOriginalAssetCandidateKind::Replacement
                                if cohort
                                    .replacement_target_sizes
                                    .contains(&candidate.resource.size_bytes) =>
                            {
                                let count = work
                                    .incomplete_replacement_sizes
                                    .entry(candidate.resource.size_bytes)
                                    .or_default();
                                *count = count.saturating_add(1);
                            }
                            _ => {}
                        }
                    }
                    continue;
                };
                let key = OriginalAssetMatchKey {
                    size_bytes: candidate.resource.size_bytes,
                    sha256: download.sha256,
                };
                let remote_identity =
                    remote_resource_identity(&candidate.asset.record_name, &candidate.resource);
                let remote_match = OriginalAssetRemoteMatch {
                    asset: candidate.asset,
                    resource_field: candidate.resource.field.clone(),
                };
                for cohort_index in candidate.cohort_indexes {
                    let cohort = &target_index.cohorts[cohort_index];
                    let work = &mut cohort_work[cohort_index];
                    match candidate.resource.kind {
                        CloudKitOriginalAssetCandidateKind::Raw
                            if cohort.raw_target_counts.contains_key(&key) =>
                        {
                            work.raw_matches
                                .entry(key.clone())
                                .or_default()
                                .insert(remote_identity.clone(), remote_match.clone());
                        }
                        CloudKitOriginalAssetCandidateKind::Replacement
                            if cohort.replacement_target_counts.contains_key(&key) =>
                        {
                            work.replacement_matches
                                .entry(key.clone())
                                .or_default()
                                .insert(remote_identity.clone(), remote_match.clone());
                        }
                        _ => {}
                    }
                }
            }

            let Some(marker) = continuation_marker else {
                exhausted = true;
                break;
            };
            if pages_read >= request.max_pages {
                break;
            }
            let payload = cloudkit_original_asset_query_payload(
                positioned_page.start_rank,
                request.page_size,
                Some(&marker),
                &session.zone,
            );
            let response = self.transport.post_records_query(session, payload)?;
            pages_read = pages_read.saturating_add(1);
            next_page = Some(PositionedOriginalAssetQueryPage {
                start_rank: positioned_page.start_rank,
                page: parse_original_asset_batch_query_response(
                    response,
                    &target_index,
                    &session.zone,
                )?,
            });
        }
        if !exhausted {
            return Ok(build_batch_resolve_outcome(
                request,
                &target_index,
                &target_window,
                &session.zone,
                OriginalAssetBatchResolveScanEvidence {
                    cohort_work,
                    inventory_records,
                    complete: false,
                    force_transient: true,
                },
            ));
        }
        Ok(build_batch_resolve_outcome(
            request,
            &target_index,
            &target_window,
            &session.zone,
            OriginalAssetBatchResolveScanEvidence {
                cohort_work,
                inventory_records,
                complete: true,
                force_transient: false,
            },
        ))
    }
}

pub const CLOUDKIT_ORIGINAL_ASSET_RESOLVER_VERSION: &str = "cloudkit-original-asset-reconcile-v1";

fn build_batch_resolve_outcome(
    request: &CloudKitOriginalAssetBatchResolveRequest,
    target_index: &OriginalAssetTargetIndex,
    target_window: &OriginalAssetDateWindow,
    destination: &CloudKitLibraryDestination,
    evidence: OriginalAssetBatchResolveScanEvidence,
) -> CloudKitOriginalAssetBatchResolveOutcome {
    let OriginalAssetBatchResolveScanEvidence {
        cohort_work,
        inventory_records,
        complete,
        force_transient,
    } = evidence;
    let mut claims = BTreeMap::<String, BTreeSet<OriginalAssetCohortMatchGroupKey>>::new();
    let mut ambiguous_groups = BTreeSet::new();
    for (cohort_index, work) in cohort_work.iter().enumerate() {
        let cohort = &target_index.cohorts[cohort_index];
        for (kind, matches, target_counts) in [
            (
                CloudKitOriginalAssetCandidateKind::Raw,
                &work.raw_matches,
                &cohort.raw_target_counts,
            ),
            (
                CloudKitOriginalAssetCandidateKind::Replacement,
                &work.replacement_matches,
                &cohort.replacement_target_counts,
            ),
        ] {
            for (key, candidates) in matches {
                let group = OriginalAssetCohortMatchGroupKey {
                    cohort_index,
                    kind,
                    key: key.clone(),
                };
                if candidates.len() > 1 || target_counts.get(key).copied().unwrap_or(0) > 1 {
                    ambiguous_groups.insert(group.clone());
                }
                for remote_identity in candidates.keys() {
                    claims
                        .entry(remote_identity.clone())
                        .or_default()
                        .insert(group.clone());
                }
            }
        }
    }
    for groups in claims.values().filter(|groups| groups.len() > 1) {
        ambiguous_groups.extend(groups.iter().cloned());
    }

    let resolutions = request
        .targets
        .iter()
        .enumerate()
        .map(|(target_position, target)| {
            let cohort_index = target_index.target_cohort_indexes[target_position];
            let work = &cohort_work[cohort_index];
            let raw_key = OriginalAssetMatchKey {
                size_bytes: target.raw_size_bytes,
                sha256: target.matched_raw_sha256.clone(),
            };
            let replacement_key =
                target
                    .replacement_candidate
                    .as_ref()
                    .map(|replacement| OriginalAssetMatchKey {
                        size_bytes: replacement.size_bytes,
                        sha256: replacement.sha256.clone(),
                    });
            let raw_matches = work.raw_matches.get(&raw_key);
            let replacement_matches = replacement_key
                .as_ref()
                .and_then(|key| work.replacement_matches.get(key));
            let raw_group = OriginalAssetCohortMatchGroupKey {
                cohort_index,
                kind: CloudKitOriginalAssetCandidateKind::Raw,
                key: raw_key.clone(),
            };
            let replacement_group =
                replacement_key
                    .as_ref()
                    .map(|key| OriginalAssetCohortMatchGroupKey {
                        cohort_index,
                        kind: CloudKitOriginalAssetCandidateKind::Replacement,
                        key: key.clone(),
                    });
            let mut observations = work.observations.clone();
            observations.raw_size_matches = *work
                .raw_size_matches
                .get(&target.raw_size_bytes)
                .unwrap_or(&0);
            observations.raw_hash_matches = raw_matches.map_or(0, |matches| matches.len() as u64);
            observations.replacement_resource_matches =
                replacement_matches.map_or(0, |matches| matches.len() as u64);
            observations.download_size_mismatches = work
                .incomplete_raw_sizes
                .get(&target.raw_size_bytes)
                .copied()
                .unwrap_or(0)
                .saturating_add(
                    target
                        .replacement_candidate
                        .as_ref()
                        .and_then(|replacement| {
                            work.incomplete_replacement_sizes
                                .get(&replacement.size_bytes)
                        })
                        .copied()
                        .unwrap_or(0),
                );
            let incomplete_candidate_evidence = work
                .incomplete_raw_sizes
                .contains_key(&target.raw_size_bytes)
                || target
                    .replacement_candidate
                    .as_ref()
                    .is_some_and(|replacement| {
                        work.incomplete_replacement_sizes
                            .contains_key(&replacement.size_bytes)
                    });
            let ambiguous = ambiguous_groups.contains(&raw_group)
                || replacement_group
                    .as_ref()
                    .is_some_and(|group| ambiguous_groups.contains(group));
            if ambiguous {
                observations.ambiguity_evidence = 1;
            }
            let unique_raw_match = raw_matches.and_then(|matches| {
                (matches.len() == 1).then(|| matches.values().next().expect("length is one"))
            });
            let unique_replacement_match = replacement_matches.and_then(|matches| {
                (matches.len() == 1).then(|| matches.values().next().expect("length is one"))
            });
            let disposition = if force_transient || incomplete_candidate_evidence {
                CloudKitOriginalAssetResolveDisposition::IncompleteTransient
            } else if ambiguous {
                CloudKitOriginalAssetResolveDisposition::Ambiguous
            } else if let (Some(raw_candidate), Some(replacement_candidate)) =
                (unique_raw_match, unique_replacement_match)
            {
                let replacement = target
                    .replacement_candidate
                    .as_ref()
                    .expect("replacement match requires a local candidate");
                CloudKitOriginalAssetResolveDisposition::Coexistence {
                    original_proof: OriginalAssetProof {
                        record_name: raw_candidate.asset.record_name.clone(),
                        record_change_tag: raw_candidate.asset.record_change_tag.clone(),
                        record_type: "CPLAsset".to_string(),
                        database_scope: destination.database_scope,
                        zone_name: destination.zone_name.clone(),
                        owner_record_name: destination.owner_record_name.clone(),
                        filename: target.filename.clone(),
                        size_bytes: target.raw_size_bytes,
                        matched_raw_sha256: target.matched_raw_sha256.clone(),
                        raw_resource_count: Some(raw_candidate.asset.raw_resource_count),
                    },
                    replacement_proof: CloudKitReplacementResourceProof {
                        record_name: replacement_candidate.asset.record_name.clone(),
                        record_change_tag: replacement_candidate.asset.record_change_tag.clone(),
                        record_type: "CPLAsset".to_string(),
                        database_scope: destination.database_scope,
                        zone_name: destination.zone_name.clone(),
                        owner_record_name: destination.owner_record_name.clone(),
                        resource_field: replacement_candidate.resource_field.clone(),
                        size_bytes: replacement.size_bytes,
                        matched_heic_sha256: replacement.sha256.clone(),
                    },
                }
            } else if let Some(candidate) = unique_raw_match {
                CloudKitOriginalAssetResolveDisposition::ExactOriginal {
                    proof: OriginalAssetProof {
                        record_name: candidate.asset.record_name.clone(),
                        record_change_tag: candidate.asset.record_change_tag.clone(),
                        record_type: "CPLAsset".to_string(),
                        database_scope: destination.database_scope,
                        zone_name: destination.zone_name.clone(),
                        owner_record_name: destination.owner_record_name.clone(),
                        filename: target.filename.clone(),
                        size_bytes: target.raw_size_bytes,
                        matched_raw_sha256: target.matched_raw_sha256.clone(),
                        raw_resource_count: Some(candidate.asset.raw_resource_count),
                    },
                }
            } else if let Some(candidate) = unique_replacement_match {
                CloudKitOriginalAssetResolveDisposition::ReplacementPresent {
                    proof: CloudKitReplacementResourceProof {
                        record_name: candidate.asset.record_name.clone(),
                        record_change_tag: candidate.asset.record_change_tag.clone(),
                        record_type: "CPLAsset".to_string(),
                        database_scope: destination.database_scope,
                        zone_name: destination.zone_name.clone(),
                        owner_record_name: destination.owner_record_name.clone(),
                        resource_field: candidate.resource_field.clone(),
                        size_bytes: target
                            .replacement_candidate
                            .as_ref()
                            .expect("replacement match requires a local candidate")
                            .size_bytes,
                        matched_heic_sha256: target
                            .replacement_candidate
                            .as_ref()
                            .expect("replacement match requires a local candidate")
                            .sha256
                            .clone(),
                    },
                }
            } else if observations.date_candidates == 0 {
                CloudKitOriginalAssetResolveDisposition::NoDateCandidate
            } else if observations.raw_resources == 0 {
                CloudKitOriginalAssetResolveDisposition::NoRawResource
            } else if observations.raw_size_matches == 0 {
                CloudKitOriginalAssetResolveDisposition::RawSizeMismatch
            } else {
                CloudKitOriginalAssetResolveDisposition::RawHashMismatch
            };
            (
                target.asset_id.clone(),
                CloudKitOriginalAssetResolution {
                    observations,
                    disposition,
                },
            )
        })
        .collect();

    CloudKitOriginalAssetBatchResolveOutcome {
        resolutions,
        inventory: (complete && !force_transient).then(|| {
            cloudkit_original_asset_inventory_fingerprint(
                destination,
                target_window,
                &inventory_records,
            )
        }),
    }
}

struct OriginalAssetBatchResolveScanEvidence {
    cohort_work: Vec<OriginalAssetCohortResolutionWork>,
    inventory_records: BTreeSet<String>,
    complete: bool,
    force_transient: bool,
}

fn cloudkit_original_asset_inventory_fingerprint(
    destination: &CloudKitLibraryDestination,
    target_window: &OriginalAssetDateWindow,
    records: &BTreeSet<String>,
) -> CloudKitOriginalAssetInventoryFingerprint {
    let mut hasher = Sha256::new();
    for component in [
        CLOUDKIT_ORIGINAL_ASSET_RESOLVER_VERSION.to_string(),
        destination.database_scope.as_str().to_string(),
        destination.zone_name.clone(),
        target_window.start_unix_seconds.to_string(),
        target_window.end_unix_seconds.to_string(),
    ] {
        hasher.update(component.as_bytes());
        hasher.update([0]);
    }
    for record in records {
        hasher.update(record.as_bytes());
        hasher.update([0]);
    }
    CloudKitOriginalAssetInventoryFingerprint {
        resolver_version: CLOUDKIT_ORIGINAL_ASSET_RESOLVER_VERSION.to_string(),
        sha256: format!("{:x}", hasher.finalize()),
        records_scanned: records.len() as u64,
    }
}

/// In-memory zone walk used to re-resolve frozen NoAction photos by size and
/// confirmed SHA-256. Download URLs may be present only while this scan is
/// live; they must never be written to a cache or log.
#[derive(Clone, Debug, Default)]
pub struct ZoneFingerprintScan {
    pub complete: bool,
    pub zone_busy: bool,
    pub records_scanned: u64,
    pub pages_read: u64,
    pub resources: Vec<ZoneFingerprintScannedResource>,
}

#[derive(Clone, Debug)]
pub struct ZoneFingerprintScannedResource {
    pub record_name: String,
    pub record_change_tag: String,
    pub size_bytes: u64,
    pub is_raw: bool,
    pub file_checksum: Option<String>,
    pub fingerprint: Option<String>,
    pub download_url: Option<Url>,
    pub raw_resource_count: u32,
}

impl ZoneFingerprintScan {
    pub fn into_index_resources(self) -> Vec<crate::reresolve::IndexedResource> {
        self.resources
            .into_iter()
            .map(|resource| crate::reresolve::IndexedResource {
                record_name: resource.record_name,
                record_change_tag: resource.record_change_tag,
                size_bytes: resource.size_bytes,
                kind: if resource.is_raw {
                    crate::reresolve::IndexedResourceKind::Raw
                } else {
                    crate::reresolve::IndexedResourceKind::Heic
                },
                confirmed_sha256: None,
                file_checksum: resource.file_checksum.or(resource.fingerprint),
            })
            .collect()
    }
}

pub(crate) fn is_cloudkit_zone_busy(error: &UploadError) -> bool {
    match error {
        UploadError::UploadHttpStatus {
            operation,
            status: 409,
        } if *operation == "records_query" => true,
        other => other.to_string().contains("ZONE_BUSY"),
    }
}

impl<T: CloudKitOriginalAssetReadTransport> CloudKitDeleteClient<T> {
    /// Page the whole zone from rank 0. Does not download resources.
    /// A 409 / ZONE_BUSY response returns the pages already collected and
    /// marks the scan incomplete.
    pub fn scan_zone_fingerprints(
        &mut self,
        session: &CloudKitDeleteSession,
        page_size: u64,
        max_pages: u64,
    ) -> Result<ZoneFingerprintScan, UploadError> {
        self.scan_zone_fingerprints_in_list(session, page_size, max_pages, None)
    }

    /// Like `scan_zone_fingerprints`, over another CloudKit asset list (for a
    /// read-only census of hidden or recently deleted photos).
    pub fn scan_zone_fingerprints_in_list(
        &mut self,
        session: &CloudKitDeleteSession,
        page_size: u64,
        max_pages: u64,
        record_type: Option<&str>,
    ) -> Result<ZoneFingerprintScan, UploadError> {
        if page_size == 0 || max_pages == 0 {
            return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
                "fingerprint zone scan requires a positive page size and max_pages",
            ));
        }
        let mut scan = ZoneFingerprintScan::default();
        let mut continuation_marker: Option<String> = None;
        // Always start at rank 0 so earlier records are not skipped.
        let start_rank = 0_u64;
        loop {
            if scan.pages_read >= max_pages {
                scan.complete = false;
                return Ok(scan);
            }
            let mut payload = cloudkit_original_asset_query_payload(
                start_rank,
                page_size,
                continuation_marker.as_deref(),
                &session.zone,
            );
            if let Some(record_type) = record_type {
                payload["query"]["recordType"] = Value::String(record_type.to_string());
            }
            let response = match self.transport.post_records_query(session, payload) {
                Ok(response) => response,
                Err(error) if is_cloudkit_zone_busy(&error) => {
                    scan.zone_busy = true;
                    scan.complete = false;
                    return Ok(scan);
                }
                Err(error) => return Err(error),
            };
            scan.pages_read = scan.pages_read.saturating_add(1);
            let page = parse_zone_fingerprint_query_response(response, &session.zone)?;
            if page.incomplete {
                scan.complete = false;
            }
            scan.records_scanned = scan.records_scanned.saturating_add(page.records_scanned);
            scan.resources.extend(page.resources);
            continuation_marker = page.continuation_marker;
            if continuation_marker.is_none() {
                if !page.incomplete {
                    scan.complete = true;
                }
                return Ok(scan);
            }
        }
    }

    /// Read only: page one CloudKit asset list with every field and return a
    /// redacted per-record summary (scalar fields only; no owner names, no
    /// encrypted fields, no resource URLs). For diagnosing counts.
    pub fn dump_zone_list(
        &mut self,
        session: &CloudKitDeleteSession,
        page_size: u64,
        max_pages: u64,
        record_type: Option<&str>,
        all_fields: bool,
    ) -> Result<Vec<Value>, UploadError> {
        let mut out = Vec::new();
        let mut continuation_marker: Option<String> = None;
        for _ in 0..max_pages {
            let mut payload = cloudkit_original_asset_query_payload(
                0,
                page_size,
                continuation_marker.as_deref(),
                &session.zone,
            );
            if let Some(record_type) = record_type {
                payload["query"]["recordType"] = Value::String(record_type.to_string());
            }
            if all_fields {
                if let Some(object) = payload.as_object_mut() {
                    object.remove("desiredKeys");
                }
            } else if let Some(keys) = payload.get_mut("desiredKeys").and_then(Value::as_array_mut)
            {
                for key in [
                    "isDeleted",
                    "isExpunged",
                    "dateExpunged",
                    "trashReason",
                    "isHidden",
                    "addedDate",
                    "recordModificationDate",
                    "itemType",
                    "resJPEGFullFileType",
                ] {
                    keys.push(Value::String(key.to_string()));
                }
            }
            let response = self.transport.post_records_query(session, payload)?;
            let records = response
                .get("records")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for record in &records {
                let mut fields = Map::new();
                if let Some(map) = record.get("fields").and_then(Value::as_object) {
                    for (key, field) in map {
                        let lower = key.to_ascii_lowercase();
                        if lower.ends_with("enc") || lower.contains("owner") {
                            continue;
                        }
                        let value = field.get("value");
                        let kept = match value {
                            Some(Value::Bool(_)) | Some(Value::Number(_)) => value.cloned(),
                            Some(Value::String(text)) if text.len() <= 80 => value.cloned(),
                            Some(Value::Object(object)) if lower.ends_with("res") => {
                                Some(json!({"size": object.get("size")}))
                            }
                            Some(Value::Object(object)) if object.contains_key("recordName") => {
                                Some(json!({"ref": object.get("recordName")}))
                            }
                            _ => None,
                        };
                        if let Some(kept) = kept {
                            fields.insert(key.clone(), kept);
                        }
                    }
                }
                out.push(json!({
                    "recordName": record.get("recordName"),
                    "recordType": record.get("recordType"),
                    "deleted": record.get("deleted"),
                    "zoneName": record.get("zoneID").and_then(|zone| zone.get("zoneName")),
                    "created": record.get("created").and_then(|c| c.get("timestamp")),
                    "modified": record.get("modified").and_then(|c| c.get("timestamp")),
                    "fields": fields,
                }));
            }
            continuation_marker = parse_cloudkit_continuation_marker(&response)?;
            if continuation_marker.is_none() {
                break;
            }
        }
        Ok(out)
    }

    pub fn confirm_resource_sha256(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<String, UploadError> {
        let download =
            self.transport
                .download_resource(session, download_url, expected_size_bytes)?;
        if download.size_bytes != expected_size_bytes {
            return Err(UploadError::CloudKitOriginalAssetDownloadSizeMismatch {
                expected: expected_size_bytes,
                actual: download.size_bytes,
            });
        }
        Ok(download.sha256)
    }
}

struct ZoneFingerprintQueryPage {
    continuation_marker: Option<String>,
    records_scanned: u64,
    incomplete: bool,
    resources: Vec<ZoneFingerprintScannedResource>,
}

fn parse_zone_fingerprint_query_response(
    value: Value,
    destination: &CloudKitLibraryDestination,
) -> Result<ZoneFingerprintQueryPage, UploadError> {
    let records = value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse(
            "records/query response must include records",
        ),
    )?;
    let continuation_marker = parse_cloudkit_continuation_marker(&value)?;
    let mut assets = Vec::new();
    let mut masters = BTreeMap::new();
    for record in records {
        if record.get("serverErrorCode").is_some() {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "records/query returned a record error",
            ));
        }
        let record_type = required_record_string(record, "recordType")?;
        match record_type {
            "CPLAsset" => assets.push(parse_cloudkit_asset_record(record, destination)?),
            "CPLMaster" => {
                validate_original_asset_zone_identity(
                    record.get("zoneID"),
                    destination,
                    "CPLMaster zone differs from the requested destination",
                )?;
                let record_name = required_record_string(record, "recordName")?.to_string();
                if masters.insert(record_name, record).is_some() {
                    return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                        "records/query returned duplicate CPLMaster recordName",
                    ));
                }
            }
            _ => {}
        }
    }

    let mut resources = Vec::new();
    let mut incomplete = false;
    let records_scanned = assets.len() as u64;
    for asset in assets {
        let Some(master) = masters.get(&asset.master_record_name) else {
            incomplete = true;
            continue;
        };
        let scanned = match zone_fingerprint_resources_for_pair(&asset, master) {
            Ok(scanned) => scanned,
            Err(_) => {
                incomplete = true;
                continue;
            }
        };
        resources.extend(scanned);
    }
    Ok(ZoneFingerprintQueryPage {
        continuation_marker,
        records_scanned,
        incomplete,
        resources,
    })
}

fn zone_fingerprint_resources_for_pair(
    asset: &CloudKitAssetRecord,
    master: &Value,
) -> Result<Vec<ZoneFingerprintScannedResource>, UploadError> {
    let mut scanned = Vec::new();
    let mut raw_count = 0_u32;
    for record in [&asset.record, master] {
        let fields = record_fields(record)?;
        for prefix in [
            "resOriginal",
            "resOriginalAlt",
            "resSidecar",
            "resOriginalVidCompl",
        ] {
            let resource_field = format!("{prefix}Res");
            let Some(resource_field_value) = fields.get(&resource_field) else {
                continue;
            };
            let Some(resource) = field_value_object(resource_field_value) else {
                return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                    "CloudKit original resource field is malformed",
                ));
            };
            let Some(size_bytes) = resource_size_bytes(resource) else {
                return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                    "CloudKit original resource missing size",
                ));
            };
            let file_type_key = format!("{prefix}FileType");
            let Some(file_type) = field_string(fields, &file_type_key) else {
                return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                    "CloudKit original resource missing file type",
                ));
            };
            let is_raw = if resource_type_is_raw(file_type) {
                true
            } else if resource_type_is_heic(file_type) {
                false
            } else {
                continue;
            };
            if is_raw {
                raw_count = raw_count.saturating_add(1);
            }
            let fingerprint_key = format!("{prefix}Fingerprint");
            let fingerprint = field_string(fields, &fingerprint_key).map(str::to_string);
            let file_checksum = resource
                .get("fileChecksum")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .map(str::to_string);
            let download_url = resource_download_url(resource).ok();
            scanned.push(ZoneFingerprintScannedResource {
                record_name: asset.record_name.clone(),
                record_change_tag: asset.record_change_tag.clone(),
                size_bytes,
                is_raw,
                file_checksum,
                fingerprint,
                download_url,
                raw_resource_count: 0,
            });
        }
    }
    for resource in &mut scanned {
        resource.raw_resource_count = raw_count;
    }
    Ok(scanned)
}

pub struct ReqwestPhotosUploadTransport {
    client: reqwest::blocking::Client,
}

const BLOCKING_CLIENT_POOL_IDLE_PER_HOST: usize = 2;
const BLOCKING_CLIENT_TIMEOUT: Duration = Duration::from_secs(120);
const BLOCKING_CLIENT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);

fn blocking_verified_client() -> Result<reqwest::blocking::Client, UploadError> {
    reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(BLOCKING_CLIENT_TIMEOUT)
        .connect_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(BLOCKING_CLIENT_POOL_IDLE_PER_HOST)
        .tcp_keepalive(BLOCKING_CLIENT_TCP_KEEPALIVE)
        .http1_only()
        .build()
        .map_err(|source| UploadError::HttpClient { source })
}

impl ReqwestPhotosUploadTransport {
    pub fn new() -> Result<Self, UploadError> {
        Ok(Self {
            client: blocking_verified_client()?,
        })
    }
}

impl PhotosUploadTransport for ReqwestPhotosUploadTransport {
    fn post_service_json(
        &mut self,
        session: &UploadSession,
        endpoint: PhotosUploadEndpoint,
        payload: Value,
    ) -> Result<Value, UploadError> {
        let url = photosupload_service_url(session, endpoint)?;
        let response = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "text/plain;charset=UTF-8")
            .header(reqwest::header::COOKIE, cookie_header(session)?)
            .body(payload.to_string())
            .send()
            .map_err(|source| UploadError::Network {
                operation: endpoint.as_str(),
                source,
            })?;
        read_json_response(response, endpoint.as_str())
    }

    fn post_signed_upload(
        &mut self,
        session: &UploadSession,
        upload_url: &Url,
        heic_file: File,
        heic_size: u64,
    ) -> Result<(SingleFileUploadRequest, String, u64), UploadError> {
        validate_signed_upload_url(upload_url)?;
        let progress = Arc::new(Mutex::new(HashProgress::default()));
        let reader = HashingFile::new(heic_file, Arc::clone(&progress));
        let response = self
            .client
            .post(upload_url.clone())
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .header(reqwest::header::CONTENT_LENGTH, heic_size)
            .header(reqwest::header::COOKIE, cookie_header(session)?)
            .body(reqwest::blocking::Body::sized(reader, heic_size))
            .send()
            .map_err(|source| UploadError::Network {
                operation: "signed_upload",
                source,
            })?;
        let value = read_json_response(response, "signed_upload")?;
        let response: SignedUploadResponse =
            serde_json::from_value(value).map_err(|source| UploadError::DecodeUploadResponse {
                operation: "signed_upload",
                source,
            })?;
        let (streamed_heic_sha256, streamed_size_bytes) = finalize_hash_progress(progress)?;
        Ok((
            response.single_file,
            streamed_heic_sha256,
            streamed_size_bytes,
        ))
    }
}

struct ReqwestCloudKitTransport {
    client: reqwest::blocking::Client,
}

const CLOUDKIT_ORIGIN: &str = "https://www.icloud.com";
const CLOUDKIT_REFERER: &str = "https://www.icloud.com/";
const CLOUDKIT_BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";

impl ReqwestCloudKitTransport {
    pub fn new() -> Result<Self, UploadError> {
        Ok(Self {
            client: blocking_verified_client()?,
        })
    }

    fn post_records_json(
        &self,
        session: &CloudKitDeleteSession,
        url: Url,
        payload: Value,
        operation: &'static str,
        parse_response: fn(reqwest::blocking::Response, &'static str) -> Result<Value, UploadError>,
    ) -> Result<Value, UploadError> {
        session.validate()?;
        let response = self
            .client
            .post(url)
            .headers(cloudkit_records_request_headers(session)?)
            .body(payload.to_string())
            .send()
            .map_err(|source| UploadError::Network { operation, source })?;
        parse_response(response, operation)
    }

    fn download_resource(
        &self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        self.download_resource_tee(session, download_url, expected_size_bytes, None)
    }

    fn download_resource_tee(
        &self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
        mut sink: Option<&mut File>,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        validate_cloudkit_resource_download_url(download_url)?;
        session.validate()?;
        let mut response = self
            .client
            .get(download_url.clone())
            .headers(cloudkit_resource_download_headers(session)?)
            .send()
            .map_err(|source| UploadError::Network {
                operation: "resource_download",
                source,
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(UploadError::UploadHttpStatus {
                operation: "resource_download",
                status: status.as_u16(),
            });
        }

        let mut hasher = Sha256::new();
        let mut size_bytes = 0_u64;
        let mut buffer = [0_u8; HASH_BUFFER_BYTES];
        loop {
            let bytes_read =
                response
                    .read(&mut buffer)
                    .map_err(|source| UploadError::ReadUploadResponse {
                        operation: "resource_download",
                        source,
                    })?;
            if bytes_read == 0 {
                break;
            }
            size_bytes = size_bytes.checked_add(bytes_read as u64).ok_or(
                UploadError::CloudKitOriginalAssetDownloadSizeMismatch {
                    expected: expected_size_bytes,
                    actual: u64::MAX,
                },
            )?;
            if size_bytes > expected_size_bytes {
                return Err(UploadError::CloudKitOriginalAssetDownloadSizeMismatch {
                    expected: expected_size_bytes,
                    actual: size_bytes,
                });
            }
            if let Some(sink) = sink.as_deref_mut() {
                sink.write_all(&buffer[..bytes_read]).map_err(|source| {
                    UploadError::ReadUploadResponse {
                        operation: "resource_download_write",
                        source,
                    }
                })?;
            }
            hasher.update(&buffer[..bytes_read]);
        }
        if size_bytes != expected_size_bytes {
            return Err(UploadError::CloudKitOriginalAssetDownloadSizeMismatch {
                expected: expected_size_bytes,
                actual: size_bytes,
            });
        }
        if let Some(sink) = sink {
            sink.sync_all()
                .map_err(|source| UploadError::ReadUploadResponse {
                    operation: "resource_download_sync",
                    source,
                })?;
        }
        Ok(CloudKitResourceDownload {
            sha256: format!("{:x}", hasher.finalize()),
            size_bytes,
        })
    }

    fn download_resource_to_create_new(
        &self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
        temp_file: &mut File,
    ) -> Result<CloudKitAdjustedSourceDownload, AdjustedSourceError> {
        if expected_size_bytes == 0 {
            return Err(AdjustedSourceError::DownloadedSizeMismatch);
        }
        if expected_size_bytes > MAX_ADJUSTED_SOURCE_ENCODED_BYTES {
            return Err(AdjustedSourceError::DeclaredResourceTooLarge);
        }
        validate_cloudkit_resource_download_url(download_url)
            .map_err(|_| AdjustedSourceError::InvalidResourceUrl)?;
        session
            .validate()
            .map_err(|_| AdjustedSourceError::DownloadTransport)?;
        let mut response = self
            .client
            .get(download_url.clone())
            .headers(cloudkit_adjusted_resource_download_headers())
            .send()
            .map_err(|_| AdjustedSourceError::DownloadTransport)?;
        if !response.status().is_success() {
            return Err(AdjustedSourceError::DownloadTransport);
        }
        if response.content_length().is_some_and(|length| {
            length > MAX_ADJUSTED_SOURCE_ENCODED_BYTES || length != expected_size_bytes
        }) {
            return Err(AdjustedSourceError::DownloadedSizeMismatch);
        }
        let hard_limit = expected_size_bytes
            .min(MAX_ADJUSTED_SOURCE_ENCODED_BYTES)
            .checked_add(1)
            .ok_or(AdjustedSourceError::DownloadedSizeMismatch)?;
        let mut limited = response.by_ref().take(hard_limit);
        let mut hasher = Sha256::new();
        let mut size_bytes = 0_u64;
        let mut buffer = [0_u8; HASH_BUFFER_BYTES];
        loop {
            let bytes_read = limited
                .read(&mut buffer)
                .map_err(|_| AdjustedSourceError::DownloadTransport)?;
            if bytes_read == 0 {
                break;
            }
            size_bytes = size_bytes
                .checked_add(bytes_read as u64)
                .ok_or(AdjustedSourceError::DownloadedSizeMismatch)?;
            if size_bytes > expected_size_bytes || size_bytes > MAX_ADJUSTED_SOURCE_ENCODED_BYTES {
                return Err(AdjustedSourceError::DownloadedSizeMismatch);
            }
            temp_file
                .write_all(&buffer[..bytes_read])
                .map_err(|_| AdjustedSourceError::Filesystem)?;
            hasher.update(&buffer[..bytes_read]);
        }
        if size_bytes != expected_size_bytes {
            return Err(AdjustedSourceError::DownloadedSizeMismatch);
        }
        temp_file
            .sync_all()
            .map_err(|_| AdjustedSourceError::Filesystem)?;
        Ok(CloudKitAdjustedSourceDownload {
            sha256: format!("{:x}", hasher.finalize()),
            size_bytes,
        })
    }
}

pub struct ReqwestCloudKitDeleteTransport {
    transport: ReqwestCloudKitTransport,
}

impl ReqwestCloudKitDeleteTransport {
    pub fn new() -> Result<Self, UploadError> {
        Ok(Self {
            transport: ReqwestCloudKitTransport::new()?,
        })
    }
}

impl CloudKitDeleteTransport for ReqwestCloudKitDeleteTransport {
    fn post_records_modify(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        let url = cloudkit_records_modify_url(session, payload_database_scope(&payload, session))?;
        self.transport.post_records_json(
            session,
            url,
            payload,
            "records_modify",
            read_json_response,
        )
    }

    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        let url = cloudkit_records_lookup_url(session, payload_database_scope(&payload, session))?;
        self.transport.post_records_json(
            session,
            url,
            payload,
            "records_lookup",
            read_json_response,
        )
    }
}

impl CloudKitOriginalAssetReadTransport for ReqwestCloudKitDeleteTransport {
    fn post_records_query(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        let url = cloudkit_records_query_url(session, payload_database_scope(&payload, session))?;
        self.transport.post_records_json(
            session,
            url,
            payload,
            "records_query",
            read_cloudkit_json_response,
        )
    }

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        self.transport
            .download_resource(session, download_url, expected_size_bytes)
    }
}

impl CloudKitUploadedHeicReadTransport for ReqwestCloudKitDeleteTransport {
    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        <Self as CloudKitDeleteTransport>::post_records_lookup(self, session, payload)
    }

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        self.transport
            .download_resource(session, download_url, expected_size_bytes)
    }
}

/// CloudKit transport restricted to original-asset queries and resource downloads.
///
/// ```compile_fail
/// use icloudpd_optimizer::upload::{CloudKitDeleteTransport, ReqwestCloudKitReadTransport};
///
/// fn requires_delete<T: CloudKitDeleteTransport>(_transport: T) {}
/// requires_delete(ReqwestCloudKitReadTransport::new().unwrap());
/// ```
pub struct ReqwestCloudKitReadTransport {
    transport: ReqwestCloudKitTransport,
    #[cfg(test)]
    endpoint_override: Option<Url>,
}

impl ReqwestCloudKitReadTransport {
    pub fn new() -> Result<Self, UploadError> {
        Ok(Self {
            transport: ReqwestCloudKitTransport::new()?,
            #[cfg(test)]
            endpoint_override: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_loopback_test(endpoint: Url) -> Result<Self, UploadError> {
        validate_loopback_test_endpoint(&endpoint)?;
        Ok(Self {
            transport: ReqwestCloudKitTransport::new()?,
            endpoint_override: Some(endpoint),
        })
    }

    fn records_query_url(
        &self,
        session: &CloudKitDeleteSession,
        database_scope: CloudKitDatabaseScope,
    ) -> Result<Url, UploadError> {
        #[cfg(test)]
        if let Some(endpoint) = &self.endpoint_override {
            return cloudkit_records_query_url_with_base(session, endpoint.clone(), database_scope);
        }
        cloudkit_records_query_url(session, database_scope)
    }

    fn records_lookup_url(
        &self,
        session: &CloudKitDeleteSession,
        database_scope: CloudKitDatabaseScope,
    ) -> Result<Url, UploadError> {
        #[cfg(test)]
        if let Some(endpoint) = &self.endpoint_override {
            return cloudkit_records_lookup_url_with_base(
                session,
                endpoint.clone(),
                database_scope,
            );
        }
        cloudkit_records_lookup_url(session, database_scope)
    }
}

impl CloudKitOriginalAssetReadTransport for ReqwestCloudKitReadTransport {
    fn post_records_query(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        let url = self.records_query_url(session, payload_database_scope(&payload, session))?;
        self.transport.post_records_json(
            session,
            url,
            payload,
            "records_query",
            read_cloudkit_json_response,
        )
    }

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        self.transport
            .download_resource(session, download_url, expected_size_bytes)
    }
}

impl CloudKitUploadedHeicReadTransport for ReqwestCloudKitReadTransport {
    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        let url = self.records_lookup_url(session, payload_database_scope(&payload, session))?;
        self.transport.post_records_json(
            session,
            url,
            payload,
            "records_lookup",
            read_json_response,
        )
    }

    fn download_resource(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        self.transport
            .download_resource(session, download_url, expected_size_bytes)
    }

    fn download_resource_into(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
        sink: &mut File,
    ) -> Result<CloudKitResourceDownload, UploadError> {
        self.transport
            .download_resource_tee(session, download_url, expected_size_bytes, Some(sink))
    }
}

impl CloudKitAdjustedSourceTransport for ReqwestCloudKitReadTransport {
    fn post_records_lookup(
        &mut self,
        session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, AdjustedSourceError> {
        let url = self
            .records_lookup_url(session, payload_database_scope(&payload, session))
            .map_err(|_| AdjustedSourceError::LookupTransport)?;
        self.transport
            .post_records_json(
                session,
                url,
                payload,
                "records_lookup",
                read_cloudkit_json_response,
            )
            .map_err(|_| AdjustedSourceError::LookupTransport)
    }

    fn download_resource_to_create_new(
        &mut self,
        session: &CloudKitDeleteSession,
        download_url: &Url,
        expected_size_bytes: u64,
        temp_file: &mut File,
    ) -> Result<CloudKitAdjustedSourceDownload, AdjustedSourceError> {
        self.transport.download_resource_to_create_new(
            session,
            download_url,
            expected_size_bytes,
            temp_file,
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUploadUrlResponse {
    upload_urls: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedUploadResponse {
    single_file: SingleFileUploadRequest,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutAssetSuccess {
    upload_job_id: Option<String>,
    cpl_master: String,
    cpl_asset: String,
}

enum UploadStatusState {
    InProgress,
    Complete,
}

#[derive(Default)]
struct HashProgress {
    hasher: Sha256,
    bytes: u64,
}

struct HashingFile {
    file: File,
    progress: Arc<Mutex<HashProgress>>,
    buffer: Vec<u8>,
    position: usize,
    filled: usize,
}

impl HashingFile {
    fn new(file: File, progress: Arc<Mutex<HashProgress>>) -> Self {
        Self {
            file,
            progress,
            buffer: vec![0_u8; HASH_BUFFER_BYTES],
            position: 0,
            filled: 0,
        }
    }

    fn fill_buffer(&mut self) -> std::io::Result<usize> {
        self.position = 0;
        self.filled = self.file.read(&mut self.buffer)?;
        if self.filled > 0 {
            let mut progress = self
                .progress
                .lock()
                .map_err(|_| std::io::Error::other("hash progress lock poisoned"))?;
            progress.hasher.update(&self.buffer[..self.filled]);
            progress.bytes += self.filled as u64;
        }
        Ok(self.filled)
    }
}

impl Read for HashingFile {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.position == self.filled && self.fill_buffer()? == 0 {
            return Ok(0);
        }
        let available = self.filled - self.position;
        let bytes_to_copy = available.min(output.len());
        output[..bytes_to_copy]
            .copy_from_slice(&self.buffer[self.position..self.position + bytes_to_copy]);
        self.position += bytes_to_copy;
        Ok(bytes_to_copy)
    }
}

fn photosupload_owner_record_name(destination: &CloudKitLibraryDestination) -> Option<&str> {
    if destination.database_scope == CloudKitDatabaseScope::Private
        && destination.zone_name == PRIMARY_SYNC_ZONE
    {
        None
    } else {
        destination.owner_record_name.as_deref()
    }
}

fn create_upload_url_payload(size_bytes: u64, destination: &CloudKitLibraryDestination) -> Value {
    let mut assets = Map::new();
    assets.insert(Uuid::new_v4().to_string(), json!(size_bytes));
    let mut payload = json!({
        "zoneName": destination.zone_name,
        "assets": assets,
    });
    if let Some(owner_record_name) = photosupload_owner_record_name(destination) {
        payload["ownerRecordName"] = json!(owner_record_name);
    }
    payload
}

fn put_asset_payload(
    filename: &str,
    last_modified_millis: u64,
    time_zone_offset_minutes: i32,
    local_time_zone_id: &str,
    single_file: &SingleFileUploadRequest,
    destination: &CloudKitLibraryDestination,
) -> Value {
    let mut payload = json!({
        "zoneName": destination.zone_name,
        "localTimeZoneId": local_time_zone_id,
        "files": [{
            "fileName": filename,
            "lastModDate": last_modified_millis,
            "timeZoneOffset": time_zone_offset_minutes,
            "singleFileUploadRequest": single_file,
        }],
    });
    if let Some(owner_record_name) = photosupload_owner_record_name(destination) {
        payload["ownerRecordName"] = json!(owner_record_name);
    }
    payload
}

fn cloudkit_delete_payload(request: &CloudKitDeleteRequest) -> Value {
    let destination = CloudKitLibraryDestination {
        database_scope: request.database_scope,
        zone_name: request.zone_name.clone(),
        owner_record_name: request.owner_record_name.clone(),
    };
    json!({
        "atomic": true,
        "desiredKeys": ["isDeleted"],
        "operations": [{
            "operationType": "update",
            "record": {
                "recordName": request.record_name,
                "recordType": "CPLAsset",
                "recordChangeTag": request.record_change_tag,
                "fields": {
                    "isDeleted": {"value": 1}
                }
            }
        }],
        "zoneID": destination.zone_id_payload()
    })
}

fn cloudkit_delete_batch_destination(
    request: &CloudKitDeleteBatchRequest,
) -> Result<CloudKitLibraryDestination, UploadError> {
    request
        .requests
        .first()
        .map(|request| CloudKitLibraryDestination {
            database_scope: request.database_scope,
            zone_name: request.zone_name.clone(),
            owner_record_name: request.owner_record_name.clone(),
        })
        .ok_or(UploadError::InvalidCloudKitDeleteRequest(
            "at least one original asset delete request is required",
        ))
}

fn cloudkit_delete_batch_payload(request: &CloudKitDeleteBatchRequest) -> Value {
    let destination = cloudkit_delete_batch_destination(request)
        .expect("delete batch payload requires a validated non-empty request");
    let operations: Vec<Value> = request
        .requests
        .iter()
        .map(|request| {
            json!({
                "operationType": "update",
                "record": {
                    "recordName": request.record_name,
                    "recordType": "CPLAsset",
                    "recordChangeTag": request.record_change_tag,
                    "fields": {
                        "isDeleted": {"value": 1}
                    }
                }
            })
        })
        .collect();

    json!({
        "atomic": true,
        "desiredKeys": ["isDeleted"],
        "operations": operations,
        "zoneID": destination.zone_id_payload()
    })
}

fn cloudkit_records_lookup_payload(
    record_names: &[&str],
    desired_keys: &[&str],
    destination: &CloudKitLibraryDestination,
) -> Value {
    let records: Vec<Value> = record_names
        .iter()
        .map(|record_name| json!({ "recordName": record_name }))
        .collect();
    json!({
        "records": records,
        "desiredKeys": desired_keys,
        "zoneID": destination.zone_id_payload()
    })
}

fn cloudkit_records_lookup_all_fields_payload(
    record_names: &[&str],
    destination: &CloudKitLibraryDestination,
) -> Value {
    let records: Vec<Value> = record_names
        .iter()
        .map(|record_name| json!({ "recordName": record_name }))
        .collect();
    json!({
        "records": records,
        "zoneID": destination.zone_id_payload()
    })
}

fn cloudkit_original_asset_query_payload(
    start_rank: u64,
    page_size: u64,
    continuation_marker: Option<&str>,
    destination: &CloudKitLibraryDestination,
) -> Value {
    let mut payload = json!({
        "query": {
            "recordType": "CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted",
            "filterBy": [
                {
                    "fieldName": "direction",
                    "comparator": "EQUALS",
                    "fieldValue": {"type": "STRING", "value": "ASCENDING"}
                },
                {
                    "fieldName": "startRank",
                    "comparator": "EQUALS",
                    "fieldValue": {"type": "INT64", "value": start_rank}
                }
            ]
        },
        "resultsLimit": page_size,
        "desiredKeys": [
            "masterRef",
            "assetDate",
            "resOriginalRes",
            "resOriginalFileType",
            "resOriginalFingerprint",
            "resOriginalWidth",
            "resOriginalHeight",
            "resOriginalAltRes",
            "resOriginalAltFileType",
            "resOriginalAltFingerprint",
            "resOriginalAltWidth",
            "resOriginalAltHeight",
            "resSidecarRes",
            "resSidecarFileType",
            "resSidecarFingerprint",
            "resSidecarWidth",
            "resSidecarHeight",
            "resOriginalVidComplRes",
            "resOriginalVidComplFileType",
            "resOriginalVidComplFingerprint",
            "resOriginalVidComplWidth",
            "resOriginalVidComplHeight"
        ],
        "zoneID": destination.zone_id_payload()
    });
    if let Some(marker) = continuation_marker {
        payload["continuationMarker"] = json!(marker);
    }
    payload
}

fn cloudkit_recently_deleted_query_payload(
    start_rank: u64,
    page_size: u64,
    continuation_marker: Option<&str>,
    destination: &CloudKitLibraryDestination,
) -> Value {
    let mut payload = json!({
        "query": {
            "recordType": CLOUDKIT_RECENTLY_DELETED_QUERY_RECORD_TYPE,
            "filterBy": [
                {
                    "fieldName": "direction",
                    "comparator": "EQUALS",
                    "fieldValue": {"type": "STRING", "value": "ASCENDING"}
                },
                {
                    "fieldName": "startRank",
                    "comparator": "EQUALS",
                    "fieldValue": {"type": "INT64", "value": start_rank}
                }
            ]
        },
        "resultsLimit": page_size.max(2),
        "desiredKeys": ["isDeleted"],
        "zoneID": destination.zone_id_payload()
    });
    if let Some(marker) = continuation_marker {
        payload["continuationMarker"] = json!(marker);
    }
    payload
}

fn original_asset_query_start_rank(
    start_rank: u64,
    page_size: u64,
    page: u64,
) -> Result<u64, UploadError> {
    let offset =
        page.checked_mul(page_size)
            .ok_or(UploadError::InvalidCloudKitOriginalAssetRequest(
                "pagination start rank overflow",
            ))?;
    start_rank
        .checked_add(offset)
        .ok_or(UploadError::InvalidCloudKitOriginalAssetRequest(
            "pagination start rank overflow",
        ))
}

fn seek_original_asset_query_page<T>(
    start_rank: u64,
    page_size: u64,
    max_pages: u64,
    target_window: &OriginalAssetDateWindow,
    mut query_page: impl FnMut(u64) -> Result<OriginalAssetQueryPage<T>, UploadError>,
) -> Result<OriginalAssetSeekResult<T>, UploadError> {
    let mut pages_read = 0;
    let first_page = read_original_asset_rank_page(start_rank, &mut pages_read, &mut query_page)?;
    match first_page.page.position_against(target_window) {
        OriginalAssetPagePosition::TooNew => {}
        OriginalAssetPagePosition::TooOld => {
            return seek_original_asset_query_page_toward_newer(
                first_page,
                page_size,
                max_pages,
                target_window,
                pages_read,
                query_page,
            );
        }
        OriginalAssetPagePosition::Overlaps | OriginalAssetPagePosition::Empty => {
            return Ok(OriginalAssetSeekResult {
                page: first_page,
                pages_read,
            });
        }
    }

    let mut lower_rank = start_rank;
    let mut step = first_page
        .page
        .asset_count()
        .max(1)
        .max(page_size.saturating_div(2).max(1));
    let mut upper_page = loop {
        if pages_read >= max_pages {
            return Err(UploadError::OriginalAssetResolveIncomplete { matches: 0 });
        }
        let probe_rank = checked_rank_add(start_rank, step)?;
        let page = read_original_asset_rank_page(probe_rank, &mut pages_read, &mut query_page)?;
        if page.page.position_against(target_window) == OriginalAssetPagePosition::TooNew {
            lower_rank = probe_rank;
            step = step
                .checked_mul(2)
                .ok_or(UploadError::InvalidCloudKitOriginalAssetRequest(
                    "pagination start rank overflow",
                ))?;
            continue;
        }
        break page;
    };

    while lower_rank.saturating_add(1) < upper_page.start_rank {
        if pages_read >= max_pages {
            return Err(UploadError::OriginalAssetResolveIncomplete { matches: 0 });
        }
        let mid_rank = lower_rank + (upper_page.start_rank - lower_rank) / 2;
        let page = read_original_asset_rank_page(mid_rank, &mut pages_read, &mut query_page)?;
        if page.page.position_against(target_window) == OriginalAssetPagePosition::TooNew {
            lower_rank = mid_rank;
        } else {
            upper_page = page;
        }
    }

    Ok(OriginalAssetSeekResult {
        page: upper_page,
        pages_read,
    })
}

fn seek_original_asset_query_page_toward_newer<T>(
    first_page: PositionedOriginalAssetQueryPage<T>,
    page_size: u64,
    max_pages: u64,
    target_window: &OriginalAssetDateWindow,
    mut pages_read: u64,
    mut query_page: impl FnMut(u64) -> Result<OriginalAssetQueryPage<T>, UploadError>,
) -> Result<OriginalAssetSeekResult<T>, UploadError> {
    if first_page.start_rank == 0 {
        return Ok(OriginalAssetSeekResult {
            page: first_page,
            pages_read,
        });
    }

    let mut upper_page = first_page;
    let mut step = upper_page
        .page
        .asset_count()
        .max(1)
        .max(page_size.saturating_div(2).max(1));
    let lower_page = loop {
        if pages_read >= max_pages {
            return Err(UploadError::OriginalAssetResolveIncomplete { matches: 0 });
        }
        let probe_rank = upper_page.start_rank.saturating_sub(step);
        let page = read_original_asset_rank_page(probe_rank, &mut pages_read, &mut query_page)?;
        match page.page.position_against(target_window) {
            OriginalAssetPagePosition::TooOld if probe_rank > 0 => {
                upper_page = page;
                step =
                    step.checked_mul(2)
                        .ok_or(UploadError::InvalidCloudKitOriginalAssetRequest(
                            "pagination start rank overflow",
                        ))?;
            }
            OriginalAssetPagePosition::TooOld => {
                return Ok(OriginalAssetSeekResult { page, pages_read });
            }
            _ => break page,
        }
    };

    if lower_page.page.position_against(target_window) != OriginalAssetPagePosition::TooNew {
        return Ok(OriginalAssetSeekResult {
            page: lower_page,
            pages_read,
        });
    }

    let mut lower_rank = lower_page.start_rank;
    while lower_rank.saturating_add(1) < upper_page.start_rank {
        if pages_read >= max_pages {
            return Err(UploadError::OriginalAssetResolveIncomplete { matches: 0 });
        }
        let mid_rank = lower_rank + (upper_page.start_rank - lower_rank) / 2;
        let page = read_original_asset_rank_page(mid_rank, &mut pages_read, &mut query_page)?;
        match page.page.position_against(target_window) {
            OriginalAssetPagePosition::TooNew => lower_rank = mid_rank,
            OriginalAssetPagePosition::Overlaps | OriginalAssetPagePosition::Empty => {
                return Ok(OriginalAssetSeekResult { page, pages_read });
            }
            OriginalAssetPagePosition::TooOld => upper_page = page,
        }
    }

    Ok(OriginalAssetSeekResult {
        page: upper_page,
        pages_read,
    })
}

fn read_original_asset_rank_page<T>(
    start_rank: u64,
    pages_read: &mut u64,
    query_page: &mut impl FnMut(u64) -> Result<OriginalAssetQueryPage<T>, UploadError>,
) -> Result<PositionedOriginalAssetQueryPage<T>, UploadError> {
    let page = query_page(start_rank)?;
    *pages_read = pages_read.saturating_add(1);
    Ok(PositionedOriginalAssetQueryPage { start_rank, page })
}

fn checked_rank_add(start_rank: u64, offset: u64) -> Result<u64, UploadError> {
    start_rank
        .checked_add(offset)
        .ok_or(UploadError::InvalidCloudKitOriginalAssetRequest(
            "pagination start rank overflow",
        ))
}

fn parse_create_upload_url_response(value: Value) -> Result<Url, UploadError> {
    let response: CreateUploadUrlResponse =
        serde_json::from_value(value).map_err(|source| UploadError::DecodeUploadResponse {
            operation: PhotosUploadEndpoint::CreateUploadUrl.as_str(),
            source,
        })?;
    if response.upload_urls.len() != 1 {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "createUploadUrl must return exactly one upload URL",
        ));
    }
    let (_, raw_url) =
        response
            .upload_urls
            .into_iter()
            .next()
            .ok_or(UploadError::InvalidPhotosUploadResponse(
                "createUploadUrl returned no upload URL",
            ))?;
    let url = Url::parse(&raw_url).map_err(|_| {
        UploadError::InvalidPhotosUploadResponse("createUploadUrl returned an invalid URL")
    })?;
    validate_signed_upload_url(&url)?;
    Ok(url)
}

fn parse_put_asset_response(value: Value) -> Result<PutAssetSuccess, UploadError> {
    let items = value
        .as_array()
        .ok_or(UploadError::InvalidPhotosUploadResponse(
            "putAsset response must be an array",
        ))?;
    if items.len() != 1 {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "putAsset must return exactly one item",
        ));
    }
    let item = &items[0];
    let response_status = item
        .get("response")
        .and_then(|response| response.get("status"))
        .and_then(Value::as_u64);
    if let Some(status) = response_status.filter(|status| *status != 200) {
        if status == 409 && is_duplicate_put_asset_response(item) {
            let success = decode_put_asset_success(item)?;
            validate_put_asset_identifiers(&success)?;
            return Ok(success);
        }
        return Err(UploadError::PhotosPutAssetRejected {
            status: status as u16,
            detail: bounded_upload_error_detail(item),
        });
    }
    if item.get("uploadJobId").is_some()
        && item.get("cplMaster").is_some()
        && item.get("cplAsset").is_some()
    {
        let success = decode_put_asset_success(item)?;
        if success
            .upload_job_id
            .as_deref()
            .unwrap_or_default()
            .trim()
            .is_empty()
        {
            return Err(UploadError::InvalidPhotosUploadResponse(
                "putAsset did not return uploadJobId",
            ));
        }
        validate_put_asset_identifiers(&success)?;
        return Ok(success);
    }
    Err(UploadError::InvalidPhotosUploadResponse(
        "putAsset response was neither success nor error",
    ))
}

fn decode_put_asset_success(item: &Value) -> Result<PutAssetSuccess, UploadError> {
    serde_json::from_value(item.clone()).map_err(|source| UploadError::DecodeUploadResponse {
        operation: PhotosUploadEndpoint::PutAsset.as_str(),
        source,
    })
}

fn validate_put_asset_identifiers(success: &PutAssetSuccess) -> Result<(), UploadError> {
    if success.cpl_master.trim().is_empty() {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "putAsset did not return cplMaster",
        ));
    }
    if success.cpl_asset.trim().is_empty() {
        return Err(UploadError::MissingUploadedAssetId);
    }
    Ok(())
}

fn is_duplicate_put_asset_response(item: &Value) -> bool {
    item.get("cplMaster").is_some()
        && item.get("cplAsset").is_some()
        && item
            .get("response")
            .and_then(|response| response.get("errorMessage"))
            .and_then(Value::as_str)
            == Some("duplicate photo found")
}

fn bounded_upload_error_detail(value: &Value) -> String {
    let mut detail = value.to_string();
    if detail.len() > MAX_UPLOAD_ERROR_DETAIL_CHARS {
        detail.truncate(MAX_UPLOAD_ERROR_DETAIL_CHARS);
        detail.push_str("...");
    }
    detail
}

fn parse_upload_status_response(
    value: Value,
    upload_job_id: &str,
) -> Result<UploadStatusState, UploadError> {
    let status = value
        .get(upload_job_id)
        .ok_or(UploadError::InvalidPhotosUploadResponse(
            "uploadStatus did not include the upload job",
        ))?;
    if let Some(error_code) = status.get("errorCode").and_then(Value::as_u64) {
        return Err(UploadError::PhotosUploadStatusFailed { error_code });
    }
    if let Some(status_text) = status.get("status").and_then(Value::as_str) {
        return match status_text {
            "COMPLETED" => Ok(UploadStatusState::Complete),
            "ERROR" | "FAILED" => Err(UploadError::PhotosUploadStatusFailed { error_code: 0 }),
            _ => Err(UploadError::InvalidPhotosUploadResponse(
                "uploadStatus returned an unknown status",
            )),
        };
    }
    if status
        .get("progress")
        .and_then(Value::as_f64)
        .is_some_and(|progress| progress >= 100.0)
    {
        return Ok(UploadStatusState::Complete);
    }
    Ok(UploadStatusState::InProgress)
}

fn parse_cloudkit_delete_response(
    value: Value,
    request: &CloudKitDeleteRequest,
) -> Result<CloudKitDeleteOutcome, UploadError> {
    let records = value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitDeleteResponse("records/modify response must include records"),
    )?;
    if records.len() != 1 {
        return Err(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify must return exactly one record",
        ));
    }
    parse_cloudkit_delete_record(&records[0], request)
}

fn parse_cloudkit_delete_batch_response(
    value: Value,
    request: &CloudKitDeleteBatchRequest,
) -> Result<Vec<CloudKitDeleteOutcome>, UploadError> {
    let records = value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitDeleteResponse("records/modify response must include records"),
    )?;
    if records.len() != request.requests.len() {
        return Err(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify batch returned a different record count",
        ));
    }

    let mut records_by_name = BTreeMap::new();
    for record in records {
        let record_name = record.get("recordName").and_then(Value::as_str).ok_or(
            UploadError::InvalidCloudKitDeleteResponse(
                "records/modify response missing recordName",
            ),
        )?;
        if records_by_name
            .insert(record_name.to_string(), record)
            .is_some()
        {
            return Err(UploadError::InvalidCloudKitDeleteResponse(
                "records/modify batch returned duplicate recordName",
            ));
        }
    }

    let mut outcomes = Vec::with_capacity(request.requests.len());
    for request in &request.requests {
        let record = records_by_name.get(&request.record_name).ok_or(
            UploadError::InvalidCloudKitDeleteResponse(
                "records/modify batch omitted a requested recordName",
            ),
        )?;
        outcomes.push(parse_cloudkit_delete_record(record, request)?);
    }
    Ok(outcomes)
}

fn parse_cloudkit_delete_state_lookup_response(
    value: Value,
    request: &CloudKitDeleteBatchRequest,
) -> Result<CloudKitDeleteStateLookupResult, UploadError> {
    let records = value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitDeleteLookupResponse(
            "records/lookup response must include records",
        ),
    )?;
    if records.len() != request.requests.len() {
        return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
            "records/lookup returned a different record count",
        ));
    }

    let mut records_by_name = BTreeMap::new();
    for record in records {
        if record.get("serverErrorCode").is_some() {
            return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup returned a record error",
            ));
        }
        let record_name = record.get("recordName").and_then(Value::as_str).ok_or(
            UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup response missing recordName",
            ),
        )?;
        if records_by_name.insert(record_name, record).is_some() {
            return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup returned duplicate recordName",
            ));
        }
    }

    let mut confirmed_deleted = Vec::new();
    let mut unconfirmed = Vec::new();
    for request in &request.requests {
        let record = records_by_name.get(request.record_name.as_str()).ok_or(
            UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup omitted a requested recordName",
            ),
        )?;
        if !cloudkit_delete_record_zone_matches(record, request) {
            return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup response zone differs from the requested destination",
            ));
        }
        if let Some(record_type) = record.get("recordType") {
            let record_type =
                record_type
                    .as_str()
                    .ok_or(UploadError::InvalidCloudKitDeleteLookupResponse(
                        "records/lookup returned malformed recordType",
                    ))?;
            if record_type != "CPLAsset" {
                return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                    "records/lookup returned a non-CPLAsset recordType",
                ));
            }
        }
        let record_change_tag = record
            .get("recordChangeTag")
            .and_then(Value::as_str)
            .ok_or(UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup response missing recordChangeTag",
            ))?;
        if record_change_tag.trim().is_empty() {
            return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup returned an empty recordChangeTag",
            ));
        }
        // CloudKit omits isDeleted from a lookup of a live record (the field
        // is only written once set). An omitted field therefore means "not
        // deleted", but only together with an unchanged recordChangeTag: a
        // delete always changes the tag, so an omitted field with a changed
        // tag stays an error and never counts either way.
        let is_deleted = match record
            .get("fields")
            .and_then(|fields| fields.get("isDeleted"))
        {
            None => {
                if record_change_tag != request.record_change_tag {
                    return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                        "records/lookup response missing isDeleted",
                    ));
                }
                false
            }
            Some(field) => {
                let value =
                    field
                        .get("value")
                        .ok_or(UploadError::InvalidCloudKitDeleteLookupResponse(
                            "records/lookup returned malformed isDeleted",
                        ))?;
                match (value.as_bool(), value.as_i64()) {
                    (Some(value), _) => value,
                    (_, Some(0)) => false,
                    (_, Some(1)) => true,
                    _ => {
                        return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                            "records/lookup returned malformed isDeleted",
                        ));
                    }
                }
            }
        };

        if !is_deleted {
            if record_change_tag != request.record_change_tag {
                return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                    "records/lookup found an un-deleted record with a changed recordChangeTag",
                ));
            }
            unconfirmed.push(request.clone());
            continue;
        }
        if record_change_tag == request.record_change_tag {
            return Err(UploadError::InvalidCloudKitDeleteLookupResponse(
                "records/lookup confirmed delete without a changed recordChangeTag",
            ));
        }
        confirmed_deleted.push(CloudKitDeleteOutcome {
            record_name: request.record_name.clone(),
            record_change_tag: record_change_tag.to_string(),
        });
    }

    Ok(CloudKitDeleteStateLookupResult {
        confirmed_deleted,
        unconfirmed,
    })
}

fn parse_cloudkit_delete_record(
    record: &Value,
    request: &CloudKitDeleteRequest,
) -> Result<CloudKitDeleteOutcome, UploadError> {
    if record.get("serverErrorCode").is_some() {
        return Err(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify returned a record error",
        ));
    }
    if !cloudkit_delete_record_zone_matches(record, request) {
        return Err(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify response zone differs from the requested destination",
        ));
    }
    let record_name = record.get("recordName").and_then(Value::as_str).ok_or(
        UploadError::InvalidCloudKitDeleteResponse("records/modify response missing recordName"),
    )?;
    if record_name != request.record_name {
        return Err(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify confirmed a different recordName",
        ));
    }
    let record_change_tag = record
        .get("recordChangeTag")
        .and_then(Value::as_str)
        .ok_or(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify response missing recordChangeTag",
        ))?;
    if record_change_tag.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify response returned an empty recordChangeTag",
        ));
    }
    let is_deleted = record
        .get("fields")
        .and_then(|fields| fields.get("isDeleted"))
        .and_then(|is_deleted| is_deleted.get("value"));
    if !matches!(is_deleted.and_then(Value::as_i64), Some(1))
        && !matches!(is_deleted.and_then(Value::as_bool), Some(true))
    {
        return Err(UploadError::InvalidCloudKitDeleteResponse(
            "records/modify did not confirm isDeleted",
        ));
    }
    Ok(CloudKitDeleteOutcome {
        record_name: record_name.to_string(),
        record_change_tag: record_change_tag.to_string(),
    })
}

fn describe_owner_relation(observed: Option<&Value>, requested: Option<&str>) -> &'static str {
    match (observed, requested) {
        (None, _) => "absent",
        (Some(value), _) if !value.is_string() => "malformed",
        (Some(value), Some(requested)) if value.as_str() == Some(requested) => "same_as_request",
        (Some(value), _) if value.as_str() == Some("_defaultOwner") => "default_owner_placeholder",
        (Some(value), _) if value.as_str() == Some("__defaultOwner__") => {
            "default_owner_placeholder"
        }
        (Some(_), None) => "present_but_request_has_none",
        (Some(_), Some(_)) => "different_owner",
    }
}

fn describe_delete_lookup_record(record: Option<&Value>, request: &CloudKitDeleteRequest) -> Value {
    let Some(record) = record else {
        return json!({"record_name": request.record_name, "present": false});
    };
    let zone = record.get("zoneID");
    let zone_object = zone.and_then(Value::as_object);
    let is_deleted = record
        .get("fields")
        .and_then(|fields| fields.get("isDeleted"))
        .and_then(|is_deleted| is_deleted.get("value"))
        .cloned();
    let change_tag = record.get("recordChangeTag").and_then(Value::as_str);
    json!({
        "record_name": request.record_name,
        "present": true,
        "server_error_code": record.get("serverErrorCode").cloned(),
        "record_type": record.get("recordType").cloned(),
        "zone_id_present": zone.is_some(),
        "zone_id_keys": zone_object.map(|zone| zone.keys().cloned().collect::<Vec<_>>()),
        "zone_name_matches": zone_object
            .and_then(|zone| zone.get("zoneName"))
            .and_then(Value::as_str)
            .map(|name| name == request.zone_name),
        "zone_type": zone_object.and_then(|zone| zone.get("zoneType")).cloned(),
        "owner_relation": describe_owner_relation(
            zone_object.and_then(|zone| zone.get("ownerRecordName")),
            request.owner_record_name.as_deref(),
        ),
        "strict_zone_match": cloudkit_delete_record_zone_matches(record, request),
        "is_deleted": is_deleted,
        "change_tag_changed": change_tag.map(|tag| tag != request.record_change_tag),
    })
}

fn cloudkit_delete_record_zone_matches(record: &Value, request: &CloudKitDeleteRequest) -> bool {
    delete_response_zone_matches(
        record,
        request,
        OWN_ACCOUNT.get().map(|(_, own_owner)| own_owner.as_str()),
    )
}

/// A records/lookup or records/modify response record is in the requested
/// zone only when its zoneID names exactly that zone and owner.
///
/// The private database omits zoneID for records in the account's own zones:
/// PrimarySync, and (since owned SharedSync zones are addressed through the
/// private database) the SharedSync zone this account owns. Every such request
/// names one zone in its payload, so an omitted zoneID is accepted only for
/// those two cases; any other omission, and any zoneID that names a different
/// zone or owner, fails.
fn delete_response_zone_matches(
    record: &Value,
    request: &CloudKitDeleteRequest,
    own_owner_record_name: Option<&str>,
) -> bool {
    let Some(zone) = record.get("zoneID") else {
        if request.database_scope != CloudKitDatabaseScope::Private {
            return false;
        }
        if request.zone_name == PRIMARY_SYNC_ZONE {
            return true;
        }
        return request.zone_name.starts_with(SHARED_SYNC_ZONE_PREFIX)
            && matches!(
                (own_owner_record_name, request.owner_record_name.as_deref()),
                (Some(own), Some(owner)) if own == owner
            );
    };
    let Some(zone) = zone.as_object() else {
        return false;
    };
    zone.get("zoneName").and_then(Value::as_str) == Some(request.zone_name.as_str())
        && zone.get("ownerRecordName").and_then(Value::as_str)
            == request.owner_record_name.as_deref()
}

struct OriginalAssetQueryPage<T> {
    continuation_marker: Option<String>,
    matches: Vec<T>,
    asset_dates: Vec<u64>,
    observation_increments: Vec<OriginalAssetCohortObservationIncrement>,
    inventory_records: Vec<String>,
}

impl<T> OriginalAssetQueryPage<T> {
    fn asset_count(&self) -> u64 {
        self.asset_dates.len() as u64
    }

    fn date_bounds(&self) -> Option<(u64, u64)> {
        let min = self.asset_dates.iter().min()?;
        let max = self.asset_dates.iter().max()?;
        Some((*min, *max))
    }

    fn position_against(&self, window: &OriginalAssetDateWindow) -> OriginalAssetPagePosition {
        let Some((min_asset_date, max_asset_date)) = self.date_bounds() else {
            return OriginalAssetPagePosition::Empty;
        };
        if min_asset_date > window.end_unix_seconds {
            OriginalAssetPagePosition::TooNew
        } else if max_asset_date < window.start_unix_seconds {
            OriginalAssetPagePosition::TooOld
        } else {
            OriginalAssetPagePosition::Overlaps
        }
    }
}

struct PositionedOriginalAssetQueryPage<T> {
    start_rank: u64,
    page: OriginalAssetQueryPage<T>,
}

struct OriginalAssetSeekResult<T> {
    page: PositionedOriginalAssetQueryPage<T>,
    pages_read: u64,
}

struct OriginalAssetCandidate {
    proof: OriginalAssetProof,
    download_url: Url,
}

struct OriginalAssetBatchCandidate {
    asset: OriginalAssetRemoteAsset,
    resource: OriginalAssetRemoteResource,
    cohort_indexes: Vec<usize>,
}

#[derive(Clone)]
struct OriginalAssetRemoteAsset {
    record_name: String,
    record_change_tag: String,
    raw_resource_count: u32,
}

#[derive(Clone)]
struct OriginalAssetRemoteMatch {
    asset: OriginalAssetRemoteAsset,
    resource_field: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CloudKitOriginalAssetCandidateKind {
    Raw,
    Replacement,
}

#[derive(Clone)]
enum CachedCloudKitResourceDownload {
    Downloaded(CloudKitResourceDownload),
    SizeMismatch,
}

#[derive(Clone, Default)]
struct OriginalAssetCohortResolutionWork {
    observations: CloudKitOriginalAssetResolveObservations,
    raw_size_matches: BTreeMap<u64, u64>,
    incomplete_raw_sizes: BTreeMap<u64, u64>,
    incomplete_replacement_sizes: BTreeMap<u64, u64>,
    raw_matches: BTreeMap<OriginalAssetMatchKey, BTreeMap<String, OriginalAssetRemoteMatch>>,
    replacement_matches:
        BTreeMap<OriginalAssetMatchKey, BTreeMap<String, OriginalAssetRemoteMatch>>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct OriginalAssetMatchKey {
    size_bytes: u64,
    sha256: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct OriginalAssetCohortMatchGroupKey {
    cohort_index: usize,
    kind: CloudKitOriginalAssetCandidateKind,
    key: OriginalAssetMatchKey,
}

#[derive(Default)]
struct OriginalAssetCohortObservationIncrement {
    cohort_index: usize,
    date_candidates: u64,
    raw_resources: u64,
    raw_size_matches: BTreeMap<u64, u64>,
}

struct OriginalAssetTargetIndex {
    cohorts: Vec<OriginalAssetTargetCohort>,
    target_cohort_indexes: Vec<usize>,
}

#[derive(Clone, Copy)]
struct OriginalAssetDateWindow {
    start_unix_seconds: u64,
    end_unix_seconds: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum OriginalAssetPagePosition {
    TooNew,
    Overlaps,
    TooOld,
    Empty,
}

struct OriginalAssetTargetCohort {
    start_unix_seconds: u64,
    end_unix_seconds: u64,
    raw_target_counts: BTreeMap<OriginalAssetMatchKey, usize>,
    replacement_target_counts: BTreeMap<OriginalAssetMatchKey, usize>,
    raw_target_sizes: BTreeSet<u64>,
    replacement_target_sizes: BTreeSet<u64>,
}

impl OriginalAssetDateWindow {
    fn new(source_captured_unix_seconds: u64, capture_tolerance_seconds: u64) -> Self {
        Self {
            start_unix_seconds: source_captured_unix_seconds
                .saturating_sub(capture_tolerance_seconds),
            end_unix_seconds: source_captured_unix_seconds
                .saturating_add(capture_tolerance_seconds),
        }
    }
}

impl OriginalAssetTargetIndex {
    fn new(targets: &[CloudKitOriginalAssetResolveTarget]) -> Self {
        let mut target_date_windows = BTreeMap::<(u64, u64), Vec<usize>>::new();
        for (index, target) in targets.iter().enumerate() {
            target_date_windows
                .entry((
                    target
                        .source_captured_unix_seconds
                        .saturating_sub(target.capture_tolerance_seconds),
                    target
                        .source_captured_unix_seconds
                        .saturating_add(target.capture_tolerance_seconds),
                ))
                .or_default()
                .push(index);
        }
        let mut target_cohort_indexes = vec![0; targets.len()];
        let cohorts = target_date_windows
            .into_iter()
            .enumerate()
            .map(
                |(cohort_index, ((start_unix_seconds, end_unix_seconds), target_indexes))| {
                    let mut raw_target_counts = BTreeMap::new();
                    let mut replacement_target_counts = BTreeMap::new();
                    let mut raw_target_sizes = BTreeSet::new();
                    let mut replacement_target_sizes = BTreeSet::new();
                    for target_index in &target_indexes {
                        target_cohort_indexes[*target_index] = cohort_index;
                        let target = &targets[*target_index];
                        let raw_key = OriginalAssetMatchKey {
                            size_bytes: target.raw_size_bytes,
                            sha256: target.matched_raw_sha256.clone(),
                        };
                        raw_target_sizes.insert(raw_key.size_bytes);
                        *raw_target_counts.entry(raw_key).or_default() += 1;
                        if let Some(replacement) = &target.replacement_candidate {
                            let replacement_key = OriginalAssetMatchKey {
                                size_bytes: replacement.size_bytes,
                                sha256: replacement.sha256.clone(),
                            };
                            replacement_target_sizes.insert(replacement_key.size_bytes);
                            *replacement_target_counts
                                .entry(replacement_key)
                                .or_default() += 1;
                        }
                    }
                    OriginalAssetTargetCohort {
                        start_unix_seconds,
                        end_unix_seconds,
                        raw_target_counts,
                        replacement_target_counts,
                        raw_target_sizes,
                        replacement_target_sizes,
                    }
                },
            )
            .collect();
        Self {
            cohorts,
            target_cohort_indexes,
        }
    }

    fn cohort_indexes_for_asset_date(&self, asset_date_unix_seconds: u64) -> Vec<usize> {
        let upper_bound = self
            .cohorts
            .partition_point(|cohort| cohort.start_unix_seconds <= asset_date_unix_seconds);
        self.cohorts[..upper_bound]
            .iter()
            .enumerate()
            .filter(|(_, cohort)| asset_date_unix_seconds <= cohort.end_unix_seconds)
            .map(|(cohort_index, _)| cohort_index)
            .collect()
    }

    fn cohort_count(&self) -> usize {
        self.cohorts.len()
    }

    fn date_window(&self) -> OriginalAssetDateWindow {
        let start_unix_seconds = self
            .cohorts
            .iter()
            .map(|cohort| cohort.start_unix_seconds)
            .min()
            .unwrap_or(0);
        let end_unix_seconds = self
            .cohorts
            .iter()
            .map(|cohort| cohort.end_unix_seconds)
            .max()
            .unwrap_or(0);
        OriginalAssetDateWindow {
            start_unix_seconds,
            end_unix_seconds,
        }
    }
}

#[derive(Clone)]
struct CloudKitAssetRecord {
    record_name: String,
    record_change_tag: String,
    master_record_name: String,
    asset_date_unix_seconds: u64,
    record: Value,
}

fn parse_original_asset_query_response(
    value: Value,
    request: &CloudKitOriginalAssetResolveRequest,
    destination: &CloudKitLibraryDestination,
) -> Result<OriginalAssetQueryPage<OriginalAssetCandidate>, UploadError> {
    let records = value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse(
            "records/query response must include records",
        ),
    )?;
    let continuation_marker = parse_cloudkit_continuation_marker(&value)?;
    let mut assets = Vec::new();
    let mut masters = std::collections::BTreeMap::new();

    for record in records {
        if record.get("serverErrorCode").is_some() {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "records/query returned a record error",
            ));
        }
        let record_type = required_record_string(record, "recordType")?;
        match record_type {
            "CPLAsset" => assets.push(parse_cloudkit_asset_record(record, destination)?),
            "CPLMaster" => {
                validate_original_asset_zone_identity(
                    record.get("zoneID"),
                    destination,
                    "CPLMaster zone differs from the requested destination",
                )?;
                let record_name = required_record_string(record, "recordName")?.to_string();
                if masters.insert(record_name, record).is_some() {
                    return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                        "records/query returned duplicate CPLMaster recordName",
                    ));
                }
            }
            _ => {}
        }
    }

    let asset_dates = assets
        .iter()
        .map(|asset| asset.asset_date_unix_seconds)
        .collect();
    let mut matches = Vec::new();
    for asset in assets {
        let master = masters.get(&asset.master_record_name).ok_or(
            UploadError::InvalidCloudKitOriginalAssetResponse(
                "records/query returned an asset without its master",
            ),
        )?;
        if !asset_date_matches(
            asset.asset_date_unix_seconds,
            request.source_captured_unix_seconds,
            request.capture_tolerance_seconds,
        ) {
            continue;
        }
        let mut target_sizes = BTreeSet::new();
        target_sizes.insert(request.raw_size_bytes);
        let raw_resources = raw_resource_count(&record_pair_original_asset_resources(
            &asset.record,
            master,
        )?);
        for (_, download_url) in
            record_pair_matching_raw_resource_urls(&asset.record, master, &target_sizes)?
        {
            matches.push(OriginalAssetCandidate {
                proof: OriginalAssetProof {
                    record_name: asset.record_name.clone(),
                    record_change_tag: asset.record_change_tag.clone(),
                    record_type: "CPLAsset".to_string(),
                    database_scope: destination.database_scope,
                    zone_name: destination.zone_name.clone(),
                    owner_record_name: destination.owner_record_name.clone(),
                    filename: request.filename.clone(),
                    size_bytes: request.raw_size_bytes,
                    matched_raw_sha256: request.matched_raw_sha256.clone(),
                    raw_resource_count: Some(raw_resources),
                },
                download_url,
            });
        }
    }

    Ok(OriginalAssetQueryPage {
        continuation_marker,
        matches,
        asset_dates,
        observation_increments: Vec::new(),
        inventory_records: Vec::new(),
    })
}

fn parse_original_asset_batch_query_response(
    value: Value,
    target_index: &OriginalAssetTargetIndex,
    destination: &CloudKitLibraryDestination,
) -> Result<OriginalAssetQueryPage<OriginalAssetBatchCandidate>, UploadError> {
    let records = value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse(
            "records/query response must include records",
        ),
    )?;
    let continuation_marker = parse_cloudkit_continuation_marker(&value)?;
    let mut assets = Vec::new();
    let mut masters = BTreeMap::new();

    for record in records {
        if record.get("serverErrorCode").is_some() {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "records/query returned a record error",
            ));
        }
        let record_type = required_record_string(record, "recordType")?;
        match record_type {
            "CPLAsset" => assets.push(parse_cloudkit_asset_record(record, destination)?),
            "CPLMaster" => {
                validate_original_asset_zone_identity(
                    record.get("zoneID"),
                    destination,
                    "CPLMaster zone differs from the requested destination",
                )?;
                let record_name = required_record_string(record, "recordName")?.to_string();
                if masters.insert(record_name, record).is_some() {
                    return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                        "records/query returned duplicate CPLMaster recordName",
                    ));
                }
            }
            _ => {}
        }
    }

    let asset_dates = assets
        .iter()
        .map(|asset| asset.asset_date_unix_seconds)
        .collect();
    let mut matches = Vec::new();
    let mut observation_increments = Vec::new();
    let mut inventory_records = BTreeSet::new();
    let inventory_window = target_index.date_window();
    for asset in assets {
        let matching_cohort_indexes =
            target_index.cohort_indexes_for_asset_date(asset.asset_date_unix_seconds);
        let in_inventory_window = asset.asset_date_unix_seconds
            >= inventory_window.start_unix_seconds
            && asset.asset_date_unix_seconds <= inventory_window.end_unix_seconds;
        if matching_cohort_indexes.is_empty() && !in_inventory_window {
            continue;
        }
        let master = masters.get(&asset.master_record_name).ok_or(
            UploadError::InvalidCloudKitOriginalAssetResponse(
                "records/query returned an asset without its master",
            ),
        )?;
        let resources = record_pair_original_asset_resources(&asset.record, master)?;
        inventory_records.insert(normalized_inventory_asset_identity(&asset, master)?);
        if matching_cohort_indexes.is_empty() {
            continue;
        }
        for cohort_index in &matching_cohort_indexes {
            let mut increment = OriginalAssetCohortObservationIncrement {
                cohort_index: *cohort_index,
                date_candidates: 1,
                ..OriginalAssetCohortObservationIncrement::default()
            };
            for resource in &resources {
                if resource.kind == CloudKitOriginalAssetCandidateKind::Raw {
                    increment.raw_resources = increment.raw_resources.saturating_add(1);
                    *increment
                        .raw_size_matches
                        .entry(resource.size_bytes)
                        .or_default() = increment
                        .raw_size_matches
                        .get(&resource.size_bytes)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(1);
                }
            }
            observation_increments.push(increment);
        }
        let asset = OriginalAssetRemoteAsset {
            record_name: asset.record_name,
            record_change_tag: asset.record_change_tag,
            raw_resource_count: raw_resource_count(&resources),
        };
        matches.extend(resources.into_iter().filter_map(|resource| {
            let relevant = matching_cohort_indexes.iter().any(|cohort_index| {
                let cohort = &target_index.cohorts[*cohort_index];
                match resource.kind {
                    CloudKitOriginalAssetCandidateKind::Raw => {
                        cohort.raw_target_sizes.contains(&resource.size_bytes)
                    }
                    CloudKitOriginalAssetCandidateKind::Replacement => cohort
                        .replacement_target_sizes
                        .contains(&resource.size_bytes),
                }
            });
            if relevant {
                Some(OriginalAssetBatchCandidate {
                    asset: asset.clone(),
                    resource,
                    cohort_indexes: matching_cohort_indexes.clone(),
                })
            } else {
                None
            }
        }));
    }

    Ok(OriginalAssetQueryPage {
        continuation_marker,
        matches,
        asset_dates,
        observation_increments,
        inventory_records: inventory_records.into_iter().collect(),
    })
}

struct UploadedHeicAssetLookup {
    record_name: String,
    record_change_tag: String,
    master_record_name: String,
    owner_record_name: String,
    initial_remote_state: CloudKitUploadedHeicInitialState,
}

fn parse_uploaded_heic_asset_lookup_response(
    value: Value,
    request: &CloudKitUploadedHeicResolveRequest,
    mode: UploadedHeicInitialStateMode,
) -> Result<UploadedHeicAssetLookup, UploadError> {
    let records = cloudkit_lookup_records(&value)?;
    if records.len() != 1 {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "records/lookup must return exactly one uploaded HEIC asset",
        ));
    }
    let record = &records[0];
    reject_cloudkit_record_error(record, "records/lookup")?;
    require_record_type(record, "CPLAsset")?;
    let record_name = required_record_string(record, "recordName")?;
    if record_name != request.uploaded_asset_id {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "records/lookup returned a different uploaded HEIC asset",
        ));
    }
    let record_change_tag = required_record_string(record, "recordChangeTag")?;
    if record_change_tag.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "uploaded HEIC recordChangeTag is empty",
        ));
    }
    let fields = record_fields(record)?;
    let initial_remote_state = match mode {
        UploadedHeicInitialStateMode::RequireActive => {
            // A top-level tombstone always wins and fails closed. Apple omits
            // the `isDeleted` field on freshly uploaded assets even when it
            // was requested, so an omitted marker is accepted only together
            // with an explicit top-level `deleted: false`, exactly as the
            // full-fields inspector does, and is reported as unmarked.
            let top_level_deleted = record.get("deleted");
            if top_level_deleted.is_some_and(|value| value.as_bool() != Some(false)) {
                return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                    if top_level_deleted.and_then(Value::as_bool) == Some(true) {
                        "uploaded HEIC asset is already deleted"
                    } else {
                        "uploaded HEIC top-level delete state is malformed"
                    },
                ));
            }
            match fields.get("isDeleted") {
                None if top_level_deleted.and_then(Value::as_bool) == Some(false) => {
                    CloudKitUploadedHeicInitialState::ActiveUnmarked
                }
                None => {
                    return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                        "uploaded HEIC active delete state is malformed",
                    ));
                }
                Some(_) => match field_value(fields, "isDeleted") {
                    Some(value) if value.as_bool() == Some(false) || value.as_i64() == Some(0) => {
                        CloudKitUploadedHeicInitialState::Active
                    }
                    Some(value) if cloudkit_truthy(value) => {
                        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                            "uploaded HEIC asset is already deleted",
                        ));
                    }
                    _ => {
                        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                            "uploaded HEIC active delete state is malformed",
                        ));
                    }
                },
            }
        }
        UploadedHeicInitialStateMode::ObserveExact => match field_value(fields, "isDeleted") {
            Some(value) if value.as_bool() == Some(false) || value.as_i64() == Some(0) => {
                CloudKitUploadedHeicInitialState::Active
            }
            Some(value) if value.as_bool() == Some(true) || value.as_i64() == Some(1) => {
                CloudKitUploadedHeicInitialState::AlreadyDeleted
            }
            _ => {
                return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                    "uploaded HEIC initial delete state is malformed",
                ));
            }
        },
        UploadedHeicInitialStateMode::ObserveExactFullFields => {
            if record.get("deleted").and_then(Value::as_bool) != Some(false) {
                return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                    "uploaded HEIC full-fields lookup top-level delete state is malformed",
                ));
            }
            match fields.get("isDeleted") {
                None => CloudKitUploadedHeicInitialState::ActiveUnmarked,
                Some(_) => match field_value(fields, "isDeleted") {
                    Some(value) if value.as_bool() == Some(false) || value.as_i64() == Some(0) => {
                        CloudKitUploadedHeicInitialState::Active
                    }
                    Some(value) if value.as_bool() == Some(true) || value.as_i64() == Some(1) => {
                        CloudKitUploadedHeicInitialState::AlreadyDeleted
                    }
                    _ => {
                        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                            "uploaded HEIC full-fields marker state is malformed",
                        ));
                    }
                },
            }
        }
    };
    let (master_record_name, owner_record_name) = parse_uploaded_heic_master_ref(fields, request)?;
    validate_uploaded_heic_record_destination(record, request, &owner_record_name)?;
    Ok(UploadedHeicAssetLookup {
        record_name: record_name.to_string(),
        record_change_tag: record_change_tag.to_string(),
        master_record_name,
        owner_record_name,
        initial_remote_state,
    })
}

fn parse_uploaded_heic_master_lookup_response(
    value: Value,
    expected_master_record_name: &str,
    expected_size_bytes: u64,
    request: &CloudKitUploadedHeicResolveRequest,
    owner_record_name: &str,
) -> Result<Url, UploadError> {
    let records = cloudkit_lookup_records(&value)?;
    if records.len() != 1 {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "records/lookup must return exactly one uploaded HEIC master",
        ));
    }
    let record = &records[0];
    reject_cloudkit_record_error(record, "records/lookup")?;
    require_record_type(record, "CPLMaster")?;
    validate_uploaded_heic_record_destination(record, request, owner_record_name)?;
    let record_name = required_record_string(record, "recordName")?;
    if record_name != expected_master_record_name {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "records/lookup returned a different uploaded HEIC master",
        ));
    }
    master_matching_heic_resource_url(record, expected_size_bytes)
}

fn validate_active_asset_lookup_response(
    value: Value,
    request: &CloudKitActiveAssetReadRequest,
) -> Result<CloudKitActiveAssetValidation, UploadError> {
    let records = cloudkit_lookup_records(&value)?;
    if records.len() != 1 {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "active asset lookup must return exactly one record",
        ));
    }
    let record = &records[0];
    reject_cloudkit_record_error(record, "records/lookup")?;
    require_record_type(record, "CPLAsset")?;
    if required_record_string(record, "recordName")? != request.record_name
        || required_record_string(record, "recordChangeTag")? != request.record_change_tag
    {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "active asset identity changed",
        ));
    }
    let destination_request = CloudKitDeleteRequest {
        record_name: request.record_name.clone(),
        record_change_tag: request.record_change_tag.clone(),
        database_scope: request.database_scope,
        zone_name: request.zone_name.clone(),
        owner_record_name: request.owner_record_name.clone(),
    };
    if !cloudkit_delete_record_zone_matches(record, &destination_request) {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "active asset destination changed",
        ));
    }
    if record.get("deleted").and_then(Value::as_bool) != Some(false) {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "active asset full-fields lookup top-level delete state is malformed",
        ));
    }
    let fields = record_fields(record)?;
    let remote_state = match fields.get("isDeleted") {
        None => CloudKitActiveAssetRemoteState::ActiveUnmarked,
        Some(_) => match field_value(fields, "isDeleted") {
            Some(value) if value.as_bool() == Some(false) || value.as_i64() == Some(0) => {
                CloudKitActiveAssetRemoteState::Active
            }
            _ => {
                return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                    "active asset full-fields marker state is malformed",
                ));
            }
        },
    };
    Ok(CloudKitActiveAssetValidation {
        remote_state,
        lookup_mode: CloudKitActiveAssetLookupMode::FullFields,
    })
}

fn validate_uploaded_heic_record_destination(
    record: &Value,
    request: &CloudKitUploadedHeicResolveRequest,
    owner_record_name: &str,
) -> Result<(), UploadError> {
    validate_uploaded_heic_record_zone_identity(
        record.get("zoneID"),
        request,
        owner_record_name,
        "uploaded HEIC lookup record zone differs from the requested destination",
    )
}

fn parse_uploaded_heic_master_ref(
    fields: &Map<String, Value>,
    request: &CloudKitUploadedHeicResolveRequest,
) -> Result<(String, String), UploadError> {
    let master_ref = fields
        .get("masterRef")
        .and_then(Value::as_object)
        .filter(|wrapper| wrapper.get("type").and_then(Value::as_str) == Some("REFERENCE"))
        .and_then(|wrapper| wrapper.get("value"))
        .and_then(Value::as_object)
        .ok_or(UploadError::InvalidCloudKitUploadedHeicResponse(
            "uploaded HEIC masterRef is malformed",
        ))?;
    if master_ref.get("action").and_then(Value::as_str) != Some("DELETE_SELF") {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "uploaded HEIC masterRef action is invalid",
        ));
    }
    let owner_record_name = uploaded_heic_reference_owner_record_name(
        master_ref.get("zoneID"),
        request,
        "uploaded HEIC masterRef zone differs from the requested destination",
    )?;
    let record_name = master_ref
        .get("recordName")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .map(ToString::to_string)
        .ok_or(UploadError::InvalidCloudKitUploadedHeicResponse(
            "uploaded HEIC masterRef record name is malformed",
        ))?;
    Ok((record_name, owner_record_name))
}

fn validate_uploaded_heic_record_zone_identity(
    zone: Option<&Value>,
    request: &CloudKitUploadedHeicResolveRequest,
    owner_record_name: &str,
    error: &'static str,
) -> Result<(), UploadError> {
    match zone {
        None => Ok(()),
        Some(Value::Object(zone)) if zone.is_empty() => Ok(()),
        _ => validate_uploaded_heic_zone_identity(zone, request, owner_record_name, error),
    }
}

fn uploaded_heic_reference_owner_record_name(
    zone: Option<&Value>,
    request: &CloudKitUploadedHeicResolveRequest,
    error: &'static str,
) -> Result<String, UploadError> {
    let zone = zone
        .and_then(Value::as_object)
        .ok_or(UploadError::InvalidCloudKitUploadedHeicResponse(error))?;
    if zone.get("zoneName").and_then(Value::as_str) != Some(request.zone_name.as_str()) {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(error));
    }
    let owner_record_name = zone
        .get("ownerRecordName")
        .and_then(Value::as_str)
        .filter(|owner| !owner.trim().is_empty())
        .ok_or(UploadError::InvalidCloudKitUploadedHeicResponse(error))?;
    if let Some(expected) = request.owner_record_name.as_deref() {
        if owner_record_name != expected {
            return Err(UploadError::InvalidCloudKitUploadedHeicResponse(error));
        }
    } else if request.database_scope != CloudKitDatabaseScope::Private
        || request.zone_name != PRIMARY_SYNC_ZONE
    {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(error));
    }
    Ok(owner_record_name.to_string())
}

fn validate_uploaded_heic_zone_identity(
    zone: Option<&Value>,
    request: &CloudKitUploadedHeicResolveRequest,
    owner_record_name: &str,
    error: &'static str,
) -> Result<(), UploadError> {
    let zone = zone
        .and_then(Value::as_object)
        .ok_or(UploadError::InvalidCloudKitUploadedHeicResponse(error))?;
    if zone.get("zoneName").and_then(Value::as_str) != Some(request.zone_name.as_str())
        || zone.get("ownerRecordName").and_then(Value::as_str) != Some(owner_record_name)
    {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(error));
    }
    Ok(())
}

fn cloudkit_lookup_records(value: &Value) -> Result<&Vec<Value>, UploadError> {
    value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitUploadedHeicResponse(
            "records/lookup response must include records",
        ),
    )
}

fn reject_cloudkit_record_error(
    record: &Value,
    operation: &'static str,
) -> Result<(), UploadError> {
    if record.get("serverErrorCode").is_some() {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            match operation {
                "records/lookup" => "records/lookup returned a record error",
                _ => "CloudKit returned a record error",
            },
        ));
    }
    Ok(())
}

fn require_record_type(record: &Value, expected: &'static str) -> Result<(), UploadError> {
    let record_type = required_record_string(record, "recordType")?;
    if record_type != expected {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "CloudKit record has an unexpected recordType",
        ));
    }
    Ok(())
}

fn parse_cloudkit_continuation_marker(value: &Value) -> Result<Option<String>, UploadError> {
    let Some(response) = value.as_object() else {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "records/query response must be an object",
        ));
    };
    let Some(marker) = response.get("continuationMarker") else {
        return Ok(None);
    };
    let marker = marker
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(
            "records/query continuationMarker must be a non-empty string",
        ))?;
    Ok(Some(marker.to_string()))
}

#[derive(Debug)]
struct CloudKitRecentlyDeletedQueryPage {
    continuation_marker: Option<String>,
    confirmed: Vec<(String, CloudKitRecentlyDeletedProof)>,
    unconfirmed: BTreeSet<String>,
}

fn parse_cloudkit_recently_deleted_query_response(
    value: Value,
    destination: &CloudKitLibraryDestination,
    requested: &BTreeSet<String>,
) -> Result<CloudKitRecentlyDeletedQueryPage, UploadError> {
    let records = value.get("records").and_then(Value::as_array).ok_or(
        UploadError::InvalidCloudKitRecentlyDeletedResponse(
            "Recently Deleted records/query response must include records",
        ),
    )?;
    let continuation_marker = parse_recently_deleted_continuation_marker(&value)?;
    let mut confirmed = Vec::new();
    let mut unconfirmed = BTreeSet::new();
    let mut seen_requested_record_names = BTreeSet::new();
    for record in records {
        if record.get("serverErrorCode").is_some() {
            return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted records/query returned a record error",
            ));
        }
        let record_type = record.get("recordType").and_then(Value::as_str).ok_or(
            UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted record missing recordType",
            ),
        )?;
        let record_name = record.get("recordName").and_then(Value::as_str);
        let known_record_type = matches!(
            record_type,
            CLOUDKIT_RECENTLY_DELETED_QUERY_RECORD_TYPE
                | "CPLAssetDeletedByExpungedDate"
                | "CPLAsset"
                | "CPLMaster"
        );
        if !known_record_type {
            if record_name.is_some_and(|name| requested.contains(name)) {
                return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                    "Recently Deleted response returned an unknown recordType for a requested record",
                ));
            }
            continue;
        }
        validate_recently_deleted_zone_identity(record, destination)?;
        if record_type == "CPLMaster" {
            continue;
        }
        let record_name = record_name.filter(|name| !name.trim().is_empty()).ok_or(
            UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted CPLAsset missing recordName",
            ),
        )?;
        if !requested.contains(record_name) {
            // Query responses may include assets outside this delete batch;
            // they are still destination-validated but do not become proof.
            continue;
        }
        if !seen_requested_record_names.insert(record_name.to_string()) {
            return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted query returned duplicate CPLAsset recordName",
            ));
        }
        let record_change_tag = record
            .get("recordChangeTag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.trim().is_empty())
            .ok_or(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                "Recently Deleted CPLAsset missing recordChangeTag",
            ))?;
        let is_deleted = record
            .get("fields")
            .and_then(|fields| fields.get("isDeleted"))
            .and_then(|field| field.get("value"));
        if !is_deleted.is_some_and(cloudkit_truthy) {
            unconfirmed.insert(record_name.to_string());
            continue;
        }
        confirmed.push((
            record_name.to_string(),
            CloudKitRecentlyDeletedProof {
                record_name: record_name.to_string(),
                record_change_tag: record_change_tag.to_string(),
                database_scope: destination.database_scope,
                zone_name: destination.zone_name.clone(),
                owner_record_name: destination.owner_record_name.clone(),
                query_record_type: CLOUDKIT_RECENTLY_DELETED_QUERY_RECORD_TYPE.to_string(),
            },
        ));
    }
    Ok(CloudKitRecentlyDeletedQueryPage {
        continuation_marker,
        confirmed,
        unconfirmed,
    })
}

fn parse_recently_deleted_continuation_marker(
    value: &Value,
) -> Result<Option<String>, UploadError> {
    let response = value
        .as_object()
        .ok_or(UploadError::InvalidCloudKitRecentlyDeletedResponse(
            "Recently Deleted records/query response must be an object",
        ))?;
    let Some(marker) = response.get("continuationMarker") else {
        return Ok(None);
    };
    let marker = marker
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .ok_or(UploadError::InvalidCloudKitRecentlyDeletedResponse(
            "Recently Deleted continuationMarker must be a non-empty string",
        ))?;
    Ok(Some(marker.to_string()))
}

fn validate_recently_deleted_zone_identity(
    record: &Value,
    destination: &CloudKitLibraryDestination,
) -> Result<(), UploadError> {
    let zone = record.get("zoneID").and_then(Value::as_object).ok_or(
        UploadError::InvalidCloudKitRecentlyDeletedResponse(
            "Recently Deleted record missing zoneID",
        ),
    )?;
    if zone.get("zoneName").and_then(Value::as_str) != Some(destination.zone_name.as_str()) {
        return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
            "Recently Deleted record zone differs from the requested destination",
        ));
    }
    if zone.get("ownerRecordName").and_then(Value::as_str)
        != destination.owner_record_name.as_deref()
    {
        return Err(UploadError::InvalidCloudKitRecentlyDeletedResponse(
            "Recently Deleted record owner differs from the requested destination",
        ));
    }
    Ok(())
}

fn parse_cloudkit_asset_record(
    record: &Value,
    destination: &CloudKitLibraryDestination,
) -> Result<CloudKitAssetRecord, UploadError> {
    validate_original_asset_zone_identity(
        record.get("zoneID"),
        destination,
        "CPLAsset zone differs from the requested destination",
    )?;
    let record_name = required_record_string(record, "recordName")?;
    let record_change_tag = required_record_string(record, "recordChangeTag")?;
    if record_name.trim().is_empty() || record_change_tag.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CPLAsset identity cannot be empty",
        ));
    }
    let fields = record_fields(record)?;
    let master_ref = field_value(fields, "masterRef")
        .and_then(Value::as_object)
        .ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CPLAsset masterRef is malformed",
        ))?;
    validate_original_asset_zone_identity(
        master_ref.get("zoneID"),
        destination,
        "CPLAsset masterRef zone differs from the requested destination",
    )?;
    let master_record_name = master_ref.get("recordName").and_then(Value::as_str).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse("CPLAsset missing masterRef"),
    )?;
    if master_record_name.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CPLAsset masterRef cannot be empty",
        ));
    }
    let asset_date_unix_seconds = field_value(fields, "assetDate")
        .and_then(cloudkit_unix_seconds)
        .ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CPLAsset missing assetDate",
        ))?;
    Ok(CloudKitAssetRecord {
        record_name: record_name.to_string(),
        record_change_tag: record_change_tag.to_string(),
        master_record_name: master_record_name.to_string(),
        asset_date_unix_seconds,
        record: record.clone(),
    })
}

fn validate_original_asset_zone_identity(
    zone: Option<&Value>,
    destination: &CloudKitLibraryDestination,
    error: &'static str,
) -> Result<(), UploadError> {
    let zone = zone
        .and_then(Value::as_object)
        .ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(error))?;
    if zone.get("zoneName").and_then(Value::as_str) != Some(destination.zone_name.as_str())
        || zone.get("ownerRecordName").and_then(Value::as_str)
            != destination.owner_record_name.as_deref()
    {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(error));
    }
    Ok(())
}

struct RawResourceUrlMatches {
    saw_resource: bool,
    matches: Vec<(u64, Url)>,
}

#[derive(Clone)]
struct OriginalAssetRemoteResource {
    field: String,
    kind: CloudKitOriginalAssetCandidateKind,
    size_bytes: u64,
    download_url: Url,
}

fn record_pair_original_asset_resources(
    asset: &Value,
    master: &Value,
) -> Result<Vec<OriginalAssetRemoteResource>, UploadError> {
    let mut seen = BTreeSet::new();
    let mut resources = Vec::new();
    for record in [asset, master] {
        for resource in record_original_asset_resources(record)? {
            let key = (
                resource.kind as u8,
                resource.size_bytes,
                resource.download_url.as_str().to_string(),
            );
            if seen.insert(key) {
                resources.push(resource);
            }
        }
    }
    Ok(resources)
}

fn record_original_asset_resources(
    record: &Value,
) -> Result<Vec<OriginalAssetRemoteResource>, UploadError> {
    let fields = record_fields(record)?;
    let mut resources = Vec::new();
    for prefix in [
        "resOriginal",
        "resOriginalAlt",
        "resSidecar",
        "resOriginalVidCompl",
    ] {
        let resource_field = format!("{prefix}Res");
        let Some(resource_field_value) = fields.get(&resource_field) else {
            continue;
        };
        let resource = field_value_object(resource_field_value).ok_or(
            UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original resource field is malformed",
            ),
        )?;
        let size_bytes = resource_size_bytes(resource).ok_or(
            UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original resource missing size",
            ),
        )?;
        let file_type_key = format!("{prefix}FileType");
        let file_type = field_string(fields, &file_type_key).ok_or(
            UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original resource missing file type",
            ),
        )?;
        let kind = if resource_type_is_raw(file_type) {
            Some(CloudKitOriginalAssetCandidateKind::Raw)
        } else if resource_type_is_heic(file_type) {
            Some(CloudKitOriginalAssetCandidateKind::Replacement)
        } else {
            None
        };
        let Some(kind) = kind else {
            continue;
        };
        resources.push(OriginalAssetRemoteResource {
            field: resource_field,
            kind,
            size_bytes,
            download_url: resource_download_url(resource)?,
        });
    }
    Ok(resources)
}

fn remote_resource_identity(
    asset_record_name: &str,
    resource: &OriginalAssetRemoteResource,
) -> String {
    format!(
        "{asset_record_name}\u{1f}{}\u{1f}{}\u{1f}{}",
        resource.field, resource.kind as u8, resource.size_bytes
    )
}

fn normalized_inventory_asset_identity(
    asset: &CloudKitAssetRecord,
    master: &Value,
) -> Result<String, UploadError> {
    // Keep this limited to stable record relationships and resource metadata;
    // download URLs and record change tags rotate independently of inventory.
    let master_record_name = required_record_string(master, "recordName")?;
    let mut resources = BTreeSet::new();
    for (record_role, record) in [("asset", &asset.record), ("master", master)] {
        let fields = record_fields(record)?;
        for prefix in [
            "resOriginal",
            "resOriginalAlt",
            "resSidecar",
            "resOriginalVidCompl",
        ] {
            let Some(resource) =
                normalized_inventory_resource_identity(record_role, fields, prefix)?
            else {
                continue;
            };
            resources.insert(resource);
        }
    }
    Ok(format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        asset.record_name,
        asset.master_record_name,
        asset.asset_date_unix_seconds,
        master_record_name,
        resources.into_iter().collect::<Vec<_>>().join("\u{1e}"),
    ))
}

fn normalized_inventory_resource_identity(
    record_role: &str,
    fields: &serde_json::Map<String, Value>,
    prefix: &str,
) -> Result<Option<String>, UploadError> {
    let resource_field = format!("{prefix}Res");
    let fingerprint_field = format!("{prefix}Fingerprint");
    let resource_field_value = match (fields.get(&resource_field), fields.get(&fingerprint_field)) {
        (None, None) => return Ok(None),
        (Some(resource), Some(_)) => resource,
        (Some(_), None) => {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original resource missing fingerprint",
            ));
        }
        (None, Some(_)) => {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original fingerprint has no resource",
            ));
        }
    };
    let resource = field_value_object(resource_field_value).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse(
            "CloudKit original resource field is malformed",
        ),
    )?;
    let size_bytes =
        resource_size_bytes(resource).ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CloudKit original resource missing size",
        ))?;
    let file_type_key = format!("{prefix}FileType");
    let file_type = field_string(fields, &file_type_key).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse(
            "CloudKit original resource missing file type",
        ),
    )?;
    let fingerprint = field_string(fields, &fingerprint_field)
        .filter(|fingerprint| !fingerprint.trim().is_empty())
        .ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CloudKit original resource fingerprint is malformed or conflicting",
        ))?;
    Ok(Some(format!(
        "{record_role}\u{1f}{resource_field}\u{1f}{}\u{1f}{size_bytes}\u{1f}{fingerprint}",
        file_type.to_ascii_lowercase(),
    )))
}

fn record_pair_matching_raw_resource_urls(
    asset: &Value,
    master: &Value,
    target_sizes: &BTreeSet<u64>,
) -> Result<Vec<(u64, Url)>, UploadError> {
    let mut saw_resource = false;
    let mut seen = BTreeSet::new();
    let mut matches = Vec::new();
    for record in [asset, master] {
        let record_matches = record_matching_raw_resource_urls(record, target_sizes)?;
        saw_resource |= record_matches.saw_resource;
        for (size_bytes, download_url) in record_matches.matches {
            if seen.insert((size_bytes, download_url.as_str().to_string())) {
                matches.push((size_bytes, download_url));
            }
        }
    }
    if !saw_resource {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CloudKit original record pair missing original resources",
        ));
    }
    Ok(matches)
}

fn record_matching_raw_resource_urls(
    record: &Value,
    target_sizes: &BTreeSet<u64>,
) -> Result<RawResourceUrlMatches, UploadError> {
    let fields = record_fields(record)?;
    let mut saw_resource = false;
    let mut matches = Vec::new();
    for prefix in [
        "resOriginal",
        "resOriginalAlt",
        "resSidecar",
        "resOriginalVidCompl",
    ] {
        let res_key = format!("{prefix}Res");
        let Some(resource_field) = fields.get(&res_key) else {
            continue;
        };
        saw_resource = true;
        let Some(resource) = field_value_object(resource_field) else {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original resource field is malformed",
            ));
        };
        let Some(size_bytes) = resource_size_bytes(resource) else {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original resource missing size",
            ));
        };
        if !target_sizes.contains(&size_bytes) {
            continue;
        }
        let file_type_key = format!("{prefix}FileType");
        let Some(file_type) = field_string(fields, &file_type_key) else {
            return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
                "CloudKit original resource missing file type",
            ));
        };
        if resource_type_is_raw(file_type) {
            matches.push((size_bytes, resource_download_url(resource)?));
        }
    }
    Ok(RawResourceUrlMatches {
        saw_resource,
        matches,
    })
}

fn master_matching_heic_resource_url(
    master: &Value,
    expected_size_bytes: u64,
) -> Result<Url, UploadError> {
    let fields = record_fields(master)?;
    let mut saw_resource = false;
    let mut matches = Vec::new();
    for prefix in [
        "resOriginal",
        "resOriginalAlt",
        "resSidecar",
        "resOriginalVidCompl",
    ] {
        let res_key = format!("{prefix}Res");
        let Some(resource_field) = fields.get(&res_key) else {
            continue;
        };
        saw_resource = true;
        let Some(resource) = field_value_object(resource_field) else {
            return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                "CPLMaster HEIC resource field is malformed",
            ));
        };
        let Some(size_bytes) = resource_size_bytes(resource) else {
            return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                "CPLMaster HEIC resource missing size",
            ));
        };
        if size_bytes != expected_size_bytes {
            continue;
        }
        let file_type_key = format!("{prefix}FileType");
        let Some(file_type) = field_string(fields, &file_type_key) else {
            return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
                "CPLMaster HEIC resource missing file type",
            ));
        };
        if resource_type_is_heic(file_type) {
            matches.push(resource_download_url(resource)?);
        }
    }
    if !saw_resource {
        return Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "CPLMaster missing HEIC resources",
        ));
    }
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "CPLMaster has no HEIC resource matching the expected size",
        )),
        _ => Err(UploadError::InvalidCloudKitUploadedHeicResponse(
            "CPLMaster has multiple HEIC resources matching the expected size",
        )),
    }
}

fn required_record_string<'a>(
    record: &'a Value,
    key: &'static str,
) -> Result<&'a str, UploadError> {
    record.get(key).and_then(Value::as_str).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse(match key {
            "recordName" => "record missing recordName",
            "recordType" => "record missing recordType",
            _ => "record missing recordChangeTag",
        }),
    )
}

fn record_fields(record: &Value) -> Result<&Map<String, Value>, UploadError> {
    record.get("fields").and_then(Value::as_object).ok_or(
        UploadError::InvalidCloudKitOriginalAssetResponse("record missing fields"),
    )
}

fn field_value<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    fields.get(key).and_then(|field| field.get("value"))
}

fn field_value_object(field: &Value) -> Option<&Map<String, Value>> {
    field.get("value").and_then(Value::as_object)
}

fn field_string<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    field_value(fields, key).and_then(Value::as_str)
}

fn cloudkit_truthy(value: &Value) -> bool {
    matches!(value.as_i64(), Some(1)) || matches!(value.as_bool(), Some(true))
}

fn cloudkit_unix_seconds(value: &Value) -> Option<u64> {
    let numeric = value
        .as_i64()
        .map(|value| value as f64)
        .or_else(|| value.as_u64().map(|value| value as f64))
        .or_else(|| value.as_f64())?;
    if !numeric.is_finite() || numeric < 0.0 {
        return None;
    }
    let seconds = if numeric >= 10_000_000_000.0 {
        numeric / 1000.0
    } else {
        numeric
    };
    Some(seconds.round() as u64)
}

fn raw_resource_count(resources: &[OriginalAssetRemoteResource]) -> u32 {
    resources
        .iter()
        .filter(|resource| resource.kind == CloudKitOriginalAssetCandidateKind::Raw)
        .count()
        .min(u32::MAX as usize) as u32
}

fn asset_date_matches(asset_date: u64, source_captured: u64, tolerance: u64) -> bool {
    asset_date.abs_diff(source_captured) <= tolerance
}

fn resource_size_bytes(resource: &Map<String, Value>) -> Option<u64> {
    resource.get("size").and_then(Value::as_u64)
}

fn resource_download_url(resource: &Map<String, Value>) -> Result<Url, UploadError> {
    let raw_url = resource
        .get("downloadURL")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(
            "CPLMaster resource missing downloadURL",
        ))?;
    let url = Url::parse(raw_url).map_err(|_| {
        UploadError::InvalidCloudKitOriginalAssetResponse(
            "CPLMaster resource downloadURL is invalid",
        )
    })?;
    validate_cloudkit_resource_download_url(&url)?;
    Ok(url)
}

fn resource_type_is_raw(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value == "dng"
        || value.contains("raw")
        || value.contains("digital-negative")
        || value.contains("adobe.raw-image")
}

fn resource_type_is_heic(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value == "heic"
        || value == "heif"
        || value.contains("heic")
        || value.contains("heif")
        || value.contains("hevc")
}

fn validate_single_file_upload_request(
    single_file: &SingleFileUploadRequest,
) -> Result<(), UploadError> {
    if single_file.file_checksum.trim().is_empty() {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "signed upload response missing fileChecksum",
        ));
    }
    if single_file.reference_checksum.trim().is_empty() {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "signed upload response missing referenceChecksum",
        ));
    }
    if single_file.receipt.trim().is_empty() {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "signed upload response missing receipt",
        ));
    }
    Ok(())
}

fn photosupload_service_url(
    session: &UploadSession,
    endpoint: PhotosUploadEndpoint,
) -> Result<Url, UploadError> {
    let mut base = session.photosupload_url.clone();
    {
        let mut path = base.path().trim_end_matches('/').to_string();
        path.push_str("/photosupload/");
        path.push_str(endpoint.as_str());
        base.set_path(&path);
    }
    base.set_query(Some(&format!("dsid={}", session.dsid)));
    Ok(base)
}

fn payload_database_scope(
    payload: &Value,
    session: &CloudKitDeleteSession,
) -> CloudKitDatabaseScope {
    payload
        .get("zoneID")
        .and_then(|zone_id| zone_id.get("zoneName"))
        .and_then(Value::as_str)
        .map(|zone_name| {
            if zone_name.starts_with(SHARED_SYNC_ZONE_PREFIX)
                && !(zone_name == session.zone.zone_name
                    && owned_shared_sync_in_private_scope(&session.zone))
            {
                CloudKitDatabaseScope::Shared
            } else {
                CloudKitDatabaseScope::Private
            }
        })
        .unwrap_or(session.database_scope)
}

fn cloudkit_records_modify_url(
    session: &CloudKitDeleteSession,
    database_scope: CloudKitDatabaseScope,
) -> Result<Url, UploadError> {
    let mut base = session.ckdatabasews_url.clone();
    base.set_path(&format!(
        "/database/1/com.apple.photos.cloud/production/{}/records/modify",
        database_scope.as_str()
    ));
    {
        let mut query = base.query_pairs_mut();
        query.clear();
        for param in &session.cloudkit_query_params {
            query.append_pair(&param.name, &param.value);
        }
    }
    Ok(base)
}

fn cloudkit_records_query_url(
    session: &CloudKitDeleteSession,
    database_scope: CloudKitDatabaseScope,
) -> Result<Url, UploadError> {
    cloudkit_records_query_url_with_base(session, session.ckdatabasews_url.clone(), database_scope)
}

fn cloudkit_records_query_url_with_base(
    session: &CloudKitDeleteSession,
    mut base: Url,
    database_scope: CloudKitDatabaseScope,
) -> Result<Url, UploadError> {
    base.set_path(&format!(
        "/database/1/com.apple.photos.cloud/production/{}/records/query",
        database_scope.as_str()
    ));
    {
        let mut query = base.query_pairs_mut();
        query.clear();
        for param in &session.cloudkit_query_params {
            query.append_pair(&param.name, &param.value);
        }
    }
    Ok(base)
}

fn cloudkit_records_lookup_url(
    session: &CloudKitDeleteSession,
    database_scope: CloudKitDatabaseScope,
) -> Result<Url, UploadError> {
    let mut base = session.ckdatabasews_url.clone();
    base.set_path(&format!(
        "/database/1/com.apple.photos.cloud/production/{}/records/lookup",
        database_scope.as_str()
    ));
    {
        let mut query = base.query_pairs_mut();
        query.clear();
        for param in &session.cloudkit_query_params {
            query.append_pair(&param.name, &param.value);
        }
    }
    Ok(base)
}

#[cfg(test)]
fn cloudkit_records_lookup_url_with_base(
    session: &CloudKitDeleteSession,
    mut base: Url,
    database_scope: CloudKitDatabaseScope,
) -> Result<Url, UploadError> {
    base.set_path(&format!(
        "/database/1/com.apple.photos.cloud/production/{}/records/lookup",
        database_scope.as_str()
    ));
    {
        let mut query = base.query_pairs_mut();
        query.clear();
        for param in &session.cloudkit_query_params {
            query.append_pair(&param.name, &param.value);
        }
    }
    Ok(base)
}

fn validate_signed_upload_url(url: &Url) -> Result<(), UploadError> {
    if url.scheme() != "https" {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "signed upload URL must use https",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "signed upload URL must not include credentials",
        ));
    }
    if url.fragment().is_some() {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "signed upload URL must not include a fragment",
        ));
    }
    let host = url
        .host_str()
        .ok_or(UploadError::InvalidPhotosUploadResponse(
            "signed upload URL host is required",
        ))?;
    if !is_allowed_icloud_host(host) {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "signed upload URL host is not an Apple iCloud host",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn validate_loopback_test_endpoint(url: &Url) -> Result<(), UploadError> {
    if url.scheme() != "http"
        || url.host_str() != Some("127.0.0.1")
        || url.port().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().trim_end_matches('/').is_empty()
    {
        return Err(UploadError::InvalidSession(
            "test CloudKit endpoint must be an absolute loopback HTTP URL".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_cloudkit_resource_download_url(url: &Url) -> Result<(), UploadError> {
    #[cfg(test)]
    let loopback_test_url =
        url.scheme() == "http" && url.host_str() == Some("127.0.0.1") && url.port().is_some();
    #[cfg(not(test))]
    let loopback_test_url = false;
    if url.scheme() != "https" && !loopback_test_url {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "resource downloadURL must use https",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "resource downloadURL must not include credentials",
        ));
    }
    if url.fragment().is_some() {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "resource downloadURL must not include a fragment",
        ));
    }
    let host = url
        .host_str()
        .ok_or(UploadError::InvalidCloudKitOriginalAssetResponse(
            "resource downloadURL host is required",
        ))?;
    if !loopback_test_url && !is_allowed_icloud_host(host) {
        return Err(UploadError::InvalidCloudKitOriginalAssetResponse(
            "resource downloadURL host is not an Apple iCloud host",
        ));
    }
    Ok(())
}

fn cookie_header(session: &UploadSession) -> Result<String, UploadError> {
    cookie_header_for(&session.cookies)
}

fn cloudkit_records_request_headers(
    session: &CloudKitDeleteSession,
) -> Result<reqwest::header::HeaderMap, UploadError> {
    let mut headers = cloudkit_authenticated_headers(session)?;
    headers.insert(
        reqwest::header::CONTENT_TYPE,
        reqwest::header::HeaderValue::from_static("text/plain;charset=UTF-8"),
    );
    headers.insert(
        reqwest::header::ORIGIN,
        reqwest::header::HeaderValue::from_static(CLOUDKIT_ORIGIN),
    );
    headers.insert(
        reqwest::header::REFERER,
        reqwest::header::HeaderValue::from_static(CLOUDKIT_REFERER),
    );
    Ok(headers)
}

fn cloudkit_resource_download_headers(
    session: &CloudKitDeleteSession,
) -> Result<reqwest::header::HeaderMap, UploadError> {
    cloudkit_authenticated_headers(session)
}

fn cloudkit_adjusted_resource_download_headers() -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::USER_AGENT,
        reqwest::header::HeaderValue::from_static(CLOUDKIT_BROWSER_USER_AGENT),
    );
    headers
}

fn cloudkit_authenticated_headers(
    session: &CloudKitDeleteSession,
) -> Result<reqwest::header::HeaderMap, UploadError> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::USER_AGENT,
        reqwest::header::HeaderValue::from_static(CLOUDKIT_BROWSER_USER_AGENT),
    );
    headers.insert(
        reqwest::header::COOKIE,
        reqwest::header::HeaderValue::from_str(&cookie_header_for(&session.cookies)?)
            .map_err(|_| UploadError::InvalidSession("cookies cannot form a header".to_string()))?,
    );
    Ok(headers)
}

fn cookie_header_for(cookies: &[UploadCookie]) -> Result<String, UploadError> {
    let value = cookies
        .iter()
        .map(|cookie| format!("{}={}", cookie.name, cookie.value))
        .collect::<Vec<_>>()
        .join("; ");
    reqwest::header::HeaderValue::from_str(&value)
        .map_err(|_| UploadError::InvalidSession("cookies cannot form a header".to_string()))?;
    Ok(value)
}

fn read_json_response(
    response: reqwest::blocking::Response,
    operation: &'static str,
) -> Result<Value, UploadError> {
    let body = read_json_response_body(response, operation)?;
    serde_json::from_slice(&body)
        .map_err(|source| UploadError::DecodeUploadResponse { operation, source })
}

fn read_cloudkit_json_response(
    response: reqwest::blocking::Response,
    operation: &'static str,
) -> Result<Value, UploadError> {
    let body = read_json_response_body(response, operation)?;
    parse_cloudkit_json_response(&body, operation)
}

fn read_json_response_body(
    mut response: reqwest::blocking::Response,
    operation: &'static str,
) -> Result<Vec<u8>, UploadError> {
    let status = response.status();
    if !status.is_success() {
        return Err(UploadError::UploadHttpStatus {
            operation,
            status: status.as_u16(),
        });
    }
    let mut limited = response.by_ref().take(MAX_UPLOAD_RESPONSE_BYTES + 1);
    let mut body = Vec::new();
    limited
        .read_to_end(&mut body)
        .map_err(|source| UploadError::ReadUploadResponse { operation, source })?;
    if body.len() as u64 > MAX_UPLOAD_RESPONSE_BYTES {
        return Err(UploadError::UploadResponseTooLarge { operation });
    }
    Ok(body)
}

fn parse_cloudkit_json_response(
    body: &[u8],
    operation: &'static str,
) -> Result<Value, UploadError> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let StrictJsonValue(value) = StrictJsonValue::deserialize(&mut deserializer)
        .map_err(|_| UploadError::MalformedCloudKitResponse { operation })?;
    deserializer
        .end()
        .map_err(|_| UploadError::MalformedCloudKitResponse { operation })?;
    Ok(value)
}

struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonValueVisitor)
    }
}

struct StrictJsonValueVisitor;

impl<'de> Visitor<'de> for StrictJsonValueVisitor {
    type Value = StrictJsonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(|value| StrictJsonValue(Value::Number(value)))
            .ok_or_else(|| E::custom("JSON number must be finite"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::String(value.to_string())))
    }

    fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::String(value.to_string())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::String(value)))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::Null))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(Value::Null))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(StrictJsonValue(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(StrictJsonValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let StrictJsonValue(value) = map.next_value()?;
            object.insert(key, value);
        }
        Ok(StrictJsonValue(Value::Object(object)))
    }
}

fn finalize_hash_progress(
    progress: Arc<Mutex<HashProgress>>,
) -> Result<(String, u64), UploadError> {
    let mut progress = progress
        .lock()
        .map_err(|_| UploadError::InvalidPhotosUploadResponse("hash progress lock poisoned"))?;
    let hasher = std::mem::take(&mut progress.hasher);
    Ok((format!("{:x}", hasher.finalize()), progress.bytes))
}

pub fn verify_local_heic(proof: &VerifiedHeic) -> Result<(), UploadError> {
    let metadata = std::fs::metadata(&proof.heic_path).map_err(|source| UploadError::ReadHeic {
        path: proof.heic_path.clone(),
        source,
    })?;
    if metadata.len() != proof.size_bytes {
        return Err(UploadError::HeicSizeMismatch {
            path: proof.heic_path.clone(),
            expected: proof.size_bytes,
            actual: metadata.len(),
        });
    }

    let actual = hash_file_sha256(&proof.heic_path)?;
    if actual != proof.heic_sha256 {
        return Err(UploadError::HeicHashMismatch {
            path: proof.heic_path.clone(),
            expected: proof.heic_sha256.clone(),
            actual,
        });
    }

    Ok(())
}

pub fn build_upload_proof(
    heic: &VerifiedHeic,
    upload: &IcloudUploadOutcome,
) -> Result<UploadProof, UploadError> {
    if upload.response.asset_id.trim().is_empty() {
        return Err(UploadError::MissingUploadedAssetId);
    }
    if upload.streamed_size_bytes != heic.size_bytes {
        return Err(UploadError::StreamedHeicSizeMismatch {
            expected: heic.size_bytes,
            actual: upload.streamed_size_bytes,
        });
    }
    if upload.streamed_heic_sha256 != heic.heic_sha256 {
        return Err(UploadError::StreamedHeicHashMismatch {
            expected: heic.heic_sha256.clone(),
            actual: upload.streamed_heic_sha256.clone(),
        });
    }
    verify_local_heic(heic)?;

    Ok(UploadProof {
        uploaded_heic_asset_id: upload.response.asset_id.clone(),
        uploaded_heic_sha256: heic.heic_sha256.clone(),
        database_scope: upload.response.database_scope,
        zone_name: upload.response.zone_name.clone(),
        owner_record_name: upload.response.owner_record_name.clone(),
        uploaded_heic_path: Some(heic.heic_path.clone()),
    })
}

#[derive(Debug, Deserialize)]
struct RawUploadSession {
    dsid: Option<String>,
    photosupload_url: Option<String>,
    #[serde(default)]
    sharedlibrary_url: Option<String>,
    webservices: Option<RawWebServices>,
    cookies: Option<Vec<RawCookie>>,
    local_time_zone_id: Option<String>,
    time_zone_offset_minutes: Option<i32>,
    #[serde(default)]
    _cookiejar_path: Option<PathBuf>,
}

impl RawUploadSession {
    fn validate(self) -> Result<UploadSession, UploadError> {
        let dsid = validate_dsid(self.dsid)?;
        let sharedlibrary_url = self
            .sharedlibrary_url
            .clone()
            .or_else(|| {
                self.webservices
                    .as_ref()
                    .and_then(|webservices| webservices.sharedlibrary.as_ref())
                    .and_then(|sharedlibrary| sharedlibrary.url.clone())
            })
            .map(|url| validate_sharedlibrary_url(&url))
            .transpose()?;
        let photosupload_url = self
            .photosupload_url
            .or_else(|| {
                self.webservices
                    .and_then(|webservices| webservices.photosupload)
                    .and_then(|photosupload| photosupload.url)
            })
            .ok_or_else(|| {
                UploadError::InvalidSession(
                    "photosupload_url or webservices.photosupload.url is required".to_string(),
                )
            })?;
        let photosupload_url = validate_photosupload_url(&photosupload_url)?;
        let local_time_zone_id = match self.local_time_zone_id {
            Some(value) => {
                let value = required_nonempty(Some(value), "local_time_zone_id")?;
                reject_control_chars(&value, "local_time_zone_id")?;
                value
            }
            None => DEFAULT_LOCAL_TIME_ZONE_ID.to_string(),
        };
        let time_zone_offset_minutes = self.time_zone_offset_minutes.unwrap_or(0);
        if !(-1440..=1440).contains(&time_zone_offset_minutes) {
            return Err(UploadError::InvalidSession(
                "time_zone_offset_minutes is outside the valid range".to_string(),
            ));
        }
        let cookies = self
            .cookies
            .ok_or_else(|| UploadError::InvalidSession("cookies are required".to_string()))?;
        if cookies.is_empty() {
            return Err(UploadError::InvalidSession(
                "cookies cannot be empty".to_string(),
            ));
        }
        let cookies: Vec<UploadCookie> = cookies
            .into_iter()
            .map(RawCookie::validate)
            .collect::<Result<_, _>>()?;
        if !cookies
            .iter()
            .any(|cookie| cookie.name == "X-APPLE-WEBAUTH-TOKEN")
        {
            return Err(UploadError::InvalidSession(
                "missing X-APPLE-WEBAUTH-TOKEN cookie".to_string(),
            ));
        }
        Ok(UploadSession {
            dsid,
            photosupload_url,
            sharedlibrary_url,
            cookies,
            local_time_zone_id,
            time_zone_offset_minutes,
        })
    }
}

#[derive(Debug, Deserialize)]
struct RawCloudKitDeleteSession {
    dsid: Option<String>,
    ckdatabasews_url: Option<String>,
    webservices: Option<RawWebServices>,
    database_scope: Option<CloudKitDatabaseScope>,
    zone_name: Option<String>,
    owner_record_name: Option<String>,
    zone_id: Option<RawCloudKitZoneId>,
    cloudkit_query_params: Option<Vec<RawCloudKitQueryParam>>,
    cookies: Option<Vec<RawCookie>>,
    #[serde(default)]
    _cookiejar_path: Option<PathBuf>,
}

impl RawCloudKitDeleteSession {
    fn validate(self) -> Result<CloudKitDeleteSession, UploadError> {
        let dsid = validate_dsid(self.dsid)?;
        let ckdatabasews_url = self
            .ckdatabasews_url
            .or_else(|| {
                self.webservices
                    .and_then(|webservices| webservices.ckdatabasews)
                    .and_then(|ckdatabasews| ckdatabasews.url)
            })
            .ok_or_else(|| {
                UploadError::InvalidSession(
                    "ckdatabasews_url or webservices.ckdatabasews.url is required".to_string(),
                )
            })?;
        let ckdatabasews_url = validate_ckdatabasews_url(&ckdatabasews_url)?;
        let cloudkit_query_params =
            validate_cloudkit_query_params(self.cloudkit_query_params, &dsid)?;
        let zone_id = self.zone_id.unwrap_or_default();
        let zone_name = resolve_session_zone_component(
            self.zone_name,
            zone_id.zone_name,
            "CloudKit zone name",
        )?
        .unwrap_or_else(primary_sync_zone_name);
        let owner_record_name = resolve_session_zone_component(
            self.owner_record_name,
            zone_id.owner_record_name,
            "CloudKit zone owner record name",
        )?;
        let database_scope = self.database_scope.unwrap_or_else(|| {
            if zone_name.starts_with(SHARED_SYNC_ZONE_PREFIX) {
                CloudKitDatabaseScope::Shared
            } else {
                CloudKitDatabaseScope::Private
            }
        });
        let zone = CloudKitLibraryDestination {
            database_scope,
            zone_name,
            owner_record_name,
        };
        validate_library_destination(&zone)?;
        if owned_shared_sync_in_private_scope(&zone)
            && OWN_ACCOUNT.get().map(|(own_dsid, _)| own_dsid.as_str()) != Some(dsid.as_str())
        {
            return Err(UploadError::InvalidSession(
                "SharedSync zones must use the shared CloudKit database scope".to_string(),
            ));
        }
        let cookies = self
            .cookies
            .ok_or_else(|| UploadError::InvalidSession("cookies are required".to_string()))?;
        if cookies.is_empty() {
            return Err(UploadError::InvalidSession(
                "cookies cannot be empty".to_string(),
            ));
        }
        let cookies: Vec<UploadCookie> = cookies
            .into_iter()
            .map(RawCookie::validate)
            .collect::<Result<_, _>>()?;
        if !cookies
            .iter()
            .any(|cookie| cookie.name == "X-APPLE-WEBAUTH-TOKEN")
        {
            return Err(UploadError::InvalidSession(
                "missing X-APPLE-WEBAUTH-TOKEN cookie".to_string(),
            ));
        }
        let session = CloudKitDeleteSession {
            dsid,
            ckdatabasews_url,
            cloudkit_query_params,
            cookies,
            database_scope,
            zone,
        };
        session.validate()?;
        Ok(session)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCloudKitZoneId {
    zone_name: Option<String>,
    owner_record_name: Option<String>,
}

fn resolve_session_zone_component(
    direct: Option<String>,
    nested: Option<String>,
    field: &'static str,
) -> Result<Option<String>, UploadError> {
    match (direct, nested) {
        (Some(direct), Some(nested)) if direct != nested => Err(UploadError::InvalidSession(
            format!("conflicting {field} values"),
        )),
        (Some(value), _) | (_, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

#[derive(Debug, Deserialize)]
struct RawCloudKitQueryParam {
    name: Option<String>,
    value: Option<String>,
}

impl RawCloudKitQueryParam {
    fn validate(self) -> Result<CloudKitQueryParam, UploadError> {
        let name = required_nonempty(self.name, "cloudkit query param name")?;
        let value = required_nonempty(self.value, "cloudkit query param value")?;
        let param = CloudKitQueryParam { name, value };
        validate_cloudkit_query_param(&param)?;
        Ok(param)
    }
}

#[derive(Debug, Deserialize)]
struct RawWebServices {
    photosupload: Option<RawServiceUrl>,
    ckdatabasews: Option<RawServiceUrl>,
    #[serde(default)]
    sharedlibrary: Option<RawServiceUrl>,
}

#[derive(Debug, Deserialize)]
struct RawServiceUrl {
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawCookie {
    name: Option<String>,
    value: Option<String>,
}

impl RawCookie {
    fn validate(self) -> Result<UploadCookie, UploadError> {
        let name = required_nonempty(self.name, "cookie name")?;
        let value = required_nonempty(self.value, "cookie value")?;
        let cookie = UploadCookie { name, value };
        validate_cloudkit_cookie(&cookie)?;
        Ok(cookie)
    }
}

fn validate_sharedlibrary_url(raw_url: &str) -> Result<Url, UploadError> {
    let url = Url::parse(raw_url).map_err(|_| {
        UploadError::InvalidSession("sharedlibrary_url must be an absolute HTTPS URL".to_string())
    })?;
    if url.scheme() != "https" {
        return Err(UploadError::InvalidSession(
            "sharedlibrary_url must use https".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UploadError::InvalidSession(
            "sharedlibrary_url must not include credentials".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(UploadError::InvalidSession(
            "sharedlibrary_url must not include query or fragment".to_string(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| {
            UploadError::InvalidSession("sharedlibrary_url host is required".to_string())
        })?
        .to_ascii_lowercase();
    let apple_host = host == "sharedlibrary.icloud.com"
        || host.ends_with("-sharedlibrary.icloud.com")
        || host == "sharedlibrary.icloud.com.cn"
        || host.ends_with("-sharedlibrary.icloud.com.cn");
    if !apple_host {
        return Err(UploadError::InvalidSession(
            "sharedlibrary_url host is not an Apple Shared Library host".to_string(),
        ));
    }
    if !url.path().trim_end_matches('/').is_empty() {
        return Err(UploadError::InvalidSession(
            "sharedlibrary_url path must be empty or /".to_string(),
        ));
    }
    Ok(url)
}

/// A PrimarySync CPLMaster/CPLAsset pair to move into a SharedSync zone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedLibraryMoveRequest {
    pub origin_destination: CloudKitLibraryDestination,
    pub target_destination: CloudKitLibraryDestination,
    pub origin_cpl_master: String,
    pub origin_cpl_asset: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SharedLibraryMoveOutcome {
    pub target_cpl_master: String,
    pub target_cpl_asset: String,
}

fn validate_shared_library_move_request(
    request: &SharedLibraryMoveRequest,
) -> Result<(), UploadError> {
    if request.origin_destination.zone_name != PRIMARY_SYNC_ZONE
        || request.origin_destination.database_scope != CloudKitDatabaseScope::Private
    {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "shared move origin must be PrimarySync",
        ));
    }
    let target = &request.target_destination;
    let shared_target = target.zone_name.starts_with(SHARED_SYNC_ZONE_PREFIX)
        && (target.database_scope == CloudKitDatabaseScope::Shared
            || owned_shared_sync_in_private_scope(target));
    if !shared_target || target.owner_record_name.is_none() {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "shared move destination must be an owned SharedSync zone",
        ));
    }
    for (value, label) in [
        (&request.origin_cpl_master, "origin CPLMaster"),
        (&request.origin_cpl_asset, "origin CPLAsset"),
    ] {
        if value.trim().is_empty() {
            return Err(UploadError::InvalidPhotosUploadResponse(label));
        }
        reject_cloudkit_identity_chars(value, label)?;
    }
    Ok(())
}

/// Same wire shape the August SharedSync runs used.
/// The Shared Library service names zones with their CloudKit zone type.
fn sharedlibrary_move_zone_id(destination: &CloudKitLibraryDestination) -> Value {
    let mut zone_id = destination.zone_id_payload();
    if let Value::Object(fields) = &mut zone_id {
        fields.insert("zoneType".to_string(), json!("REGULAR_CUSTOM_ZONE"));
    }
    zone_id
}

pub fn sharedlibrary_move_payload(
    request: &SharedLibraryMoveRequest,
) -> Result<Value, UploadError> {
    validate_shared_library_move_request(request)?;
    Ok(json!({
        "originZoneId": sharedlibrary_move_zone_id(&request.origin_destination),
        "destinationZoneId": sharedlibrary_move_zone_id(&request.target_destination),
        "operations": [
            {"originRecordId": request.origin_cpl_master},
            {"originRecordId": request.origin_cpl_asset},
        ],
    }))
}

pub fn parse_shared_library_move_response(
    response: &Value,
    request: &SharedLibraryMoveRequest,
) -> Result<SharedLibraryMoveOutcome, UploadError> {
    validate_shared_library_move_request(request)?;
    if response
        .get("batchError")
        .is_some_and(|batch_error| !batch_error.is_null())
    {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "shared move response contains batchError",
        ));
    }
    let operations = response.get("operations").and_then(Value::as_array).ok_or(
        UploadError::InvalidPhotosUploadResponse("shared move response missing operations"),
    )?;
    if operations.len() != 2 {
        return Err(UploadError::InvalidPhotosUploadResponse(
            "shared move response must contain exactly two operations",
        ));
    }
    let mut target_cpl_master = None;
    let mut target_cpl_asset = None;
    for operation in operations {
        let moved = operation
            .get("movedRecord")
            .and_then(Value::as_object)
            .ok_or(UploadError::InvalidPhotosUploadResponse(
                "shared move response operation missing movedRecord",
            ))?;
        let code = moved
            .get("serverErrorCode")
            .ok_or(UploadError::InvalidPhotosUploadResponse(
                "shared move response movedRecord missing serverErrorCode",
            ))?;
        if !code.is_null()
            && code.as_i64() != Some(0)
            && !matches!(code.as_str(), Some("") | Some("0"))
        {
            return Err(UploadError::InvalidPhotosUploadResponse(
                "shared move response contains a server error",
            ));
        }
        let record_type = moved.get("recordType").and_then(Value::as_str).ok_or(
            UploadError::InvalidPhotosUploadResponse(
                "shared move response movedRecord missing recordType",
            ),
        )?;
        let record_name = moved
            .get("recordName")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or(UploadError::InvalidPhotosUploadResponse(
                "shared move response movedRecord missing recordName",
            ))?;
        reject_cloudkit_identity_chars(record_name, "moved recordName")?;
        match record_type {
            "CPLMaster" if target_cpl_master.is_none() => {
                target_cpl_master = Some(record_name.to_string())
            }
            "CPLAsset" if target_cpl_asset.is_none() => {
                target_cpl_asset = Some(record_name.to_string())
            }
            "CPLMaster" | "CPLAsset" => {
                return Err(UploadError::InvalidPhotosUploadResponse(
                    "shared move response contains duplicate moved records",
                ));
            }
            _ => {}
        }
    }
    match (target_cpl_master, target_cpl_asset) {
        (Some(target_cpl_master), Some(target_cpl_asset)) => Ok(SharedLibraryMoveOutcome {
            target_cpl_master,
            target_cpl_asset,
        }),
        _ => Err(UploadError::InvalidPhotosUploadResponse(
            "shared move response did not return both CPLMaster and CPLAsset",
        )),
    }
}

impl ReqwestPhotosUploadTransport {
    /// POST {sharedlibrary_url}/sharedlibrary/move?dsid=..., the call the
    /// August SharedSync pipeline used.
    pub fn post_shared_library_move(
        &mut self,
        session: &UploadSession,
        request: &SharedLibraryMoveRequest,
    ) -> Result<SharedLibraryMoveOutcome, UploadError> {
        let mut url = session.sharedlibrary_url.clone().ok_or_else(|| {
            UploadError::InvalidSession(
                "sharedlibrary_url is required for SharedSync moves".to_string(),
            )
        })?;
        url.set_path("/sharedlibrary/move");
        url.set_query(Some(&format!("dsid={}", session.dsid)));
        let response = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .header(reqwest::header::COOKIE, cookie_header(session)?)
            .body(sharedlibrary_move_payload(request)?.to_string())
            .send()
            .map_err(|source| UploadError::Network {
                operation: "sharedlibrary_move",
                source,
            })?;
        let value = read_json_response(response, "sharedlibrary_move")?;
        if let Some(batch_error) = value.get("batchError").filter(|error| !error.is_null()) {
            let detail: String = batch_error.to_string().chars().take(400).collect();
            eprintln!("sharedlibrary_move batchError: {detail}");
        }
        parse_shared_library_move_response(&value, request)
    }
}

fn validate_photosupload_url(raw_url: &str) -> Result<Url, UploadError> {
    let url = Url::parse(raw_url).map_err(|_| {
        UploadError::InvalidSession("photosupload_url must be an absolute HTTPS URL".to_string())
    })?;
    if url.scheme() != "https" {
        return Err(UploadError::InvalidSession(
            "photosupload_url must use https".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UploadError::InvalidSession(
            "photosupload_url must not include credentials".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(UploadError::InvalidSession(
            "photosupload_url must not include query or fragment".to_string(),
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        UploadError::InvalidSession("photosupload_url host is required".to_string())
    })?;
    if !is_photosupload_service_host(host) {
        return Err(UploadError::InvalidSession(
            "photosupload_url host is not an Apple Photos upload host".to_string(),
        ));
    }
    let path = url.path().trim_end_matches('/');
    if !path.is_empty() {
        return Err(UploadError::InvalidSession(
            "photosupload_url path must be empty or /".to_string(),
        ));
    }
    Ok(url)
}

fn validate_ckdatabasews_url(raw_url: &str) -> Result<Url, UploadError> {
    let url = Url::parse(raw_url).map_err(|_| {
        UploadError::InvalidSession("ckdatabasews_url must be an absolute HTTPS URL".to_string())
    })?;
    if url.scheme() != "https" {
        return Err(UploadError::InvalidSession(
            "ckdatabasews_url must use https".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UploadError::InvalidSession(
            "ckdatabasews_url must not include credentials".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(UploadError::InvalidSession(
            "ckdatabasews_url must not include query or fragment".to_string(),
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        UploadError::InvalidSession("ckdatabasews_url host is required".to_string())
    })?;
    if !is_ckdatabasews_service_host(host) {
        return Err(UploadError::InvalidSession(
            "ckdatabasews_url host is not an Apple CloudKit database host".to_string(),
        ));
    }
    let path = url.path().trim_end_matches('/');
    if !path.is_empty() {
        return Err(UploadError::InvalidSession(
            "ckdatabasews_url path must be empty or /".to_string(),
        ));
    }
    Ok(url)
}

fn is_allowed_icloud_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "icloud.com"
        || host.ends_with(".icloud.com")
        || host == "icloud.com.cn"
        || host.ends_with(".icloud.com.cn")
        || host == "icloud-content.com"
        || host.ends_with(".icloud-content.com")
        || host == "icloud-content.com.cn"
        || host.ends_with(".icloud-content.com.cn")
}

fn is_photosupload_service_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "photosupload.icloud.com"
        || host.ends_with("-photosupload.icloud.com")
        || host == "photosupload.icloud.com.cn"
        || host.ends_with("-photosupload.icloud.com.cn")
}

fn is_ckdatabasews_service_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "ckdatabasews.icloud.com"
        || host.ends_with("-ckdatabasews.icloud.com")
        || host == "ckdatabasews.icloud.com.cn"
        || host.ends_with("-ckdatabasews.icloud.com.cn")
}

fn validate_dsid(value: Option<String>) -> Result<String, UploadError> {
    let dsid = required_nonempty(value, "dsid")?;
    validate_dsid_value(&dsid)?;
    Ok(dsid)
}

fn validate_dsid_value(dsid: &str) -> Result<(), UploadError> {
    if dsid.is_empty() {
        return Err(UploadError::InvalidSession("dsid is required".to_string()));
    }
    reject_control_chars(dsid, "dsid")?;
    if !dsid.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(UploadError::InvalidSession(
            "dsid must contain only ASCII digits".to_string(),
        ));
    }
    Ok(())
}

fn validate_cloudkit_query_params(
    raw_params: Option<Vec<RawCloudKitQueryParam>>,
    dsid: &str,
) -> Result<Vec<CloudKitQueryParam>, UploadError> {
    let raw_params = raw_params.ok_or_else(|| {
        UploadError::InvalidSession("cloudkit_query_params are required".to_string())
    })?;
    let mut params = Vec::with_capacity(raw_params.len());
    for raw_param in raw_params {
        params.push(raw_param.validate()?);
    }
    validate_cloudkit_query_param_values(&params, dsid)?;
    Ok(params)
}

fn validate_cloudkit_query_param_values(
    params: &[CloudKitQueryParam],
    dsid: &str,
) -> Result<(), UploadError> {
    if params.is_empty() {
        return Err(UploadError::InvalidSession(
            "cloudkit_query_params cannot be empty".to_string(),
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    for param in params {
        validate_cloudkit_query_param(param)?;
        if !REQUIRED_CLOUDKIT_QUERY_PARAM_NAMES.contains(&param.name.as_str()) {
            return Err(UploadError::InvalidSession(
                "cloudkit_query_params contain an unsupported parameter".to_string(),
            ));
        }
        if !seen.insert(param.name.clone()) {
            return Err(UploadError::InvalidSession(
                "cloudkit_query_params contain a duplicate parameter".to_string(),
            ));
        }
    }

    for required in REQUIRED_CLOUDKIT_QUERY_PARAM_NAMES {
        if !seen.contains(required) {
            return Err(UploadError::InvalidSession(format!(
                "cloudkit_query_params missing {required}"
            )));
        }
    }

    let query_dsid = params
        .iter()
        .find(|param| param.name == "dsid")
        .map(|param| param.value.as_str())
        .ok_or_else(|| {
            UploadError::InvalidSession("cloudkit_query_params missing dsid".to_string())
        })?;
    if query_dsid != dsid {
        return Err(UploadError::InvalidSession(
            "cloudkit_query_params dsid must match session dsid".to_string(),
        ));
    }
    for boolean_param in ["remapEnums", "getCurrentSyncToken"] {
        let value = params
            .iter()
            .find(|param| param.name == boolean_param)
            .map(|param| param.value.as_str())
            .ok_or_else(|| {
                UploadError::InvalidSession(format!(
                    "cloudkit_query_params missing {boolean_param}"
                ))
            })?;
        if value != "True" {
            return Err(UploadError::InvalidSession(format!(
                "cloudkit_query_params {boolean_param} must be True"
            )));
        }
    }
    Ok(())
}

fn validate_cloudkit_query_param(param: &CloudKitQueryParam) -> Result<(), UploadError> {
    if param.name.is_empty() || param.value.is_empty() {
        return Err(UploadError::InvalidSession(
            "cloudkit query params cannot be empty".to_string(),
        ));
    }
    reject_control_chars(&param.name, "cloudkit query param name")?;
    reject_control_chars(&param.value, "cloudkit query param value")?;
    if param.name.trim() != param.name || param.value.trim() != param.value {
        return Err(UploadError::InvalidSession(
            "cloudkit query params must not include leading or trailing whitespace".to_string(),
        ));
    }
    if !param.name.bytes().all(is_cloudkit_query_param_name_byte) {
        return Err(UploadError::InvalidSession(
            "cloudkit query param name contains an invalid character".to_string(),
        ));
    }
    if !param.value.bytes().all(is_cloudkit_query_param_value_byte) {
        return Err(UploadError::InvalidSession(
            "cloudkit query param value contains an invalid character".to_string(),
        ));
    }
    Ok(())
}

fn validate_cloudkit_cookies(cookies: &[UploadCookie]) -> Result<(), UploadError> {
    if cookies.is_empty() {
        return Err(UploadError::InvalidSession(
            "cookies cannot be empty".to_string(),
        ));
    }
    for cookie in cookies {
        validate_cloudkit_cookie(cookie)?;
    }
    if !cookies
        .iter()
        .any(|cookie| cookie.name == "X-APPLE-WEBAUTH-TOKEN")
    {
        return Err(UploadError::InvalidSession(
            "missing X-APPLE-WEBAUTH-TOKEN cookie".to_string(),
        ));
    }
    Ok(())
}

fn validate_cloudkit_cookie(cookie: &UploadCookie) -> Result<(), UploadError> {
    if cookie.name.is_empty() || cookie.value.is_empty() {
        return Err(UploadError::InvalidSession(
            "cookies cannot be empty".to_string(),
        ));
    }
    reject_control_chars(&cookie.name, "cookie name")?;
    reject_control_chars(&cookie.value, "cookie value")?;
    if !cookie.name.bytes().all(is_cookie_name_byte) {
        return Err(UploadError::InvalidSession(
            "cookie name contains an invalid character".to_string(),
        ));
    }
    if !cookie.value.bytes().all(is_cookie_value_byte) {
        return Err(UploadError::InvalidSession(
            "cookie value contains an invalid character".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_library_destination(
    destination: &CloudKitLibraryDestination,
) -> Result<(), UploadError> {
    if destination.zone_name.trim().is_empty() {
        return Err(UploadError::InvalidSession(
            "CloudKit zone name cannot be empty".to_string(),
        ));
    }
    reject_control_chars(&destination.zone_name, "CloudKit zone name")?;
    if destination.zone_name.trim() != destination.zone_name {
        return Err(UploadError::InvalidSession(
            "CloudKit zone name must not include leading or trailing whitespace".to_string(),
        ));
    }
    if let Some(owner_record_name) = &destination.owner_record_name {
        if owner_record_name.trim().is_empty() {
            return Err(UploadError::InvalidSession(
                "CloudKit zone owner record name cannot be empty".to_string(),
            ));
        }
        reject_control_chars(owner_record_name, "CloudKit zone owner record name")?;
        if owner_record_name.trim() != owner_record_name {
            return Err(UploadError::InvalidSession(
                "CloudKit zone owner record name must not include leading or trailing whitespace"
                    .to_string(),
            ));
        }
    }
    if destination.database_scope == CloudKitDatabaseScope::Shared
        && destination.owner_record_name.is_none()
    {
        return Err(UploadError::InvalidSession(
            "shared CloudKit library zone requires ownerRecordName".to_string(),
        ));
    }
    if destination.database_scope == CloudKitDatabaseScope::Shared
        && !destination.zone_name.starts_with(SHARED_SYNC_ZONE_PREFIX)
    {
        return Err(UploadError::InvalidSession(
            "shared CloudKit library zone must start with SharedSync-".to_string(),
        ));
    }
    if destination.database_scope == CloudKitDatabaseScope::Private
        && destination.zone_name.starts_with(SHARED_SYNC_ZONE_PREFIX)
    {
        if owned_shared_sync_in_private_scope(destination) {
            return Ok(());
        }
        return Err(UploadError::InvalidSession(
            "SharedSync zones must use the shared CloudKit database scope".to_string(),
        ));
    }
    if destination.database_scope == CloudKitDatabaseScope::Private
        && destination.zone_name != PRIMARY_SYNC_ZONE
    {
        return Err(UploadError::InvalidSession(
            "private CloudKit library zone must be PrimarySync".to_string(),
        ));
    }
    Ok(())
}

fn validate_session_destination(
    session: &CloudKitDeleteSession,
    destination: &CloudKitLibraryDestination,
) -> Result<(), UploadError> {
    validate_library_destination(destination)?;
    if session.database_scope != destination.database_scope || session.zone != *destination {
        return Err(UploadError::InvalidSession(
            "CloudKit request destination must match the authenticated session destination"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_cloudkit_delete_request(request: &CloudKitDeleteRequest) -> Result<(), UploadError> {
    if request.record_name.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitDeleteRequest(
            "original asset recordName is required",
        ));
    }
    if request.record_change_tag.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitDeleteRequest(
            "original asset recordChangeTag is required",
        ));
    }
    reject_cloudkit_identity_chars(&request.record_name, "original asset recordName")?;
    reject_cloudkit_identity_chars(&request.record_change_tag, "original asset recordChangeTag")?;
    validate_library_destination(&CloudKitLibraryDestination {
        database_scope: request.database_scope,
        zone_name: request.zone_name.clone(),
        owner_record_name: request.owner_record_name.clone(),
    })?;
    Ok(())
}

fn validate_cloudkit_delete_batch_request(
    request: &CloudKitDeleteBatchRequest,
) -> Result<(), UploadError> {
    if request.requests.is_empty() {
        return Err(UploadError::InvalidCloudKitDeleteRequest(
            "at least one original asset delete request is required",
        ));
    }
    let mut record_names = BTreeSet::new();
    let first_destination = request.requests.first().map(|delete_request| {
        (
            delete_request.database_scope,
            delete_request.zone_name.as_str(),
            delete_request.owner_record_name.as_deref(),
        )
    });
    for delete_request in &request.requests {
        validate_cloudkit_delete_request(delete_request)?;
        if !record_names.insert(delete_request.record_name.as_str()) {
            return Err(UploadError::InvalidCloudKitDeleteRequest(
                "batch delete has duplicate original asset recordName",
            ));
        }
        if first_destination
            != Some((
                delete_request.database_scope,
                delete_request.zone_name.as_str(),
                delete_request.owner_record_name.as_deref(),
            ))
        {
            return Err(UploadError::InvalidCloudKitDeleteRequest(
                "batch delete cannot mix CloudKit library destinations",
            ));
        }
    }
    Ok(())
}

fn validate_uploaded_heic_resolve_request(
    request: &CloudKitUploadedHeicResolveRequest,
) -> Result<(), UploadError> {
    if request.uploaded_asset_id.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitUploadedHeicRequest(
            "uploaded HEIC asset id is required",
        ));
    }
    if request.expected_heic_sha256.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitUploadedHeicRequest(
            "expected HEIC SHA-256 is required",
        ));
    }
    if request.expected_size_bytes == 0 {
        return Err(UploadError::InvalidCloudKitUploadedHeicRequest(
            "expected HEIC size must be positive",
        ));
    }
    reject_cloudkit_identity_chars(&request.uploaded_asset_id, "uploaded HEIC asset id")?;
    validate_library_destination(&CloudKitLibraryDestination {
        database_scope: request.database_scope,
        zone_name: request.zone_name.clone(),
        owner_record_name: request.owner_record_name.clone(),
    })?;
    Ok(())
}

fn validate_active_asset_read_request(
    request: &CloudKitActiveAssetReadRequest,
) -> Result<(), UploadError> {
    if request.record_name.trim().is_empty() || request.record_change_tag.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitUploadedHeicRequest(
            "active asset identity is required",
        ));
    }
    reject_cloudkit_identity_chars(&request.record_name, "active asset record name")?;
    reject_cloudkit_identity_chars(&request.record_change_tag, "active asset record change tag")?;
    validate_library_destination(&CloudKitLibraryDestination {
        database_scope: request.database_scope,
        zone_name: request.zone_name.clone(),
        owner_record_name: request.owner_record_name.clone(),
    })
}

fn validate_original_asset_resolve_request(
    request: &CloudKitOriginalAssetResolveRequest,
) -> Result<(), UploadError> {
    validate_original_asset_target_fields(
        request.raw_size_bytes,
        &request.filename,
        &request.matched_raw_sha256,
    )?;
    if request.page_size == 0 {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "page size must be positive",
        ));
    }
    if request.max_pages == 0 {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "max pages must be positive",
        ));
    }
    Ok(())
}

fn validate_original_asset_batch_resolve_request(
    request: &CloudKitOriginalAssetBatchResolveRequest,
) -> Result<(), UploadError> {
    if request.targets.is_empty() {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "batch targets are required",
        ));
    }
    if request.page_size == 0 {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "page size must be positive",
        ));
    }
    if request.max_pages == 0 {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "max pages must be positive",
        ));
    }
    let mut asset_ids = std::collections::BTreeSet::new();
    for target in &request.targets {
        if target.asset_id.trim().is_empty() {
            return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
                "asset id is required",
            ));
        }
        if !asset_ids.insert(target.asset_id.as_str()) {
            return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
                "duplicate asset id in batch targets",
            ));
        }
        validate_original_asset_target_fields(
            target.raw_size_bytes,
            &target.filename,
            &target.matched_raw_sha256,
        )?;
        if let Some(replacement) = &target.replacement_candidate {
            if replacement.size_bytes == 0 {
                return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
                    "replacement candidate size must be positive",
                ));
            }
            if replacement.sha256.trim().is_empty() {
                return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
                    "replacement candidate SHA-256 is required",
                ));
            }
        }
    }
    Ok(())
}

fn validate_original_asset_target_fields(
    raw_size_bytes: u64,
    filename: &str,
    matched_raw_sha256: &str,
) -> Result<(), UploadError> {
    if raw_size_bytes == 0 {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "raw size must be positive",
        ));
    }
    if filename.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "filename is required",
        ));
    }
    if matched_raw_sha256.trim().is_empty() {
        return Err(UploadError::InvalidCloudKitOriginalAssetRequest(
            "matched RAW SHA-256 is required",
        ));
    }
    Ok(())
}

fn validate_original_asset_pagination_range(
    request: &CloudKitOriginalAssetResolveRequest,
) -> Result<(), UploadError> {
    original_asset_query_start_rank(request.start_rank, request.page_size, request.max_pages - 1)?;
    Ok(())
}

fn validate_original_asset_batch_pagination_range(
    request: &CloudKitOriginalAssetBatchResolveRequest,
) -> Result<(), UploadError> {
    original_asset_query_start_rank(request.start_rank, request.page_size, request.max_pages - 1)?;
    Ok(())
}

fn reject_cloudkit_identity_chars(value: &str, field: &'static str) -> Result<(), UploadError> {
    if value.chars().any(char::is_control) {
        return Err(UploadError::InvalidCloudKitDeleteRequest(match field {
            "original asset recordName" => "original asset recordName contains control characters",
            _ => "original asset recordChangeTag contains control characters",
        }));
    }
    Ok(())
}

fn required_nonempty(value: Option<String>, field: &str) -> Result<String, UploadError> {
    let value = value.ok_or_else(|| UploadError::InvalidSession(format!("{field} is required")))?;
    if value.trim().is_empty() {
        return Err(UploadError::InvalidSession(format!(
            "{field} cannot be empty"
        )));
    }
    Ok(value)
}

fn reject_control_chars(value: &str, field: &str) -> Result<(), UploadError> {
    if value.chars().any(char::is_control) {
        return Err(UploadError::InvalidSession(format!(
            "{field} contains control characters"
        )));
    }
    Ok(())
}

fn is_cookie_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_cookie_value_byte(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte) && byte != b';'
}

fn is_cloudkit_query_param_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn is_cloudkit_query_param_value_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

fn heic_filename(path: &Path) -> Result<String, UploadError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| UploadError::InvalidFilename {
            path: path.to_path_buf(),
        })?
        .to_str()
        .ok_or_else(|| UploadError::InvalidFilename {
            path: path.to_path_buf(),
        })?;
    if file_name.trim().is_empty() {
        return Err(UploadError::InvalidFilename {
            path: path.to_path_buf(),
        });
    }
    Ok(file_name.to_string())
}

fn validate_heic_extension(path: &Path) -> Result<(), UploadError> {
    let has_heic_extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("heic"));
    if !has_heic_extension {
        return Err(UploadError::InvalidHeicExtension {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adjusted_source::{AdjustedSourceError, CloudKitAdjustedSourceTransport};
    use serde_json::json;
    use std::collections::VecDeque;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn shared_test_destination() -> CloudKitLibraryDestination {
        CloudKitLibraryDestination {
            database_scope: CloudKitDatabaseScope::Shared,
            zone_name: "SharedSync-ABCDEF123456".to_string(),
            owner_record_name: Some("_shared-owner".to_string()),
        }
    }

    #[test]
    fn upload_payloads_target_the_originals_library_zone_and_owner() {
        let shared = shared_test_destination();
        let create = create_upload_url_payload(42, &shared);
        assert_eq!(create["zoneName"], json!("SharedSync-ABCDEF123456"));
        assert_eq!(create["ownerRecordName"], json!("_shared-owner"));
        let single_file = SingleFileUploadRequest {
            file_checksum: "checksum".to_string(),
            size_bytes: 42,
            wrapping_key: None,
            reference_checksum: "reference".to_string(),
            receipt: "receipt".to_string(),
        };
        let put = put_asset_payload(
            "IMG_0001.heic",
            1_700_000_000_000,
            -480,
            "America/Los_Angeles",
            &single_file,
            &shared,
        );
        assert_eq!(put["zoneName"], json!("SharedSync-ABCDEF123456"));
        assert_eq!(put["ownerRecordName"], json!("_shared-owner"));
        assert_eq!(put["files"][0]["lastModDate"], json!(1_700_000_000_000u64));

        let primary = CloudKitLibraryDestination::primary_sync();
        let create = create_upload_url_payload(42, &primary);
        assert_eq!(create["zoneName"], json!(PRIMARY_SYNC_ZONE));
        assert!(create.get("ownerRecordName").is_none());
        let put = put_asset_payload("a.heic", 1, 0, "UTC", &single_file, &primary);
        assert_eq!(put["zoneName"], json!(PRIMARY_SYNC_ZONE));
        assert!(put.get("ownerRecordName").is_none());
    }

    #[test]
    fn upload_is_dated_from_the_original_capture_time() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let heic_path = tempdir.path().join("IMG_0001.heic");
        std::fs::write(&heic_path, b"heic").expect("write");
        let source = VerifiedUploadSource::open_candidate(&heic_path).expect("open");
        let encoded_at = source.last_modified_millis;
        assert_eq!(
            source.with_capture_time(None).last_modified_millis,
            encoded_at
        );
        let source = VerifiedUploadSource::open_candidate(&heic_path).expect("open");
        assert_eq!(
            source
                .with_capture_time(Some(1_792_828_515))
                .last_modified_millis,
            1_792_828_515_000
        );
    }

    #[test]
    fn one_account_session_binds_to_either_library() {
        let session = valid_delete_session();
        let shared = shared_test_destination();
        let bound = session.bound_to(&shared).expect("bind to shared library");
        assert_eq!(bound.zone, shared);
        assert_eq!(bound.database_scope, CloudKitDatabaseScope::Shared);
        assert_eq!(bound.dsid, session.dsid);
        validate_session_destination(&bound, &shared).expect("bound session serves shared");
        assert!(
            validate_session_destination(&bound, &CloudKitLibraryDestination::primary_sync())
                .is_err()
        );

        let rebound = bound
            .bound_to(&CloudKitLibraryDestination::primary_sync())
            .expect("bind back to primary");
        assert_eq!(rebound.zone, CloudKitLibraryDestination::primary_sync());

        let misconfigured = CloudKitLibraryDestination {
            database_scope: CloudKitDatabaseScope::Private,
            ..shared_test_destination()
        };
        assert!(session.bound_to(&misconfigured).is_err());
    }

    #[test]
    fn session_expiry_is_read_without_decoding_credentials() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let with_expiry = tempdir.path().join("with.json");
        std::fs::write(
            &with_expiry,
            r#"{"cookies":"opaque","expires_at_unix_seconds":1796700000}"#,
        )
        .expect("write");
        assert_eq!(
            read_session_expiry(&with_expiry).expect("read"),
            Some(1_796_700_000)
        );
        let without = tempdir.path().join("without.json");
        std::fs::write(&without, r#"{"cookies":"opaque"}"#).expect("write");
        assert_eq!(read_session_expiry(&without).expect("read"), None);
        assert!(read_session_expiry(&tempdir.path().join("missing.json")).is_err());
    }

    #[test]
    fn hashing_file_hashes_exact_streamed_bytes_with_small_reads() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let heic_path = tempdir.path().join("IMG_0001.heic");
        let bytes: Vec<u8> = (0..(HASH_BUFFER_BYTES + 137))
            .map(|index| (index % 251) as u8)
            .collect();
        std::fs::write(&heic_path, &bytes).expect("HEIC bytes should be written");
        let file = File::open(&heic_path).expect("HEIC file should open");
        let progress = Arc::new(Mutex::new(HashProgress::default()));
        let mut reader = HashingFile::new(file, Arc::clone(&progress));
        let mut streamed = Vec::new();
        let mut small_buffer = [0_u8; 7];

        loop {
            let bytes_read = reader
                .read(&mut small_buffer)
                .expect("stream read should succeed");
            if bytes_read == 0 {
                break;
            }
            streamed.extend_from_slice(&small_buffer[..bytes_read]);
        }

        let (sha256, size_bytes) =
            finalize_hash_progress(progress).expect("hash progress should finalize");
        assert_eq!(streamed, bytes);
        assert_eq!(size_bytes, bytes.len() as u64);
        assert_eq!(sha256, format!("{:x}", Sha256::digest(&bytes)));
    }

    #[derive(Default)]
    struct RecordingUploadTransport {
        uploaded_bodies: Vec<Vec<u8>>,
    }

    impl PhotosUploadTransport for RecordingUploadTransport {
        fn post_service_json(
            &mut self,
            _session: &UploadSession,
            endpoint: PhotosUploadEndpoint,
            _payload: Value,
        ) -> Result<Value, UploadError> {
            Ok(match endpoint {
                PhotosUploadEndpoint::CreateUploadUrl => json!({
                    "uploadUrls": {"upload": "https://uploads.icloud.com/signed"}
                }),
                PhotosUploadEndpoint::PutAsset => {
                    json!([{
                        "uploadJobId": "job",
                        "cplMaster": "master",
                        "cplAsset": "asset"
                    }])
                }
                PhotosUploadEndpoint::UploadStatus => json!({"job": {"status": "COMPLETED"}}),
            })
        }

        fn post_signed_upload(
            &mut self,
            _session: &UploadSession,
            _upload_url: &Url,
            mut heic_file: File,
            heic_size: u64,
        ) -> Result<(SingleFileUploadRequest, String, u64), UploadError> {
            let mut body = Vec::new();
            heic_file
                .read_to_end(&mut body)
                .expect("recording transport should read upload body");
            assert_eq!(body.len() as u64, heic_size);
            let checksum = format!("{:x}", Sha256::digest(&body));
            self.uploaded_bodies.push(body);
            Ok((
                SingleFileUploadRequest {
                    file_checksum: checksum.clone(),
                    size_bytes: heic_size,
                    wrapping_key: None,
                    reference_checksum: "reference".to_owned(),
                    receipt: "receipt".to_owned(),
                },
                checksum,
                heic_size,
            ))
        }
    }

    #[test]
    fn verified_upload_source_rewinds_each_sequential_upload() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let heic_path = tempdir.path().join("IMG_0001.heic");
        let bytes: Vec<u8> = (0..(HASH_BUFFER_BYTES + 137))
            .map(|index| (index % 251) as u8)
            .collect();
        std::fs::write(&heic_path, &bytes).expect("HEIC bytes should be written");
        let source = VerifiedUploadSource::open_candidate(&heic_path).expect("source should open");
        let session = UploadSession {
            dsid: "123456789".to_owned(),
            photosupload_url: Url::parse("https://photos.example.com").expect("session URL"),
            cookies: vec![],
            local_time_zone_id: "UTC".to_owned(),
            time_zone_offset_minutes: 0,
            sharedlibrary_url: None,
        };
        let mut client = PhotosUploadClient::new(RecordingUploadTransport::default());
        let expected_hash = format!("{:x}", Sha256::digest(&bytes));

        let first = client
            .upload_verified_source_to_library(
                &session,
                &source,
                &CloudKitLibraryDestination::primary_sync(),
            )
            .expect("first upload should succeed");
        let second = client
            .upload_verified_source_to_library(
                &session,
                &source,
                &CloudKitLibraryDestination::primary_sync(),
            )
            .expect("second upload should succeed");

        assert_eq!(first.streamed_heic_sha256, expected_hash);
        assert_eq!(first.streamed_size_bytes, bytes.len() as u64);
        assert_eq!(second.streamed_heic_sha256, expected_hash);
        assert_eq!(second.streamed_size_bytes, bytes.len() as u64);
        assert_eq!(client.transport.uploaded_bodies, vec![bytes.clone(), bytes]);
    }

    #[test]
    fn upload_http_rejection_is_not_retried() {
        struct OnceTransport {
            calls: usize,
        }

        impl PhotosUploadTransport for OnceTransport {
            fn post_service_json(
                &mut self,
                _session: &UploadSession,
                _endpoint: PhotosUploadEndpoint,
                _payload: Value,
            ) -> Result<Value, UploadError> {
                self.calls += 1;
                Err(UploadError::UploadHttpStatus {
                    operation: "createUploadUrl",
                    status: 401,
                })
            }

            fn post_signed_upload(
                &mut self,
                _session: &UploadSession,
                _upload_url: &Url,
                _heic_file: File,
                _heic_size: u64,
            ) -> Result<(SingleFileUploadRequest, String, u64), UploadError> {
                self.calls += 1;
                Err(UploadError::UploadHttpStatus {
                    operation: "signed_upload",
                    status: 401,
                })
            }
        }

        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let heic_path = tempdir.path().join("IMG_0001.heic");
        std::fs::write(&heic_path, b"heic").expect("HEIC bytes should be written");
        let source = VerifiedUploadSource::open_candidate(&heic_path).expect("source should open");
        let session = UploadSession {
            dsid: "123456789".to_owned(),
            photosupload_url: Url::parse("https://photos.example.com").expect("session URL"),
            cookies: vec![],
            local_time_zone_id: "UTC".to_owned(),
            time_zone_offset_minutes: 0,
            sharedlibrary_url: None,
        };
        let mut transport = OnceTransport { calls: 0 };
        let error = PhotosUploadClient::new(&mut transport)
            .upload_verified_source_to_library(
                &session,
                &source,
                &CloudKitLibraryDestination::primary_sync(),
            )
            .expect_err("authentication rejection must fail closed");
        assert!(matches!(
            error,
            UploadError::UploadHttpStatus { status: 401, .. }
        ));
        assert_eq!(transport.calls, 1);
    }

    #[test]
    fn verified_client_reuses_one_keepalive_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        listener
            .set_nonblocking(true)
            .expect("listener should be nonblocking");
        let port = listener.local_addr().expect("loopback address").port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let server_requests = Arc::clone(&requests);
        let server = thread::spawn(move || {
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(5) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        server_connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        stream
                            .set_read_timeout(Some(Duration::from_millis(400)))
                            .expect("read timeout");
                        stream
                            .set_nonblocking(false)
                            .expect("accepted stream should block");
                        loop {
                            let request =
                                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    read_loopback_request(&mut stream)
                                })) {
                                    Ok(request) => request,
                                    Err(_) => break,
                                };
                            if request.is_empty() {
                                break;
                            }
                            server_requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            write!(
                                stream,
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            )
                            .expect("keepalive response");
                            stream.flush().expect("keepalive flush");
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if server_requests.load(std::sync::atomic::Ordering::SeqCst) >= 4 {
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("loopback accept failed: {error}"),
                }
            }
        });

        let client = blocking_verified_client().expect("client");
        for index in 0..4 {
            let response = client
                .post(format!("http://127.0.0.1:{port}/item/{index}"))
                .send()
                .expect("keepalive request");
            assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
        }
        drop(client);
        server.join().expect("keepalive server");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one client should reuse one HTTP/1.1 connection"
        );
    }

    fn valid_delete_session() -> CloudKitDeleteSession {
        CloudKitDeleteSession::from_json(
            &json!({
                "dsid": "123456789",
                "ckdatabasews_url": "https://p140-ckdatabasews.icloud.com:443",
                "cloudkit_query_params": [
                    {"name": "clientBuildNumber", "value": "2522Project44"},
                    {"name": "clientMasteringNumber", "value": "2522B2"},
                    {"name": "clientId", "value": "4f0b58d4-ff9d-4dc5-8f0b-9c4efc4fdb27"},
                    {"name": "dsid", "value": "123456789"},
                    {"name": "remapEnums", "value": "True"},
                    {"name": "getCurrentSyncToken", "value": "True"}
                ],
                "cookies": [
                    {"name": "X-APPLE-WEBAUTH-TOKEN", "value": "web-auth-token"},
                    {"name": "session", "value": "abc123"}
                ]
            })
            .to_string(),
        )
        .expect("session should load")
    }

    fn own_account_session_json(dsid: &str, scope: &str, zone: &str, owner: &str) -> String {
        json!({
            "dsid": dsid,
            "ckdatabasews_url": "https://p140-ckdatabasews.icloud.com:443",
            "database_scope": scope,
            "zone_name": zone,
            "owner_record_name": owner,
            "cloudkit_query_params": [
                {"name": "clientBuildNumber", "value": "2522Project44"},
                {"name": "clientMasteringNumber", "value": "2522B2"},
                {"name": "clientId", "value": "4f0b58d4-ff9d-4dc5-8f0b-9c4efc4fdb27"},
                {"name": "dsid", "value": dsid},
                {"name": "remapEnums", "value": "True"},
                {"name": "getCurrentSyncToken", "value": "True"}
            ],
            "cookies": [
                {"name": "X-APPLE-WEBAUTH-TOKEN", "value": "web-auth-token"}
            ]
        })
        .to_string()
    }

    /// The only test that registers an own-account identity (it is process-wide).
    #[test]
    fn private_scope_shared_sync_is_allowed_only_for_the_registered_owner_account() {
        let own = "_own-account-test-owner";
        let zone = "SharedSync-OWNTEST-0000";
        let shared_private = |owner: Option<&str>| CloudKitLibraryDestination {
            database_scope: CloudKitDatabaseScope::Private,
            zone_name: zone.to_string(),
            owner_record_name: owner.map(str::to_string),
        };
        // A non-PrimarySync session cannot register an identity.
        let not_primary = CloudKitDeleteSession::from_json(&own_account_session_json(
            "424242",
            "private",
            "PrimarySync",
            own,
        ))
        .unwrap();
        let mut wrong = not_primary.clone();
        wrong.zone.zone_name = zone.to_string();
        assert!(own_account_from_session(&wrong).is_err());
        let identity = own_account_from_session(&not_primary).unwrap();
        assert_eq!(identity, ("424242".to_string(), own.to_string()));
        register_own_account(identity.clone()).unwrap();
        register_own_account(identity).unwrap();
        assert!(register_own_account(("424242".to_string(), "_someone-else".to_string())).is_err());

        validate_library_destination(&shared_private(Some(own))).unwrap();
        for owner in [Some("_someone-else"), None] {
            let error = validate_library_destination(&shared_private(owner)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("SharedSync zones must use the shared")
            );
        }
        // Session binding also requires the same account dsid.
        let session = CloudKitDeleteSession::from_json(&own_account_session_json(
            "424242", "private", zone, own,
        ))
        .unwrap();
        assert!(
            CloudKitDeleteSession::from_json(&own_account_session_json(
                "999999", "private", zone, own,
            ))
            .is_err()
        );
        assert!(
            CloudKitDeleteSession::from_json(&own_account_session_json(
                "424242",
                "private",
                zone,
                "_someone-else",
            ))
            .is_err()
        );
        // Binding the account's own PrimarySync session to the owned zone works;
        // a session from another account cannot be bound to it.
        let bound = not_primary.bound_to(&shared_private(Some(own))).unwrap();
        assert_eq!(bound.database_scope, CloudKitDatabaseScope::Private);
        let mut stranger = not_primary.clone();
        stranger.dsid = "999999".to_string();
        assert!(stranger.bound_to(&shared_private(Some(own))).is_err());
        // Requests for the owned zone go to the private database; any other
        // SharedSync zone named in a payload still routes to shared scope.
        let payload = json!({"zoneID": {"zoneName": zone, "ownerRecordName": own}});
        assert_eq!(
            payload_database_scope(&payload, &session),
            CloudKitDatabaseScope::Private
        );
        let other = json!({"zoneID": {"zoneName": "SharedSync-OTHER"}});
        assert_eq!(
            payload_database_scope(&other, &session),
            CloudKitDatabaseScope::Shared
        );
        // Shared scope keeps working unchanged.
        validate_library_destination(&CloudKitLibraryDestination {
            database_scope: CloudKitDatabaseScope::Shared,
            zone_name: zone.to_string(),
            owner_record_name: Some(own.to_string()),
        })
        .unwrap();
    }

    fn owned_shared_delete_request(owner: Option<&str>) -> CloudKitDeleteRequest {
        CloudKitDeleteRequest {
            record_name: "shared-original".to_string(),
            record_change_tag: "tag-before".to_string(),
            database_scope: CloudKitDatabaseScope::Private,
            zone_name: "SharedSync-OWNTEST-0000".to_string(),
            owner_record_name: owner.map(str::to_string),
        }
    }

    #[test]
    fn delete_response_zone_omitted_only_for_the_accounts_own_private_zones() {
        let own = "_own-account-test-owner";
        let no_zone = json!({"recordName": "shared-original"});
        // Owned SharedSync in private scope: private DB omits zoneID.
        assert!(delete_response_zone_matches(
            &no_zone,
            &owned_shared_delete_request(Some(own)),
            Some(own)
        ));
        // Not owned by this account, no registered account, or no owner: fail.
        assert!(!delete_response_zone_matches(
            &no_zone,
            &owned_shared_delete_request(Some("_someone-else")),
            Some(own)
        ));
        assert!(!delete_response_zone_matches(
            &no_zone,
            &owned_shared_delete_request(Some(own)),
            None
        ));
        assert!(!delete_response_zone_matches(
            &no_zone,
            &owned_shared_delete_request(None),
            Some(own)
        ));
        // Shared scope never accepts an omitted zoneID.
        let mut shared_scope = owned_shared_delete_request(Some(own));
        shared_scope.database_scope = CloudKitDatabaseScope::Shared;
        assert!(!delete_response_zone_matches(
            &no_zone,
            &shared_scope,
            Some(own)
        ));
        // Some other private custom zone is never implied.
        let mut other_zone = owned_shared_delete_request(Some(own));
        other_zone.zone_name = "CustomZone".to_string();
        assert!(!delete_response_zone_matches(
            &no_zone,
            &other_zone,
            Some(own)
        ));
        // PrimarySync keeps its existing behaviour.
        let mut primary = owned_shared_delete_request(None);
        primary.zone_name = PRIMARY_SYNC_ZONE.to_string();
        assert!(delete_response_zone_matches(&no_zone, &primary, Some(own)));
        // A present zoneID must still name exactly the requested zone and owner.
        let exact =
            json!({"zoneID": {"zoneName": "SharedSync-OWNTEST-0000", "ownerRecordName": own}});
        assert!(delete_response_zone_matches(
            &exact,
            &owned_shared_delete_request(Some(own)),
            Some(own)
        ));
        for zone in [
            json!({"zoneName": "SharedSync-OTHER", "ownerRecordName": own}),
            json!({"zoneName": "SharedSync-OWNTEST-0000", "ownerRecordName": "_someone-else"}),
            json!({"zoneName": "SharedSync-OWNTEST-0000"}),
            json!({"zoneName": "PrimarySync", "ownerRecordName": own}),
            json!("SharedSync-OWNTEST-0000"),
        ] {
            assert!(!delete_response_zone_matches(
                &json!({"zoneID": zone}),
                &owned_shared_delete_request(Some(own)),
                Some(own)
            ));
        }
    }

    #[test]
    fn delete_lookup_description_reports_owner_relation_not_owner_names() {
        let request = owned_shared_delete_request(Some("_own-account-test-owner"));
        let described = describe_delete_lookup_record(
            Some(&json!({
                "recordName": "shared-original",
                "recordType": "CPLAsset",
                "recordChangeTag": "tag-after",
                "zoneID": {"zoneName": "SharedSync-OWNTEST-0000", "ownerRecordName": "_someone-else"},
                "fields": {"isDeleted": {"value": 1}}
            })),
            &request,
        );
        assert_eq!(described["owner_relation"], "different_owner");
        assert_eq!(described["zone_name_matches"], true);
        assert_eq!(described["change_tag_changed"], true);
        assert!(!described.to_string().contains("_someone-else"));
        assert!(!described.to_string().contains("_own-account-test-owner"));
        let absent = describe_delete_lookup_record(None, &request);
        assert_eq!(absent["present"], false);
    }

    #[test]
    fn delete_lookup_treats_omitted_is_deleted_as_live_only_with_unchanged_tag() {
        let request = CloudKitDeleteBatchRequest {
            requests: vec![CloudKitDeleteRequest {
                record_name: "original".to_string(),
                record_change_tag: "tag-before".to_string(),
                database_scope: CloudKitDatabaseScope::Private,
                zone_name: PRIMARY_SYNC_ZONE.to_string(),
                owner_record_name: None,
            }],
        };
        // Live record: no isDeleted field, same tag -> unconfirmed, never deleted.
        let live = json!({"records": [{
            "recordName": "original",
            "recordType": "CPLAsset",
            "recordChangeTag": "tag-before",
            "fields": {}
        }]});
        let lookup = parse_cloudkit_delete_state_lookup_response(live, &request).unwrap();
        assert!(lookup.confirmed_deleted.is_empty());
        assert_eq!(lookup.unconfirmed.len(), 1);
        // Same with no fields object at all.
        let bare = json!({"records": [{
            "recordName": "original",
            "recordChangeTag": "tag-before"
        }]});
        let lookup = parse_cloudkit_delete_state_lookup_response(bare, &request).unwrap();
        assert!(lookup.confirmed_deleted.is_empty());
        assert_eq!(lookup.unconfirmed.len(), 1);
        // Omitted field with a changed tag: error, neither deleted nor retryable.
        let drifted = json!({"records": [{
            "recordName": "original",
            "recordChangeTag": "tag-after",
            "fields": {}
        }]});
        let error = parse_cloudkit_delete_state_lookup_response(drifted, &request).unwrap_err();
        assert!(error.to_string().contains("missing isDeleted"));
        // A present but malformed field is still an error.
        let malformed = json!({"records": [{
            "recordName": "original",
            "recordChangeTag": "tag-before",
            "fields": {"isDeleted": {"type": "INT64"}}
        }]});
        assert!(parse_cloudkit_delete_state_lookup_response(malformed, &request).is_err());
        // The modify response still must confirm isDeleted explicitly.
        let modify_live = json!({"records": [{
            "recordName": "original",
            "recordType": "CPLAsset",
            "recordChangeTag": "tag-after",
            "fields": {}
        }]});
        assert!(parse_cloudkit_delete_batch_response(modify_live, &request).is_err());
    }

    #[test]
    fn owned_shared_delete_responses_without_zone_id_confirm_only_exact_deletes() {
        // Same identity as the only other registering test, so the
        // process-wide registration never conflicts.
        let own = "_own-account-test-owner";
        register_own_account(("424242".to_string(), own.to_string())).unwrap();
        let request = CloudKitDeleteBatchRequest {
            requests: vec![owned_shared_delete_request(Some(own))],
        };
        let deleted = json!({"records": [{
            "recordName": "shared-original",
            "recordType": "CPLAsset",
            "recordChangeTag": "tag-after",
            "fields": {"isDeleted": {"value": 1}}
        }]});
        let outcomes = parse_cloudkit_delete_batch_response(deleted.clone(), &request).unwrap();
        assert_eq!(outcomes[0].record_name, "shared-original");
        assert_eq!(outcomes[0].record_change_tag, "tag-after");
        let lookup = parse_cloudkit_delete_state_lookup_response(deleted, &request).unwrap();
        assert_eq!(lookup.confirmed_deleted.len(), 1);
        assert!(lookup.unconfirmed.is_empty());

        // Still not deleted, unchanged tag: unconfirmed, never confirmed.
        let live = json!({"records": [{
            "recordName": "shared-original",
            "recordType": "CPLAsset",
            "recordChangeTag": "tag-before",
            "fields": {"isDeleted": {"value": 0}}
        }]});
        let lookup = parse_cloudkit_delete_state_lookup_response(live.clone(), &request).unwrap();
        assert!(lookup.confirmed_deleted.is_empty());
        assert_eq!(lookup.unconfirmed.len(), 1);
        assert!(parse_cloudkit_delete_batch_response(live, &request).is_err());

        // isDeleted 1 with the old tag, or a missing isDeleted, still fails.
        let same_tag = json!({"records": [{
            "recordName": "shared-original",
            "recordChangeTag": "tag-before",
            "fields": {"isDeleted": {"value": 1}}
        }]});
        assert!(parse_cloudkit_delete_state_lookup_response(same_tag, &request).is_err());
        let missing = json!({"records": [{
            "recordName": "shared-original",
            "recordChangeTag": "tag-after",
            "fields": {}
        }]});
        assert!(parse_cloudkit_delete_state_lookup_response(missing.clone(), &request).is_err());
        assert!(parse_cloudkit_delete_batch_response(missing, &request).is_err());

        // A zoneID naming another zone or owner still fails both parsers.
        for zone in [
            json!({"zoneName": "SharedSync-OTHER", "ownerRecordName": own}),
            json!({"zoneName": "SharedSync-OWNTEST-0000", "ownerRecordName": "_someone-else"}),
        ] {
            let wrong = json!({"records": [{
                "recordName": "shared-original",
                "recordType": "CPLAsset",
                "recordChangeTag": "tag-after",
                "zoneID": zone,
                "fields": {"isDeleted": {"value": 1}}
            }]});
            assert!(parse_cloudkit_delete_batch_response(wrong.clone(), &request).is_err());
            assert!(parse_cloudkit_delete_state_lookup_response(wrong, &request).is_err());
        }

        // A SharedSync zone owned by someone else never accepts an omitted zoneID.
        let foreign = CloudKitDeleteBatchRequest {
            requests: vec![owned_shared_delete_request(Some("_someone-else"))],
        };
        let deleted = json!({"records": [{
            "recordName": "shared-original",
            "recordChangeTag": "tag-after",
            "fields": {"isDeleted": {"value": 1}}
        }]});
        assert!(parse_cloudkit_delete_batch_response(deleted.clone(), &foreign).is_err());
        assert!(parse_cloudkit_delete_state_lookup_response(deleted, &foreign).is_err());
    }

    #[test]
    fn delete_lookup_never_authorizes_resend_after_live_change_tag_drift() {
        let request = CloudKitDeleteBatchRequest {
            requests: vec![CloudKitDeleteRequest {
                record_name: "retired-replacement".to_string(),
                record_change_tag: "sealed-old-tag".to_string(),
                database_scope: CloudKitDatabaseScope::Private,
                zone_name: PRIMARY_SYNC_ZONE.to_string(),
                owner_record_name: None,
            }],
        };
        let error = parse_cloudkit_delete_state_lookup_response(
            json!({
                "records": [{
                    "recordName": "retired-replacement",
                    "recordType": "CPLAsset",
                    "recordChangeTag": "new-unapproved-tag",
                    "fields": {"isDeleted": {"value": false}}
                }]
            }),
            &request,
        )
        .expect_err("an un-deleted record with drifted identity must not authorize a resend");
        assert!(matches!(
            error,
            UploadError::InvalidCloudKitDeleteLookupResponse(_)
        ));
    }

    fn recently_deleted_test_destination() -> CloudKitLibraryDestination {
        CloudKitLibraryDestination::primary_sync()
    }

    fn recently_deleted_test_record(
        destination: &CloudKitLibraryDestination,
        is_deleted: Option<Value>,
    ) -> Value {
        let mut fields = Map::new();
        if let Some(is_deleted) = is_deleted {
            fields.insert("isDeleted".to_string(), json!({"value": is_deleted}));
        }
        json!({
            "recordName": "asset-record",
            "recordType": "CPLAsset",
            "recordChangeTag": "new-tag",
            "zoneID": destination.zone_id_payload(),
            "fields": fields,
        })
    }

    struct RecentlyDeletedQueryTransport {
        responses: VecDeque<Value>,
    }

    impl CloudKitDeleteTransport for RecentlyDeletedQueryTransport {
        fn post_records_modify(
            &mut self,
            _session: &CloudKitDeleteSession,
            _payload: Value,
        ) -> Result<Value, UploadError> {
            unreachable!("Recently Deleted tests do not modify records")
        }

        fn post_records_lookup(
            &mut self,
            _session: &CloudKitDeleteSession,
            _payload: Value,
        ) -> Result<Value, UploadError> {
            unreachable!("Recently Deleted tests do not look up delete state")
        }
    }

    impl CloudKitOriginalAssetReadTransport for RecentlyDeletedQueryTransport {
        fn post_records_query(
            &mut self,
            _session: &CloudKitDeleteSession,
            _payload: Value,
        ) -> Result<Value, UploadError> {
            self.responses
                .pop_front()
                .ok_or(UploadError::InvalidCloudKitRecentlyDeletedResponse(
                    "test transport ran out of query responses",
                ))
        }

        fn download_resource(
            &mut self,
            _session: &CloudKitDeleteSession,
            _download_url: &Url,
            _expected_size_bytes: u64,
        ) -> Result<CloudKitResourceDownload, UploadError> {
            unreachable!("Recently Deleted tests do not download resources")
        }
    }

    #[test]
    fn recently_deleted_query_marker_only_is_not_a_proof() {
        let destination = recently_deleted_test_destination();
        let page = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [], "continuationMarker": "next"}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect("marker-only page should be readable");
        assert!(page.confirmed.is_empty());
        assert!(page.unconfirmed.is_empty());
        assert_eq!(page.continuation_marker.as_deref(), Some("next"));
    }

    #[test]
    fn recently_deleted_query_missing_marker_is_unconfirmed() {
        let destination = recently_deleted_test_destination();
        let page = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [recently_deleted_test_record(&destination, None)]}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect("missing marker should remain parseable");
        assert!(page.confirmed.is_empty());
        assert!(page.unconfirmed.contains("asset-record"));
    }

    #[test]
    fn recently_deleted_query_false_marker_is_unconfirmed() {
        let destination = recently_deleted_test_destination();
        let page = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [recently_deleted_test_record(&destination, Some(json!(false)))]}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect("false marker should remain parseable");
        assert!(page.confirmed.is_empty());
        assert!(page.unconfirmed.contains("asset-record"));
    }

    #[test]
    fn recently_deleted_query_rejects_false_and_true_duplicate_in_one_page() {
        let destination = recently_deleted_test_destination();
        let false_record = recently_deleted_test_record(&destination, Some(json!(false)));
        let true_record = recently_deleted_test_record(&destination, Some(json!(true)));
        let error = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [false_record, true_record]}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect_err("contradictory duplicate records must not prove deletion");
        assert!(matches!(
            error,
            UploadError::InvalidCloudKitRecentlyDeletedResponse(_)
        ));
    }

    #[test]
    fn recently_deleted_query_rejects_false_and_true_duplicate_across_pages() {
        let destination = recently_deleted_test_destination();
        let mut false_page = recently_deleted_test_record(&destination, Some(json!(false)));
        let true_page = recently_deleted_test_record(&destination, Some(json!(true)));
        false_page["recordChangeTag"] = json!("false-tag");
        let session = valid_delete_session();
        let request = CloudKitDeleteBatchRequest {
            requests: vec![CloudKitDeleteRequest {
                record_name: "asset-record".to_string(),
                record_change_tag: "old-tag".to_string(),
                database_scope: destination.database_scope,
                zone_name: destination.zone_name.clone(),
                owner_record_name: destination.owner_record_name.clone(),
            }],
        };
        let mut client = CloudKitDeleteClient::new(RecentlyDeletedQueryTransport {
            responses: VecDeque::from([
                json!({"records": [false_page], "continuationMarker": "next"}),
                json!({"records": [true_page]}),
            ]),
        });
        let error = client
            .lookup_recently_deleted(&session, &request, 0, 200, 2)
            .expect_err("contradictory records across pages must not prove deletion");
        assert!(matches!(
            error,
            UploadError::InvalidCloudKitRecentlyDeletedResponse(_)
        ));
    }

    #[test]
    fn recently_deleted_query_rejects_unknown_type_for_requested_record() {
        let destination = recently_deleted_test_destination();
        let mut record = recently_deleted_test_record(&destination, Some(json!(true)));
        record["recordType"] = json!("UnexpectedDeletedType");
        let error = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [record]}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect_err("unknown type for a requested record must not be proof");
        assert!(matches!(
            error,
            UploadError::InvalidCloudKitRecentlyDeletedResponse(_)
        ));
    }

    #[test]
    fn recently_deleted_query_rejects_wrong_zone_and_owner() {
        let mut destination = recently_deleted_test_destination();
        let wrong_zone = {
            let mut record = recently_deleted_test_record(&destination, Some(json!(1)));
            record["zoneID"]["zoneName"] = json!("SharedSync-wrong");
            record
        };
        let zone_error = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [wrong_zone]}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect_err("wrong zone must not prove an asset");
        assert!(matches!(
            zone_error,
            UploadError::InvalidCloudKitRecentlyDeletedResponse(_)
        ));

        destination.owner_record_name = Some("owner".to_string());
        let wrong_owner = recently_deleted_test_record(&destination, Some(json!(1)));
        let mut wrong_owner = wrong_owner;
        wrong_owner["zoneID"]["ownerRecordName"] = json!("other-owner");
        let owner_error = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [wrong_owner]}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect_err("wrong owner must not prove an asset");
        assert!(matches!(
            owner_error,
            UploadError::InvalidCloudKitRecentlyDeletedResponse(_)
        ));
    }

    #[test]
    fn recently_deleted_query_positive_record_proves_exact_destination() {
        let destination = recently_deleted_test_destination();
        let page = parse_cloudkit_recently_deleted_query_response(
            json!({"records": [recently_deleted_test_record(&destination, Some(json!(1)))]}),
            &destination,
            &BTreeSet::from(["asset-record".to_string()]),
        )
        .expect("positive Recently Deleted record should parse");
        assert_eq!(page.unconfirmed.len(), 0);
        let (record_name, proof) = page.confirmed.into_iter().next().expect("proof");
        assert_eq!(record_name, "asset-record");
        assert_eq!(proof.database_scope, CloudKitDatabaseScope::Private);
        assert_eq!(proof.zone_name, "PrimarySync");
        assert_eq!(proof.owner_record_name, None);
        assert_eq!(
            proof.query_record_type,
            "CPLAssetAndMasterDeletedByExpungedDate"
        );
    }

    fn read_loopback_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        let header_end = loop {
            let read = stream
                .read(&mut buffer)
                .expect("loopback request should read");
            assert_ne!(read, 0, "loopback request must include headers");
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let header = std::str::from_utf8(&request[..header_end]).expect("request headers UTF-8");
        let content_length = header
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            })
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            let read = stream
                .read(&mut buffer)
                .expect("loopback request body should read");
            assert_ne!(read, 0, "loopback request must include declared body");
            request.extend_from_slice(&buffer[..read]);
        }
        request
    }

    fn write_loopback_response(stream: &mut TcpStream, status: &str, body: &[u8], extra: &str) {
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
            body.len()
        )
        .expect("loopback response header should write");
        stream
            .write_all(body)
            .expect("loopback response body should write");
    }

    #[test]
    fn adjusted_source_reqwest_transport_uses_lookup_scope_headers_and_streams_create_new_download()
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let port = listener.local_addr().expect("loopback address").port();
        let endpoint = Url::parse(&format!("http://127.0.0.1:{port}")).expect("loopback endpoint");
        let resource_url = Url::parse(&format!("http://127.0.0.1:{port}/resource"))
            .expect("loopback resource URL");
        let resource_bytes = b"streamed adjusted bytes".to_vec();
        let expected_bytes = resource_bytes.clone();
        let server = thread::spawn(move || {
            let (mut lookup, _) = listener.accept().expect("lookup connection");
            let request = String::from_utf8(read_loopback_request(&mut lookup))
                .expect("lookup request UTF-8");
            let request_lower = request.to_ascii_lowercase();
            assert!(request_lower.starts_with(
                "post /database/1/com.apple.photos.cloud/production/private/records/lookup?"
            ));
            assert!(request.contains("clientBuildNumber=2522Project44"));
            assert!(request_lower.contains("content-type: text/plain;charset=utf-8"));
            assert!(request_lower.contains("origin: https://www.icloud.com"));
            assert!(request_lower.contains("referer: https://www.icloud.com/"));
            assert!(
                request_lower
                    .contains("cookie: x-apple-webauth-token=web-auth-token; session=abc123")
            );
            assert!(request.ends_with("{\"records\":[{\"recordName\":\"asset-record\"}],\"zoneID\":{\"zoneName\":\"PrimarySync\"}}"));
            write_loopback_response(
                &mut lookup,
                "200 OK",
                br#"{"records":[]}"#,
                "Content-Type: application/json\r\n",
            );

            let (mut resource, _) = listener.accept().expect("resource connection");
            let request = String::from_utf8(read_loopback_request(&mut resource))
                .expect("resource request UTF-8");
            let request_lower = request.to_ascii_lowercase();
            assert!(request_lower.starts_with("get /resource http/1.1"));
            assert!(!request_lower.contains("cookie:"));
            assert!(!request_lower.contains("authorization:"));
            write_loopback_response(&mut resource, "200 OK", &expected_bytes, "");
        });
        let session = valid_delete_session();
        let mut transport = ReqwestCloudKitReadTransport::new_for_loopback_test(endpoint)
            .expect("loopback read transport");

        let response = CloudKitAdjustedSourceTransport::post_records_lookup(
            &mut transport,
            &session,
            json!({
                "records": [{"recordName": "asset-record"}],
                "zoneID": {"zoneName": "PrimarySync"}
            }),
        )
        .expect("loopback lookup should succeed");
        assert_eq!(response, json!({"records": []}));
        let directory = tempfile::tempdir().expect("test directory");
        let temp_path = directory.path().join("resource.tmp");
        let mut temp_file = File::create(&temp_path).expect("caller-created temp artifact");
        let download = CloudKitAdjustedSourceTransport::download_resource_to_create_new(
            &mut transport,
            &session,
            &resource_url,
            resource_bytes.len() as u64,
            &mut temp_file,
        )
        .expect("loopback resource should stream");
        drop(temp_file);
        assert_eq!(download.size_bytes, resource_bytes.len() as u64);
        assert_eq!(
            download.sha256,
            format!("{:x}", Sha256::digest(&resource_bytes))
        );
        assert_eq!(
            std::fs::read(&temp_path).expect("streamed temp artifact"),
            resource_bytes
        );
        server.join().expect("loopback assertions should pass");
    }

    #[test]
    fn uploaded_heic_read_transport_uses_explicit_payload_scope_over_session_default() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let port = listener.local_addr().expect("loopback address").port();
        let endpoint = Url::parse(&format!("http://127.0.0.1:{port}")).expect("loopback endpoint");
        let server = thread::spawn(move || {
            for (scope, zone_name) in [
                ("private", "PrimarySync"),
                ("shared", "SharedSync-ABCDEF123456"),
            ] {
                let (mut lookup, _) = listener.accept().expect("lookup connection");
                let request = String::from_utf8(read_loopback_request(&mut lookup))
                    .expect("lookup request UTF-8");
                assert!(request.to_ascii_lowercase().starts_with(&format!(
                    "post /database/1/com.apple.photos.cloud/production/{scope}/records/lookup?"
                )));
                assert!(request.contains(&format!("\"zoneName\":\"{zone_name}\"")));
                write_loopback_response(
                    &mut lookup,
                    "200 OK",
                    br#"{"records":[]}"#,
                    "Content-Type: application/json\r\n",
                );
            }
        });
        let session = valid_delete_session();
        assert_eq!(session.database_scope, CloudKitDatabaseScope::Private);
        let mut transport = ReqwestCloudKitReadTransport::new_for_loopback_test(endpoint)
            .expect("loopback read transport");
        for destination in [
            CloudKitLibraryDestination::primary_sync(),
            CloudKitLibraryDestination {
                database_scope: CloudKitDatabaseScope::Shared,
                zone_name: "SharedSync-ABCDEF123456".to_string(),
                owner_record_name: Some("_shared-owner".to_string()),
            },
        ] {
            validate_library_destination(&destination).expect("validated destination");
            CloudKitUploadedHeicReadTransport::post_records_lookup(
                &mut transport,
                &session,
                cloudkit_records_lookup_payload(&["asset-record"], &["masterRef"], &destination),
            )
            .expect("explicit destination lookup");
        }
        server.join().expect("loopback assertions should pass");
    }

    #[test]
    fn adjusted_source_resolver_uses_production_read_transport_without_signed_url_credentials() {
        use crate::adjusted_source::{
            CloudKitAdjustedSourceResolveRequest, CloudKitAdjustedSourceResolver,
        };
        use crate::workflow::OriginalAssetProof;
        use image::codecs::jpeg::JpegEncoder;
        use image::{DynamicImage, Rgb, RgbImage};

        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let port = listener.local_addr().expect("loopback address").port();
        let endpoint = Url::parse(&format!("http://127.0.0.1:{port}")).expect("loopback endpoint");
        let resource_url = Url::parse(&format!("http://127.0.0.1:{port}/adjusted.jpg"))
            .expect("loopback resource URL");
        let mut image = RgbImage::new(4, 3);
        for (x, y, pixel) in image.enumerate_pixels_mut() {
            *pixel = Rgb([
                ((x * 61 + y * 17) % 255) as u8,
                ((x * 11 + y * 71 + 13) % 255) as u8,
                ((x * 43 + y * 29 + 31) % 255) as u8,
            ]);
        }
        let mut resource_bytes = Vec::new();
        JpegEncoder::new_with_quality(&mut resource_bytes, 100)
            .encode_image(&DynamicImage::ImageRgb8(image))
            .expect("nonblank fixture JPEG");
        let response_bytes = resource_bytes.clone();
        let response_url = resource_url.clone();
        let server = thread::spawn(move || {
            let (mut lookup, _) = listener.accept().expect("lookup connection");
            let request = String::from_utf8(read_loopback_request(&mut lookup))
                .expect("lookup request UTF-8");
            let request_lower = request.to_ascii_lowercase();
            assert!(request_lower.starts_with(
                "post /database/1/com.apple.photos.cloud/production/private/records/lookup?"
            ));
            assert!(request_lower.contains("cookie: x-apple-webauth-token=web-auth-token"));
            assert!(request.contains("\"resJPEGFullRes\""));
            assert!(request.contains("\"resJPEGFullFingerprint\""));
            let record = json!({
                "recordName": "asset-record",
                "recordType": "CPLAsset",
                "recordChangeTag": "asset-tag",
                "zoneID": {"zoneName": "PrimarySync"},
                "fields": {
                    "isDeleted": {"type": "INT64", "value": 0},
                    "resJPEGFullRes": {"type": "ASSETID", "value": {
                        "downloadURL": response_url.as_str(),
                        "size": response_bytes.len(),
                        "fileChecksum": "opaque-checksum",
                        "referenceChecksum": "opaque-reference",
                        "wrappingKey": "opaque-wrapping-key"
                    }},
                    "resJPEGFullWidth": {"type": "INT64", "value": 4},
                    "resJPEGFullHeight": {"type": "INT64", "value": 3},
                    "resJPEGFullFileType": {"type": "STRING", "value": "public.jpeg"},
                    "resJPEGFullFingerprint": {"type": "STRING", "value": "opaque-checksum"}
                }
            });
            write_loopback_response(
                &mut lookup,
                "200 OK",
                json!({"records": [record]}).to_string().as_bytes(),
                "Content-Type: application/json\r\n",
            );

            let (mut resource, _) = listener.accept().expect("resource connection");
            let request = String::from_utf8(read_loopback_request(&mut resource))
                .expect("resource request UTF-8");
            let request_lower = request.to_ascii_lowercase();
            assert!(request_lower.starts_with("get /adjusted.jpg http/1.1"));
            assert!(!request_lower.contains("cookie:"));
            assert!(!request_lower.contains("authorization:"));
            write_loopback_response(&mut resource, "200 OK", &response_bytes, "");
        });

        let directory = tempfile::tempdir().expect("test directory");
        let output_path = directory
            .path()
            .canonicalize()
            .expect("stable test directory")
            .join("adjusted.jpg");
        let request = CloudKitAdjustedSourceResolveRequest {
            asset_id: "local-asset".to_string(),
            original_asset: OriginalAssetProof {
                record_name: "asset-record".to_string(),
                record_change_tag: "asset-tag".to_string(),
                record_type: "CPLAsset".to_string(),
                database_scope: CloudKitDatabaseScope::Private,
                zone_name: "PrimarySync".to_string(),
                owner_record_name: None,
                filename: "source.dng".to_string(),
                size_bytes: 1,
                matched_raw_sha256: "raw-sha256".to_string(),
                raw_resource_count: None,
            },
            output_path: output_path.clone(),
        };
        let mut resolver = CloudKitAdjustedSourceResolver::new(
            ReqwestCloudKitReadTransport::new_for_loopback_test(endpoint)
                .expect("loopback read transport"),
        );
        let proof = resolver
            .resolve(&valid_delete_session(), &request)
            .expect("resolver should use exact loopback adjusted JPEG");

        assert_eq!(proof.local_path, output_path);
        assert_eq!(proof.downloaded_size_bytes, resource_bytes.len() as u64);
        assert_eq!(
            std::fs::read(&output_path).expect("resolved JPEG"),
            resource_bytes
        );
        server.join().expect("loopback assertions should pass");
    }

    #[test]
    fn adjusted_source_reqwest_transport_rejects_redirects_and_bad_hosts_without_temp_files() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let port = listener.local_addr().expect("loopback address").port();
        let endpoint = Url::parse(&format!("http://127.0.0.1:{port}")).expect("loopback endpoint");
        let resource_url = Url::parse(&format!("http://127.0.0.1:{port}/redirect"))
            .expect("loopback resource URL");
        let server = thread::spawn(move || {
            let (mut resource, _) = listener.accept().expect("resource connection");
            let request = String::from_utf8(read_loopback_request(&mut resource))
                .expect("resource request UTF-8");
            assert!(
                request
                    .to_ascii_lowercase()
                    .starts_with("get /redirect http/1.1")
            );
            write_loopback_response(&mut resource, "302 Found", b"", "Location: /other\r\n");
        });
        let session = valid_delete_session();
        let mut transport = ReqwestCloudKitReadTransport::new_for_loopback_test(endpoint)
            .expect("loopback read transport");
        let directory = tempfile::tempdir().expect("test directory");
        let redirected_temp = directory.path().join("redirected.tmp");
        let mut redirected_file = File::create(&redirected_temp).expect("caller-created temp");
        let error = CloudKitAdjustedSourceTransport::download_resource_to_create_new(
            &mut transport,
            &session,
            &resource_url,
            1,
            &mut redirected_file,
        )
        .expect_err("redirect must be rejected");
        assert!(matches!(error, AdjustedSourceError::DownloadTransport));
        drop(redirected_file);
        assert!(
            std::fs::read(&redirected_temp)
                .expect("redirect temp bytes")
                .is_empty()
        );
        server.join().expect("loopback assertions should pass");

        let bad_host_temp = directory.path().join("bad-host.tmp");
        let mut bad_host_file = File::create(&bad_host_temp).expect("caller-created temp");
        let bad_host = Url::parse("https://example.invalid/adjusted.jpg").expect("bad host URL");
        let error = CloudKitAdjustedSourceTransport::download_resource_to_create_new(
            &mut transport,
            &session,
            &bad_host,
            1,
            &mut bad_host_file,
        )
        .expect_err("bad host must be rejected before I/O");
        assert!(matches!(error, AdjustedSourceError::InvalidResourceUrl));
        drop(bad_host_file);
        assert!(
            std::fs::read(&bad_host_temp)
                .expect("bad-host temp bytes")
                .is_empty()
        );
    }

    #[test]
    fn adjusted_source_reqwest_transport_rejects_mismatched_or_oversize_content_lengths() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let port = listener.local_addr().expect("loopback address").port();
        let endpoint = Url::parse(&format!("http://127.0.0.1:{port}")).expect("loopback endpoint");
        let server = thread::spawn(move || {
            for content_length in [2_u64, MAX_ADJUSTED_SOURCE_ENCODED_BYTES + 1] {
                let (mut resource, _) = listener.accept().expect("resource connection");
                let request = String::from_utf8(read_loopback_request(&mut resource))
                    .expect("resource request UTF-8");
                let request_lower = request.to_ascii_lowercase();
                assert!(!request_lower.contains("cookie:"));
                assert!(!request_lower.contains("authorization:"));
                write!(
                    resource,
                    "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
                )
                .expect("loopback response header");
            }
        });
        let session = valid_delete_session();
        let mut transport = ReqwestCloudKitReadTransport::new_for_loopback_test(endpoint)
            .expect("loopback read transport");
        let directory = tempfile::tempdir().expect("test directory");
        for (index, path) in ["mismatch.tmp", "oversize.tmp"].iter().enumerate() {
            let path = directory.path().join(path);
            let mut file = File::create(&path).expect("caller-created temp");
            let url = Url::parse(&format!("http://127.0.0.1:{port}/resource-{index}"))
                .expect("loopback resource URL");
            let error = CloudKitAdjustedSourceTransport::download_resource_to_create_new(
                &mut transport,
                &session,
                &url,
                1,
                &mut file,
            )
            .expect_err("invalid Content-Length must fail before streaming");
            assert!(matches!(error, AdjustedSourceError::DownloadedSizeMismatch));
            drop(file);
            assert!(std::fs::read(&path).expect("untouched temp").is_empty());
        }
        server.join().expect("loopback assertions should pass");
    }

    #[test]
    fn cloudkit_session_revalidation_rejects_public_field_mutations() {
        let mut session = valid_delete_session();
        session.dsid = "not-a-dsid".to_string();
        assert!(matches!(
            session.validate(),
            Err(UploadError::InvalidSession(_))
        ));

        let mut session = valid_delete_session();
        session.ckdatabasews_url =
            Url::parse("http://127.0.0.1:12345").expect("test URL should parse");
        assert!(matches!(
            session.validate(),
            Err(UploadError::InvalidSession(_))
        ));

        let mut session = valid_delete_session();
        session.cloudkit_query_params[3].value = "different-dsid".to_string();
        assert!(matches!(
            session.validate(),
            Err(UploadError::InvalidSession(_))
        ));

        let mut session = valid_delete_session();
        session.cookies[0].value = "cookie\nsmuggling".to_string();
        assert!(matches!(
            session.validate(),
            Err(UploadError::InvalidSession(_))
        ));

        let mut session = valid_delete_session();
        session.database_scope = CloudKitDatabaseScope::Shared;
        assert!(matches!(
            session.validate(),
            Err(UploadError::InvalidSession(_))
        ));

        let mut session = valid_delete_session();
        session.zone.zone_name = "SharedSync-mismatched-zone".to_string();
        assert!(matches!(
            session.validate(),
            Err(UploadError::InvalidSession(_))
        ));
    }

    #[test]
    fn cloudkit_records_modify_url_uses_pyi_cloud_query_params() {
        let session = valid_delete_session();

        let url = cloudkit_records_modify_url(&session, CloudKitDatabaseScope::Private)
            .expect("URL should build");

        assert_eq!(
            url.as_str(),
            "https://p140-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/records/modify?clientBuildNumber=2522Project44&clientMasteringNumber=2522B2&clientId=4f0b58d4-ff9d-4dc5-8f0b-9c4efc4fdb27&dsid=123456789&remapEnums=True&getCurrentSyncToken=True"
        );
        assert!(!url.query().unwrap_or_default().contains("ckWebAuthToken"));
    }

    #[test]
    fn cloudkit_records_query_url_uses_pyi_cloud_query_params() {
        let session = valid_delete_session();

        let url = cloudkit_records_query_url(&session, CloudKitDatabaseScope::Private)
            .expect("URL should build");

        assert_eq!(
            url.as_str(),
            "https://p140-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/records/query?clientBuildNumber=2522Project44&clientMasteringNumber=2522B2&clientId=4f0b58d4-ff9d-4dc5-8f0b-9c4efc4fdb27&dsid=123456789&remapEnums=True&getCurrentSyncToken=True"
        );
        assert!(!url.query().unwrap_or_default().contains("ckWebAuthToken"));
    }

    #[test]
    fn cloudkit_records_headers_include_browser_context_without_exposing_token_shortcuts() {
        let session = valid_delete_session();

        let headers = cloudkit_records_request_headers(&session).expect("headers should build");

        assert_eq!(
            headers.get(reqwest::header::CONTENT_TYPE).unwrap(),
            "text/plain;charset=UTF-8"
        );
        assert_eq!(
            headers.get(reqwest::header::ORIGIN).unwrap(),
            "https://www.icloud.com"
        );
        assert_eq!(
            headers.get(reqwest::header::REFERER).unwrap(),
            "https://www.icloud.com/"
        );
        let user_agent = headers
            .get(reqwest::header::USER_AGENT)
            .expect("User-Agent should be present")
            .to_str()
            .expect("User-Agent should be visible");
        assert!(user_agent.contains("Mozilla/5.0"));
        assert!(!user_agent.trim().is_empty());
        assert!(headers.contains_key(reqwest::header::COOKIE));
        assert!(
            !headers
                .iter()
                .filter(|(name, _)| **name != reqwest::header::COOKIE)
                .any(|(_, value)| value
                    .to_str()
                    .unwrap_or_default()
                    .contains("web-auth-token"))
        );
    }
}

fn hash_file_sha256(path: &Path) -> Result<String, UploadError> {
    let mut file = File::open(path).map_err(|source| UploadError::ReadHeic {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];

    loop {
        let bytes_read = file
            .read(&mut buffer)
            .map_err(|source| UploadError::ReadHeic {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn hash_open_heic_file(file: &mut File, path: &Path) -> Result<String, UploadError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| UploadError::ReadHeic {
            path: path.to_path_buf(),
            source,
        })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    loop {
        let bytes_read = file
            .read(&mut buffer)
            .map_err(|source| UploadError::ReadHeic {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Debug, Error)]
pub enum UploadError {
    #[error("failed to read upload session at {path}: {source}")]
    ReadSession {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to decode upload session JSON: {source}")]
    DecodeSession {
        path: Option<PathBuf>,
        source: serde_json::Error,
    },
    #[error("invalid upload session: {0}")]
    InvalidSession(String),
    #[error(
        "iCloud Photos upload is not enabled: direct uploadimagews POST is not the iCloud Photos upload protocol; CloudKit /assets/upload and /records/modify support must be implemented first"
    )]
    UnsupportedIcloudUploadProtocol,
    #[error("failed to build iCloud upload HTTP client")]
    HttpClient {
        #[source]
        source: reqwest::Error,
    },
    #[error("iCloud upload network request failed during {operation}")]
    Network {
        operation: &'static str,
        #[source]
        source: reqwest::Error,
    },
    #[error("iCloud upload returned HTTP {status} during {operation}")]
    UploadHttpStatus {
        operation: &'static str,
        status: u16,
    },
    #[error("failed to read iCloud upload response during {operation}: {source}")]
    ReadUploadResponse {
        operation: &'static str,
        source: std::io::Error,
    },
    #[error("iCloud upload response during {operation} exceeded the size limit")]
    UploadResponseTooLarge { operation: &'static str },
    #[error("failed to decode iCloud upload response during {operation}: {source}")]
    DecodeUploadResponse {
        operation: &'static str,
        source: serde_json::Error,
    },
    #[error("CloudKit response during {operation} is malformed")]
    MalformedCloudKitResponse { operation: &'static str },
    #[error("invalid iCloud Photos upload response: {0}")]
    InvalidPhotosUploadResponse(&'static str),
    #[error("invalid CloudKit delete request: {0}")]
    InvalidCloudKitDeleteRequest(&'static str),
    #[error("invalid CloudKit delete response: {0}")]
    InvalidCloudKitDeleteResponse(&'static str),
    #[error("invalid CloudKit delete lookup response: {0}")]
    InvalidCloudKitDeleteLookupResponse(&'static str),
    #[error("invalid CloudKit Recently Deleted response: {0}")]
    InvalidCloudKitRecentlyDeletedResponse(&'static str),
    #[error("invalid CloudKit original asset request: {0}")]
    InvalidCloudKitOriginalAssetRequest(&'static str),
    #[error("invalid CloudKit original asset response: {0}")]
    InvalidCloudKitOriginalAssetResponse(&'static str),
    #[error("invalid CloudKit uploaded HEIC request: {0}")]
    InvalidCloudKitUploadedHeicRequest(&'static str),
    #[error("invalid CloudKit uploaded HEIC response: {0}")]
    InvalidCloudKitUploadedHeicResponse(&'static str),
    #[error(
        "CloudKit original asset resolver found {matches} matching candidates; expected exactly one"
    )]
    OriginalAssetResolveNotUnique { matches: usize },
    #[error(
        "CloudKit original asset resolver reached the scan limit with {matches} matching candidates; exact uniqueness is unproven"
    )]
    OriginalAssetResolveIncomplete { matches: usize },
    #[error(
        "CloudKit original asset download size mismatch: expected {expected} bytes, downloaded {actual} bytes"
    )]
    CloudKitOriginalAssetDownloadSizeMismatch { expected: u64, actual: u64 },
    #[error(
        "CloudKit uploaded HEIC download hash mismatch: expected {expected}, downloaded {actual}"
    )]
    CloudKitUploadedHeicDownloadHashMismatch { expected: String, actual: String },
    #[error(
        "signed upload size mismatch: expected {expected} bytes, service reported {actual} bytes"
    )]
    SignedUploadSizeMismatch { expected: u64, actual: u64 },
    #[error("iCloud Photos putAsset rejected the upload with status {status}: {detail}")]
    PhotosPutAssetRejected { status: u16, detail: String },
    #[error("iCloud Photos upload status failed with error code {error_code}")]
    PhotosUploadStatusFailed { error_code: u64 },
    #[error("iCloud Photos upload status did not complete before the poll limit")]
    PhotosUploadStatusTimedOut,
    #[error("iCloud upload did not return a CPLAsset recordName")]
    MissingUploadedAssetId,
    #[error("failed to read verified HEIC at {path}: {source}")]
    ReadHeic {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("verified HEIC is empty at {path}")]
    EmptyHeic { path: PathBuf },
    #[error("verified HEIC source is unsafe at {path}: {reason}")]
    UnsafeHeicSource { path: PathBuf, reason: &'static str },
    #[error("verified HEIC filename is missing or is not UTF-8 at {path}")]
    InvalidFilename { path: PathBuf },
    #[error("verified HEIC path must end in .heic: {path}")]
    InvalidHeicExtension { path: PathBuf },
    #[error("HEIC size mismatch at {path}: expected {expected} bytes, got {actual} bytes")]
    HeicSizeMismatch {
        path: PathBuf,
        expected: u64,
        actual: u64,
    },
    #[error("HEIC SHA-256 mismatch at {path}")]
    HeicHashMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
    #[error("streamed HEIC size mismatch: expected {expected} bytes, uploaded {actual} bytes")]
    StreamedHeicSizeMismatch { expected: u64, actual: u64 },
    #[error("streamed HEIC SHA-256 mismatch")]
    StreamedHeicHashMismatch { expected: String, actual: String },
}

impl UploadError {
    /// HTTP 421 from iCloud means the authenticated session is not currently
    /// usable. Retrying the same upload or delete with the same session can
    /// repeat the side effect or spin forever, so callers must stop and obtain
    /// a fresh session before attempting another mutation.
    pub fn is_reauthentication_required(&self) -> bool {
        matches!(
            self,
            Self::UploadHttpStatus {
                status: 421,
                operation: _,
            }
        )
    }
}

#[cfg(test)]
mod batch_reconciliation_performance_tests {
    use super::*;

    #[test]
    fn cloudkit_records_query_response_rejects_duplicate_fingerprint_object_keys() {
        let error = parse_cloudkit_json_response(
            br#"{
                "records": [{
                    "recordName": "CPLMaster-1",
                    "recordType": "CPLMaster",
                    "fields": {
                        "resOriginalFingerprint": {"value": "fingerprint-first"},
                        "resOriginalFingerprint": {"value": "fingerprint-second"}
                    }
                }]
            }"#,
            "records_query",
        )
        .expect_err("duplicate CloudKit object keys must not reach the resolver as a Value");

        assert!(matches!(
            error,
            UploadError::MalformedCloudKitResponse {
                operation: "records_query"
            }
        ));
    }

    #[test]
    fn cloudkit_records_query_response_accepts_unique_nested_fingerprint_keys() {
        let response = parse_cloudkit_json_response(
            br#"{
                "records": [{
                    "recordName": "CPLMaster-1",
                    "recordType": "CPLMaster",
                    "fields": {
                        "resOriginalFingerprint": {"value": "fingerprint-original"},
                        "resOriginalAltFingerprint": {"value": "fingerprint-alternative"}
                    }
                }]
            }"#,
            "records_query",
        )
        .expect("unique CloudKit response should decode");

        assert_eq!(
            response["records"][0]["fields"]["resOriginalFingerprint"]["value"],
            "fingerprint-original"
        );
    }

    #[test]
    fn dense_timestamp_cohort_indexes_thousands_of_targets_and_records_once() {
        const COUNT: usize = 4_096;
        let targets = (0..COUNT)
            .map(|index| CloudKitOriginalAssetResolveTarget {
                asset_id: format!("asset-{index}"),
                raw_size_bytes: 9,
                source_captured_unix_seconds: 1_800_000_000,
                capture_tolerance_seconds: 2,
                filename: format!("IMG_{index:04}.DNG"),
                matched_raw_sha256: format!("raw-{index}"),
                replacement_candidate: None,
            })
            .collect::<Vec<_>>();
        let index = OriginalAssetTargetIndex::new(&targets);

        assert_eq!(index.cohort_count(), 1);
        assert!((0..COUNT).all(|_| index.cohort_indexes_for_asset_date(1_800_000_000) == [0]));
    }

    #[test]
    fn dense_timestamp_parser_emits_one_resource_candidate_per_remote_record() {
        const COUNT: usize = 2_048;
        let targets = (0..COUNT)
            .map(|index| CloudKitOriginalAssetResolveTarget {
                asset_id: format!("asset-{index}"),
                raw_size_bytes: 9,
                source_captured_unix_seconds: 1_800_000_000,
                capture_tolerance_seconds: 2,
                filename: format!("IMG_{index:04}.DNG"),
                matched_raw_sha256: format!("raw-{index}"),
                replacement_candidate: None,
            })
            .collect::<Vec<_>>();
        let target_index = OriginalAssetTargetIndex::new(&targets);
        let mut records = Vec::with_capacity(COUNT * 2);
        for index in 0..COUNT {
            let master = format!("CPLMaster-{index}");
            records.push(serde_json::json!({
                "recordName": format!("CPLAsset-{index}"),
                "recordType": "CPLAsset",
                "recordChangeTag": format!("tag-{index}"),
                "zoneID": {"zoneName": "PrimarySync"},
                "fields": {
                    "masterRef": {"value": {
                        "recordName": master,
                        "zoneID": {"zoneName": "PrimarySync"}
                    }},
                    "assetDate": {"value": 1_800_000_000_000_i64}
                }
            }));
            records.push(serde_json::json!({
                "recordName": format!("CPLMaster-{index}"),
                "recordType": "CPLMaster",
                "zoneID": {"zoneName": "PrimarySync"},
                "fields": {
                    "resOriginalRes": {"value": {
                        "size": 9,
                        "downloadURL": format!("https://p140-icloud-content.icloud.com/raw-{index}")
                    }},
                    "resOriginalFileType": {"value": "com.adobe.raw-image"},
                    "resOriginalFingerprint": {"value": format!("fingerprint-{index}")}
                }
            }));
        }

        let page = parse_original_asset_batch_query_response(
            serde_json::json!({"records": records}),
            &target_index,
            &CloudKitLibraryDestination::primary_sync(),
        )
        .expect("dense inventory page should parse");

        assert_eq!(page.matches.len(), COUNT);
        assert_eq!(page.observation_increments.len(), COUNT);
    }
}

#[cfg(test)]
mod shared_library_move_tests {
    use super::*;

    fn request() -> SharedLibraryMoveRequest {
        SharedLibraryMoveRequest {
            origin_destination: CloudKitLibraryDestination {
                owner_record_name: Some("_primary-owner".to_string()),
                ..CloudKitLibraryDestination::primary_sync()
            },
            target_destination: CloudKitLibraryDestination {
                database_scope: CloudKitDatabaseScope::Shared,
                zone_name: "SharedSync-ABC".to_string(),
                owner_record_name: Some("_owner".to_string()),
            },
            origin_cpl_master: "master-1".to_string(),
            origin_cpl_asset: "asset-1".to_string(),
        }
    }

    #[test]
    fn move_payload_matches_the_shared_library_wire_shape() {
        let payload = sharedlibrary_move_payload(&request()).unwrap();
        assert_eq!(payload["originZoneId"]["zoneName"], "PrimarySync");
        assert_eq!(payload["originZoneId"]["ownerRecordName"], "_primary-owner");
        assert_eq!(payload["originZoneId"]["zoneType"], "REGULAR_CUSTOM_ZONE");
        assert_eq!(
            payload["destinationZoneId"]["zoneType"],
            "REGULAR_CUSTOM_ZONE"
        );
        assert_eq!(payload["destinationZoneId"]["zoneName"], "SharedSync-ABC");
        assert_eq!(payload["destinationZoneId"]["ownerRecordName"], "_owner");
        assert_eq!(payload["operations"][0]["originRecordId"], "master-1");
        assert_eq!(payload["operations"][1]["originRecordId"], "asset-1");
    }

    #[test]
    fn move_request_must_go_from_primary_to_an_owned_shared_zone() {
        let mut backwards = request();
        std::mem::swap(
            &mut backwards.origin_destination,
            &mut backwards.target_destination,
        );
        assert!(sharedlibrary_move_payload(&backwards).is_err());
        let mut ownerless = request();
        ownerless.target_destination.owner_record_name = None;
        assert!(sharedlibrary_move_payload(&ownerless).is_err());
        let mut same = request();
        same.target_destination = CloudKitLibraryDestination::primary_sync();
        assert!(sharedlibrary_move_payload(&same).is_err());
    }

    #[test]
    fn move_response_requires_both_records_without_errors() {
        let ok = serde_json::json!({"operations": [
            {"movedRecord": {"recordType": "CPLMaster", "recordName": "m2", "serverErrorCode": null}},
            {"movedRecord": {"recordType": "CPLAsset", "recordName": "a2", "serverErrorCode": null}},
        ]});
        let outcome = parse_shared_library_move_response(&ok, &request()).unwrap();
        assert_eq!(outcome.target_cpl_master, "m2");
        assert_eq!(outcome.target_cpl_asset, "a2");

        let failed = serde_json::json!({"operations": [
            {"movedRecord": {"recordType": "CPLMaster", "recordName": "m2", "serverErrorCode": "QUOTA"}},
            {"movedRecord": {"recordType": "CPLAsset", "recordName": "a2", "serverErrorCode": null}},
        ]});
        assert!(parse_shared_library_move_response(&failed, &request()).is_err());
        let one = serde_json::json!({"operations": [
            {"movedRecord": {"recordType": "CPLAsset", "recordName": "a2", "serverErrorCode": null}},
        ]});
        assert!(parse_shared_library_move_response(&one, &request()).is_err());
        let batch = serde_json::json!({"batchError": {"code": 1}, "operations": []});
        assert!(parse_shared_library_move_response(&batch, &request()).is_err());
    }

    #[test]
    fn sharedlibrary_url_must_be_the_bare_apple_service() {
        assert!(validate_sharedlibrary_url("https://sharedlibrary.icloud.com").is_ok());
        for bad in [
            "http://sharedlibrary.icloud.com",
            "https://sharedlibrary.example.com",
            "https://sharedlibrary.icloud.com/x",
            "https://sharedlibrary.icloud.com?dsid=1",
            "https://user:pw@sharedlibrary.icloud.com",
        ] {
            assert!(validate_sharedlibrary_url(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
#[path = "upload_delete_wire_tests.rs"]
mod delete_wire_tests;

#[cfg(test)]
mod zone_fingerprint_scan_tests {
    use super::*;

    fn zone_asset_and_master() -> Value {
        let zone = json!({"zoneName": PRIMARY_SYNC_ZONE});
        json!({
            "records": [
                {
                    "recordName": "asset-1",
                    "recordType": "CPLAsset",
                    "recordChangeTag": "tag-1",
                    "zoneID": zone,
                    "fields": {
                        "masterRef": {"value": {"recordName": "master-1", "zoneID": zone}},
                        "assetDate": {"value": 1_700_000_000},
                        "resOriginalFileType": {"value": "public.adobe.raw-image"},
                        "resOriginalFingerprint": {"value": "fp-raw-1"},
                        "resOriginalRes": {"value": {
                            "size": 1234,
                            "fileChecksum": "cksum-1",
                            "downloadURL": "https://cvws.icloud-content.com/B/raw1"
                        }}
                    }
                },
                {
                    "recordName": "master-1",
                    "recordType": "CPLMaster",
                    "recordChangeTag": "mtag-1",
                    "zoneID": zone,
                    "fields": {}
                }
            ]
        })
    }

    #[test]
    fn fingerprint_page_indexes_raw_without_keeping_urls_in_index() {
        let page = parse_zone_fingerprint_query_response(
            zone_asset_and_master(),
            &CloudKitLibraryDestination::primary_sync(),
        )
        .unwrap();
        assert_eq!(page.records_scanned, 1);
        assert!(!page.incomplete);
        assert_eq!(page.resources.len(), 1);
        assert!(page.resources[0].is_raw);
        assert_eq!(page.resources[0].size_bytes, 1234);
        assert_eq!(page.resources[0].fingerprint.as_deref(), Some("fp-raw-1"));
        assert!(page.resources[0].download_url.is_some());
        let scan = ZoneFingerprintScan {
            complete: true,
            records_scanned: page.records_scanned,
            resources: page.resources,
            ..ZoneFingerprintScan::default()
        };
        let resources = scan.into_index_resources();
        assert_eq!(resources[0].file_checksum.as_deref(), Some("cksum-1"));
        let encoded = serde_json::to_string(&resources).unwrap();
        assert!(!encoded.contains("cvws.icloud-content.com"));
        assert!(!encoded.contains("download"));
    }

    #[test]
    fn zone_busy_is_detected_from_records_query_409() {
        let error = UploadError::UploadHttpStatus {
            operation: "records_query",
            status: 409,
        };
        assert!(is_cloudkit_zone_busy(&error));
        let other = UploadError::UploadHttpStatus {
            operation: "records_modify",
            status: 409,
        };
        assert!(!is_cloudkit_zone_busy(&other));
    }
}
