//! Offline wire coverage for the Photos upload and CloudKit operations used
//! by the RAW-to-HEIC workflow. This fixture only implements the routes the
//! tests exercise. The clients use synthetic sessions and loopback sockets.

use super::tests::{read_loopback_request, write_loopback_response};
use super::*;
use crate::delete_authority::{
    AuthorizedDeleteBatch, DeleteAuthorized, MirrorOnNas, RemoteHeicLive,
};
use crate::manifest::{AssetRecord, Manifest, State};
use crate::workflow::{self, EMBEDDED_PREVIEW_CONVERSION_RECIPE, IcloudpdLocalMirrorProof};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};

const DSID: &str = "123456789";
const TOKEN: &str = "synthetic-web-auth";
const OWNER: &str = "synthetic-owner";
const ORIGINAL: &str = "CPLAsset-original";
const RAW: &[u8] = b"synthetic original RAW fixture bytes";
const HEIC: &[u8] = b"synthetic HEIC bytes";
const CAPTURED: u64 = 1_700_000_000;
const MIN_AGE: u64 = 2_592_000;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Asset {
    master: String,
    file_type: &'static str,
    bytes: Vec<u8>,
    captured_millis: u64,
    revision: u64,
    deleted: bool,
}

impl Asset {
    fn new(id: &str, file_type: &'static str, bytes: Vec<u8>, captured_millis: u64) -> Self {
        Self {
            master: format!("CPLMaster-{id}"),
            file_type,
            bytes,
            captured_millis,
            revision: 1,
            deleted: false,
        }
    }

    fn tag(&self) -> String {
        format!("tag-{}", self.revision)
    }

    fn record(&self, id: &str) -> Value {
        json!({
            "recordName": id,
            "recordType": "CPLAsset",
            "recordChangeTag": self.tag(),
            "zoneID": zone(),
            "deleted": false,
            "fields": {
                "assetDate": {"value": self.captured_millis},
                "masterRef": {"type": "REFERENCE", "value": {
                    "recordName": self.master, "action": "DELETE_SELF", "zoneID": zone()
                }},
                "isDeleted": {"value": u8::from(self.deleted)}
            }
        })
    }

    fn master_record(&self, id: &str) -> Value {
        json!({
            "recordName": self.master,
            "recordType": "CPLMaster",
            "zoneID": zone(),
            "fields": {
                "resOriginalRes": {"value": {
                    "size": self.bytes.len(),
                    "downloadURL": format!("https://p140-icloud-content.icloud.com/resource/{id}")
                }},
                "resOriginalFileType": {"value": self.file_type}
            }
        })
    }
}

fn zone() -> Value {
    json!({"zoneName": "PrimarySync", "ownerRecordName": OWNER})
}

struct Upload {
    size: u64,
    bytes: Option<Vec<u8>>,
    receipt: Option<Value>,
}

#[derive(Default)]
struct Library {
    next_upload: usize,
    uploads: BTreeMap<String, Upload>,
    jobs: BTreeMap<String, (String, Asset)>,
    assets: BTreeMap<String, Asset>,
    modify_attempts: usize,
    resource_fault: Option<ResourceFault>,
    modify_unavailable: bool,
    recently_deleted_hidden: bool,
    substitute_lookup_for: Option<String>,
}

enum ResourceFault {
    Corrupt,
    Missing,
}

struct Request {
    method: String,
    target: Url,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn read(stream: &mut TcpStream) -> Self {
        let wire = read_loopback_request(stream);
        let split = wire
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let mut lines = std::str::from_utf8(&wire[..split]).unwrap().lines();
        let mut start = lines.next().unwrap().split_ascii_whitespace();
        let method = start.next().unwrap().to_string();
        let target = Url::parse(&format!("http://localhost{}", start.next().unwrap())).unwrap();
        let headers = lines
            .map(|line| {
                let (name, value) = line.split_once(':').unwrap();
                (name.to_ascii_lowercase(), value.trim().to_string())
            })
            .collect();
        Self {
            method,
            target,
            headers,
            body: wire[split + 4..].to_vec(),
        }
    }

    fn authenticated(&self) -> bool {
        self.headers.get("cookie").is_some_and(|cookies| {
            cookies
                .split(';')
                .map(str::trim)
                .any(|value| value == format!("X-APPLE-WEBAUTH-TOKEN={TOKEN}"))
        })
    }
}

type ServiceResult<T> = Result<T, &'static str>;

impl Library {
    fn respond(&mut self, request: &Request) -> ServiceResult<Vec<u8>> {
        let path = request.target.path();
        if path.ends_with("/records/modify") {
            self.modify_attempts += 1;
        }
        if !request.authenticated() {
            return Err("401 Unauthorized");
        }
        if let ("GET", Some(asset)) = (request.method.as_str(), path.strip_prefix("/resource/")) {
            let asset = self.assets.get(asset).ok_or("404 Not Found")?;
            return match self.resource_fault.take() {
                Some(ResourceFault::Corrupt) => {
                    let mut different = asset.bytes.clone();
                    different[0] ^= 1;
                    Ok(different)
                }
                Some(ResourceFault::Missing) => Err("404 Not Found"),
                None => Ok(asset.bytes.clone()),
            };
        }
        if request.method != "POST" {
            return Err("405 Method Not Allowed");
        }
        if let Some(ticket) = path.strip_prefix("/signed/") {
            return self.signed_upload(ticket, &request.body).map(json_bytes);
        }
        if !request
            .target
            .query_pairs()
            .any(|(name, value)| name == "dsid" && value == DSID)
        {
            return Err("403 Forbidden");
        }
        let payload: Value =
            serde_json::from_slice(&request.body).map_err(|_| "400 Bad Request")?;
        let response = if let Some(route) = path.strip_prefix("/photosupload/") {
            self.photos(route, &payload)?
        } else {
            let route = path
                .strip_prefix("/database/1/com.apple.photos.cloud/production/private/records/")
                .ok_or("403 Forbidden")?;
            if payload["zoneID"] != zone() {
                return Err("403 Forbidden");
            }
            if request.headers.get("origin").map(String::as_str) != Some("https://www.icloud.com")
                || !request
                    .target
                    .query_pairs()
                    .any(|(name, value)| name == "getCurrentSyncToken" && value == "True")
            {
                return Err("400 Bad Request");
            }
            match route {
                "lookup" => self.lookup(&payload)?,
                "query" => self.query(&payload)?,
                "modify" => self.modify(&payload)?,
                _ => return Err("404 Not Found"),
            }
        };
        Ok(json_bytes(response))
    }

    fn photos(&mut self, route: &str, payload: &Value) -> ServiceResult<Value> {
        if route != "uploadStatus"
            && (payload["zoneName"] != "PrimarySync" || payload.get("ownerRecordName").is_some())
        {
            return Err("403 Forbidden");
        }
        match route {
            "createUploadUrl" => {
                let assets = payload["assets"].as_object().ok_or("400 Bad Request")?;
                let (id, size) = assets.iter().next().ok_or("400 Bad Request")?;
                let size = size.as_u64().ok_or("400 Bad Request")?;
                if assets.len() != 1 || size == 0 {
                    return Err("400 Bad Request");
                }
                self.next_upload += 1;
                let ticket = format!("upload-{}", self.next_upload);
                self.uploads.insert(
                    ticket.clone(),
                    Upload {
                        size,
                        bytes: None,
                        receipt: None,
                    },
                );
                Ok(json!({"uploadUrls": {
                    id: format!("https://p140-icloud-content.icloud.com/signed/{ticket}")
                }}))
            }
            "putAsset" => {
                let files = payload["files"].as_array().ok_or("400 Bad Request")?;
                let [file] = files.as_slice() else {
                    return Err("400 Bad Request");
                };
                let claim = &file["singleFileUploadRequest"];
                let ticket = claim["receipt"].as_str().ok_or("400 Bad Request")?;
                let upload = self.uploads.get(ticket).ok_or("409 Conflict")?;
                let captured_millis = file["lastModDate"].as_u64().ok_or("400 Bad Request")?;
                let filename = file["fileName"].as_str().ok_or("400 Bad Request")?;
                if upload.receipt.as_ref() != Some(claim)
                    || !filename.to_ascii_lowercase().ends_with(".heic")
                {
                    return Err("409 Conflict");
                }
                let upload = self.uploads.remove(ticket).unwrap();
                let id = format!("CPLAsset-{ticket}");
                let asset = Asset::new(
                    ticket,
                    "public.heic",
                    upload.bytes.unwrap(),
                    captured_millis,
                );
                let master = asset.master.clone();
                self.jobs.insert(ticket.to_string(), (id.clone(), asset));
                Ok(json!([{"uploadJobId": ticket, "cplAsset": id, "cplMaster": master}]))
            }
            "uploadStatus" => {
                let id = payload["uploadJobIds"][0]
                    .as_str()
                    .ok_or("400 Bad Request")?;
                let (record, asset) = self.jobs.remove(id).ok_or("404 Not Found")?;
                self.assets.insert(record, asset);
                Ok(json!({id: {"status": "COMPLETED"}}))
            }
            _ => Err("404 Not Found"),
        }
    }

    fn signed_upload(&mut self, ticket: &str, bytes: &[u8]) -> ServiceResult<Value> {
        let upload = self.uploads.get_mut(ticket).ok_or("404 Not Found")?;
        if upload.bytes.is_some() || upload.size != bytes.len() as u64 {
            return Err("409 Conflict");
        }
        let receipt = json!({
            "size": bytes.len(),
            "fileChecksum": digest(bytes),
            "referenceChecksum": format!("reference-{ticket}"),
            "receipt": ticket
        });
        upload.bytes = Some(bytes.to_vec());
        upload.receipt = Some(receipt.clone());
        Ok(json!({"singleFile": receipt}))
    }

    fn lookup(&mut self, payload: &Value) -> ServiceResult<Value> {
        let records = payload["records"].as_array().ok_or("400 Bad Request")?;
        let mut response = Vec::new();
        for record in records {
            let name = record["recordName"].as_str().ok_or("400 Bad Request")?;
            let mut result = if let Some(asset) = self.assets.get(name) {
                asset.record(name)
            } else if let Some((id, asset)) =
                self.assets.iter().find(|(_, asset)| asset.master == name)
            {
                asset.master_record(id)
            } else {
                json!({"recordName": name, "serverErrorCode": "NOT_FOUND"})
            };
            if self.substitute_lookup_for.as_deref() == Some(name) {
                self.substitute_lookup_for = None;
                result["recordName"] = json!("CPLAsset-unrelated");
            }
            response.push(result);
        }
        Ok(json!({"records": response}))
    }

    fn query(&self, payload: &Value) -> ServiceResult<Value> {
        let mut records = Vec::new();
        match payload["query"]["recordType"].as_str() {
            Some("CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted") => {
                let mut active: Vec<_> = self
                    .assets
                    .iter()
                    .filter(|(_, asset)| !asset.deleted)
                    .collect();
                active.sort_by_key(|(_, asset)| asset.captured_millis);
                for (id, asset) in active {
                    records.push(asset.record(id));
                    records.push(asset.master_record(id));
                }
            }
            Some(CLOUDKIT_RECENTLY_DELETED_QUERY_RECORD_TYPE) => {
                if !self.recently_deleted_hidden {
                    for (id, asset) in self.assets.iter().filter(|(_, asset)| asset.deleted) {
                        records.push(asset.record(id));
                    }
                }
            }
            _ => return Err("400 Bad Request"),
        }
        Ok(json!({"records": records}))
    }

    fn modify(&mut self, payload: &Value) -> ServiceResult<Value> {
        if std::mem::take(&mut self.modify_unavailable) {
            return Err("503 Service Unavailable");
        }
        let operations = payload["operations"].as_array().ok_or("400 Bad Request")?;
        if payload["atomic"] != true || operations.is_empty() {
            return Err("400 Bad Request");
        }
        let mut names = BTreeSet::new();
        for operation in operations {
            let record = &operation["record"];
            let name = record["recordName"].as_str().ok_or("400 Bad Request")?;
            if operation["operationType"] != "update"
                || record["recordType"] != "CPLAsset"
                || record["fields"] != json!({"isDeleted": {"value": 1}})
                || !names.insert(name)
            {
                return Err("400 Bad Request");
            }
            let Some(asset) = self.assets.get(name) else {
                return Ok(
                    json!({"records": [{"recordName": name, "serverErrorCode": "NOT_FOUND"}]}),
                );
            };
            if asset.deleted || record["recordChangeTag"] != asset.tag() {
                return Ok(
                    json!({"records": [{"recordName": name, "serverErrorCode": "SERVER_RECORD_CHANGED"}]}),
                );
            }
        }
        let records: Vec<_> = names
            .into_iter()
            .map(|name| {
                let asset = self.assets.get_mut(name).unwrap();
                asset.revision += 1;
                asset.deleted = true;
                asset.record(name)
            })
            .collect();
        Ok(json!({"records": records}))
    }
}

fn json_bytes(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

struct Emulator {
    endpoint: Url,
    library: Arc<Mutex<Library>>,
    shutdown: Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Emulator {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint = Url::parse(&format!("http://{address}")).unwrap();
        let (shutdown, stopped) = mpsc::channel();
        let library = Arc::new(Mutex::new(Library::default()));
        library.lock().unwrap().assets.insert(
            ORIGINAL.into(),
            Asset::new(
                "original",
                "com.adobe.raw-image",
                RAW.to_vec(),
                CAPTURED * 1000,
            ),
        );
        let service = Arc::clone(&library);
        let thread = thread::spawn(move || {
            for socket in listener.incoming() {
                if stopped.try_recv().is_ok() {
                    break;
                }
                let mut socket = socket.unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let request = Request::read(&mut socket);
                match service.lock().unwrap().respond(&request) {
                    Ok(body) => write_loopback_response(&mut socket, "200 OK", &body, ""),
                    Err(status) => write_loopback_response(&mut socket, status, b"{}", ""),
                }
            }
        });
        Self {
            endpoint,
            library,
            shutdown,
            thread: Some(thread),
        }
    }

    fn cloudkit(&self) -> ReqwestCloudKitDeleteTransport {
        ReqwestCloudKitDeleteTransport::new_for_loopback_test(self.endpoint.clone()).unwrap()
    }

    fn cloudkit_read(&self) -> ReqwestCloudKitReadTransport {
        ReqwestCloudKitReadTransport::new_for_loopback_test(self.endpoint.clone()).unwrap()
    }

    fn photos(&self) -> PhotosUploadClient<ReqwestPhotosUploadTransport> {
        PhotosUploadClient::new(
            ReqwestPhotosUploadTransport::new_for_loopback_test(self.endpoint.clone()).unwrap(),
        )
        .with_status_poll_delay(Duration::ZERO)
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = self.shutdown.send(());
        let _ = TcpStream::connect(("127.0.0.1", self.endpoint.port().unwrap()));
        let result = self.thread.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

fn cookies() -> Vec<UploadCookie> {
    vec![UploadCookie {
        name: "X-APPLE-WEBAUTH-TOKEN".into(),
        value: TOKEN.into(),
    }]
}

fn cloudkit_session() -> CloudKitDeleteSession {
    CloudKitDeleteSession::from_json(
        &json!({
            "dsid": DSID,
            "ckdatabasews_url": "https://p140-ckdatabasews.icloud.com",
            "owner_record_name": OWNER,
            "cloudkit_query_params": [
                {"name": "clientBuildNumber", "value": "2522Project44"},
                {"name": "clientMasteringNumber", "value": "2522B2"},
                {"name": "clientId", "value": "synthetic-client"},
                {"name": "dsid", "value": DSID},
                {"name": "remapEnums", "value": "True"},
                {"name": "getCurrentSyncToken", "value": "True"}
            ],
            "cookies": [{"name": "X-APPLE-WEBAUTH-TOKEN", "value": TOKEN}],
        })
        .to_string(),
    )
    .unwrap()
}

fn photos_session() -> UploadSession {
    UploadSession {
        dsid: DSID.into(),
        photosupload_url: Url::parse("https://p140-photosupload.icloud.com").unwrap(),
        sharedlibrary_url: None,
        cookies: cookies(),
        local_time_zone_id: "UTC".into(),
        time_zone_offset_minutes: 0,
    }
}

fn resolve_original_request() -> CloudKitOriginalAssetResolveRequest {
    CloudKitOriginalAssetResolveRequest {
        raw_size_bytes: RAW.len() as u64,
        source_captured_unix_seconds: CAPTURED,
        capture_tolerance_seconds: 1,
        filename: "fixture.DNG".into(),
        matched_raw_sha256: digest(RAW),
        start_rank: 0,
        page_size: 20,
        max_pages: 2,
    }
}

struct Scenario {
    emulator: Emulator,
    session: CloudKitDeleteSession,
    manifest: Manifest,
    upload: IcloudUploadOutcome,
    mirror: IcloudpdLocalMirrorProof,
    _local: tempfile::TempDir,
}

impl Scenario {
    fn upload_replacement() -> Self {
        // Local conversion is represented by fixture proofs. The synthetic
        // bytes are streamed, read back and re-hashed by the production paths.
        let local = tempfile::tempdir().unwrap();
        let raw_path = local.path().join("fixture.DNG");
        let heic_path = local.path().join("fixture.HEIC");
        let mirror_path = local.path().join("mirror.HEIC");
        std::fs::write(&raw_path, RAW).unwrap();
        filetime::set_file_mtime(
            &raw_path,
            filetime::FileTime::from_unix_time(CAPTURED as i64, 0),
        )
        .unwrap();
        let raw_path = raw_path.canonicalize().unwrap();
        std::fs::write(&heic_path, HEIC).unwrap();
        let heic = VerifiedHeic {
            heic_path: heic_path.clone(),
            heic_sha256: digest(HEIC),
            size_bytes: HEIC.len() as u64,
        };
        let mut record = AssetRecord::new(ORIGINAL, raw_path.clone());
        record.state = State::ConversionVerified;
        record.proofs.extend([
            (
                "nas".into(),
                json!({
                    "canonical_path": raw_path,
                    "relative_path": "fixture.DNG",
                    "size_bytes": RAW.len(),
                    "modified_unix_seconds": CAPTURED,
                    "age_seconds": MIN_AGE,
                    "sha256": digest(RAW),
                }),
            ),
            (
                "source_age".into(),
                json!({
                    "source_captured_unix_seconds": CAPTURED,
                    "verified_at_unix_seconds": CAPTURED + MIN_AGE,
                    "min_age_seconds": MIN_AGE,
                }),
            ),
            (
                "conversion".into(),
                json!({
                    "heic_path": heic_path,
                    "heic_sha256": heic.heic_sha256,
                    "size_bytes": heic.size_bytes,
                    "conversion_recipe_id": EMBEDDED_PREVIEW_CONVERSION_RECIPE,
                }),
            ),
            (
                "conversion_performance".into(),
                json!({
                    "schema_version": 1,
                    "measured_at_unix_seconds": CAPTURED + MIN_AGE,
                    "measurement_method": "monotonic_wall_clock",
                    "conversion_tool": "fixture",
                    "conversion_recipe_id": EMBEDDED_PREVIEW_CONVERSION_RECIPE,
                    "heic_quality": 90,
                    "raw_size_bytes": RAW.len(),
                    "heic_size_bytes": HEIC.len(),
                    "convert_wall_time_millis": 10,
                    "total_wall_time_millis": 20,
                }),
            ),
            (
                "heic".into(),
                json!({
                    "heic_path": heic_path,
                    "heic_sha256": heic.heic_sha256,
                    "size_bytes": heic.size_bytes,
                    "conversion_recipe_id": EMBEDDED_PREVIEW_CONVERSION_RECIPE,
                    "heif_info_ok": true,
                    "metadata_copied": true,
                    "visual_content_ok": true,
                    "visual_match_ok": true,
                }),
            ),
        ]);
        let mut manifest = Manifest::new();
        manifest.upsert_trusted(record);

        let emulator = Emulator::start();
        let session = cloudkit_session();
        let resolved = CloudKitDeleteClient::new(emulator.cloudkit())
            .resolve_original_asset(&session, &resolve_original_request())
            .expect("CloudKit serves the original CPLAsset, CPLMaster and matching RAW bytes");
        assert_eq!(resolved.record_name, ORIGINAL);
        assert_eq!(resolved.raw_resource_count, Some(1));
        workflow::record_original_asset_proof(&mut manifest, ORIGINAL, resolved).unwrap();

        let source = VerifiedUploadSource::from_verified_heic(&heic)
            .unwrap()
            .with_capture_time(Some(CAPTURED));
        let upload = emulator
            .photos()
            .upload_verified_source_to_library(&photos_session(), &source, &session.zone)
            .expect("Photos accepts the signed upload and completes the upload job");
        assert_eq!(upload.timings.upload_status_polls, 1);
        let proof = build_upload_proof(&heic, &upload).unwrap();
        workflow::record_upload_proof(&mut manifest, ORIGINAL, proof).unwrap();

        let mirror = IcloudpdLocalMirrorProof {
            uploaded_heic_asset_id: upload.response.asset_id.clone(),
            uploaded_heic_sha256: heic.heic_sha256,
            uploaded_heic_path: heic_path,
            icloudpd_download_path: mirror_path,
            size_bytes: heic.size_bytes,
        };
        Self {
            emulator,
            session,
            manifest,
            upload,
            mirror,
            _local: local,
        }
    }

    fn check_readback_and_approve(&mut self) {
        let mut mirror_file = File::create(&self.mirror.icloudpd_download_path).unwrap();
        workflow::verify_remote_readback_into(
            &mut self.manifest,
            ORIGINAL,
            &self.session,
            &mut self.emulator.cloudkit_read(),
            Some(&mut mirror_file),
        )
        .expect("CloudKit serves the exact previously uploaded bytes");
        assert_eq!(
            std::fs::read(&self.mirror.icloudpd_download_path).unwrap(),
            HEIC
        );
        workflow::record_icloudpd_local_mirror_proof(
            &mut self.manifest,
            ORIGINAL,
            self.mirror.clone(),
        )
        .unwrap();
        workflow::mark_delete_eligible(&mut self.manifest, ORIGINAL).unwrap();
        workflow::approve_delete(&mut self.manifest, ORIGINAL, "synthetic-operator").unwrap();
    }

    fn authorize_fresh_delete(&self) -> DeleteAuthorized {
        let prevalidated =
            workflow::prevalidate_approved_original_delete(&self.manifest, ORIGINAL).unwrap();
        let heic_request = CloudKitUploadedHeicResolveRequest {
            uploaded_asset_id: self.upload.response.asset_id.clone(),
            expected_heic_sha256: digest(HEIC),
            expected_size_bytes: HEIC.len() as u64,
            database_scope: self.session.database_scope,
            zone_name: self.session.zone.zone_name.clone(),
            owner_record_name: self.session.zone.owner_record_name.clone(),
        };
        let remote = CloudKitUploadedHeicReadClient::new(self.emulator.cloudkit_read())
            .resolve_uploaded_heic_asset(&self.session, &heic_request)
            .unwrap();
        let remote = RemoteHeicLive::from_resolved(&prevalidated, &remote).unwrap();
        let mirror = MirrorOnNas::recheck(&prevalidated).unwrap();
        DeleteAuthorized::authorize(prevalidated, mirror, remote).unwrap()
    }
}

#[test]
fn cloudkit_emulator_runs_raw_to_heic_through_authorized_delete_and_confirmation() {
    let mut scenario = Scenario::upload_replacement();
    scenario.check_readback_and_approve();
    let authorized = scenario.authorize_fresh_delete();
    let batch = AuthorizedDeleteBatch::new(&[&authorized], 1).unwrap();
    let mut client = CloudKitDeleteClient::new(scenario.emulator.cloudkit());
    let mut outcomes = client
        .delete_originals_batch_with_preflight(&scenario.session, &batch, |_| {
            authorized
                .prevalidated()
                .validate_live_raw(Duration::from_secs(60))
        })
        .expect("conditional soft delete should succeed");
    let outcome = outcomes.pop().unwrap();
    assert_eq!(outcome.record_name, ORIGINAL);
    assert_ne!(
        outcome.record_change_tag,
        authorized.prevalidated().request().record_change_tag
    );
    assert_eq!(
        scenario.manifest.get(ORIGINAL).unwrap().state,
        State::DeleteApproved
    );

    {
        let mut library = scenario.emulator.library.lock().unwrap();
        assert_eq!(library.modify_attempts, 1);
        assert!(library.assets[ORIGINAL].deleted);
        assert_eq!(library.assets[ORIGINAL].bytes, RAW);
        let replacement = &library.assets[&scenario.upload.response.asset_id];
        assert!(!replacement.deleted);
        assert_eq!(replacement.bytes, HEIC);
        library.recently_deleted_hidden = true;
    }
    let unconfirmed = client
        .lookup_recently_deleted(&scenario.session, batch.request(), 0, 20, 2)
        .unwrap();
    assert!(unconfirmed.confirmed.is_empty());
    assert_eq!(unconfirmed.unconfirmed.len(), 1);
    assert_eq!(
        scenario.manifest.get(ORIGINAL).unwrap().state,
        State::DeleteApproved
    );
    scenario
        .emulator
        .library
        .lock()
        .unwrap()
        .recently_deleted_hidden = false;

    let mut confirmed = client
        .lookup_recently_deleted(&scenario.session, batch.request(), 0, 20, 2)
        .unwrap();
    assert!(confirmed.unconfirmed.is_empty());
    let proof = confirmed.confirmed.pop().unwrap();
    assert_eq!(proof.record_change_tag, outcome.record_change_tag);
    let record = workflow::record_prevalidated_delete_execution_with_recently_deleted_proof(
        &mut scenario.manifest,
        authorized.into_prevalidated(),
        outcome,
        Some(proof),
    )
    .unwrap();
    assert_eq!(record.state, State::Deleted);
    assert!(matches!(
        client.resolve_original_asset(&scenario.session, &resolve_original_request()),
        Err(UploadError::OriginalAssetResolveNotUnique { matches: 0 })
    ));
}

#[test]
fn cloudkit_emulator_approval_refuses_corrupt_missing_and_substituted_readback() {
    let mut scenario = Scenario::upload_replacement();
    let baseline = scenario.emulator.library.lock().unwrap().assets.clone();
    scenario.emulator.library.lock().unwrap().resource_fault = Some(ResourceFault::Corrupt);
    assert!(matches!(
        workflow::verify_remote_readback(
            &mut scenario.manifest,
            ORIGINAL,
            &scenario.session,
            &mut scenario.emulator.cloudkit_read(),
        ),
        Err(workflow::WorkflowError::RemoteReadback(
            UploadError::CloudKitUploadedHeicDownloadHashMismatch { .. }
        ))
    ));
    scenario.emulator.library.lock().unwrap().resource_fault = Some(ResourceFault::Missing);
    assert!(matches!(
        workflow::verify_remote_readback(
            &mut scenario.manifest,
            ORIGINAL,
            &scenario.session,
            &mut scenario.emulator.cloudkit_read(),
        ),
        Err(workflow::WorkflowError::RemoteReadback(
            UploadError::UploadHttpStatus {
                operation: "resource_download",
                status: 404,
            }
        ))
    ));
    scenario
        .emulator
        .library
        .lock()
        .unwrap()
        .substitute_lookup_for = Some(scenario.upload.response.asset_id.clone());
    assert!(matches!(
        workflow::verify_remote_readback(
            &mut scenario.manifest,
            ORIGINAL,
            &scenario.session,
            &mut scenario.emulator.cloudkit_read(),
        ),
        Err(workflow::WorkflowError::RemoteReadback(
            UploadError::InvalidCloudKitUploadedHeicResponse(_)
        ))
    ));
    assert!(!workflow::remote_readback_is_verified(&scenario.manifest, ORIGINAL).unwrap());
    workflow::record_icloudpd_local_mirror_proof(
        &mut scenario.manifest,
        ORIGINAL,
        scenario.mirror.clone(),
    )
    .unwrap();
    workflow::mark_delete_eligible(&mut scenario.manifest, ORIGINAL).unwrap();
    assert!(matches!(
        workflow::approve_delete(&mut scenario.manifest, ORIGINAL, "synthetic-operator"),
        Err(workflow::WorkflowError::DeleteNotSafe { .. })
    ));
    assert_eq!(
        scenario.manifest.get(ORIGINAL).unwrap().state,
        State::DeleteEligible
    );
    let library = scenario.emulator.library.lock().unwrap();
    assert_eq!(library.modify_attempts, 0);
    assert_eq!(library.assets, baseline);
}

#[test]
fn cloudkit_emulator_rejects_invalid_or_stale_condition_without_partial_delete() {
    let mut scenario = Scenario::upload_replacement();
    scenario.check_readback_and_approve();
    let authorized = scenario.authorize_fresh_delete();
    let batch = AuthorizedDeleteBatch::new(&[&authorized], 1).unwrap();
    let mut client = CloudKitDeleteClient::new(scenario.emulator.cloudkit());
    let baseline = scenario.emulator.library.lock().unwrap().assets.clone();

    let mut unauthenticated = scenario.session.clone();
    unauthenticated.cookies[0].value = "bad-synthetic-token".into();
    for (session, status) in [(unauthenticated, 401), (scenario.session.clone(), 503)] {
        scenario.emulator.library.lock().unwrap().modify_unavailable = status == 503;
        let error = client
            .delete_originals_batch_with_preflight(&session, &batch, |_| {
                authorized
                    .prevalidated()
                    .validate_live_raw(Duration::from_secs(60))
            })
            .unwrap_err();
        assert!(matches!(
            error,
            CloudKitDeleteBatchSendError::Remote(UploadError::UploadHttpStatus {
                operation: "records_modify", status: actual
            }) if actual == status
        ));
        assert_eq!(scenario.emulator.library.lock().unwrap().assets, baseline);
    }

    let valid = authorized.prevalidated().request().clone();
    // A two-operation batch with a valid first record must stay atomic if
    // the second identity is missing or the second revision is stale.
    for name in [
        "CPLAsset-missing",
        scenario.upload.response.asset_id.as_str(),
    ] {
        let invalid = CloudKitDeleteRequest {
            record_name: name.into(),
            record_change_tag: "stale-tag".into(),
            ..valid.clone()
        };
        let error = client
            .send_delete_batch_unchecked(
                &scenario.session,
                &CloudKitDeleteBatchRequest {
                    requests: vec![valid.clone(), invalid],
                },
            )
            .unwrap_err();
        assert!(matches!(
            error,
            UploadError::InvalidCloudKitDeleteResponse(_)
        ));
        assert_eq!(scenario.emulator.library.lock().unwrap().assets, baseline);
    }

    // A syntactically valid session can still address a different library.
    for destination in [
        CloudKitLibraryDestination {
            owner_record_name: Some("other-owner".into()),
            ..scenario.session.zone.clone()
        },
        CloudKitLibraryDestination {
            database_scope: CloudKitDatabaseScope::Shared,
            zone_name: "SharedSync-other".into(),
            owner_record_name: Some(OWNER.into()),
        },
    ] {
        let session = scenario.session.bound_to(&destination).unwrap();
        let request = CloudKitDeleteRequest {
            database_scope: destination.database_scope,
            zone_name: destination.zone_name,
            owner_record_name: destination.owner_record_name,
            ..valid.clone()
        };
        assert!(matches!(
            client.delete_single_record_unchecked(&session, &request),
            Err(UploadError::UploadHttpStatus {
                operation: "records_modify",
                status: 403
            })
        ));
        assert_eq!(scenario.emulator.library.lock().unwrap().assets, baseline);
    }

    assert_eq!(
        scenario.manifest.get(ORIGINAL).unwrap().state,
        State::DeleteApproved
    );
    let confirmation = client
        .lookup_recently_deleted(&scenario.session, batch.request(), 0, 20, 2)
        .unwrap();
    assert!(confirmation.confirmed.is_empty());
    assert_eq!(confirmation.unconfirmed, vec![valid]);
}
