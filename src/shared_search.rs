//! Cross-process combiner for the shared-placement HEIC presence search.
//!
//! Every shared upload runs in its own child process and must search both
//! zones for the exact HEIC (SHA-256) before and after it places it. Each
//! search pages the zone around the photo's capture date, so concurrent
//! uploads of neighbouring photos were each paging the same window. This
//! combiner lets one process (the leader, holding an exclusive file lock)
//! answer every request that was written *before* its search started, in one
//! paged scan per zone and capture cluster. A request written while a search
//! is running waits for the next one, so every answer comes from a scan that
//! began after the question was asked: the same freshness as a solo search.
//!
//! Anything unclear stays unclear (a hold). A batch that returns `Unclear` for
//! a target is re-run with that target alone before the answer is given, so a
//! neighbour can never turn a clear answer into a hold or the other way round.
//! Transient HTTP errors on these read-only queries are retried with backoff.

use crate::shared_placement::HeicPresence;
use crate::upload::{
    CloudKitLibraryDestination, CloudKitLocalReplacementCandidate,
    CloudKitOriginalAssetResolveTarget, UploadError,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Targets further apart than this in capture time are searched separately,
/// so one far-away photo never widens a neighbour's scan window.
pub const CLUSTER_GAP_SECONDS: u64 = 2 * 24 * 60 * 60;
/// Most targets in one batched scan.
pub const MAX_BATCH_TARGETS: usize = 64;
/// How long a waiter waits for an answer before giving up with a hold.
pub const WAIT_TIMEOUT: Duration = Duration::from_secs(900);
/// Orphaned request or answer files older than this are removed.
const STALE_FILE_SECONDS: u64 = 3600;
/// Backoff before each retry of a transient read error.
pub const RETRY_BACKOFF: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(12),
];

fn hold(reason: &'static str) -> UploadError {
    UploadError::InvalidPhotosUploadResponse(reason)
}

/// True for HTTP statuses that a read-only query may safely retry.
pub fn transient_read_error(error: &UploadError) -> bool {
    matches!(
        error,
        UploadError::UploadHttpStatus {
            status: 409 | 429 | 500 | 502 | 503 | 504,
            ..
        }
    )
}

/// Run a read-only operation, retrying transient HTTP errors with backoff.
pub fn retry_read<T>(
    backoff: &[Duration],
    sleep: &mut dyn FnMut(Duration),
    mut op: impl FnMut() -> Result<T, UploadError>,
) -> Result<T, UploadError> {
    let mut attempt = 0usize;
    loop {
        match op() {
            Err(error) if transient_read_error(&error) && attempt < backoff.len() => {
                sleep(backoff[attempt]);
                attempt += 1;
            }
            other => return other,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SearchTarget {
    pub asset_id: String,
    pub raw_size_bytes: u64,
    pub source_captured_unix_seconds: u64,
    pub capture_tolerance_seconds: u64,
    pub filename: String,
    pub matched_raw_sha256: String,
    pub heic_sha256: String,
    pub heic_size_bytes: u64,
}

impl SearchTarget {
    pub fn from_resolve_target(
        target: &CloudKitOriginalAssetResolveTarget,
        heic_sha256: &str,
        heic_size_bytes: u64,
    ) -> Self {
        Self {
            asset_id: target.asset_id.clone(),
            raw_size_bytes: target.raw_size_bytes,
            source_captured_unix_seconds: target.source_captured_unix_seconds,
            capture_tolerance_seconds: target.capture_tolerance_seconds,
            filename: target.filename.clone(),
            matched_raw_sha256: target.matched_raw_sha256.clone(),
            heic_sha256: heic_sha256.to_string(),
            heic_size_bytes,
        }
    }

    pub fn resolve_target(&self) -> CloudKitOriginalAssetResolveTarget {
        CloudKitOriginalAssetResolveTarget {
            asset_id: self.asset_id.clone(),
            raw_size_bytes: self.raw_size_bytes,
            source_captured_unix_seconds: self.source_captured_unix_seconds,
            capture_tolerance_seconds: self.capture_tolerance_seconds,
            filename: self.filename.clone(),
            matched_raw_sha256: self.matched_raw_sha256.clone(),
            replacement_candidate: Some(CloudKitLocalReplacementCandidate {
                sha256: self.heic_sha256.clone(),
                size_bytes: self.heic_size_bytes,
            }),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct SearchRequest {
    id: String,
    zone: CloudKitLibraryDestination,
    target: SearchTarget,
    requested_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SearchAnswer {
    Absent,
    Present { record_name: String },
    Unclear,
    HttpError { status: u16 },
    Failed,
}

impl SearchAnswer {
    fn from_result(result: &Result<HeicPresence, UploadError>) -> Self {
        match result {
            Ok(HeicPresence::Absent) => Self::Absent,
            Ok(HeicPresence::Present { record_name }) => Self::Present {
                record_name: record_name.clone(),
            },
            Ok(HeicPresence::Unclear) => Self::Unclear,
            Err(UploadError::UploadHttpStatus { status, .. }) => {
                Self::HttpError { status: *status }
            }
            Err(_) => Self::Failed,
        }
    }

    fn into_result(self) -> Result<HeicPresence, UploadError> {
        match self {
            Self::Absent => Ok(HeicPresence::Absent),
            Self::Present { record_name } => Ok(HeicPresence::Present { record_name }),
            Self::Unclear => Ok(HeicPresence::Unclear),
            Self::HttpError { status } => Err(UploadError::UploadHttpStatus {
                operation: "records_query",
                status,
            }),
            Self::Failed => Err(hold("shared placement hold: batched HEIC search failed")),
        }
    }
}

/// One paged presence scan of one zone for a set of targets.
pub trait BatchPresenceSearcher {
    /// Zones this searcher holds a session for.
    fn can_search(&self, zone: &CloudKitLibraryDestination) -> bool;
    fn search(
        &mut self,
        zone: &CloudKitLibraryDestination,
        targets: &[SearchTarget],
    ) -> Result<BTreeMap<String, HeicPresence>, UploadError>;
}

pub struct Combiner<'a> {
    pub dir: PathBuf,
    pub backoff: &'a [Duration],
    pub sleep: &'a mut dyn FnMut(Duration),
    pub poll_interval: Duration,
    pub wait_timeout: Duration,
}

fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

fn request_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("req-{id}.json"))
}

fn answer_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("ans-{id}.json"))
}

/// Split targets into capture-time clusters of at most `MAX_BATCH_TARGETS`.
pub fn capture_clusters(mut targets: Vec<SearchTarget>) -> Vec<Vec<SearchTarget>> {
    targets.sort_by_key(|target| target.source_captured_unix_seconds);
    let mut clusters: Vec<Vec<SearchTarget>> = Vec::new();
    for target in targets {
        let start_new = match clusters.last() {
            None => true,
            Some(cluster) => {
                let last = cluster.last().expect("clusters are never empty");
                cluster.len() >= MAX_BATCH_TARGETS
                    || target
                        .source_captured_unix_seconds
                        .saturating_sub(last.source_captured_unix_seconds)
                        > CLUSTER_GAP_SECONDS
            }
        };
        if start_new {
            clusters.push(vec![target]);
        } else {
            clusters.last_mut().expect("just checked").push(target);
        }
    }
    clusters
}

impl Combiner<'_> {
    /// Ask whether the exact HEIC is present in `zone`. Blocks until an
    /// answer from a scan that started after this call is available.
    pub fn find(
        &mut self,
        searcher: &mut dyn BatchPresenceSearcher,
        zone: &CloudKitLibraryDestination,
        target: &SearchTarget,
    ) -> Result<HeicPresence, UploadError> {
        fs::create_dir_all(&self.dir)
            .map_err(|_| hold("shared placement hold: search combiner dir not writable"))?;
        let id = uuid::Uuid::new_v4().to_string();
        let request = SearchRequest {
            id: id.clone(),
            zone: zone.clone(),
            target: target.clone(),
            requested_at_unix_seconds: now_unix_seconds(),
        };
        write_atomic(
            &request_path(&self.dir, &id),
            &serde_json::to_vec(&request)
                .map_err(|_| hold("shared placement hold: search request"))?,
        )
        .map_err(|_| hold("shared placement hold: search request not writable"))?;
        let started = Instant::now();
        let lock_path = self.dir.join("search.lock");
        loop {
            if let Some(answer) = self.take_answer(&id)? {
                return answer.into_result();
            }
            if started.elapsed() > self.wait_timeout {
                let _ = fs::remove_file(request_path(&self.dir, &id));
                return Err(hold("shared placement hold: batched HEIC search timed out"));
            }
            let lock = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&lock_path)
                .map_err(|_| hold("shared placement hold: search lock not openable"))?;
            match lock.try_lock() {
                Ok(()) => {
                    let served = self.lead(searcher);
                    let _ = lock.unlock();
                    served?;
                }
                Err(fs::TryLockError::WouldBlock) => (self.sleep)(self.poll_interval),
                Err(fs::TryLockError::Error(_)) => {
                    return Err(hold("shared placement hold: search lock failed"));
                }
            }
        }
    }

    fn take_answer(&self, id: &str) -> Result<Option<SearchAnswer>, UploadError> {
        let path = answer_path(&self.dir, id);
        match fs::read(&path) {
            Ok(bytes) => {
                let answer = serde_json::from_slice(&bytes)
                    .map_err(|_| hold("shared placement hold: unreadable search answer"))?;
                let _ = fs::remove_file(&path);
                Ok(Some(answer))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(hold("shared placement hold: unreadable search answer")),
        }
    }

    /// Serve every request present now (all written before this scan).
    fn lead(&mut self, searcher: &mut dyn BatchPresenceSearcher) -> Result<(), UploadError> {
        let now = now_unix_seconds();
        let mut requests = Vec::new();
        let entries = fs::read_dir(&self.dir)
            .map_err(|_| hold("shared placement hold: search combiner dir unreadable"))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let stale = entry
                .metadata()
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
                .is_some_and(|modified| {
                    now.saturating_sub(modified.as_secs()) > STALE_FILE_SECONDS
                });
            if name.starts_with("ans-") && name.ends_with(".json") {
                if stale {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            if !(name.starts_with("req-") && name.ends_with(".json")) {
                continue;
            }
            match fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<SearchRequest>(&bytes).ok())
            {
                Some(request) if !stale => requests.push(request),
                _ => {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        let mut by_zone = BTreeMap::<CloudKitLibraryDestination, Vec<SearchRequest>>::new();
        for request in requests {
            by_zone
                .entry(request.zone.clone())
                .or_default()
                .push(request);
        }
        for (zone, requests) in by_zone {
            let answers = self.answer_zone(searcher, &zone, &requests);
            for request in &requests {
                let answer = answers
                    .get(&request.target.asset_id)
                    .cloned()
                    .unwrap_or(SearchAnswer::Unclear);
                write_atomic(
                    &answer_path(&self.dir, &request.id),
                    &serde_json::to_vec(&answer)
                        .map_err(|_| hold("shared placement hold: search answer"))?,
                )
                .map_err(|_| hold("shared placement hold: search answer not writable"))?;
                let _ = fs::remove_file(request_path(&self.dir, &request.id));
            }
        }
        Ok(())
    }

    fn answer_zone(
        &mut self,
        searcher: &mut dyn BatchPresenceSearcher,
        zone: &CloudKitLibraryDestination,
        requests: &[SearchRequest],
    ) -> BTreeMap<String, SearchAnswer> {
        let mut answers = BTreeMap::new();
        if !searcher.can_search(zone) {
            return answers;
        }
        // One target per asset id; two requests for the same asset share it.
        let mut unique = BTreeMap::<String, SearchTarget>::new();
        for request in requests {
            unique
                .entry(request.target.asset_id.clone())
                .or_insert_with(|| request.target.clone());
        }
        for cluster in capture_clusters(unique.into_values().collect()) {
            let result = retry_read(self.backoff, self.sleep, || searcher.search(zone, &cluster));
            match result {
                Ok(found) => {
                    for target in &cluster {
                        let presence = found
                            .get(&target.asset_id)
                            .cloned()
                            .unwrap_or(HeicPresence::Unclear);
                        let presence = if presence == HeicPresence::Unclear && cluster.len() > 1 {
                            // Never let a neighbour cause (or hide) a hold.
                            let solo = std::slice::from_ref(target);
                            match retry_read(self.backoff, self.sleep, || {
                                searcher.search(zone, solo)
                            }) {
                                Ok(found) => Ok(found
                                    .get(&target.asset_id)
                                    .cloned()
                                    .unwrap_or(HeicPresence::Unclear)),
                                Err(error) => Err(error),
                            }
                        } else {
                            Ok(presence)
                        };
                        answers.insert(
                            target.asset_id.clone(),
                            SearchAnswer::from_result(&presence),
                        );
                    }
                }
                Err(error) => {
                    let answer = SearchAnswer::from_result(&Err(error));
                    for target in &cluster {
                        answers.insert(target.asset_id.clone(), answer.clone());
                    }
                }
            }
        }
        answers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upload::CloudKitDatabaseScope;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn zone(name: &str) -> CloudKitLibraryDestination {
        CloudKitLibraryDestination {
            database_scope: CloudKitDatabaseScope::Private,
            zone_name: name.to_string(),
            owner_record_name: None,
        }
    }

    fn target(asset_id: &str, captured: u64) -> SearchTarget {
        SearchTarget {
            asset_id: asset_id.to_string(),
            raw_size_bytes: 100,
            source_captured_unix_seconds: captured,
            capture_tolerance_seconds: 60,
            filename: format!("{asset_id}.DNG"),
            matched_raw_sha256: "raw".to_string(),
            heic_sha256: format!("heic-{asset_id}"),
            heic_size_bytes: 10,
        }
    }

    type Script = Rc<RefCell<Vec<Result<BTreeMap<String, HeicPresence>, UploadError>>>>;

    type Calls = Rc<RefCell<Vec<(String, Vec<String>)>>>;

    struct FakeSearcher {
        zones: Vec<String>,
        calls: Calls,
        script: Script,
        default_present: BTreeMap<String, HeicPresence>,
        on_search: Option<Box<dyn FnMut()>>,
    }

    impl FakeSearcher {
        fn new(zones: &[&str]) -> Self {
            Self {
                zones: zones.iter().map(|z| z.to_string()).collect(),
                calls: Rc::default(),
                script: Rc::default(),
                default_present: BTreeMap::new(),
                on_search: None,
            }
        }
    }

    impl BatchPresenceSearcher for FakeSearcher {
        fn can_search(&self, zone: &CloudKitLibraryDestination) -> bool {
            self.zones.contains(&zone.zone_name)
        }
        fn search(
            &mut self,
            zone: &CloudKitLibraryDestination,
            targets: &[SearchTarget],
        ) -> Result<BTreeMap<String, HeicPresence>, UploadError> {
            self.calls.borrow_mut().push((
                zone.zone_name.clone(),
                targets.iter().map(|t| t.asset_id.clone()).collect(),
            ));
            if let Some(hook) = self.on_search.as_mut() {
                hook();
            }
            if !self.script.borrow().is_empty() {
                return self.script.borrow_mut().remove(0);
            }
            Ok(targets
                .iter()
                .map(|t| {
                    (
                        t.asset_id.clone(),
                        self.default_present
                            .get(&t.asset_id)
                            .cloned()
                            .unwrap_or(HeicPresence::Absent),
                    )
                })
                .collect())
        }
    }

    fn combiner<'a>(dir: &Path, sleep: &'a mut dyn FnMut(Duration)) -> Combiner<'a> {
        Combiner {
            dir: dir.to_path_buf(),
            backoff: &RETRY_BACKOFF,
            sleep,
            poll_interval: Duration::from_millis(1),
            wait_timeout: Duration::from_secs(5),
        }
    }

    fn pending_request(dir: &Path, id: &str, zone_name: &str, target: SearchTarget) {
        fs::create_dir_all(dir).unwrap();
        let request = SearchRequest {
            id: id.to_string(),
            zone: zone(zone_name),
            target,
            requested_at_unix_seconds: now_unix_seconds(),
        };
        fs::write(request_path(dir, id), serde_json::to_vec(&request).unwrap()).unwrap();
    }

    #[test]
    fn one_scan_answers_every_request_written_before_it_started() {
        let dir = tempfile::tempdir().unwrap();
        pending_request(dir.path(), "other", "SharedSync-A", target("b", 1_000));
        let mut searcher = FakeSearcher::new(&["SharedSync-A"]);
        searcher.default_present.insert(
            "b".to_string(),
            HeicPresence::Present {
                record_name: "rec-b".to_string(),
            },
        );
        let calls = searcher.calls.clone();
        let mut sleep = |_d: Duration| {};
        let mut combiner = combiner(dir.path(), &mut sleep);
        let mine = combiner
            .find(&mut searcher, &zone("SharedSync-A"), &target("a", 1_010))
            .unwrap();
        assert_eq!(mine, HeicPresence::Absent);
        assert_eq!(calls.borrow().len(), 1, "one scan for both");
        assert_eq!(calls.borrow()[0].1, vec!["b".to_string(), "a".to_string()]);
        // The other waiter's answer is waiting for it; its request is gone.
        assert!(!request_path(dir.path(), "other").exists());
        let theirs: SearchAnswer =
            serde_json::from_slice(&fs::read(answer_path(dir.path(), "other")).unwrap()).unwrap();
        assert_eq!(
            theirs,
            SearchAnswer::Present {
                record_name: "rec-b".to_string()
            }
        );
    }

    #[test]
    fn a_request_written_during_a_scan_waits_for_the_next_scan() {
        let dir = tempfile::tempdir().unwrap();
        let mut searcher = FakeSearcher::new(&["PrimarySync"]);
        let late_dir = dir.path().to_path_buf();
        let mut fired = false;
        searcher.on_search = Some(Box::new(move || {
            if !fired {
                fired = true;
                pending_request(&late_dir, "late", "PrimarySync", target("late", 5));
            }
        }));
        let calls = searcher.calls.clone();
        let mut sleep = |_d: Duration| {};
        let mut combiner = combiner(dir.path(), &mut sleep);
        combiner
            .find(&mut searcher, &zone("PrimarySync"), &target("first", 1))
            .unwrap();
        assert_eq!(calls.borrow().len(), 1);
        assert_eq!(calls.borrow()[0].1, vec!["first".to_string()]);
        assert!(
            request_path(dir.path(), "late").exists(),
            "not answered by a scan that started before it"
        );
        assert!(!answer_path(dir.path(), "late").exists());
    }

    #[test]
    fn transient_errors_are_retried_with_backoff_and_others_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let mut searcher = FakeSearcher::new(&["PrimarySync"]);
        searcher.script.borrow_mut().extend([
            Err(UploadError::UploadHttpStatus {
                operation: "records_query",
                status: 409,
            }),
            Err(UploadError::UploadHttpStatus {
                operation: "records_query",
                status: 503,
            }),
        ]);
        let slept = Rc::new(RefCell::new(Vec::new()));
        let slept_in = slept.clone();
        let mut sleep = move |d: Duration| slept_in.borrow_mut().push(d);
        let mut combiner = combiner(dir.path(), &mut sleep);
        let found = combiner
            .find(&mut searcher, &zone("PrimarySync"), &target("a", 1))
            .unwrap();
        assert_eq!(found, HeicPresence::Absent);
        assert_eq!(searcher.calls.borrow().len(), 3);
        assert_eq!(&slept.borrow()[..2], &RETRY_BACKOFF[..2]);

        // A 401 is never retried and comes back as the same HTTP error.
        let mut searcher = FakeSearcher::new(&["PrimarySync"]);
        searcher
            .script
            .borrow_mut()
            .push(Err(UploadError::UploadHttpStatus {
                operation: "records_query",
                status: 401,
            }));
        let error = combiner
            .find(&mut searcher, &zone("PrimarySync"), &target("b", 1))
            .unwrap_err();
        assert!(matches!(
            error,
            UploadError::UploadHttpStatus { status: 401, .. }
        ));
        assert_eq!(searcher.calls.borrow().len(), 1);
    }

    #[test]
    fn retries_are_bounded_then_the_error_is_returned() {
        let dir = tempfile::tempdir().unwrap();
        let mut searcher = FakeSearcher::new(&["PrimarySync"]);
        for _ in 0..10 {
            searcher
                .script
                .borrow_mut()
                .push(Err(UploadError::UploadHttpStatus {
                    operation: "records_query",
                    status: 409,
                }));
        }
        let mut sleep = |_d: Duration| {};
        let mut combiner = combiner(dir.path(), &mut sleep);
        let error = combiner
            .find(&mut searcher, &zone("PrimarySync"), &target("a", 1))
            .unwrap_err();
        assert!(matches!(
            error,
            UploadError::UploadHttpStatus { status: 409, .. }
        ));
        assert_eq!(searcher.calls.borrow().len(), RETRY_BACKOFF.len() + 1);
    }

    #[test]
    fn an_unclear_batch_answer_is_rechecked_alone() {
        let dir = tempfile::tempdir().unwrap();
        pending_request(dir.path(), "n", "PrimarySync", target("n", 2));
        let mut searcher = FakeSearcher::new(&["PrimarySync"]);
        let mut batch = BTreeMap::new();
        batch.insert("a".to_string(), HeicPresence::Unclear);
        batch.insert("n".to_string(), HeicPresence::Absent);
        searcher.script.borrow_mut().push(Ok(batch));
        let mut sleep = |_d: Duration| {};
        let mut combiner = combiner(dir.path(), &mut sleep);
        let found = combiner
            .find(&mut searcher, &zone("PrimarySync"), &target("a", 1))
            .unwrap();
        assert_eq!(found, HeicPresence::Absent, "solo re-scan gives the answer");
        let calls = searcher.calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].1, vec!["a".to_string()]);
    }

    #[test]
    fn a_solo_unclear_answer_stays_unclear_and_an_unknown_zone_is_unclear() {
        let dir = tempfile::tempdir().unwrap();
        let mut searcher = FakeSearcher::new(&["PrimarySync"]);
        let mut batch = BTreeMap::new();
        batch.insert("a".to_string(), HeicPresence::Unclear);
        searcher.script.borrow_mut().push(Ok(batch));
        let mut sleep = |_d: Duration| {};
        let mut combiner = combiner(dir.path(), &mut sleep);
        assert_eq!(
            combiner
                .find(&mut searcher, &zone("PrimarySync"), &target("a", 1))
                .unwrap(),
            HeicPresence::Unclear
        );
        assert_eq!(
            combiner
                .find(&mut searcher, &zone("SharedSync-Other"), &target("b", 1))
                .unwrap(),
            HeicPresence::Unclear
        );
    }

    #[test]
    fn far_apart_captures_are_searched_separately() {
        let clusters = capture_clusters(vec![
            target("a", 1_000),
            target("c", 1_500 + CLUSTER_GAP_SECONDS + 10),
            target("b", 1_500),
        ]);
        let ids: Vec<Vec<String>> = clusters
            .iter()
            .map(|c| c.iter().map(|t| t.asset_id.clone()).collect())
            .collect();
        assert_eq!(
            ids,
            vec![
                vec!["a".to_string(), "b".to_string()],
                vec!["c".to_string()]
            ]
        );
        let many: Vec<SearchTarget> = (0..(MAX_BATCH_TARGETS as u64 + 1))
            .map(|i| target(&format!("t{i:03}"), i))
            .collect();
        assert_eq!(capture_clusters(many).len(), 2);
    }

    #[test]
    fn a_waiter_gives_up_with_a_hold_when_nobody_answers() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path()).unwrap();
        // Another process holds the lock for the whole wait.
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.path().join("search.lock"))
            .unwrap();
        lock.lock().unwrap();
        let mut searcher = FakeSearcher::new(&["PrimarySync"]);
        let mut sleep = |_d: Duration| std::thread::sleep(Duration::from_millis(5));
        let mut combiner = combiner(dir.path(), &mut sleep);
        combiner.wait_timeout = Duration::from_millis(50);
        let error = combiner
            .find(&mut searcher, &zone("PrimarySync"), &target("a", 1))
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(searcher.calls.borrow().is_empty());
        assert_eq!(
            fs::read_dir(dir.path())
                .unwrap()
                .filter(|e| e
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("req-"))
                .count(),
            0
        );
    }
}
