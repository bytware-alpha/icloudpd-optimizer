//! Persistent, read-only content index of the NAS.
//!
//! Every walk only `stat`s files. A file is (re)hashed only when it is new or
//! its size or mtime changed since the last walk, so other sources adding to
//! the NAS are picked up incrementally. Nothing here writes, moves or deletes
//! anything on the NAS; rows for vanished files are dropped from the index
//! only after a complete walk.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, thiserror::Error)]
pub enum NasIndexError {
    #[error("NAS index database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("NAS index root {path} is unreadable: {source}")]
    Root { path: PathBuf, source: io::Error },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IndexedFile {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub mtime_nanos: i64,
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct WalkReport {
    pub files_seen: u64,
    pub newly_indexed: u64,
    pub changed: u64,
    pub removed: u64,
    pub entry_errors: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HashReport {
    pub files_hashed: u64,
    pub bytes_hashed: u64,
    pub changed_while_hashing: u64,
    pub read_errors: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IndexStatus {
    pub files: u64,
    pub hashed_files: u64,
    pub pending_hash_files: u64,
    pub pending_hash_bytes: u64,
    pub indexed_bytes: u64,
    pub last_walk_started_unix_seconds: Option<u64>,
    pub last_walk_completed_unix_seconds: Option<u64>,
    pub last_walk_newly_indexed: u64,
    pub last_walk_changed: u64,
    pub last_walk_removed: u64,
    pub last_walk_entry_errors: u64,
}

/// How a NAS path compares with the index right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathVerdict {
    /// Indexed with the expected size and hash, and unchanged on disk.
    Exact,
    /// Indexed, but not hashed yet.
    Pending,
    /// Not in the index.
    Unindexed,
    /// Indexed with a different size or hash, or changed on disk since.
    Conflict,
}

pub struct NasIndex {
    conn: Mutex<Connection>,
}

fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mtime_nanos(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Directory and file names never indexed: hidden entries and NAS system
/// folders (recycle bins, thumbnails, snapshots).
pub fn skipped_name(name: &str) -> bool {
    name.starts_with('.')
        || matches!(
            name,
            "#recycle" | "@eaDir" | "#snapshot" | "@Recycle" | "@Recently-Snapshot"
        )
}

/// Full SHA-256 of a file.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 4 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

const WALK_BATCH_BUSY_RETRIES: u32 = 12;
const WALK_STAT_THREADS: usize = 8;

fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// `lstat`s every path, several at a time: on SMB each call is a network
/// round trip, so a sequential walk is latency-bound. Order is preserved.
fn stat_all(paths: Vec<PathBuf>) -> Vec<(PathBuf, Option<fs::Metadata>)> {
    if paths.len() < 32 {
        return paths
            .into_iter()
            .map(|p| {
                let meta = fs::symlink_metadata(&p).ok();
                (p, meta)
            })
            .collect();
    }
    let chunk = paths.len().div_ceil(WALK_STAT_THREADS);
    std::thread::scope(|scope| {
        let handles: Vec<_> = paths
            .chunks(chunk)
            .map(|part| {
                (
                    part,
                    scope.spawn(move || {
                        part.iter()
                            .map(|p| (p.clone(), fs::symlink_metadata(p).ok()))
                            .collect::<Vec<_>>()
                    }),
                )
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|(part, handle)| {
                // A failed stat thread counts every path it held as an entry
                // error, which also keeps the walk from dropping any rows.
                handle
                    .join()
                    .unwrap_or_else(|_| part.iter().map(|p| (p.clone(), None)).collect())
            })
            .collect()
    })
}

impl NasIndex {
    pub fn open(path: &Path) -> Result<Self, NasIndexError> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=30000;
             CREATE TABLE IF NOT EXISTS files (
               path TEXT PRIMARY KEY NOT NULL,
               size_bytes INTEGER NOT NULL,
               mtime_nanos INTEGER NOT NULL,
               sha256 TEXT,
               hashed_at INTEGER,
               seen_epoch INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS files_size ON files(size_bytes);
             CREATE INDEX IF NOT EXISTS files_sha ON files(sha256);
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY NOT NULL, value INTEGER NOT NULL);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn meta(&self, key: &str) -> Result<Option<u64>, NasIndexError> {
        Ok(self
            .conn()
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |row| {
                row.get::<_, i64>(0)
            })
            .optional()?
            .map(|v| v as u64))
    }

    fn set_meta(&self, key: &str, value: u64) -> Result<(), NasIndexError> {
        self.conn().execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value as i64],
        )?;
        Ok(())
    }

    /// Stat-only walk of every root. New files and files whose size or mtime
    /// changed lose their hash and wait for [`NasIndex::hash_pending`]. Rows
    /// for files not seen are dropped only when every root walked cleanly.
    pub fn refresh_walk(&self, roots: &[PathBuf]) -> Result<WalkReport, NasIndexError> {
        self.refresh_walk_prioritized(roots, &[])
    }

    /// Like [`NasIndex::refresh_walk`], but directories in `priority` that sit
    /// under a root are walked (and committed) before the rest of that root,
    /// so the folders the pipeline deletes from are indexed first. Each
    /// directory is visited once per walk.
    pub fn refresh_walk_prioritized(
        &self,
        roots: &[PathBuf],
        priority: &[PathBuf],
    ) -> Result<WalkReport, NasIndexError> {
        let epoch = self.meta("epoch")?.unwrap_or(0) + 1;
        self.set_meta("last_walk_started", now_unix_seconds())?;
        let mut report = WalkReport::default();
        for root in roots {
            if let Err(source) = fs::read_dir(root) {
                self.set_meta("last_walk_entry_errors", report.entry_errors + 1)?;
                return Err(NasIndexError::Root {
                    path: root.clone(),
                    source,
                });
            }
            let mut walked_first: Vec<PathBuf> = Vec::new();
            let mut batch: Vec<(String, u64, i64)> = Vec::new();
            for first in priority {
                if first != root
                    && first.starts_with(root)
                    && !walked_first.iter().any(|done| first.starts_with(done))
                    && first.is_dir()
                {
                    self.walk_tree(first, &[], epoch, &mut batch, &mut report)?;
                    walked_first.push(first.clone());
                }
            }
            self.walk_tree(root, &walked_first, epoch, &mut batch, &mut report)?;
            self.apply_walk_batch(&mut batch, epoch, &mut report)?;
        }
        if report.entry_errors == 0 {
            report.removed = self
                .conn()
                .execute("DELETE FROM files WHERE seen_epoch < ?1", [epoch as i64])?
                as u64;
            self.set_meta("last_walk_completed", now_unix_seconds())?;
        }
        self.set_meta("epoch", epoch)?;
        self.set_meta("last_walk_newly_indexed", report.newly_indexed)?;
        self.set_meta("last_walk_changed", report.changed)?;
        self.set_meta("last_walk_removed", report.removed)?;
        self.set_meta("last_walk_entry_errors", report.entry_errors)?;
        Ok(report)
    }

    fn walk_tree(
        &self,
        top: &Path,
        skip_dirs: &[PathBuf],
        epoch: u64,
        batch: &mut Vec<(String, u64, i64)>,
        report: &mut WalkReport,
    ) -> Result<(), NasIndexError> {
        let mut stack = vec![top.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(_) => {
                    report.entry_errors += 1;
                    continue;
                }
            };
            let mut paths = Vec::new();
            for entry in entries {
                let Ok(entry) = entry else {
                    report.entry_errors += 1;
                    continue;
                };
                if skipped_name(&entry.file_name().to_string_lossy()) {
                    continue;
                }
                let path = entry.path();
                if skip_dirs.iter().any(|skip| skip == &path) {
                    continue;
                }
                paths.push(path);
            }
            for (path, meta) in stat_all(paths) {
                let Some(meta) = meta else {
                    report.entry_errors += 1;
                    continue;
                };
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file() && meta.len() > 0 {
                    batch.push((
                        path.to_string_lossy().into_owned(),
                        meta.len(),
                        mtime_nanos(&meta),
                    ));
                    if batch.len() >= 2000 {
                        self.apply_walk_batch(batch, epoch, report)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Commits one walk batch. A lock held by another lane's short write is
    /// retried with the batch intact instead of failing the whole walk.
    fn apply_walk_batch(
        &self,
        batch: &mut Vec<(String, u64, i64)>,
        epoch: u64,
        report: &mut WalkReport,
    ) -> Result<(), NasIndexError> {
        let mut attempt = 0;
        loop {
            match self.try_apply_walk_batch(batch, epoch) {
                Ok((newly, changed)) => {
                    report.files_seen += batch.len() as u64;
                    report.newly_indexed += newly;
                    report.changed += changed;
                    batch.clear();
                    return Ok(());
                }
                Err(error) if attempt < WALK_BATCH_BUSY_RETRIES && is_busy(&error) => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn try_apply_walk_batch(
        &self,
        batch: &[(String, u64, i64)],
        epoch: u64,
    ) -> Result<(u64, u64), rusqlite::Error> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let (mut newly, mut changed) = (0, 0);
        for (path, size, mtime) in batch {
            let (size, mtime) = (*size, *mtime);
            let existing: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT size_bytes, mtime_nanos FROM files WHERE path=?1",
                    [path],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            match existing {
                Some((s, m)) if s as u64 == size && m == mtime => {
                    tx.execute(
                        "UPDATE files SET seen_epoch=?2 WHERE path=?1",
                        params![path, epoch as i64],
                    )?;
                }
                Some(_) => {
                    changed += 1;
                    tx.execute(
                        "UPDATE files SET size_bytes=?2, mtime_nanos=?3, sha256=NULL, hashed_at=NULL, seen_epoch=?4 WHERE path=?1",
                        params![path, size as i64, mtime, epoch as i64],
                    )?;
                }
                None => {
                    newly += 1;
                    tx.execute(
                        "INSERT INTO files(path,size_bytes,mtime_nanos,sha256,hashed_at,seen_epoch) VALUES(?1,?2,?3,NULL,NULL,?4)",
                        params![path, size as i64, mtime, epoch as i64],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok((newly, changed))
    }

    /// Hashes unhashed files, highest priority first, until `byte_budget` is
    /// spent: files under `priority_roots`, then files whose size matches a
    /// candidate size, then files sharing a size with another file, then the
    /// rest. A file that changes while being hashed stays unhashed.
    pub fn hash_pending(
        &self,
        priority_roots: &[PathBuf],
        candidate_sizes: &BTreeSet<u64>,
        byte_budget: u64,
    ) -> Result<HashReport, NasIndexError> {
        let rows: Vec<(String, u64, i64, u64)> = {
            let conn = self.conn();
            let mut stmt = conn.prepare(
                "SELECT f.path, f.size_bytes, f.mtime_nanos,
                        (SELECT COUNT(*) FROM files g WHERE g.size_bytes=f.size_bytes)
                 FROM files f WHERE f.sha256 IS NULL",
            )?;
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)? as u64,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)? as u64,
                ))
            })?
            .collect::<Result<_, _>>()?
        };
        let mut ranked: Vec<(u8, String, u64, i64)> = rows
            .into_iter()
            .map(|(path, size, mtime, same_size)| {
                let rank = if priority_roots
                    .iter()
                    .any(|r| Path::new(&path).starts_with(r))
                {
                    0
                } else if candidate_sizes.contains(&size) {
                    1
                } else if same_size > 1 {
                    2
                } else {
                    3
                };
                (rank, path, size, mtime)
            })
            .collect();
        ranked.sort();
        let mut report = HashReport::default();
        for (_, path, size, mtime) in ranked {
            if report.bytes_hashed >= byte_budget {
                break;
            }
            let p = Path::new(&path);
            let before = fs::symlink_metadata(p);
            let sha = sha256_file(p);
            let after = fs::symlink_metadata(p);
            match (before, sha, after) {
                (Ok(b), Ok(sha), Ok(a))
                    if b.len() == size
                        && a.len() == size
                        && mtime_nanos(&b) == mtime
                        && mtime_nanos(&a) == mtime =>
                {
                    self.conn().execute(
                        "UPDATE files SET sha256=?2, hashed_at=?3 WHERE path=?1 AND size_bytes=?4 AND mtime_nanos=?5",
                        params![path, sha, now_unix_seconds() as i64, size as i64, mtime],
                    )?;
                    report.files_hashed += 1;
                    report.bytes_hashed += size;
                }
                (Ok(_), Ok(_), Ok(_)) => report.changed_while_hashing += 1,
                _ => report.read_errors += 1,
            }
        }
        Ok(report)
    }

    pub fn lookup_path(&self, path: &Path) -> Result<Option<IndexedFile>, NasIndexError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT path,size_bytes,mtime_nanos,sha256 FROM files WHERE path=?1",
                [path.to_string_lossy()],
                row_to_file,
            )
            .optional()?)
    }

    /// Every indexed, hashed file with exactly this size and content hash.
    pub fn find_by_content(
        &self,
        size_bytes: u64,
        sha256: &str,
    ) -> Result<Vec<IndexedFile>, NasIndexError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT path,size_bytes,mtime_nanos,sha256 FROM files WHERE sha256=?1 AND size_bytes=?2 ORDER BY path",
        )?;
        let files = stmt
            .query_map(params![sha256, size_bytes as i64], row_to_file)?
            .collect::<Result<_, _>>()?;
        Ok(files)
    }

    /// Every indexed file with exactly this size, hashed or not.
    pub fn find_by_size(&self, size_bytes: u64) -> Result<Vec<IndexedFile>, NasIndexError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT path,size_bytes,mtime_nanos,sha256 FROM files WHERE size_bytes=?1 ORDER BY path",
        )?;
        let files = stmt
            .query_map(params![size_bytes as i64], row_to_file)?
            .collect::<Result<_, _>>()?;
        Ok(files)
    }

    /// Verdict from the index alone, without touching the NAS. Used for
    /// per-cycle counts; the delete gate uses [`NasIndex::verdict`].
    pub fn indexed_verdict(
        &self,
        path: &Path,
        size_bytes: u64,
        sha256: &str,
    ) -> Result<PathVerdict, NasIndexError> {
        let Some(row) = self.lookup_path(path)? else {
            return Ok(PathVerdict::Unindexed);
        };
        Ok(match row.sha256.as_deref() {
            _ if row.size_bytes != size_bytes => PathVerdict::Conflict,
            None => PathVerdict::Pending,
            Some(found) if found == sha256 => PathVerdict::Exact,
            Some(_) => PathVerdict::Conflict,
        })
    }

    /// Seeds many proven hashes in one transaction; see
    /// [`NasIndex::seed_hash_if_unchanged`]. Returns how many were seeded.
    pub fn seed_hashes_if_unchanged(
        &self,
        seeds: &[(PathBuf, u64, u64, String)],
    ) -> Result<u64, NasIndexError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let mut seeded = 0;
        for (path, size, mtime_secs, sha) in seeds {
            let row: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT size_bytes, mtime_nanos FROM files WHERE path=?1 AND sha256 IS NULL",
                    [path.to_string_lossy()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((row_size, row_mtime)) = row else {
                continue;
            };
            if row_size as u64 != *size || (row_mtime / 1_000_000_000) as u64 != *mtime_secs {
                continue;
            }
            seeded += tx.execute(
                "UPDATE files SET sha256=?2, hashed_at=?3 WHERE path=?1 AND sha256 IS NULL AND size_bytes=?4 AND mtime_nanos=?5",
                params![path.to_string_lossy(), sha, now_unix_seconds() as i64, *size as i64, row_mtime],
            )? as u64;
        }
        tx.commit()?;
        Ok(seeded)
    }

    /// Index verdict for one path against an expected size and hash.
    pub fn verdict(
        &self,
        path: &Path,
        size_bytes: u64,
        sha256: &str,
    ) -> Result<PathVerdict, NasIndexError> {
        let Some(row) = self.lookup_path(path)? else {
            return Ok(PathVerdict::Unindexed);
        };
        if row.size_bytes != size_bytes {
            return Ok(PathVerdict::Conflict);
        }
        match row.sha256.as_deref() {
            None => Ok(PathVerdict::Pending),
            Some(found) if found == sha256 => match fs::symlink_metadata(path) {
                Ok(meta) if meta.len() == size_bytes && mtime_nanos(&meta) == row.mtime_nanos => {
                    Ok(PathVerdict::Exact)
                }
                _ => Ok(PathVerdict::Conflict),
            },
            Some(_) => Ok(PathVerdict::Conflict),
        }
    }

    pub fn status(&self) -> Result<IndexStatus, NasIndexError> {
        let (files, hashed, pending, pending_bytes, bytes): (i64, i64, i64, i64, i64) =
            self.conn().query_row(
                "SELECT COUNT(*),
                    COALESCE(SUM(sha256 IS NOT NULL),0),
                    COALESCE(SUM(sha256 IS NULL),0),
                    COALESCE(SUM(CASE WHEN sha256 IS NULL THEN size_bytes ELSE 0 END),0),
                    COALESCE(SUM(size_bytes),0)
             FROM files",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?;
        Ok(IndexStatus {
            files: files as u64,
            hashed_files: hashed as u64,
            pending_hash_files: pending as u64,
            pending_hash_bytes: pending_bytes as u64,
            indexed_bytes: bytes as u64,
            last_walk_started_unix_seconds: self.meta("last_walk_started")?,
            last_walk_completed_unix_seconds: self.meta("last_walk_completed")?,
            last_walk_newly_indexed: self.meta("last_walk_newly_indexed")?.unwrap_or(0),
            last_walk_changed: self.meta("last_walk_changed")?.unwrap_or(0),
            last_walk_removed: self.meta("last_walk_removed")?.unwrap_or(0),
            last_walk_entry_errors: self.meta("last_walk_entry_errors")?.unwrap_or(0),
        })
    }

    /// Seeds a hash for a file another trusted proof already hashed, only if
    /// the indexed size and mtime still match that proof and the file on disk.
    pub fn seed_hash_if_unchanged(
        &self,
        path: &Path,
        size_bytes: u64,
        mtime_unix_seconds: u64,
        sha256: &str,
    ) -> Result<bool, NasIndexError> {
        let Some(row) = self.lookup_path(path)? else {
            return Ok(false);
        };
        if row.sha256.is_some() || row.size_bytes != size_bytes {
            return Ok(false);
        }
        if (row.mtime_nanos / 1_000_000_000) as u64 != mtime_unix_seconds {
            return Ok(false);
        }
        let changed = self.conn().execute(
            "UPDATE files SET sha256=?2, hashed_at=?3 WHERE path=?1 AND sha256 IS NULL AND size_bytes=?4 AND mtime_nanos=?5",
            params![path.to_string_lossy(), sha256, now_unix_seconds() as i64, size_bytes as i64, row.mtime_nanos],
        )?;
        Ok(changed == 1)
    }
}

fn row_to_file(row: &rusqlite::Row<'_>) -> rusqlite::Result<IndexedFile> {
    Ok(IndexedFile {
        path: PathBuf::from(row.get::<_, String>(0)?),
        size_bytes: row.get::<_, i64>(1)? as u64,
        mtime_nanos: row.get(2)?,
        sha256: row.get(3)?,
    })
}

/// Re-hashes an indexed file now; true only when size, mtime and the full
/// content hash all still match the index row.
pub fn reverify_exact_copy(file: &IndexedFile) -> bool {
    let Some(expected) = file.sha256.as_deref() else {
        return false;
    };
    let Ok(before) = fs::symlink_metadata(&file.path) else {
        return false;
    };
    if !before.is_file()
        || before.len() != file.size_bytes
        || mtime_nanos(&before) != file.mtime_nanos
    {
        return false;
    }
    matches!(sha256_file(&file.path), Ok(sha) if sha == expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn sha(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn prioritized_walk_indexes_the_pipeline_folder_once_and_keeps_every_row() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let primary = nas.path().join("Photos/iCloud/PrimarySync");
        for i in 0..70 {
            write(
                &primary.join(format!("IMG_{i}.DNG")),
                format!("raw-{i}").as_bytes(),
            );
        }
        for i in 0..40 {
            write(
                &nas.path().join(format!("Archive/Other/file-{i}.bin")),
                format!("other-{i}").as_bytes(),
            );
        }
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        let roots = [nas.path().to_path_buf()];
        let first = index
            .refresh_walk_prioritized(&roots, &[primary.clone(), primary.join("missing")])
            .unwrap();
        assert_eq!(
            (first.files_seen, first.newly_indexed, first.entry_errors),
            (110, 110, 0)
        );
        let again = index
            .refresh_walk_prioritized(&roots, std::slice::from_ref(&primary))
            .unwrap();
        assert_eq!(
            (again.files_seen, again.newly_indexed, again.removed),
            (110, 0, 0)
        );
        let plain = index.refresh_walk(&roots).unwrap();
        assert_eq!((plain.files_seen, plain.removed), (110, 0));
        assert_eq!(index.status().unwrap().files, 110);
        assert!(
            index
                .lookup_path(&primary.join("IMG_69.DNG"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn walk_indexes_all_sources_and_skips_system_folders() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        write(&nas.path().join("iCloud/PrimarySync/IMG_1.DNG"), b"raw-one");
        write(
            &nas.path().join("Pictures/RAW/2023 Trip/IMG_1.DNG"),
            b"raw-one",
        );
        write(&nas.path().join("Other/backup/doc.pdf"), b"pdf");
        write(&nas.path().join("#recycle/old.DNG"), b"recycled");
        write(&nas.path().join("Pictures/@eaDir/thumb.jpg"), b"thumb");
        write(&nas.path().join(".hidden/x"), b"hidden");
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        let report = index.refresh_walk(&[nas.path().to_path_buf()]).unwrap();
        assert_eq!(report.files_seen, 3);
        assert_eq!(report.newly_indexed, 3);
        let status = index.status().unwrap();
        assert_eq!(
            (status.files, status.hashed_files, status.pending_hash_files),
            (3, 0, 3)
        );
        assert!(status.last_walk_completed_unix_seconds.is_some());
    }

    #[test]
    fn second_walk_rehashes_only_new_or_changed_files() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let a = nas.path().join("a.DNG");
        let b = nas.path().join("b.DNG");
        write(&a, b"alpha");
        write(&b, b"bravo");
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        let roots = [nas.path().to_path_buf()];
        index.refresh_walk(&roots).unwrap();
        let first = index.hash_pending(&[], &BTreeSet::new(), u64::MAX).unwrap();
        assert_eq!(first.files_hashed, 2);

        let again = index.refresh_walk(&roots).unwrap();
        assert_eq!(
            (again.newly_indexed, again.changed, again.removed),
            (0, 0, 0)
        );
        assert_eq!(
            index
                .hash_pending(&[], &BTreeSet::new(), u64::MAX)
                .unwrap()
                .files_hashed,
            0
        );

        write(&nas.path().join("c.DNG"), b"charlie");
        write(&b, b"bravo-changed");
        filetime::set_file_mtime(&b, filetime::FileTime::from_unix_time(1_700_000_000, 0)).unwrap();
        let third = index.refresh_walk(&roots).unwrap();
        assert_eq!((third.newly_indexed, third.changed), (1, 1));
        let rehash = index.hash_pending(&[], &BTreeSet::new(), u64::MAX).unwrap();
        assert_eq!(rehash.files_hashed, 2);
        assert_eq!(
            index.lookup_path(&b).unwrap().unwrap().sha256.unwrap(),
            sha(b"bravo-changed")
        );
    }

    #[test]
    fn vanished_files_leave_the_index_only_after_a_clean_walk_and_nas_is_untouched() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let a = nas.path().join("a.DNG");
        write(&a, b"alpha");
        write(&nas.path().join("keep.DNG"), b"keep");
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        let roots = [nas.path().to_path_buf()];
        index.refresh_walk(&roots).unwrap();
        fs::remove_file(&a).unwrap();
        let report = index.refresh_walk(&roots).unwrap();
        assert_eq!(report.removed, 1);
        assert!(nas.path().join("keep.DNG").exists());
        assert!(index.lookup_path(&a).unwrap().is_none());
    }

    #[test]
    fn unreachable_root_fails_and_keeps_existing_rows() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        write(&nas.path().join("a.DNG"), b"alpha");
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        index.refresh_walk(&[nas.path().to_path_buf()]).unwrap();
        let completed = index.status().unwrap().last_walk_completed_unix_seconds;
        assert!(index.refresh_walk(&[nas.path().join("unmounted")]).is_err());
        let status = index.status().unwrap();
        assert_eq!(status.files, 1);
        assert_eq!(status.last_walk_completed_unix_seconds, completed);
    }

    #[test]
    fn hashing_prioritises_download_root_then_candidate_sizes_within_budget() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let prio = nas.path().join("iCloud");
        write(&prio.join("p.DNG"), b"1234567890");
        write(&nas.path().join("other/candidate.DNG"), b"abcde");
        write(&nas.path().join("other/rest.bin"), b"zzzzzzzzzzzzzzzzzzzz");
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        index.refresh_walk(&[nas.path().to_path_buf()]).unwrap();
        let sizes = BTreeSet::from([5u64]);
        let report = index
            .hash_pending(std::slice::from_ref(&prio), &sizes, 11)
            .unwrap();
        assert_eq!(report.files_hashed, 2);
        assert!(
            index
                .lookup_path(&prio.join("p.DNG"))
                .unwrap()
                .unwrap()
                .sha256
                .is_some()
        );
        assert!(
            index
                .lookup_path(&nas.path().join("other/candidate.DNG"))
                .unwrap()
                .unwrap()
                .sha256
                .is_some()
        );
        assert!(
            index
                .lookup_path(&nas.path().join("other/rest.bin"))
                .unwrap()
                .unwrap()
                .sha256
                .is_none()
        );
    }

    #[test]
    fn find_by_content_returns_exact_copies_anywhere_and_verdicts_flag_conflicts() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let icloud = nas.path().join("iCloud/PrimarySync/IMG_1.DNG");
        let camera = nas.path().join("Pictures/RAW/IMG_1.DNG");
        let other = nas.path().join("Pictures/RAW/IMG_2.DNG");
        write(&icloud, b"same-bytes");
        write(&camera, b"same-bytes");
        write(&other, b"diff-bytes");
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        index.refresh_walk(&[nas.path().to_path_buf()]).unwrap();
        index.hash_pending(&[], &BTreeSet::new(), u64::MAX).unwrap();
        let copies = index.find_by_content(10, &sha(b"same-bytes")).unwrap();
        assert_eq!(copies.len(), 2);
        assert_eq!(index.find_by_size(10).unwrap().len(), 3);
        assert!(copies.iter().all(reverify_exact_copy));
        assert_eq!(
            index.verdict(&icloud, 10, &sha(b"same-bytes")).unwrap(),
            PathVerdict::Exact
        );
        assert_eq!(
            index.verdict(&other, 10, &sha(b"same-bytes")).unwrap(),
            PathVerdict::Conflict
        );
        assert_eq!(
            index
                .verdict(&nas.path().join("missing.DNG"), 10, &sha(b"same-bytes"))
                .unwrap(),
            PathVerdict::Unindexed
        );
    }

    #[test]
    fn reverify_fails_when_the_file_changed_after_indexing() {
        let nas = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let a = nas.path().join("a.DNG");
        write(&a, b"original!!");
        let index = NasIndex::open(&db.path().join("i.sqlite3")).unwrap();
        index.refresh_walk(&[nas.path().to_path_buf()]).unwrap();
        index.hash_pending(&[], &BTreeSet::new(), u64::MAX).unwrap();
        let row = index.lookup_path(&a).unwrap().unwrap();
        fs::write(&a, b"tampered!!").unwrap();
        filetime::set_file_mtime(
            &a,
            filetime::FileTime::from_unix_time(
                row.mtime_nanos / 1_000_000_000,
                (row.mtime_nanos % 1_000_000_000) as u32,
            ),
        )
        .unwrap();
        assert!(!reverify_exact_copy(&row));
        assert_eq!(
            index.verdict(&a, 10, &sha(b"original!!")).unwrap(),
            PathVerdict::Exact
        );
    }
}
