//! Lend an idle lane's network budget to the other lane.
//!
//! The lending lane (main) publishes a small status file after every scan.
//! It counts as idle only after `IDLE_SCANS_REQUIRED` scans in a row made no
//! progress at all (no discovery, resolve, conversion, upload, readback or
//! delete) and finished without a scan-level failure. Any progress, or any
//! failed scan, makes it busy again at once. The borrowing lane (shared) reads
//! the file and may use the lent slots only while the file is fresh, idle,
//! and its own conflict window is cool (see `conflict_backoff`). Nothing here
//! touches photo state, proofs, or any delete decision.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

pub const SCHEMA_VERSION: u64 = 1;
/// Progress-free scans in a row before a lane lends its budget.
pub const IDLE_SCANS_REQUIRED: u32 = 3;
/// A status older than this is ignored (lender stopped or wedged).
pub const MAX_STATUS_AGE_SECONDS: u64 = 15 * 60;
/// Never lend more than this many network slots.
pub const MAX_LENT_SLOTS: usize = 6;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LaneBudgetStatus {
    pub schema_version: u64,
    pub idle: bool,
    pub idle_scans: u32,
    pub lendable_network_slots: usize,
    pub updated_at_unix_seconds: u64,
}

/// Progress counters from one scan; any non-zero means the lane has work.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScanProgress {
    pub candidates_verified: u64,
    pub originals_resolved: u64,
    pub conversions_completed: u64,
    pub uploads_completed: u64,
    pub remote_readbacks_verified: u64,
    pub originals_deleted: u64,
}

impl ScanProgress {
    pub fn any(&self) -> bool {
        self.candidates_verified
            + self.originals_resolved
            + self.conversions_completed
            + self.uploads_completed
            + self.remote_readbacks_verified
            + self.originals_deleted
            > 0
    }
}

/// `progress` is `None` when the scan failed.
pub fn next_idle_scans(previous: u32, progress: Option<ScanProgress>) -> u32 {
    match progress {
        Some(progress) if !progress.any() => previous.saturating_add(1),
        _ => 0,
    }
}

pub fn status_for(idle_scans: u32, own_network_slots: usize, now: u64) -> LaneBudgetStatus {
    let idle = idle_scans >= IDLE_SCANS_REQUIRED;
    LaneBudgetStatus {
        schema_version: SCHEMA_VERSION,
        idle,
        idle_scans,
        lendable_network_slots: if idle {
            own_network_slots.min(MAX_LENT_SLOTS)
        } else {
            0
        },
        updated_at_unix_seconds: now,
    }
}

pub fn publish(path: &Path, status: &LaneBudgetStatus) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(status).map_err(std::io::Error::other)?)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Slots the borrower may add right now (before the conflict gate).
pub fn borrowable_slots(status: Option<&LaneBudgetStatus>, now: u64) -> usize {
    let Some(status) = status else {
        return 0;
    };
    let fresh = now.saturating_sub(status.updated_at_unix_seconds) <= MAX_STATUS_AGE_SECONDS
        && status.updated_at_unix_seconds <= now.saturating_add(60);
    if status.schema_version != SCHEMA_VERSION || !status.idle || !fresh {
        return 0;
    }
    status.lendable_network_slots.min(MAX_LENT_SLOTS)
}

pub fn read_status(path: &Path) -> Option<LaneBudgetStatus> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle() -> Option<ScanProgress> {
        Some(ScanProgress::default())
    }

    #[test]
    fn idle_needs_consecutive_progress_free_scans() {
        let mut n = 0;
        for _ in 0..IDLE_SCANS_REQUIRED - 1 {
            n = next_idle_scans(n, idle());
            assert!(!status_for(n, 6, 100).idle);
        }
        n = next_idle_scans(n, idle());
        let status = status_for(n, 6, 100);
        assert!(status.idle);
        assert_eq!(status.lendable_network_slots, 6);
    }

    #[test]
    fn any_progress_or_failure_resets_to_busy() {
        let n = next_idle_scans(
            5,
            Some(ScanProgress {
                originals_deleted: 1,
                ..Default::default()
            }),
        );
        assert_eq!(n, 0);
        assert_eq!(next_idle_scans(5, None), 0, "a failed scan is not done");
        assert_eq!(status_for(0, 6, 1).lendable_network_slots, 0);
    }

    #[test]
    fn borrower_ignores_stale_busy_or_future_status() {
        let status = status_for(IDLE_SCANS_REQUIRED, 10, 1_000);
        assert_eq!(borrowable_slots(Some(&status), 1_000), MAX_LENT_SLOTS);
        assert_eq!(
            borrowable_slots(Some(&status), 1_000 + MAX_STATUS_AGE_SECONDS + 1),
            0
        );
        assert_eq!(borrowable_slots(Some(&status), 500), 0, "future-dated");
        assert_eq!(borrowable_slots(Some(&status_for(1, 6, 1_000)), 1_000), 0);
        assert_eq!(borrowable_slots(None, 1_000), 0);
    }

    #[test]
    fn publish_and_read_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lane/main.json");
        let status = status_for(IDLE_SCANS_REQUIRED, 6, 42);
        publish(&path, &status).unwrap();
        assert_eq!(read_status(&path), Some(status));
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(read_status(&path), None);
    }
}
