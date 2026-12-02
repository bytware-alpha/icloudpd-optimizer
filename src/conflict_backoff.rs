//! Adaptive backoff for CloudKit write conflicts (HTTP 409 / OP_LOCK).
//!
//! A rolling window of recent network outcomes on this lane decides how hot
//! iCloud is. When conflicts pile up, the lane runs fewer concurrent network
//! steps and waits a jittered moment before each one; when the window cools,
//! concurrency ramps back. This only shapes *when* new requests start. It
//! never retries or re-sends anything (deletes included), and it never makes
//! a photo eligible for anything: every check still runs unchanged.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Outcomes older than this fall out of the window.
pub const WINDOW_MILLIS: u64 = 15 * 60 * 1000;
/// Too few samples: treat as cool (do not throttle on noise).
pub const MIN_SAMPLES: usize = 12;
/// Enter `Hot` at or above this conflict rate.
pub const HOT_RATE: f64 = 0.35;
/// Enter `Severe` at or above this conflict rate.
pub const SEVERE_RATE: f64 = 0.50;
/// Leave `Hot`/`Severe` only once the rate falls to or below this (hysteresis).
pub const COOL_RATE: f64 = 0.20;
/// Hard cap on retained samples, so a flood cannot grow memory.
const MAX_SAMPLES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictLevel {
    Cool,
    Hot,
    Severe,
}

impl ConflictLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cool => "cool",
            Self::Hot => "hot",
            Self::Severe => "severe",
        }
    }
}

/// True for a CloudKit write-conflict error message.
pub fn is_conflict_text(message: &str) -> bool {
    message.contains("HTTP 409") || message.contains("status 409") || message.contains("OP_LOCK")
}

#[derive(Debug)]
pub struct ConflictWindow {
    samples: VecDeque<(u64, bool)>,
    level: ConflictLevel,
}

impl Default for ConflictWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ConflictWindow {
    pub fn new() -> Self {
        Self {
            samples: VecDeque::new(),
            level: ConflictLevel::Cool,
        }
    }

    pub fn record(&mut self, now_millis: u64, conflict: bool) {
        self.samples.push_back((now_millis, conflict));
        while self.samples.len() > MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.refresh(now_millis);
    }

    fn prune(&mut self, now_millis: u64) {
        let floor = now_millis.saturating_sub(WINDOW_MILLIS);
        while self.samples.front().is_some_and(|(at, _)| *at < floor) {
            self.samples.pop_front();
        }
    }

    /// (conflicts, samples) inside the window.
    pub fn counts(&mut self, now_millis: u64) -> (usize, usize) {
        self.prune(now_millis);
        let conflicts = self.samples.iter().filter(|(_, c)| *c).count();
        (conflicts, self.samples.len())
    }

    pub fn rate(&mut self, now_millis: u64) -> Option<f64> {
        let (conflicts, total) = self.counts(now_millis);
        (total >= MIN_SAMPLES).then(|| conflicts as f64 / total as f64)
    }

    fn refresh(&mut self, now_millis: u64) {
        let Some(rate) = self.rate(now_millis) else {
            self.level = ConflictLevel::Cool;
            return;
        };
        self.level = if rate >= SEVERE_RATE {
            ConflictLevel::Severe
        } else if rate >= HOT_RATE {
            ConflictLevel::Hot
        } else if rate <= COOL_RATE {
            ConflictLevel::Cool
        } else {
            // Between cool and hot: keep the current level, except a severe
            // lane steps down to hot first.
            match self.level {
                ConflictLevel::Severe => ConflictLevel::Hot,
                level => level,
            }
        };
    }

    pub fn level(&mut self, now_millis: u64) -> ConflictLevel {
        self.refresh(now_millis);
        self.level
    }
}

/// Network-stage cap for this lane. Borrowed slots (another lane's idle
/// budget) are only usable while the window is cool, so borrowing can never
/// push the conflict rate up for long: the first hot reading withdraws them.
pub fn effective_network_cap(
    own: usize,
    borrowed: usize,
    level: ConflictLevel,
    hard_max: usize,
) -> usize {
    let own = own.max(1);
    match level {
        ConflictLevel::Cool => own.saturating_add(borrowed).min(hard_max.max(own)).max(1),
        ConflictLevel::Hot => (own * 2 / 3).max(1),
        ConflictLevel::Severe => (own / 3).max(1),
    }
}

/// Jittered wait before starting a network step or delete batch.
/// `unit` is a uniform value in [0, 1).
pub fn jitter_delay(level: ConflictLevel, unit: f64) -> Duration {
    let unit = unit.clamp(0.0, 0.999_999);
    let (low, high) = match level {
        ConflictLevel::Cool => return Duration::ZERO,
        ConflictLevel::Hot => (500u64, 2_500u64),
        ConflictLevel::Severe => (2_000u64, 6_000u64),
    };
    Duration::from_millis(low + ((high - low) as f64 * unit) as u64)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_unit() -> f64 {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let mut word = [0u8; 8];
    word.copy_from_slice(&bytes[..8]);
    (u64::from_le_bytes(word) >> 11) as f64 / (1u64 << 53) as f64
}

/// The two CloudKit write stages that can conflict. Each has its own window,
/// so a high upload conflict rate is never diluted by delete (or other)
/// successes, and the lane reacts to whichever stage is hotter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Upload,
    Delete,
}

#[derive(Debug, Default)]
struct StageWindows {
    upload: ConflictWindow,
    delete: ConflictWindow,
}

impl StageWindows {
    fn window_mut(&mut self, stage: Stage) -> &mut ConflictWindow {
        match stage {
            Stage::Upload => &mut self.upload,
            Stage::Delete => &mut self.delete,
        }
    }

    /// Worst level across stages, with that stage's (conflicts, samples).
    fn worst(&mut self, now: u64) -> (ConflictLevel, usize, usize) {
        let upload = (self.upload.level(now), self.upload.counts(now));
        let delete = (self.delete.level(now), self.delete.counts(now));
        let rank = |level: ConflictLevel| match level {
            ConflictLevel::Cool => 0,
            ConflictLevel::Hot => 1,
            ConflictLevel::Severe => 2,
        };
        let pick = if rank(delete.0) > rank(upload.0) {
            delete
        } else {
            upload
        };
        (pick.0, pick.1.0, pick.1.1)
    }
}

static WINDOWS: OnceLock<Mutex<StageWindows>> = OnceLock::new();

fn windows() -> &'static Mutex<StageWindows> {
    WINDOWS.get_or_init(|| Mutex::new(StageWindows::default()))
}

/// Record one CloudKit upload or delete attempt outcome for this process.
/// Only attempts of the two write stages are samples: readback commits and
/// other follow-up steps are not, so they cannot dilute the rate.
pub fn note_outcome(stage: Stage, conflict: bool) {
    if let Ok(mut windows) = windows().lock() {
        windows.window_mut(stage).record(now_millis(), conflict);
    }
}

/// Record an upload-path error message; only conflicts are counted (other
/// failures say nothing about write contention).
pub fn note_error_text(message: &str) {
    if is_conflict_text(message) {
        note_outcome(Stage::Upload, true);
    }
}

/// Worst stage's (level, conflicts, samples).
pub fn snapshot() -> (ConflictLevel, usize, usize) {
    match windows().lock() {
        Ok(mut windows) => windows.worst(now_millis()),
        Err(_) => (ConflictLevel::Cool, 0, 0),
    }
}

/// Sleep for the jittered delay the current level asks for; returns it.
pub fn pace() -> Duration {
    let (level, _, _) = snapshot();
    let delay = jitter_delay(level, random_unit());
    if !delay.is_zero() {
        std::thread::sleep(delay);
    }
    delay
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill(window: &mut ConflictWindow, start: u64, conflicts: usize, oks: usize) -> u64 {
        let mut t = start;
        for _ in 0..conflicts {
            window.record(t, true);
            t += 1_000;
        }
        for _ in 0..oks {
            window.record(t, false);
            t += 1_000;
        }
        t
    }

    #[test]
    fn conflict_text_matches_409_and_op_lock_only() {
        assert!(is_conflict_text(
            "upload failed: iCloud upload returned HTTP 409 during records_query"
        ));
        assert!(is_conflict_text("serverErrorCode OP_LOCK"));
        assert!(!is_conflict_text("returned HTTP 429 slow down"));
        assert!(!is_conflict_text(
            "network request failed during records_query"
        ));
    }

    #[test]
    fn few_samples_stay_cool() {
        let mut w = ConflictWindow::new();
        let t = fill(&mut w, 0, 5, 0);
        assert_eq!(w.level(t), ConflictLevel::Cool);
    }

    #[test]
    fn hot_and_severe_thresholds_with_hysteresis() {
        let mut w = ConflictWindow::new();
        let t = fill(&mut w, 0, 4, 8); // 33%
        assert_eq!(w.level(t), ConflictLevel::Cool);
        let t = fill(&mut w, t, 2, 0); // 6/14 = 43%
        assert_eq!(w.level(t), ConflictLevel::Hot);
        let t = fill(&mut w, t, 6, 0); // 12/20 = 60%
        assert_eq!(w.level(t), ConflictLevel::Severe);
        let t = fill(&mut w, t, 0, 10); // 12/30 = 40%
        assert_eq!(w.level(t), ConflictLevel::Hot);
        let t = fill(&mut w, t, 0, 12); // 12/42 = 28.6%, between cool and hot
        assert_eq!(w.level(t), ConflictLevel::Hot, "hysteresis keeps hot");
        let t = fill(&mut w, t, 0, 20); // 12/62 = 19%
        assert_eq!(w.level(t), ConflictLevel::Cool);
    }

    #[test]
    fn old_samples_age_out_of_the_window() {
        let mut w = ConflictWindow::new();
        let t = fill(&mut w, 0, 20, 0);
        assert_eq!(w.level(t), ConflictLevel::Severe);
        assert_eq!(w.level(t + WINDOW_MILLIS + 30_000), ConflictLevel::Cool);
        assert_eq!(w.counts(t + WINDOW_MILLIS + 30_000), (0, 0));
    }

    #[test]
    fn borrowed_slots_only_apply_while_cool() {
        assert_eq!(effective_network_cap(6, 6, ConflictLevel::Cool, 12), 12);
        assert_eq!(effective_network_cap(6, 6, ConflictLevel::Cool, 8), 8);
        assert_eq!(effective_network_cap(6, 0, ConflictLevel::Cool, 12), 6);
        assert_eq!(effective_network_cap(6, 6, ConflictLevel::Hot, 12), 4);
        assert_eq!(effective_network_cap(6, 6, ConflictLevel::Severe, 12), 2);
        assert_eq!(effective_network_cap(1, 6, ConflictLevel::Severe, 12), 1);
        assert_eq!(effective_network_cap(0, 0, ConflictLevel::Hot, 12), 1);
    }

    #[test]
    fn jitter_is_zero_when_cool_and_bounded_when_hot() {
        assert_eq!(jitter_delay(ConflictLevel::Cool, 0.5), Duration::ZERO);
        assert_eq!(
            jitter_delay(ConflictLevel::Hot, 0.0),
            Duration::from_millis(500)
        );
        assert!(jitter_delay(ConflictLevel::Hot, 1.0) < Duration::from_millis(2_500));
        assert!(jitter_delay(ConflictLevel::Severe, 0.0) >= Duration::from_millis(2_000));
        assert!(jitter_delay(ConflictLevel::Severe, 0.99) < Duration::from_millis(6_000));
    }

    #[test]
    fn upload_conflicts_are_not_diluted_by_other_stage_successes() {
        // 45% of upload attempts conflict while deletes keep succeeding: the
        // upload window alone decides, so the lane goes hot.
        let mut windows = StageWindows::default();
        let mut t = 0;
        for i in 0..40 {
            windows.window_mut(Stage::Upload).record(t, i % 20 < 9); // 18/40
            t += 1_000;
        }
        for _ in 0..60 {
            windows.window_mut(Stage::Delete).record(t, false);
            t += 1_000;
        }
        let (level, conflicts, samples) = windows.worst(t);
        assert_eq!(level, ConflictLevel::Hot);
        assert_eq!((conflicts, samples), (18, 40));
    }

    #[test]
    fn hotter_stage_wins_and_cool_needs_both_cool() {
        let mut windows = StageWindows::default();
        let mut t = 0;
        for _ in 0..20 {
            windows.window_mut(Stage::Delete).record(t, true);
            t += 1_000;
        }
        for _ in 0..20 {
            windows.window_mut(Stage::Upload).record(t, false);
            t += 1_000;
        }
        assert_eq!(windows.worst(t).0, ConflictLevel::Severe);
        let later = t + WINDOW_MILLIS + 30_000;
        assert_eq!(windows.worst(later).0, ConflictLevel::Cool);
    }

    #[test]
    fn random_unit_is_in_range() {
        for _ in 0..100 {
            let u = random_unit();
            assert!((0.0..1.0).contains(&u));
        }
    }
}
