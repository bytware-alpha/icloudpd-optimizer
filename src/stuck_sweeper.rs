//! Stuck-photo sweeper: no photo may sit in a non-terminal state forever.
//!
//! Every photo either keeps making progress, is re-checked on a bounded
//! backoff schedule, or reaches an explicit terminal state with a reason.
//! A photo is "stuck" when it has not changed state for a while (its
//! `updated_at` is old). The sweeper then does one of three things:
//!
//! - **Recheck**: archive the earlier pass's proofs and send the photo back
//!   through a fresh full re-resolve (`NoAction` pending fingerprint
//!   classification, then the normal re-admit). Only for photos with no
//!   confirmed upload/readback/mirror/delete step, so nothing is uploaded or
//!   deleted twice.
//! - **CountOnly**: the photo already has a confirmed remote step. The normal
//!   pipeline keeps owning it (it never re-sends a delete); the sweeper only
//!   counts the round so the schedule can escalate.
//! - **Terminal**: after `SWEEP_ATTEMPT_CAP` rounds the photo is parked as
//!   `NoAction` with a `stuck_terminal` proof that names the reason. Its RAW
//!   stays in iCloud, nothing is deleted, and it is never re-admitted again.
//!
//! The sweeper never deletes, never mints a delete token, and never touches a
//! `Deleted` or `DeleteApproved` photo (an approved delete has its own
//! reconcile path that must decide the outcome).

use serde_json::{Value, json};

use crate::manifest::{AssetRecord, Manifest, State};
use crate::reresolve::{
    FingerprintLookup, RAW_GONE_PROOF, RAW_PRESENT_PROOF, RECHECK_ATTEMPT_CAP,
    STUCK_TERMINAL_PROOF, ZoneFingerprintIndex, archive_proofs, has_confirmed_remote_effect,
    has_unknown_remote_effect, mark_raw_gone_after_complete_scan, nas_sha_and_size,
    reresolve_attempts,
};

/// Proof counting sweeper rounds for one photo.
pub const STUCK_SWEEP_PROOF: &str = "stuck_sweep";
/// Rounds before a still-stuck photo is parked with a reason.
pub const SWEEP_ATTEMPT_CAP: u32 = 3;
/// Idle time before a parked photo (needs review, failed, blocked) is swept.
pub const PARKED_STUCK_AFTER_SECONDS: u64 = 6 * 60 * 60;
/// Idle time before a photo that should be moving is swept. Far longer than
/// any queue wait, so a photo that is merely waiting its turn is left alone.
pub const RUNNABLE_STUCK_AFTER_SECONDS: u64 = 24 * 60 * 60;
/// Per-scan cap, so one scan never churns the whole backlog.
pub const MAX_SWEEPS_PER_SCAN: usize = 64;

/// Proofs archived (to `prior_<name>`) when a photo is sent back to resolve.
const RESTART_ARCHIVE: [&str; 14] = [
    "conversion",
    "conversion_performance",
    "heic",
    "original_asset",
    "original_asset_resolution",
    "delete_eligibility",
    "delete_approval",
    "upload_effect_unknown",
    "shared_move_effect_unknown",
    "operation_hold",
    "raw_present_fingerprint",
    "single_asset_check_hold",
    "failure_review",
    "failures_cleared_by_recheck",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Not stuck, or not the sweeper's to handle.
    Leave,
    /// Send back through a fresh full re-resolve.
    Recheck,
    /// Count the round; the normal pipeline keeps owning the photo.
    CountOnly,
    /// Park with an explicit reason.
    Terminal { reason: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Parked,
    Runnable,
}

/// Seconds since the epoch of the record's last change, from `updated_at`.
pub fn last_transition_unix_seconds(record: &AssetRecord) -> Option<u64> {
    let seconds = record.updated_at.split('.').next()?;
    seconds.trim_end_matches('Z').parse::<u64>().ok()
}

pub fn sweep_attempts(record: &AssetRecord) -> u32 {
    record
        .proofs
        .get(STUCK_SWEEP_PROOF)
        .and_then(|proof| proof.get("attempts"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(u64::from(u32::MAX)) as u32
}

fn native_raw_conversion(record: &AssetRecord) -> bool {
    record
        .proofs
        .get("conversion")
        .and_then(|conversion| conversion.get("source_binding"))
        .is_some_and(|binding| {
            binding.as_str() == Some("native_raw") || binding.get("native_raw").is_some()
        })
}

fn kind(record: &AssetRecord) -> Option<Kind> {
    match record.state {
        State::NeedsReview | State::Failed => Some(Kind::Parked),
        State::NasVerified
        | State::Converted
        | State::ConversionVerified
        | State::UploadVerified
        | State::DeleteEligible => {
            // A photo the lifecycle will never pick up is parked, not queued.
            if record.proofs.contains_key("operation_hold") || native_raw_conversion(record) {
                Some(Kind::Parked)
            } else {
                Some(Kind::Runnable)
            }
        }
        // Discovered is owned by discovery; DeleteApproved by the delete
        // reconcile; Deleted and NoAction are settled.
        State::Discovered | State::DeleteApproved | State::Deleted | State::NoAction => None,
    }
}

/// Idle seconds required before round `attempts + 1`: parked photos 6h, 12h,
/// 24h then 24h; runnable photos 24h then 48h. Bounded, so it always ends.
pub fn threshold_seconds(parked: bool, attempts: u32) -> u64 {
    if parked {
        PARKED_STUCK_AFTER_SECONDS << attempts.min(2)
    } else {
        RUNNABLE_STUCK_AFTER_SECONDS << attempts.min(1)
    }
}

/// Short machine-readable reason a still-stuck photo is parked.
pub fn terminal_reason(record: &AssetRecord) -> (String, String) {
    let detail = |text: &str| text.chars().take(160).collect::<String>();
    if record.proofs.contains_key("operation_hold") {
        return (
            "uncertain_remote_operation_unreconciled".to_string(),
            String::new(),
        );
    }
    if has_unknown_remote_effect(record) {
        return (
            "remote_effect_unknown_unreconciled".to_string(),
            String::new(),
        );
    }
    if let Some(failure) = record.failures.last() {
        let code = match failure.stage.as_str() {
            "heic_verify" => "heic_verification_failed".to_string(),
            "conversion" => "conversion_failed".to_string(),
            "original_asset_resolve" => "original_asset_resolution_failed".to_string(),
            "delete_recently_deleted" => "delete_outcome_unconfirmed_raw_kept".to_string(),
            "local_mirror" => "local_mirror_failed".to_string(),
            other => format!("{other}_failed"),
        };
        return (code, detail(&failure.message));
    }
    if let Some(disposition) = record
        .proofs
        .get("original_asset_resolution")
        .and_then(|resolution| resolution.get("disposition"))
        .and_then(Value::as_str)
    {
        return (format!("resolution_{disposition}"), String::new());
    }
    (
        format!("no_progress_in_{}", record.state.as_str()),
        String::new(),
    )
}

/// Decide what to do with one record at `now_unix_seconds`.
pub fn decide(record: &AssetRecord, now_unix_seconds: u64) -> Verdict {
    if record.proofs.contains_key(STUCK_TERMINAL_PROOF) {
        return Verdict::Leave;
    }
    // A photo the sweeper sent back is `NoAction` until classification and
    // re-admit move it on. If those attempts are used up it would sit there,
    // so it is parked with the reason.
    if record.state == State::NoAction {
        let swept = record.proofs.contains_key(STUCK_SWEEP_PROOF);
        let idle = last_transition_unix_seconds(record)
            .is_some_and(|at| now_unix_seconds.saturating_sub(at) >= PARKED_STUCK_AFTER_SECONDS);
        let exhausted = reresolve_attempts(record) >= RECHECK_ATTEMPT_CAP;
        if swept && idle && exhausted && !record.proofs.contains_key(RAW_GONE_PROOF) {
            let (reason, _) = terminal_reason(record);
            return Verdict::Terminal { reason };
        }
        return Verdict::Leave;
    }
    let Some(kind) = kind(record) else {
        return Verdict::Leave;
    };
    let Some(changed_at) = last_transition_unix_seconds(record) else {
        return Verdict::Leave;
    };
    let attempts = sweep_attempts(record);
    let idle = now_unix_seconds.saturating_sub(changed_at);
    if idle < threshold_seconds(kind == Kind::Parked, attempts) {
        return Verdict::Leave;
    }
    if attempts >= SWEEP_ATTEMPT_CAP {
        let (reason, _) = terminal_reason(record);
        return Verdict::Terminal { reason };
    }
    if has_confirmed_remote_effect(record) || nas_sha_and_size(record).is_none() {
        return Verdict::CountOnly;
    }
    Verdict::Recheck
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SweepSummary {
    /// Proven gone from iCloud by a complete fresh index (nothing deleted).
    pub raw_gone: Vec<String>,
    pub rechecked: Vec<String>,
    pub counted: Vec<String>,
    /// (asset id, reason)
    pub terminal: Vec<(String, String)>,
}

impl SweepSummary {
    pub fn changed(&self) -> bool {
        !self.raw_gone.is_empty()
            || !self.rechecked.is_empty()
            || !self.counted.is_empty()
            || !self.terminal.is_empty()
    }
}

fn bump_sweep(record: &mut AssetRecord, now_unix_seconds: u64, action: &str) {
    let attempts = sweep_attempts(record).saturating_add(1);
    record.proofs.insert(
        STUCK_SWEEP_PROOF.to_string(),
        json!({
            "schema_version": 1,
            "attempts": attempts,
            "last_action": action,
            "last_swept_at_unix_seconds": now_unix_seconds,
            "from_state": record.state.as_str(),
        }),
    );
    record.updated_at = crate::manifest::current_timestamp();
}

fn settle_if_raw_gone(
    manifest: &mut Manifest,
    index: Option<&ZoneFingerprintIndex>,
    asset_id: &str,
    now_unix_seconds: u64,
) -> bool {
    let Some(index) = index.filter(|index| index.complete) else {
        return false;
    };
    let Some((sha, size)) = manifest.get(asset_id).ok().and_then(nas_sha_and_size) else {
        return false;
    };
    matches!(
        index.lookup_raw(&sha, size),
        FingerprintLookup::RawGone { .. } | FingerprintLookup::Absent
    ) && mark_raw_gone_after_complete_scan(manifest, asset_id, index, &sha, size, now_unix_seconds)
        .is_ok()
}

/// Sweep up to `max` stuck photos. Local and read-only toward iCloud: it only
/// edits manifest records. Never produces a delete. When a complete, fresh
/// zone index proves the RAW is no longer in iCloud, a stuck photo is settled
/// as raw-gone instead (the same proof the NoAction classification uses).
pub fn sweep_manifest(
    manifest: &mut Manifest,
    index: Option<&ZoneFingerprintIndex>,
    now_unix_seconds: u64,
    max: usize,
) -> SweepSummary {
    let mut work: Vec<(String, Verdict)> = manifest
        .records()
        .values()
        .filter_map(|record| match decide(record, now_unix_seconds) {
            Verdict::Leave => None,
            verdict => Some((record.asset_id.clone(), verdict)),
        })
        .collect();
    // Terminal parks are cheap and final; do them first.
    work.sort_by_key(|(_, verdict)| !matches!(verdict, Verdict::Terminal { .. }));
    let mut summary = SweepSummary::default();
    for (asset_id, verdict) in work.into_iter().take(max) {
        if matches!(verdict, Verdict::CountOnly | Verdict::Terminal { .. })
            && settle_if_raw_gone(manifest, index, &asset_id, now_unix_seconds)
        {
            summary.raw_gone.push(asset_id);
            continue;
        }
        let Some(record) = manifest.records_mut_for_reresolve(&asset_id) else {
            continue;
        };
        match verdict {
            Verdict::Leave => {}
            Verdict::CountOnly => {
                bump_sweep(record, now_unix_seconds, "count_only");
                summary.counted.push(asset_id);
            }
            Verdict::Recheck => {
                // Defense in depth: the verdict already excludes these.
                if has_confirmed_remote_effect(record) {
                    continue;
                }
                bump_sweep(record, now_unix_seconds, "recheck");
                archive_proofs(record, &RESTART_ARCHIVE);
                if !record.failures.is_empty() {
                    let failures = serde_json::to_value(&record.failures).unwrap_or(Value::Null);
                    record.proofs.insert("prior_failures".to_string(), failures);
                    record.failures.clear();
                }
                // Back to fresh classification against the zone index, then
                // the normal re-admit. NoAction without RAW_PRESENT/RAW_GONE
                // is exactly "needs classifying".
                record.proofs.remove(RAW_PRESENT_PROOF);
                record.state = State::NoAction;
                summary.rechecked.push(asset_id);
            }
            Verdict::Terminal { reason } => {
                if matches!(record.state, State::Deleted | State::DeleteApproved) {
                    continue;
                }
                let (_, detail) = terminal_reason(record);
                let from_state = record.state.as_str();
                let attempts = sweep_attempts(record);
                record.proofs.insert(
                    STUCK_TERMINAL_PROOF.to_string(),
                    json!({
                        "schema_version": 1,
                        "reason": reason,
                        "detail": detail,
                        "from_state": from_state,
                        "attempts": attempts,
                        "marked_at_unix_seconds": now_unix_seconds,
                        "raw_kept_in_icloud": true,
                    }),
                );
                record.state = State::NoAction;
                record.updated_at = crate::manifest::current_timestamp();
                summary.terminal.push((asset_id, reason));
            }
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::FailureRecord;
    use std::path::PathBuf;

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
    const HOUR: u64 = 3600;

    fn rec(id: &str, state: State, idle_hours: u64) -> AssetRecord {
        let mut record = AssetRecord::new(id.to_string(), PathBuf::from(format!("/n/{id}.DNG")));
        record.state = state;
        record.updated_at = format!("{}.000000000Z", now() - idle_hours * HOUR);
        record.proofs.insert(
            "nas".to_string(),
            json!({"sha256": "ab", "size_bytes": 10, "relative_path": "x.DNG"}),
        );
        record
    }

    fn failure(stage: &str, message: &str) -> FailureRecord {
        serde_json::from_value(json!({
            "stage": stage,
            "message": message,
            "recorded_at": "1.000000000Z"
        }))
        .unwrap()
    }

    #[test]
    fn recent_and_waiting_photos_are_left_alone() {
        assert_eq!(
            decide(&rec("a", State::NeedsReview, 2), now()),
            Verdict::Leave
        );
        // A runnable photo waiting its turn in the queue is not stuck at 12h.
        assert_eq!(
            decide(&rec("b", State::ConversionVerified, 12), now()),
            Verdict::Leave
        );
        assert_eq!(
            decide(&rec("c", State::NasVerified, 5), now()),
            Verdict::Leave
        );
    }

    #[test]
    fn settled_and_delete_owned_states_are_never_swept() {
        for state in [State::Deleted, State::DeleteApproved, State::Discovered] {
            assert_eq!(decide(&rec("x", state, 1000), now()), Verdict::Leave);
        }
        // Plain NoAction (raw gone, coexistence, ...) is settled.
        assert_eq!(
            decide(&rec("n", State::NoAction, 1000), now()),
            Verdict::Leave
        );
    }

    #[test]
    fn parked_and_blocked_photos_are_rechecked_after_six_hours() {
        assert_eq!(
            decide(&rec("a", State::NeedsReview, 7), now()),
            Verdict::Recheck
        );
        assert_eq!(decide(&rec("f", State::Failed, 7), now()), Verdict::Recheck);
        let mut native = rec("n", State::ConversionVerified, 7);
        native.proofs.insert(
            "conversion".to_string(),
            json!({"source_binding": "native_raw"}),
        );
        native
            .proofs
            .insert("upload_effect_unknown".to_string(), json!({}));
        assert_eq!(decide(&native, now()), Verdict::Recheck);
    }

    #[test]
    fn runnable_photo_is_rechecked_only_after_a_day() {
        assert_eq!(
            decide(&rec("r", State::ConversionVerified, 30), now()),
            Verdict::Recheck
        );
    }

    #[test]
    fn confirmed_remote_effect_is_never_sent_back() {
        for proof in ["upload", "remote_readback", "delete_eligibility", "delete"] {
            let mut record = rec("u", State::NeedsReview, 100);
            record.proofs.insert(proof.to_string(), json!({}));
            assert_eq!(decide(&record, now()), Verdict::CountOnly, "{proof}");
        }
        let mut manifest = Manifest::new();
        let mut record = rec("u", State::DeleteEligible, 100);
        record
            .proofs
            .insert("delete_eligibility".to_string(), json!({}));
        record.proofs.insert("upload".to_string(), json!({}));
        manifest.upsert(record);
        let summary = sweep_manifest(&mut manifest, None, now(), 10);
        assert_eq!(summary.counted, vec!["u".to_string()]);
        let kept = manifest.get("u").unwrap();
        assert_eq!(kept.state, State::DeleteEligible, "state is left alone");
        assert!(kept.proofs.contains_key("upload"));
        assert_eq!(sweep_attempts(kept), 1);
    }

    #[test]
    fn recheck_archives_old_pass_and_sends_photo_back_to_classification() {
        let mut manifest = Manifest::new();
        let mut record = rec("a", State::NeedsReview, 7);
        for key in [
            "conversion",
            "conversion_performance",
            "heic",
            "original_asset_resolution",
            "single_asset_check_hold",
            "raw_present_fingerprint",
        ] {
            record.proofs.insert(key.to_string(), json!({"k": key}));
        }
        record
            .failures
            .push(failure("heic_verify", "HEIC verification failed"));
        manifest.upsert(record);
        let summary = sweep_manifest(&mut manifest, None, now(), 10);
        assert_eq!(summary.rechecked, vec!["a".to_string()]);
        let swept = manifest.get("a").unwrap();
        assert_eq!(swept.state, State::NoAction);
        assert!(swept.failures.is_empty());
        for key in [
            "conversion",
            "conversion_performance",
            "heic",
            "single_asset_check_hold",
        ] {
            assert!(!swept.proofs.contains_key(key), "{key}");
        }
        assert!(swept.proofs.contains_key("prior_conversion"));
        assert!(swept.proofs.contains_key("prior_failures"));
        assert!(!swept.proofs.contains_key(RAW_PRESENT_PROOF));
        assert!(crate::reresolve::no_action_needs_classification(swept));
        assert_eq!(sweep_attempts(swept), 1);
        // Idempotent right after: nothing is idle for 6 hours again.
        assert!(!sweep_manifest(&mut manifest, None, now(), 10).changed());
    }

    #[test]
    fn schedule_backs_off_then_parks_with_a_reason() {
        let mut record = rec("a", State::NeedsReview, 7);
        record
            .failures
            .push(failure("heic_verify", "visual_content_ok failed"));
        assert_eq!(decide(&record, now()), Verdict::Recheck);
        // After one round the next needs 12h idle, then 24h.
        record
            .proofs
            .insert(STUCK_SWEEP_PROOF.to_string(), json!({"attempts": 1}));
        assert_eq!(decide(&record, now()), Verdict::Leave, "7h < 12h");
        record.updated_at = format!("{}.000000000Z", now() - 13 * HOUR);
        assert_eq!(decide(&record, now()), Verdict::Recheck);
        record
            .proofs
            .insert(STUCK_SWEEP_PROOF.to_string(), json!({"attempts": 2}));
        record.updated_at = format!("{}.000000000Z", now() - 20 * HOUR);
        assert_eq!(decide(&record, now()), Verdict::Leave, "20h < 24h");
        record.updated_at = format!("{}.000000000Z", now() - 25 * HOUR);
        assert_eq!(decide(&record, now()), Verdict::Recheck);
        record
            .proofs
            .insert(STUCK_SWEEP_PROOF.to_string(), json!({"attempts": 3}));
        assert_eq!(
            decide(&record, now()),
            Verdict::Terminal {
                reason: "heic_verification_failed".to_string()
            }
        );
    }

    #[test]
    fn terminal_keeps_raw_and_blocks_readmit() {
        let mut manifest = Manifest::new();
        let mut record = rec("t", State::DeleteEligible, 100);
        record.proofs.insert("upload".to_string(), json!({}));
        record
            .proofs
            .insert(STUCK_SWEEP_PROOF.to_string(), json!({"attempts": 3}));
        manifest.upsert(record);
        let summary = sweep_manifest(&mut manifest, None, now(), 10);
        assert_eq!(summary.terminal.len(), 1);
        let parked = manifest.get("t").unwrap();
        assert_eq!(parked.state, State::NoAction);
        let proof = &parked.proofs[STUCK_TERMINAL_PROOF];
        assert_eq!(proof["reason"], "no_progress_in_delete_eligible");
        assert_eq!(proof["from_state"], "delete_eligible");
        assert_eq!(proof["raw_kept_in_icloud"], true);
        assert!(crate::reresolve::admission_reason(parked).is_none());
        // Classification may still prove the RAW gone later, but a RAW-present
        // classification can never re-admit a parked photo.
        let mut with_present = parked.clone();
        with_present
            .proofs
            .insert(RAW_PRESENT_PROOF.to_string(), json!({}));
        manifest.upsert(with_present);
        assert!(crate::reresolve::select_readmit_batch(&manifest, 10, u64::MAX).is_empty());
        assert!(!sweep_manifest(&mut manifest, None, now() + 1000 * HOUR, 10).changed());
    }

    #[test]
    fn unknown_remote_effect_has_a_named_terminal_reason() {
        let mut hold = rec("h", State::ConversionVerified, 100);
        hold.proofs.insert("operation_hold".to_string(), json!({}));
        assert_eq!(
            terminal_reason(&hold).0,
            "uncertain_remote_operation_unreconciled"
        );
        let mut unknown = rec("u", State::ConversionVerified, 100);
        unknown
            .proofs
            .insert("shared_move_effect_unknown".to_string(), json!({}));
        assert_eq!(
            terminal_reason(&unknown).0,
            "remote_effect_unknown_unreconciled"
        );
        let mut review = rec("r", State::NeedsReview, 100);
        review.proofs.insert(
            "original_asset_resolution".to_string(),
            json!({"disposition": "raw_hash_mismatch"}),
        );
        assert_eq!(terminal_reason(&review).0, "resolution_raw_hash_mismatch");
    }

    #[test]
    fn recheck_with_exhausted_readmit_parks_instead_of_sitting_in_no_action() {
        let mut record = rec("e", State::NoAction, 8);
        record
            .proofs
            .insert(STUCK_SWEEP_PROOF.to_string(), json!({"attempts": 1}));
        record.proofs.insert(
            crate::reresolve::RERESOLVE_ADMISSION_PROOF.to_string(),
            json!({"attempts": 3}),
        );
        assert!(matches!(decide(&record, now()), Verdict::Terminal { .. }));
        // A raw-gone photo is settled and stays put.
        record.proofs.insert(RAW_GONE_PROOF.to_string(), json!({}));
        assert_eq!(decide(&record, now()), Verdict::Leave);
    }

    /// Progress property: whatever stuck state a photo is in, repeated
    /// sweeps over time always end in a terminal state or a state the
    /// pipeline owns, within a bounded number of rounds.
    #[test]
    fn every_stuck_photo_reaches_terminal_within_bounded_time() {
        let starts: Vec<AssetRecord> = vec![
            rec("needs_review", State::NeedsReview, 7),
            rec("failed", State::Failed, 7),
            rec("nas_verified", State::NasVerified, 30),
            rec("conversion_verified", State::ConversionVerified, 30),
            {
                let mut r = rec("delete_eligible", State::DeleteEligible, 30);
                r.proofs.insert("upload".to_string(), json!({}));
                r
            },
            {
                let mut r = rec("effect_unknown", State::ConversionVerified, 30);
                r.proofs
                    .insert("upload_effect_unknown".to_string(), json!({}));
                r
            },
        ];
        for start in starts {
            let id = start.asset_id.clone();
            let mut manifest = Manifest::new();
            manifest.upsert(start);
            let mut now = now();
            let mut terminal = false;
            for _ in 0..400 {
                let summary = sweep_manifest(&mut manifest, None, now, MAX_SWEEPS_PER_SCAN);
                if !summary.terminal.is_empty() {
                    terminal = true;
                    break;
                }
                // A rechecked photo is stuck again (re-admit exhausted or the
                // same failure), so it is idle again; time passes 1h a scan.
                // The state the sweeper left may be NoAction pending
                // re-admit: model re-admit giving up, as its cap eventually does.
                if summary.changed() {
                    // The sweeper stamps real time; the simulation owns the clock.
                    let mut stamped = manifest.get(&id).unwrap().clone();
                    stamped.updated_at = format!("{now}.000000000Z");
                    manifest.upsert(stamped);
                }
                let record = manifest.get(&id).unwrap();
                if record.state == State::NoAction
                    && record.proofs.contains_key(STUCK_SWEEP_PROOF)
                    && !record.proofs.contains_key(STUCK_TERMINAL_PROOF)
                {
                    let mut again = record.clone();
                    if sweep_attempts(&again) < SWEEP_ATTEMPT_CAP {
                        // Re-admit succeeded and the photo got stuck again.
                        again.state = State::NeedsReview;
                        again.updated_at = format!("{now}.000000000Z");
                    } else {
                        again.proofs.insert(
                            crate::reresolve::RERESOLVE_ADMISSION_PROOF.to_string(),
                            json!({"attempts": 3}),
                        );
                    }
                    manifest.upsert(again);
                }
                now += HOUR;
            }
            assert!(terminal, "{id} never reached a terminal state");
            let parked = manifest.get(&id).unwrap();
            assert_eq!(parked.state, State::NoAction);
            assert!(parked.proofs[STUCK_TERMINAL_PROOF]["reason"].is_string());
        }
    }

    #[test]
    fn complete_index_that_lacks_the_raw_settles_it_as_raw_gone_without_a_delete() {
        let index = ZoneFingerprintIndex::new_complete(Vec::new());
        let mut manifest = Manifest::new();
        let mut unknown_delete = rec("gone", State::NeedsReview, 100);
        unknown_delete
            .proofs
            .insert("upload".to_string(), json!({}));
        unknown_delete.failures.push(failure(
            "delete_recently_deleted",
            "CloudKit delete lookup returned no confirmed asset",
        ));
        manifest.upsert(unknown_delete);
        // A delete-eligible photo is never settled this way.
        let mut eligible = rec("eligible", State::DeleteEligible, 100);
        eligible.proofs.insert("upload".to_string(), json!({}));
        eligible
            .proofs
            .insert("delete_eligibility".to_string(), json!({}));
        manifest.upsert(eligible);
        let summary = sweep_manifest(&mut manifest, Some(&index), now(), 10);
        assert_eq!(summary.raw_gone, vec!["gone".to_string()]);
        let gone = manifest.get("gone").unwrap();
        assert_eq!(gone.state, State::NoAction);
        assert!(gone.proofs.contains_key(RAW_GONE_PROOF));
        assert!(!gone.proofs.contains_key("delete"));
        assert_eq!(
            manifest.get("eligible").unwrap().state,
            State::DeleteEligible
        );
        // An incomplete index proves nothing.
        let mut partial = ZoneFingerprintIndex::new_complete(Vec::new());
        partial.complete = false;
        let mut manifest = Manifest::new();
        let mut review = rec("r", State::NeedsReview, 100);
        review.proofs.insert("upload".to_string(), json!({}));
        manifest.upsert(review);
        let summary = sweep_manifest(&mut manifest, Some(&partial), now(), 10);
        assert!(summary.raw_gone.is_empty());
        assert_eq!(summary.counted, vec!["r".to_string()]);
    }
}
