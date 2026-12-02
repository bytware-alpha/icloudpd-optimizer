//! Read-only operator statistics.
//!
//! Savings come only from persisted per-asset proofs in the state store, never
//! from log guesses. An asset counts as saved only when it is in `deleted`
//! state and carries a `delete` proof with a confirmed Recently Deleted change
//! tag. Verified-but-not-deleted assets are reported separately as pending.
//! Throughput, stage durations and HTTP error counters come from the monitor's
//! structured JSON log lines inside a time window. Nothing here reads or
//! prints session cookies or tokens.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::manifest::{AssetRecord, Manifest, State};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SavingsStats {
    pub confirmed_deleted_assets: u64,
    pub confirmed_original_bytes_deleted: u64,
    pub confirmed_heic_bytes_kept: u64,
    pub confirmed_net_bytes_saved: u64,
    pub pending_assets: u64,
    pub pending_original_bytes: u64,
    pub pending_heic_bytes: u64,
    pub pending_net_bytes: u64,
    pub deleted_without_confirmed_proof: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ManifestStats {
    pub total_assets: u64,
    pub state_counts: BTreeMap<String, u64>,
    pub held_assets: u64,
    pub upload_verified_without_readback: u64,
    pub failure_reason_counts: BTreeMap<String, u64>,
    pub savings: SavingsStats,
    /// Every non-deleted asset, including no_action. This is what remains in iCloud.
    pub left_in_icloud: u64,
    pub left_in_icloud_by_state: BTreeMap<String, u64>,
}

fn proof_u64(record: &AssetRecord, proof: &str, field: &str) -> Option<u64> {
    record.proofs.get(proof)?.get(field)?.as_u64()
}

fn original_bytes(record: &AssetRecord) -> Option<u64> {
    proof_u64(record, "nas", "size_bytes")
        .or_else(|| proof_u64(record, "original_asset", "size_bytes"))
}

fn heic_bytes(record: &AssetRecord) -> Option<u64> {
    proof_u64(record, "heic", "size_bytes")
        .or_else(|| proof_u64(record, "conversion", "size_bytes"))
}

fn has_confirmed_delete(record: &AssetRecord) -> bool {
    record
        .proofs
        .get("delete")
        .and_then(|delete| delete.get("confirmed_deleted_change_tag"))
        .and_then(Value::as_str)
        .is_some_and(|tag| !tag.trim().is_empty())
}

fn has_remote_readback(record: &AssetRecord) -> bool {
    record
        .proofs
        .contains_key(crate::workflow::REMOTE_READBACK_PROOF)
}

pub fn manifest_stats(manifest: &Manifest) -> ManifestStats {
    let mut stats = ManifestStats::default();
    for record in manifest.records().values() {
        stats.total_assets += 1;
        *stats
            .state_counts
            .entry(record.state.as_str().to_string())
            .or_default() += 1;
        if crate::operation_hold::remote_mutation_blocked(record) {
            stats.held_assets += 1;
        }
        if matches!(record.state, State::Failed | State::NeedsReview) {
            let reason = record
                .failures
                .last()
                .map(|failure| match failure.kind {
                    Some(kind) => format!("{}:{kind:?}", failure.stage),
                    None => format!("{}:unclassified", failure.stage),
                })
                .unwrap_or_else(|| format!("{}:no_failure_record", record.state.as_str()));
            *stats.failure_reason_counts.entry(reason).or_default() += 1;
        }
        let (Some(original), Some(heic)) = (original_bytes(record), heic_bytes(record)) else {
            if record.state == State::Deleted {
                stats.savings.deleted_without_confirmed_proof += 1;
            }
            continue;
        };
        match record.state {
            State::Deleted if has_confirmed_delete(record) => {
                stats.savings.confirmed_deleted_assets += 1;
                stats.savings.confirmed_original_bytes_deleted += original;
                stats.savings.confirmed_heic_bytes_kept += heic;
                stats.savings.confirmed_net_bytes_saved += original.saturating_sub(heic);
            }
            State::Deleted => stats.savings.deleted_without_confirmed_proof += 1,
            State::UploadVerified | State::DeleteEligible | State::DeleteApproved => {
                if has_remote_readback(record) {
                    stats.savings.pending_assets += 1;
                    stats.savings.pending_original_bytes += original;
                    stats.savings.pending_heic_bytes += heic;
                    stats.savings.pending_net_bytes += original.saturating_sub(heic);
                } else {
                    stats.upload_verified_without_readback += 1;
                }
            }
            _ => {}
        }
    }
    let leftover = crate::reresolve::left_in_icloud_stats(manifest);
    stats.left_in_icloud = leftover.total;
    stats.left_in_icloud_by_state = leftover.by_state;
    stats
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct StageDuration {
    pub count: u64,
    pub total_millis: u64,
    pub mean_millis: u64,
    pub p50_millis: u64,
    pub p95_millis: u64,
    pub max_millis: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct LogStats {
    pub since_unix_seconds: u64,
    pub first_event_unix_seconds: Option<u64>,
    pub last_event_unix_seconds: Option<u64>,
    pub lines_read: u64,
    pub lines_unparsed: u64,
    pub assets_uploaded: u64,
    pub assets_read_back: u64,
    pub assets_deleted: u64,
    pub uploaded_bytes: u64,
    pub assets_per_hour: f64,
    pub assets_per_day: f64,
    pub uploaded_mb_per_minute: f64,
    pub stage_durations: BTreeMap<String, StageDuration>,
    pub stage_results: BTreeMap<String, BTreeMap<String, u64>>,
    pub http_status_counts: BTreeMap<String, u64>,
    pub error_reason_counts: BTreeMap<String, u64>,
    pub stage_reason_counts: BTreeMap<String, u64>,
    pub delete_pauses: u64,
    pub delete_bytes_saved: u64,
    pub max_worker_slots: u64,
    pub max_network_slots: u64,
    pub max_queue_depth: u64,
    pub last_success_unix_seconds: Option<u64>,
    /// Deletes committed as they happen, so a long delete pass is counted
    /// before its scan finishes.
    pub deletes_committed: u64,
    /// Latest `nas_index_status` fields in the window.
    pub nas_index: Option<Value>,
    pub nas_index_walk_failures: u64,
}

const TRACKED_HTTP: [&str; 7] = ["401", "403", "413", "421", "429", "500", "503"];

/// Totals of `recently_deleted_purged` events, counted once per purged record.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct PurgeTotals {
    pub purged_assets: u64,
    pub purged_bytes: u64,
    pub purged_raw_bytes: u64,
}

/// Sums Recently Deleted purge events, optionally for one library only.
pub fn purge_totals<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    library: Option<&str>,
) -> PurgeTotals {
    let mut seen = BTreeSet::new();
    let mut totals = PurgeTotals::default();
    for line in lines {
        let Ok(event) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        if event.get("event").and_then(Value::as_str) != Some("recently_deleted_purged") {
            continue;
        }
        let fields = event.get("fields").cloned().unwrap_or(Value::Null);
        let event_library = fields.get("library").and_then(Value::as_str).unwrap_or("");
        if library.is_some_and(|wanted| wanted != event_library) {
            continue;
        }
        let record = fields
            .get("record_name")
            .or_else(|| fields.get("asset_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if record.is_empty() || !seen.insert(format!("{event_library}/{record}")) {
            continue;
        }
        totals.purged_assets += 1;
        totals.purged_bytes += fields.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        totals.purged_raw_bytes += fields.get("raw_bytes").and_then(Value::as_u64).unwrap_or(0);
    }
    totals
}

pub fn reason_code(error: &str) -> String {
    let lowered = error.to_ascii_lowercase();
    for code in TRACKED_HTTP {
        if lowered.contains(&format!("http {code}")) {
            return format!("http_{code}");
        }
    }
    let table = [
        (
            "not a current quality verification",
            "historical_conversion_proof",
        ),
        ("tool not found", "conversion_tool_unavailable"),
        ("hash mismatch", "hash_mismatch"),
        ("timed out", "timeout"),
        ("held", "operation_hold"),
        ("could not be decoded", "proof_decode"),
    ];
    for (needle, code) in table {
        if lowered.contains(needle) {
            return code.to_string();
        }
    }
    "other".to_string()
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let index = ((sorted.len() - 1) * pct).div_ceil(100);
    sorted[index.min(sorted.len() - 1)]
}

/// Aggregates monitor JSON log lines at or after `since_unix_seconds`.
/// Lines that are not monitor events are counted and skipped.
pub fn log_stats<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    since_unix_seconds: u64,
) -> LogStats {
    let mut stats = LogStats {
        since_unix_seconds,
        ..LogStats::default()
    };
    let mut durations: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut uploaded = BTreeSet::new();
    let mut read_back = BTreeSet::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        stats.lines_read += 1;
        let Ok(event) = serde_json::from_str::<Value>(line) else {
            stats.lines_unparsed += 1;
            continue;
        };
        let Some(at) = event.get("at_unix_seconds").and_then(Value::as_u64) else {
            stats.lines_unparsed += 1;
            continue;
        };
        if at < since_unix_seconds {
            continue;
        }
        stats.first_event_unix_seconds =
            Some(stats.first_event_unix_seconds.map_or(at, |v| v.min(at)));
        stats.last_event_unix_seconds =
            Some(stats.last_event_unix_seconds.map_or(at, |v| v.max(at)));
        let name = event.get("event").and_then(Value::as_str).unwrap_or("");
        let fields = event.get("fields").cloned().unwrap_or(Value::Null);
        let asset_id = fields
            .get("asset_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(error) = fields.get("error").and_then(Value::as_str) {
            let code = reason_code(error);
            if let Some(status) = code.strip_prefix("http_") {
                *stats
                    .http_status_counts
                    .entry(status.to_string())
                    .or_default() += 1;
            }
            *stats.error_reason_counts.entry(code).or_default() += 1;
        }
        match name {
            "rolling_lifecycle_worker_stage_finished" => {
                let stage = fields
                    .get("stage")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                if let Some(millis) = fields.get("wall_time_millis").and_then(Value::as_u64) {
                    durations.entry(stage.to_string()).or_default().push(millis);
                }
                let changed = fields
                    .get("changed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let result = fields
                    .get("result")
                    .and_then(Value::as_str)
                    .unwrap_or(if changed { "ok" } else { "unchanged" });
                if let Some(code) = fields.get("reason_code").and_then(Value::as_str) {
                    *stats
                        .stage_reason_counts
                        .entry(format!("{stage}:{code}"))
                        .or_default() += 1;
                }
                *stats
                    .stage_results
                    .entry(stage.to_string())
                    .or_default()
                    .entry(result.to_string())
                    .or_default() += 1;
            }
            "conversion_finished" => {
                if let Some(millis) = fields.get("wall_time_millis").and_then(Value::as_u64) {
                    durations
                        .entry("convert_command".to_string())
                        .or_default()
                        .push(millis);
                }
            }
            "upload_finished" if fields.get("uploaded").and_then(Value::as_bool) == Some(true) => {
                if let Some(id) = asset_id
                    && uploaded.insert(id)
                {
                    stats.uploaded_bytes += fields
                        .get("size_bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                }
                stats.last_success_unix_seconds =
                    Some(stats.last_success_unix_seconds.map_or(at, |v| v.max(at)));
            }
            "remote_readback_finished"
                if fields.get("verified").and_then(Value::as_bool) == Some(true) =>
            {
                if let Some(id) = asset_id {
                    read_back.insert(id);
                }
                stats.last_success_unix_seconds =
                    Some(stats.last_success_unix_seconds.map_or(at, |v| v.max(at)));
            }
            "delete_auto_approval_blocked" => {
                let code = fields
                    .get("reason_code")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                *stats
                    .stage_reason_counts
                    .entry(format!("auto_approve:{code}"))
                    .or_default() += 1;
            }
            "delete_paused" => stats.delete_pauses += 1,
            "delete_batch_finished" => {
                stats.delete_bytes_saved += fields
                    .get("bytes_saved")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
            }
            "asset_state_batch_committed"
                if fields.get("proof_stage").and_then(Value::as_str)
                    == Some("delete_execution")
                    && fields.get("state").and_then(Value::as_str) == Some("deleted") =>
            {
                stats.deletes_committed += fields
                    .get("atomic_batch_records")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                stats.last_success_unix_seconds =
                    Some(stats.last_success_unix_seconds.map_or(at, |v| v.max(at)));
            }
            "nas_index_status" => stats.nas_index = Some(fields.clone()),
            "nas_index_walk_failed" => stats.nas_index_walk_failures += 1,
            "scan_finished" => {
                stats.assets_deleted += fields
                    .get("originals_deleted")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
            }
            "rolling_lifecycle_worker_pool_started" => {
                let get = |key: &str| fields.get(key).and_then(Value::as_u64).unwrap_or(0);
                stats.max_worker_slots = stats.max_worker_slots.max(get("worker_slots"));
                stats.max_network_slots = stats.max_network_slots.max(get("network_stage_slots"));
                stats.max_queue_depth = stats.max_queue_depth.max(get("queued_assets"));
            }
            _ => {}
        }
    }
    stats.assets_uploaded = uploaded.len() as u64;
    stats.assets_read_back = read_back.len() as u64;
    stats.assets_deleted = stats.assets_deleted.max(stats.deletes_committed);
    for (stage, mut values) in durations {
        values.sort_unstable();
        let total: u64 = values.iter().sum();
        let count = values.len() as u64;
        stats.stage_durations.insert(
            stage,
            StageDuration {
                count,
                total_millis: total,
                mean_millis: total / count.max(1),
                p50_millis: percentile(&values, 50),
                p95_millis: percentile(&values, 95),
                max_millis: *values.last().unwrap_or(&0),
            },
        );
    }
    if let (Some(first), Some(last)) = (
        stats.first_event_unix_seconds,
        stats.last_event_unix_seconds,
    ) {
        let span = (last.saturating_sub(first)).max(1) as f64;
        stats.assets_per_hour = stats.assets_uploaded as f64 * 3600.0 / span;
        stats.assets_per_day = stats.assets_per_hour * 24.0;
        stats.uploaded_mb_per_minute = stats.uploaded_bytes as f64 / 1_000_000.0 * 60.0 / span;
    }
    stats
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HealthAlert {
    pub code: &'static str,
    pub detail: String,
}

/// Actionable alerts for the health check: auth rejections, throttling,
/// a stall (events still arriving but no success for `stall_after_seconds`),
/// and a failed-stage share above 20% once at least 10 stages ran.
pub fn health_alerts(
    logs: &LogStats,
    now_unix_seconds: u64,
    stall_after_seconds: u64,
) -> Vec<HealthAlert> {
    let mut alerts = Vec::new();
    let count = |code: &str| logs.http_status_counts.get(code).copied().unwrap_or(0);
    let auth = count("401") + count("403");
    if auth > 0 {
        alerts.push(HealthAlert {
            code: "auth_rejected",
            detail: format!(
                "{auth} HTTP 401/403 responses; session needs a person to re-authenticate"
            ),
        });
    }
    let throttled = count("429") + count("503");
    if throttled > 0 {
        alerts.push(HealthAlert {
            code: "throttled",
            detail: format!("{throttled} HTTP 429/503 responses; lower network_concurrency"),
        });
    }
    if let Some(last_event) = logs.last_event_unix_seconds {
        let last_success = logs
            .last_success_unix_seconds
            .unwrap_or(logs.since_unix_seconds);
        if now_unix_seconds.saturating_sub(last_event) <= stall_after_seconds
            && now_unix_seconds.saturating_sub(last_success) > stall_after_seconds
        {
            alerts.push(HealthAlert {
                code: "stalled",
                detail: format!(
                    "monitor is logging but nothing succeeded for {}s",
                    now_unix_seconds.saturating_sub(last_success)
                ),
            });
        }
    }
    if logs.delete_pauses > 0 {
        alerts.push(HealthAlert {
            code: "delete_paused",
            detail: format!(
                "{} delete passes skipped while network was paused",
                logs.delete_pauses
            ),
        });
    }
    let blocked: u64 = logs
        .stage_reason_counts
        .iter()
        .filter(|(key, _)| key.starts_with("auto_approve:"))
        .map(|(_, value)| value)
        .sum();
    if blocked >= 25 {
        alerts.push(HealthAlert {
            code: "gate_failures_spike",
            detail: format!("{blocked} assets failed an auto-approve delete gate in the window"),
        });
    }
    let (mut total, mut failed) = (0u64, 0u64);
    for results in logs.stage_results.values() {
        for (result, value) in results {
            total += value;
            if result == "failed" {
                failed += value;
            }
        }
    }
    if let Some(index) = &logs.nas_index {
        if index.get("stale").and_then(Value::as_bool) == Some(true) {
            let age = index
                .get("walk_age_seconds")
                .and_then(Value::as_u64)
                .map_or("never".to_string(), |age| format!("{age}s ago"));
            alerts.push(HealthAlert {
                code: "nas_index_stale",
                detail: format!("NAS content index last completed a walk {age}"),
            });
        }
        let conflicts = index
            .get("records_conflict")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if conflicts > 0 {
            alerts.push(HealthAlert {
                code: "nas_index_conflict",
                detail: format!("{conflicts} NAS RAWs differ from their proven hash; deletes for them are blocked"),
            });
        }
    }
    if logs.nas_index_walk_failures > 0 {
        alerts.push(HealthAlert {
            code: "nas_index_walk_failed",
            detail: format!(
                "{} NAS index walks failed in the window",
                logs.nas_index_walk_failures
            ),
        });
    }
    if total >= 10 && failed * 5 > total {
        alerts.push(HealthAlert {
            code: "failures_rising",
            detail: format!("{failed} of {total} stage runs failed in the window"),
        });
    }
    alerts
}

/// Parses `24h`, `90m`, `7d` or plain seconds.
pub fn parse_since(value: &str) -> Option<u64> {
    let value = value.trim();
    let (number, unit) = value.split_at(
        value
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(value.len()),
    );
    let number: u64 = number.parse().ok()?;
    let multiplier = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    number.checked_mul(multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(asset_id: &str, state: State, raw: u64, heic: u64) -> AssetRecord {
        let mut record = AssetRecord::new(asset_id, format!("/raw/{asset_id}.DNG"));
        record.state = state;
        record
            .proofs
            .insert("nas".to_string(), json!({"size_bytes": raw}));
        record
            .proofs
            .insert("heic".to_string(), json!({"size_bytes": heic}));
        record
    }

    #[test]
    fn savings_count_only_confirmed_deletes_and_pending_needs_readback() {
        let mut manifest = Manifest::new();
        let mut deleted = record("deleted", State::Deleted, 100, 30);
        deleted.proofs.insert(
            "delete".to_string(),
            json!({"confirmed_deleted_change_tag": "tag-1", "recently_deleted_proof": {}}),
        );
        manifest.upsert_trusted(deleted);
        let mut unconfirmed = record("deleted-unconfirmed", State::Deleted, 500, 50);
        unconfirmed.proofs.insert(
            "delete".to_string(),
            json!({"confirmed_deleted_change_tag": " "}),
        );
        manifest.upsert_trusted(unconfirmed);
        let mut pending = record("pending", State::UploadVerified, 80, 20);
        pending
            .proofs
            .insert("remote_readback".to_string(), json!({}));
        manifest.upsert_trusted(pending);
        manifest.upsert_trusted(record("no-readback", State::UploadVerified, 70, 10));
        manifest.upsert_trusted(record("converted", State::ConversionVerified, 60, 15));

        let stats = manifest_stats(&manifest);
        assert_eq!(stats.savings.confirmed_deleted_assets, 1);
        assert_eq!(stats.savings.confirmed_original_bytes_deleted, 100);
        assert_eq!(stats.savings.confirmed_heic_bytes_kept, 30);
        assert_eq!(stats.savings.confirmed_net_bytes_saved, 70);
        assert_eq!(stats.savings.deleted_without_confirmed_proof, 1);
        assert_eq!(stats.savings.pending_assets, 1);
        assert_eq!(stats.savings.pending_net_bytes, 60);
        assert_eq!(stats.upload_verified_without_readback, 1);
        assert_eq!(stats.total_assets, 5);
        assert_eq!(stats.state_counts["deleted"], 2);
    }

    #[test]
    fn purge_totals_count_each_record_once_per_library() {
        let lines = [
            json!({"event":"recently_deleted_purged","at_unix_seconds":1,"fields":{"library":"main","record_name":"A","bytes":100,"raw_bytes":80}}).to_string(),
            json!({"event":"recently_deleted_purged","at_unix_seconds":2,"fields":{"library":"main","record_name":"A","bytes":100,"raw_bytes":80}}).to_string(),
            json!({"event":"recently_deleted_purged","at_unix_seconds":3,"fields":{"library":"main","record_name":"B","bytes":50,"raw_bytes":40}}).to_string(),
            json!({"event":"recently_deleted_purged","at_unix_seconds":4,"fields":{"library":"shared","record_name":"C","bytes":7,"raw_bytes":5}}).to_string(),
            json!({"event":"recently_deleted_purge_started","at_unix_seconds":5,"fields":{"library":"main","candidates":3}}).to_string(),
            "not json".to_string(),
        ];
        let main = purge_totals(lines.iter().map(String::as_str), Some("main"));
        assert_eq!(
            main,
            PurgeTotals {
                purged_assets: 2,
                purged_bytes: 150,
                purged_raw_bytes: 120
            }
        );
        let shared = purge_totals(lines.iter().map(String::as_str), Some("shared"));
        assert_eq!((shared.purged_assets, shared.purged_bytes), (1, 7));
        let all = purge_totals(lines.iter().map(String::as_str), None);
        assert_eq!(
            (all.purged_assets, all.purged_bytes, all.purged_raw_bytes),
            (3, 157, 125)
        );
    }

    #[test]
    fn heic_larger_than_original_never_produces_negative_savings() {
        let mut manifest = Manifest::new();
        let mut deleted = record("bigger", State::Deleted, 10, 40);
        deleted.proofs.insert(
            "delete".to_string(),
            json!({"confirmed_deleted_change_tag": "t"}),
        );
        manifest.upsert_trusted(deleted);
        let stats = manifest_stats(&manifest);
        assert_eq!(stats.savings.confirmed_net_bytes_saved, 0);
        assert_eq!(stats.savings.confirmed_original_bytes_deleted, 10);
    }

    #[test]
    fn log_stats_window_throughput_durations_and_http_counters() {
        let lines = [
            json!({"event":"upload_finished","at_unix_seconds":50,"fields":{"asset_id":"old","uploaded":true,"size_bytes":999}}).to_string(),
            json!({"event":"rolling_lifecycle_worker_pool_started","at_unix_seconds":100,"fields":{"worker_slots":6,"network_stage_slots":4,"queued_assets":18}}).to_string(),
            json!({"event":"rolling_lifecycle_worker_stage_finished","at_unix_seconds":110,"fields":{"asset_id":"a","stage":"convert_heic","wall_time_millis":2000,"changed":true}}).to_string(),
            json!({"event":"rolling_lifecycle_worker_stage_finished","at_unix_seconds":120,"fields":{"asset_id":"b","stage":"convert_heic","wall_time_millis":4000,"changed":true}}).to_string(),
            json!({"event":"upload_finished","at_unix_seconds":130,"fields":{"asset_id":"a","uploaded":true,"size_bytes":3_000_000}}).to_string(),
            json!({"event":"upload_finished","at_unix_seconds":131,"fields":{"asset_id":"a","uploaded":true,"size_bytes":3_000_000}}).to_string(),
            json!({"event":"upload_finished","at_unix_seconds":140,"fields":{"asset_id":"b","uploaded":false,"error":"iCloud upload returned HTTP 413 during putAsset"}}).to_string(),
            json!({"event":"remote_readback_finished","at_unix_seconds":150,"fields":{"asset_id":"c","verified":false,"error":"CloudKit returned HTTP 401"}}).to_string(),
            json!({"event":"remote_readback_finished","at_unix_seconds":160,"fields":{"asset_id":"a","verified":true,"wall_time_millis":900}}).to_string(),
            json!({"event":"scan_finished","at_unix_seconds":200,"fields":{"originals_deleted":0}}).to_string(),
            "Warning: not json".to_string(),
        ];
        let stats = log_stats(lines.iter().map(String::as_str), 100);
        assert_eq!(stats.assets_uploaded, 1);
        assert_eq!(stats.uploaded_bytes, 3_000_000);
        assert_eq!(stats.assets_read_back, 1);
        assert_eq!(stats.http_status_counts["413"], 1);
        assert_eq!(stats.http_status_counts["401"], 1);
        assert!(!stats.http_status_counts.contains_key("403"));
        assert_eq!(stats.stage_durations["convert_heic"].count, 2);
        assert_eq!(stats.stage_durations["convert_heic"].mean_millis, 3000);
        assert_eq!(stats.stage_durations["convert_heic"].max_millis, 4000);
        assert_eq!(stats.max_worker_slots, 6);
        assert_eq!(stats.max_queue_depth, 18);
        assert_eq!(stats.last_success_unix_seconds, Some(160));
        assert_eq!(stats.lines_unparsed, 1);
        assert_eq!(stats.first_event_unix_seconds, Some(100));
        assert!((stats.assets_per_hour - 36.0).abs() < 1e-9);
        assert!((stats.uploaded_mb_per_minute - 1.8).abs() < 1e-9);
    }

    #[test]
    fn health_alerts_flag_auth_throttle_stall_and_failure_share() {
        let mut logs = LogStats {
            since_unix_seconds: 0,
            last_event_unix_seconds: Some(10_000),
            last_success_unix_seconds: Some(1_000),
            ..LogStats::default()
        };
        logs.http_status_counts.insert("401".to_string(), 1);
        logs.http_status_counts.insert("429".to_string(), 2);
        logs.stage_results.insert(
            "upload_verified_heics".to_string(),
            BTreeMap::from([("ok".to_string(), 7), ("failed".to_string(), 3)]),
        );
        let codes: Vec<_> = health_alerts(&logs, 10_100, 3_600)
            .into_iter()
            .map(|a| a.code)
            .collect();
        assert_eq!(
            codes,
            vec!["auth_rejected", "throttled", "stalled", "failures_rising"]
        );

        let healthy = LogStats {
            last_event_unix_seconds: Some(10_000),
            last_success_unix_seconds: Some(9_900),
            ..LogStats::default()
        };
        assert!(health_alerts(&healthy, 10_100, 3_600).is_empty());
    }

    #[test]
    fn stage_result_names_match_outcomes() {
        use crate::monitor::{RollingAssetStepOutcome, rolling_asset_stage_result};
        let outcome = |attempted, changed, failed| RollingAssetStepOutcome {
            attempted,
            changed,
            completed: changed,
            failed,
        };
        assert_eq!(
            rolling_asset_stage_result(&outcome(true, true, false)),
            "ok"
        );
        assert_eq!(
            rolling_asset_stage_result(&outcome(true, false, true)),
            "failed"
        );
        assert_eq!(
            rolling_asset_stage_result(&outcome(false, false, false)),
            "skipped"
        );
        assert_eq!(
            rolling_asset_stage_result(&outcome(true, false, false)),
            "held"
        );
    }

    #[test]
    fn parse_since_units() {
        assert_eq!(parse_since("24h"), Some(86_400));
        assert_eq!(parse_since("90m"), Some(5_400));
        assert_eq!(parse_since("7d"), Some(604_800));
        assert_eq!(parse_since("30"), Some(30));
        assert_eq!(parse_since("1w"), None);
    }

    #[test]
    fn live_delete_commits_count_before_the_scan_finishes() {
        let lines = [
            json!({"event":"asset_state_batch_committed","at_unix_seconds":10,"fields":{"proof_stage":"delete_execution","state":"deleted","atomic_batch_records":1}}).to_string(),
            json!({"event":"asset_state_batch_committed","at_unix_seconds":11,"fields":{"proof_stage":"delete_execution","state":"deleted","atomic_batch_records":1}}).to_string(),
            json!({"event":"asset_state_batch_committed","at_unix_seconds":12,"fields":{"proof_stage":"delete_approval","atomic_batch_records":1}}).to_string(),
        ];
        let stats = log_stats(lines.iter().map(String::as_str), 0);
        assert_eq!(stats.deletes_committed, 2);
        assert_eq!(stats.assets_deleted, 2);
        assert_eq!(stats.last_success_unix_seconds, Some(11));
    }

    #[test]
    fn health_alerts_flag_a_stale_or_conflicting_nas_index() {
        let fresh = [json!({"event":"nas_index_status","at_unix_seconds":10,"fields":{"stale":false,"walk_age_seconds":60,"records_conflict":0}}).to_string()];
        let stats = log_stats(fresh.iter().map(String::as_str), 0);
        assert!(
            health_alerts(&stats, 20, 7200)
                .iter()
                .all(|a| !a.code.starts_with("nas_index"))
        );

        let stale = [
            json!({"event":"nas_index_status","at_unix_seconds":10,"fields":{"stale":true,"walk_age_seconds":40000,"records_conflict":2}}).to_string(),
            json!({"event":"nas_index_walk_failed","at_unix_seconds":11,"fields":{"error":"root unreadable"}}).to_string(),
        ];
        let stats = log_stats(stale.iter().map(String::as_str), 0);
        let codes: Vec<_> = health_alerts(&stats, 20, 7200)
            .iter()
            .map(|a| a.code)
            .collect();
        assert!(codes.contains(&"nas_index_stale"));
        assert!(codes.contains(&"nas_index_conflict"));
        assert!(codes.contains(&"nas_index_walk_failed"));
    }
}
