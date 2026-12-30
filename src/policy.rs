//! Pure, deterministic backup scheduling and health policy evaluation.
//!
//! This module performs no I/O, does not access clocks or user data, and does not
//! execute backups, integrity checks, or retention pruning.

use anyhow::{anyhow, bail};
use serde::Serialize;

/// Rolling interval for hourly priority-file backups (1 hour, in UTC seconds).
pub const HOURLY_INTERVAL_SECS: u64 = 3_600;
/// Rolling interval for nightly full backups of all eligible files (24 hours, in UTC seconds).
pub const NIGHTLY_INTERVAL_SECS: u64 = 86_400;
/// Rolling interval for weekly repository integrity checks (7 days, in UTC seconds).
pub const INTEGRITY_INTERVAL_SECS: u64 = 604_800;

/// Retention policy targets: 24 hourly, 30 daily, and 12 monthly snapshots.
pub const RETENTION_HOURLY: u32 = 24;
pub const RETENTION_DAILY: u32 = 30;
pub const RETENTION_MONTHLY: u32 = 12;

/// Maximum accepted Unix timestamp in UTC seconds (9999-12-31T23:59:59Z).
/// Rejects overflow-prone values and accidental millisecond/microsecond inputs.
pub const MAX_TIMESTAMP_SECS: u64 = 253_402_300_799;

/// Canonical operation identifier for rolling hourly priority-file backups.
pub const JOB_HOURLY_PRIORITY: &str = "hourly_priority";
/// Canonical operation identifier for nightly full backups of all eligible files.
pub const JOB_NIGHTLY_FULL: &str = "nightly_full";
/// Canonical operation identifier for weekly repository integrity checks.
pub const JOB_WEEKLY_INTEGRITY: &str = "weekly_integrity";

/// Overall health summary for a single backup source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// All schedules are current and both source and repository access are ready.
    Healthy,
    /// One or more operations are due and runnable right now.
    ActionDue,
    /// A prerequisite (source or repository access) is missing, though no overdue job is blocked yet.
    Degraded,
    /// One or more overdue operations are blocked by missing source or repository access.
    Blocked,
}

/// Declarative snapshot retention policy (no pruning is performed by this module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RetentionPolicy {
    pub hourly: u32,
    pub daily: u32,
    pub monthly: u32,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            hourly: RETENTION_HOURLY,
            daily: RETENTION_DAILY,
            monthly: RETENTION_MONTHLY,
        }
    }
}

/// Evaluation state for an individual backup or verification cadence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduleState {
    pub last_run: Option<u64>,
    pub effective_last_covered: Option<u64>,
    pub interval_secs: u64,
    pub next_due_at: u64,
    pub overdue: bool,
    pub covered_by_full: bool,
}

/// Per-schedule evaluation states included in [`Report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduleStates {
    pub hourly_priority: ScheduleState,
    pub nightly_full: ScheduleState,
    pub weekly_integrity: ScheduleState,
}

/// Pure policy evaluation report for a single source at `evaluated_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub evaluated_at: u64,
    pub status: HealthStatus,
    pub source_available: bool,
    pub access_ready: bool,
    pub due: Vec<String>,
    pub overdue: Vec<String>,
    pub blocked: Vec<String>,
    pub retention: RetentionPolicy,
    pub schedules: ScheduleStates,
    pub notes: Vec<String>,
}

fn validate_now(now: u64) -> anyhow::Result<()> {
    if now == 0 {
        bail!("invalid `now` timestamp: 0 is not a valid Unix UTC timestamp");
    }
    if now > MAX_TIMESTAMP_SECS {
        bail!(
            "invalid `now` timestamp {now}: exceeds maximum supported Unix seconds ({MAX_TIMESTAMP_SECS})"
        );
    }
    now.checked_add(INTEGRITY_INTERVAL_SECS)
        .ok_or_else(|| anyhow!("invalid `now` timestamp {now}: schedule calculation overflow"))?;
    Ok(())
}

fn validate_last(
    label: &str,
    value: Option<u64>,
    now: u64,
    interval_secs: u64,
) -> anyhow::Result<Option<u64>> {
    let Some(ts) = value else {
        return Ok(None);
    };
    if ts == 0 {
        bail!(
            "invalid `{label}` timestamp: 0 is not a valid Unix UTC timestamp; pass None if never run"
        );
    }
    if ts > MAX_TIMESTAMP_SECS {
        bail!(
            "invalid `{label}` timestamp {ts}: exceeds maximum supported Unix seconds ({MAX_TIMESTAMP_SECS})"
        );
    }
    if ts > now {
        bail!(
            "invalid `{label}` timestamp {ts}: timestamp is in the future relative to `now` ({now})"
        );
    }
    ts.checked_add(interval_secs).ok_or_else(|| {
        anyhow!("invalid `{label}` timestamp {ts}: next-due calculation overflow")
    })?;
    Ok(Some(ts))
}

fn evaluate_schedule(
    label: &str,
    now: u64,
    last_run: Option<u64>,
    effective_last_covered: Option<u64>,
    interval_secs: u64,
    covered_by_full: bool,
) -> anyhow::Result<ScheduleState> {
    let (next_due_at, overdue) = match effective_last_covered {
        None => (now, true),
        Some(ts) => {
            let elapsed = now.checked_sub(ts).ok_or_else(|| {
                anyhow!("invalid `{label}` timestamp {ts}: timestamp exceeds `now` ({now})")
            })?;
            let next_due = ts.checked_add(interval_secs).ok_or_else(|| {
                anyhow!("invalid `{label}` timestamp {ts}: next-due calculation overflow")
            })?;
            (next_due, elapsed >= interval_secs)
        }
    };

    Ok(ScheduleState {
        last_run,
        effective_last_covered,
        interval_secs,
        next_due_at,
        overdue,
        covered_by_full,
    })
}

/// Evaluates the backup and integrity policy for one source at Unix UTC timestamp `now`.
///
/// Rules:
/// - Rolling hourly priority-file backups every 3,600 seconds.
/// - Rolling nightly full backups of all eligible files every 86,400 seconds.
/// - Rolling weekly repository integrity checks every 604,800 seconds.
/// - Retention target is 24 hourly, 30 daily, and 12 monthly snapshots.
/// - A completed nightly full backup covers all eligible files, including priority files,
///   so an hourly backup is neither due immediately after a completed full backup nor
///   scheduled alongside a due nightly full backup.
/// - Missing source blocks backups but does not block repository integrity checks.
/// - Missing repository access blocks all operations without hiding overdue state.
pub fn evaluate(
    now: u64,
    last_hourly: Option<u64>,
    last_nightly: Option<u64>,
    last_integrity: Option<u64>,
    source_available: bool,
    access_ready: bool,
) -> anyhow::Result<Report> {
    validate_now(now)?;
    let last_hourly = validate_last("last_hourly", last_hourly, now, HOURLY_INTERVAL_SECS)?;
    let last_nightly = validate_last("last_nightly", last_nightly, now, NIGHTLY_INTERVAL_SECS)?;
    let last_integrity = validate_last(
        "last_integrity",
        last_integrity,
        now,
        INTEGRITY_INTERVAL_SECS,
    )?;

    let nightly_state = evaluate_schedule(
        JOB_NIGHTLY_FULL,
        now,
        last_nightly,
        last_nightly,
        NIGHTLY_INTERVAL_SECS,
        false,
    )?;

    let integrity_state = evaluate_schedule(
        JOB_WEEKLY_INTEGRITY,
        now,
        last_integrity,
        last_integrity,
        INTEGRITY_INTERVAL_SECS,
        false,
    )?;

    // A completed nightly full backup covers all eligible files, including priority files.
    let effective_priority_last = match (last_hourly, last_nightly) {
        (Some(h), Some(n)) => Some(h.max(n)),
        (Some(h), None) => Some(h),
        (None, Some(n)) => Some(n),
        (None, None) => None,
    };

    let priority_overdue_raw = match effective_priority_last {
        None => true,
        Some(ts) => {
            let elapsed = now.checked_sub(ts).ok_or_else(|| {
                anyhow!(
                    "invalid priority timestamp {ts}: cannot compute elapsed time against `now` ({now})"
                )
            })?;
            elapsed >= HOURLY_INTERVAL_SECS
        }
    };

    let satisfied_by_completed_full = match (last_nightly, last_hourly) {
        (Some(n), Some(h)) => !priority_overdue_raw && n >= h,
        (Some(_), None) => !priority_overdue_raw,
        (None, _) => false,
    };
    let superseded_by_due_full = nightly_state.overdue && priority_overdue_raw;
    // An upcoming full job cannot count as a successful backup.

    let hourly_state = evaluate_schedule(
        JOB_HOURLY_PRIORITY,
        now,
        last_hourly,
        effective_priority_last,
        HOURLY_INTERVAL_SECS,
        satisfied_by_completed_full,
    )?;

    let mut due = Vec::new();
    let mut overdue = Vec::new();
    let mut blocked = Vec::new();
    let mut notes = Vec::new();
    let mut overdue_blocked = false;

    if nightly_state.overdue {
        overdue.push(JOB_NIGHTLY_FULL.to_string());
        if superseded_by_due_full {
            notes.push(
                "nightly_full covers all eligible files, including priority files; hourly_priority is omitted to avoid duplicate back-to-back jobs, and a completed full backup covers priority files."
                    .to_string(),
            );
        } else {
            notes.push(
                "nightly_full covers all eligible files, including priority files; once completed, it satisfies priority file coverage as well."
                    .to_string(),
            );
        }

        match (source_available, access_ready) {
            (true, true) => due.push(JOB_NIGHTLY_FULL.to_string()),
            (false, true) => {
                overdue_blocked = true;
                blocked.push(format!("{JOB_NIGHTLY_FULL} (overdue): source unavailable"));
            }
            (true, false) => {
                overdue_blocked = true;
                blocked.push(format!(
                    "{JOB_NIGHTLY_FULL} (overdue): repository access not ready"
                ));
            }
            (false, false) => {
                overdue_blocked = true;
                blocked.push(format!(
                    "{JOB_NIGHTLY_FULL} (overdue): source unavailable and repository access not ready"
                ));
            }
        }
    } else if hourly_state.overdue {
        overdue.push(JOB_HOURLY_PRIORITY.to_string());
        match (source_available, access_ready) {
            (true, true) => due.push(JOB_HOURLY_PRIORITY.to_string()),
            (false, true) => {
                overdue_blocked = true;
                blocked.push(format!(
                    "{JOB_HOURLY_PRIORITY} (overdue): source unavailable"
                ));
            }
            (true, false) => {
                overdue_blocked = true;
                blocked.push(format!(
                    "{JOB_HOURLY_PRIORITY} (overdue): repository access not ready"
                ));
            }
            (false, false) => {
                overdue_blocked = true;
                blocked.push(format!(
                    "{JOB_HOURLY_PRIORITY} (overdue): source unavailable and repository access not ready"
                ));
            }
        }
    } else {
        if satisfied_by_completed_full {
            notes.push(
                "hourly_priority is satisfied by the recent completed nightly_full backup, which covers all eligible files including priority files."
                    .to_string(),
            );
        }
        if !source_available {
            blocked.push("backups: source unavailable (no backup currently overdue)".to_string());
        }
    }

    if integrity_state.overdue {
        overdue.push(JOB_WEEKLY_INTEGRITY.to_string());
        if access_ready {
            due.push(JOB_WEEKLY_INTEGRITY.to_string());
            if !source_available {
                notes.push(
                    "weekly_integrity remains runnable while source is unavailable because repository access is ready."
                        .to_string(),
                );
            }
        } else {
            overdue_blocked = true;
            blocked.push(format!(
                "{JOB_WEEKLY_INTEGRITY} (overdue): repository access not ready"
            ));
        }
    }

    if !access_ready {
        if overdue.is_empty() {
            blocked.push(
                "repository_access: repository access not ready (all operations blocked; no operations currently overdue)"
                    .to_string(),
            );
        } else {
            notes.push(
                "Repository access is not ready; all operations are blocked while overdue state remains visible."
                    .to_string(),
            );
        }
    }

    let status = if overdue_blocked {
        HealthStatus::Blocked
    } else if !blocked.is_empty() {
        HealthStatus::Degraded
    } else if !due.is_empty() {
        HealthStatus::ActionDue
    } else {
        HealthStatus::Healthy
    };

    Ok(Report {
        evaluated_at: now,
        status,
        source_available,
        access_ready,
        due,
        overdue,
        blocked,
        retention: RetentionPolicy::default(),
        schedules: ScheduleStates {
            hourly_priority: hourly_state,
            nightly_full: nightly_state,
            weekly_integrity: integrity_state,
        },
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_NOW: u64 = 1_750_000_000;

    fn assert_serialize<T: Serialize>() {}

    #[test]
    fn report_types_implement_serialize() {
        assert_serialize::<Report>();
        assert_serialize::<RetentionPolicy>();
        assert_serialize::<HealthStatus>();
        assert_serialize::<ScheduleStates>();
        assert_serialize::<ScheduleState>();
    }

    #[test]
    fn healthy_when_all_schedules_fresh_and_ready() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 600),
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - 86_400),
            true,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.evaluated_at, BASE_NOW);
        assert_eq!(report.status, HealthStatus::Healthy);
        assert!(report.due.is_empty());
        assert!(report.overdue.is_empty());
        assert!(report.blocked.is_empty());
        assert_eq!(
            report.retention,
            RetentionPolicy {
                hourly: 24,
                daily: 30,
                monthly: 12,
            }
        );
        assert!(!report.schedules.hourly_priority.overdue);
        assert!(!report.schedules.hourly_priority.covered_by_full);
        assert_eq!(
            report.schedules.hourly_priority.next_due_at,
            BASE_NOW - 600 + HOURLY_INTERVAL_SECS
        );
        assert!(!report.schedules.nightly_full.overdue);
        assert!(!report.schedules.weekly_integrity.overdue);
    }

    #[test]
    fn brand_new_source_schedules_nightly_and_integrity_without_duplicate_hourly() {
        let report = evaluate(BASE_NOW, None, None, None, true, true).expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::ActionDue);
        assert_eq!(
            report.due,
            vec![
                JOB_NIGHTLY_FULL.to_string(),
                JOB_WEEKLY_INTEGRITY.to_string(),
            ]
        );
        assert_eq!(
            report.overdue,
            vec![
                JOB_NIGHTLY_FULL.to_string(),
                JOB_WEEKLY_INTEGRITY.to_string(),
            ]
        );
        assert!(report.blocked.is_empty());
        assert!(report.schedules.hourly_priority.overdue);
        assert!(!report.schedules.hourly_priority.covered_by_full);
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("completed full backup covers priority files")));
    }

    #[test]
    fn hourly_due_when_nightly_and_integrity_are_fresh() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - HOURLY_INTERVAL_SECS),
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - 86_400),
            true,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::ActionDue);
        assert_eq!(report.due, vec![JOB_HOURLY_PRIORITY.to_string()]);
        assert_eq!(report.overdue, vec![JOB_HOURLY_PRIORITY.to_string()]);
        assert!(report.blocked.is_empty());
        assert!(report.schedules.hourly_priority.overdue);
        assert!(!report.schedules.hourly_priority.covered_by_full);
    }

    #[test]
    fn completed_full_covers_priority_when_last_hourly_is_none() {
        let full_ts = BASE_NOW - 600;
        let report = evaluate(
            BASE_NOW,
            None,
            Some(full_ts),
            Some(BASE_NOW - 86_400),
            true,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Healthy);
        assert!(report.due.is_empty());
        assert!(report.overdue.is_empty());
        assert!(!report.schedules.hourly_priority.overdue);
        assert!(report.schedules.hourly_priority.covered_by_full);
        assert_eq!(
            report.schedules.hourly_priority.effective_last_covered,
            Some(full_ts)
        );
        assert_eq!(
            report.schedules.hourly_priority.next_due_at,
            full_ts + HOURLY_INTERVAL_SECS
        );
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("completed nightly_full backup") && n.contains("priority files")));
    }

    #[test]
    fn completed_full_covers_priority_when_last_hourly_is_stale() {
        let full_ts = BASE_NOW - 300;
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 7_200),
            Some(full_ts),
            Some(BASE_NOW - 86_400),
            true,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Healthy);
        assert!(report.due.is_empty());
        assert!(report.overdue.is_empty());
        assert!(!report.schedules.hourly_priority.overdue);
        assert!(report.schedules.hourly_priority.covered_by_full);
        assert_eq!(
            report.schedules.hourly_priority.effective_last_covered,
            Some(full_ts)
        );
    }

    #[test]
    fn hourly_becomes_due_one_hour_after_completed_full_without_prior_hourly() {
        let full_ts = BASE_NOW - HOURLY_INTERVAL_SECS;
        let report = evaluate(
            BASE_NOW,
            None,
            Some(full_ts),
            Some(BASE_NOW - 86_400),
            true,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::ActionDue);
        assert_eq!(report.due, vec![JOB_HOURLY_PRIORITY.to_string()]);
        assert!(report.schedules.hourly_priority.overdue);
        assert!(!report.schedules.hourly_priority.covered_by_full);
    }

    #[test]
    fn due_nightly_deduplicates_overdue_hourly() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - NIGHTLY_INTERVAL_SECS),
            Some(BASE_NOW - 86_400),
            true,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::ActionDue);
        assert_eq!(report.due, vec![JOB_NIGHTLY_FULL.to_string()]);
        assert_eq!(report.overdue, vec![JOB_NIGHTLY_FULL.to_string()]);
        assert!(!report.schedules.hourly_priority.covered_by_full);
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("avoid duplicate back-to-back jobs")));
    }

    #[test]
    fn due_nightly_when_hourly_is_fresh_runs_only_nightly() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 600),
            Some(BASE_NOW - NIGHTLY_INTERVAL_SECS),
            Some(BASE_NOW - 86_400),
            true,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::ActionDue);
        assert_eq!(report.due, vec![JOB_NIGHTLY_FULL.to_string()]);
        assert!(!report.schedules.hourly_priority.overdue);
        assert!(!report.schedules.hourly_priority.covered_by_full);
        assert!(report.notes.iter().any(|n| n.contains("priority files")));
    }

    #[test]
    fn exact_interval_boundaries() {
        let just_before = evaluate(
            BASE_NOW,
            Some(BASE_NOW - (HOURLY_INTERVAL_SECS - 1)),
            Some(BASE_NOW - (NIGHTLY_INTERVAL_SECS - 1)),
            Some(BASE_NOW - (INTEGRITY_INTERVAL_SECS - 1)),
            true,
            true,
        )
        .expect("valid evaluation");
        assert_eq!(just_before.status, HealthStatus::Healthy);
        assert!(just_before.due.is_empty());
        assert!(just_before.overdue.is_empty());

        let exact = evaluate(
            BASE_NOW,
            Some(BASE_NOW - HOURLY_INTERVAL_SECS),
            Some(BASE_NOW - NIGHTLY_INTERVAL_SECS),
            Some(BASE_NOW - INTEGRITY_INTERVAL_SECS),
            true,
            true,
        )
        .expect("valid evaluation");
        assert_eq!(exact.status, HealthStatus::ActionDue);
        assert_eq!(
            exact.due,
            vec![
                JOB_NIGHTLY_FULL.to_string(),
                JOB_WEEKLY_INTEGRITY.to_string(),
            ]
        );
    }

    #[test]
    fn missing_source_blocks_backups_but_allows_integrity_check() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - NIGHTLY_INTERVAL_SECS),
            Some(BASE_NOW - INTEGRITY_INTERVAL_SECS),
            false,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Blocked);
        assert_eq!(report.due, vec![JOB_WEEKLY_INTEGRITY.to_string()]);
        assert_eq!(
            report.overdue,
            vec![
                JOB_NIGHTLY_FULL.to_string(),
                JOB_WEEKLY_INTEGRITY.to_string(),
            ]
        );
        assert_eq!(report.blocked.len(), 1);
        assert!(report.blocked[0].contains(JOB_NIGHTLY_FULL));
        assert!(report.blocked[0].contains("source unavailable"));
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("weekly_integrity remains runnable")));
    }

    #[test]
    fn missing_source_with_only_integrity_due_reports_degraded_and_runs_integrity() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 600),
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - INTEGRITY_INTERVAL_SECS),
            false,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Degraded);
        assert_eq!(report.due, vec![JOB_WEEKLY_INTEGRITY.to_string()]);
        assert_eq!(report.overdue, vec![JOB_WEEKLY_INTEGRITY.to_string()]);
        assert_eq!(report.blocked.len(), 1);
        assert!(report.blocked[0].contains("source unavailable"));
    }

    #[test]
    fn missing_source_blocks_overdue_hourly_backup() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - HOURLY_INTERVAL_SECS),
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - 86_400),
            false,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Blocked);
        assert!(report.due.is_empty());
        assert_eq!(report.overdue, vec![JOB_HOURLY_PRIORITY.to_string()]);
        assert_eq!(report.blocked.len(), 1);
        assert!(report.blocked[0].contains(JOB_HOURLY_PRIORITY));
        assert!(report.blocked[0].contains("source unavailable"));
    }

    #[test]
    fn missing_access_blocks_all_operations_without_hiding_overdue_state() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - NIGHTLY_INTERVAL_SECS),
            Some(BASE_NOW - INTEGRITY_INTERVAL_SECS),
            true,
            false,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Blocked);
        assert!(report.due.is_empty());
        assert_eq!(
            report.overdue,
            vec![
                JOB_NIGHTLY_FULL.to_string(),
                JOB_WEEKLY_INTEGRITY.to_string(),
            ]
        );
        assert_eq!(report.blocked.len(), 2);
        assert!(report.blocked[0].contains(JOB_NIGHTLY_FULL));
        assert!(report.blocked[0].contains("overdue"));
        assert!(report.blocked[0].contains("repository access not ready"));
        assert!(report.blocked[1].contains(JOB_WEEKLY_INTEGRITY));
        assert!(report.blocked[1].contains("overdue"));
        assert!(report.blocked[1].contains("repository access not ready"));
    }

    #[test]
    fn missing_source_and_access_reports_both_blockers() {
        let report = evaluate(
            BASE_NOW,
            None,
            None,
            Some(BASE_NOW - INTEGRITY_INTERVAL_SECS),
            false,
            false,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Blocked);
        assert!(report.due.is_empty());
        assert_eq!(
            report.overdue,
            vec![
                JOB_NIGHTLY_FULL.to_string(),
                JOB_WEEKLY_INTEGRITY.to_string(),
            ]
        );
        assert_eq!(report.blocked.len(), 2);
        assert!(report.blocked[0].contains("source unavailable"));
        assert!(report.blocked[0].contains("repository access not ready"));
        assert!(report.blocked[1].contains(JOB_WEEKLY_INTEGRITY));
        assert!(report.blocked[1].contains("repository access not ready"));
    }

    #[test]
    fn missing_access_with_fresh_schedules_is_never_implicit_healthy() {
        let report = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 600),
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - 86_400),
            true,
            false,
        )
        .expect("valid evaluation");

        assert_eq!(report.status, HealthStatus::Degraded);
        assert!(report.due.is_empty());
        assert!(report.overdue.is_empty());
        assert_eq!(report.blocked.len(), 1);
        assert!(report.blocked[0].contains("repository access not ready"));
    }

    #[test]
    fn rejects_zero_timestamps() {
        assert!(evaluate(0, None, None, None, true, true).is_err());
        assert!(evaluate(BASE_NOW, Some(0), None, None, true, true).is_err());
        assert!(evaluate(BASE_NOW, None, Some(0), None, true, true).is_err());
        assert!(evaluate(BASE_NOW, None, None, Some(0), true, true).is_err());
    }

    #[test]
    fn rejects_future_timestamps() {
        assert!(evaluate(BASE_NOW, Some(BASE_NOW + 1), None, None, true, true).is_err());
        assert!(evaluate(BASE_NOW, None, Some(BASE_NOW + 1), None, true, true).is_err());
        assert!(evaluate(BASE_NOW, None, None, Some(BASE_NOW + 1), true, true).is_err());
    }

    #[test]
    fn rejects_overflow_and_implausible_timestamps() {
        assert!(evaluate(u64::MAX, None, None, None, true, true).is_err());
        assert!(evaluate(u64::MAX - 10, Some(u64::MAX - 20), None, None, true, true).is_err());
        assert!(evaluate(MAX_TIMESTAMP_SECS + 1, None, None, None, true, true).is_err());
        // Accidental millisecond Unix timestamp (circa 2023 in ms).
        assert!(evaluate(1_700_000_000_000, None, None, None, true, true).is_err());
        assert!(evaluate(BASE_NOW, Some(u64::MAX), None, None, true, true).is_err());
    }

    #[test]
    fn accepts_maximum_valid_timestamp_without_overflow() {
        let report = evaluate(
            MAX_TIMESTAMP_SECS,
            Some(MAX_TIMESTAMP_SECS),
            Some(MAX_TIMESTAMP_SECS),
            Some(MAX_TIMESTAMP_SECS),
            true,
            true,
        )
        .expect("max valid timestamp should succeed without overflow");

        assert_eq!(report.status, HealthStatus::Healthy);
        assert!(report.due.is_empty());
        assert_eq!(
            report.schedules.weekly_integrity.next_due_at,
            MAX_TIMESTAMP_SECS + INTEGRITY_INTERVAL_SECS
        );
    }

    #[test]
    fn evaluation_is_deterministic() {
        let first = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - 86_400),
            Some(BASE_NOW - 604_800),
            false,
            true,
        )
        .expect("valid evaluation");
        let second = evaluate(
            BASE_NOW,
            Some(BASE_NOW - 7_200),
            Some(BASE_NOW - 86_400),
            Some(BASE_NOW - 604_800),
            false,
            true,
        )
        .expect("valid evaluation");

        assert_eq!(first, second);
    }
}
