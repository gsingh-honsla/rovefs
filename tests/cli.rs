//! Tests across real command invocations, so that no in-memory queue can pass them.
use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::symlink,
    path::Path,
    process::{Command, Stdio},
};

fn run(args: &[&str], body: &[u8], code: i32) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rovefs"))
        .arg("--json")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(body).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(if out.stdout.is_empty() {
        &out.stderr
    } else {
        &out.stdout
    })
    .unwrap()
}

fn lab(root: &Path, action: &str, extra: &[&str], input: &[u8], code: i32) -> Value {
    let mut args = vec!["lab", action, root.to_str().unwrap()];
    args.extend(extra);
    run(&args, input, code)
}

fn init() -> (tempfile::TempDir, std::path::PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("test lab");
    lab(&root, "init", &[], b"", 0);
    (t, root)
}

#[test]
fn queued_bytes_survive_restart_and_worker_replay() {
    let (_t, r) = init();
    lab(&r, "put", &["test.bin"], b"one\x00", 0);
    assert_eq!(lab(&r, "status", &[], b"", 0)["queued"][0], "test.bin");
    assert_eq!(fs::read_dir(r.join("remote")).unwrap().count(), 0);
    assert_eq!(
        lab(&r, "worker", &["--once"], b"", 0)["verified"][0],
        "test.bin"
    );
    lab(&r, "sync", &[], b"", 0);
    assert_eq!(fs::read_dir(r.join("remote")).unwrap().count(), 1);
    lab(&r, "put", &["test.bin"], b"two", 0);
    lab(&r, "sync", &[], b"", 0);
    assert_eq!(fs::read(r.join("remote/test.bin.v1")).unwrap(), b"one\x00");
    assert_eq!(fs::read(r.join("remote/test.bin.v2")).unwrap(), b"two");
}

#[test]
fn replay_of_interrupted_publish_verifies_before_ack() {
    let (_t, r) = init();
    lab(&r, "put", &["note"], b"edit", 0);
    fs::write(r.join("remote/note.v1"), b"edit").unwrap();
    assert_eq!(lab(&r, "sync", &[], b"", 0)["verified"][0], "note");
    assert!(!r.join("remote/note.v2").exists());
}

#[test]
fn simultaneous_change_preserves_both_and_unrelated_files_progress() {
    let (_t, r) = init();
    lab(&r, "put", &["note"], b"local", 0);
    lab(&r, "put", &["other"], b"other", 0);
    fs::write(r.join("remote/note.v1"), b"remote").unwrap();
    let status = lab(&r, "sync", &[], b"", 2);
    assert_eq!(status["conflicts"][0], "note");
    assert_eq!(status["verified"][0], "other");
    assert_eq!(fs::read(r.join("remote/note.v1")).unwrap(), b"remote");
    let idx: Value = serde_json::from_slice(&fs::read(r.join("index.json")).unwrap()).unwrap();
    assert_eq!(
        fs::read(
            r.join("objects")
                .join(idx["note"]["pending"].as_str().unwrap())
        )
        .unwrap(),
        b"local"
    );
}

#[test]
fn reject_corrupt_queue_and_missing_confirmed_object() {
    let (_t, r) = init();
    lab(&r, "put", &["a"], b"first", 0);
    lab(&r, "sync", &[], b"", 0);
    lab(&r, "put", &["a"], b"second", 0);
    fs::remove_file(r.join("remote/a.v1")).unwrap();
    assert_eq!(lab(&r, "sync", &[], b"", 2)["conflicts"][0], "a");
    assert!(!r.join("remote/a.v2").exists());
    fs::write(r.join("remote/a.v1"), b"first").unwrap();
    for item in fs::read_dir(r.join("objects")).unwrap() {
        fs::write(item.unwrap().path(), b"broken").unwrap();
    }
    assert!(lab(&r, "sync", &[], b"", 1)["error"].is_string());
    assert!(!r.join("remote/a.v2").exists());
}

#[test]
fn no_traversal_symlink_or_existing_directory_takeover() {
    let (t, r) = init();
    lab(&r, "init", &[], b"", 1);
    lab(&r, "put", &["../escape"], b"", 1);
    assert!(!t.path().join("escape").exists());
    lab(&r, "put", &["file"], b"data", 0);
    let target = t.path().join("sentinel");
    fs::write(&target, b"untouched").unwrap();
    symlink(&target, r.join("remote/file.v1")).unwrap();
    lab(&r, "sync", &[], b"", 1);
    assert_eq!(fs::read(target).unwrap(), b"untouched");
}

#[test]
fn dry_runs_require_explicit_evidence() {
    let a = run(&["backup-plan", "--now", "1800000000"], b"", 2);
    assert_eq!(a["dry_run"], true);
    assert_eq!(a["plan"]["due"].as_array().unwrap().len(), 0);
    let a = run(
        &["cache-plan", "--capacity", "100", "--free", "5"],
        b"[]",
        2,
    );
    assert_eq!(a["plan"]["shortfall_bytes"], 15);
}

#[test]
fn staging_is_independent_of_destination_availability() {
    let (_tmp, r) = init();
    std::fs::rename(r.join("remote"), r.join("unavailable")).unwrap();
    assert_eq!(lab(&r, "put", &["note"], b"retry", 0)["queued"][0], "note");
    lab(&r, "sync", &[], b"", 1);
    assert!(!r.join("remote").exists());
    std::fs::rename(r.join("unavailable"), r.join("remote")).unwrap();
    assert_eq!(lab(&r, "sync", &[], b"", 0)["verified"][0], "note");
    assert_eq!(fs::read(r.join("remote/note.v1")).unwrap(), b"retry");
}

#[test]
fn a_blocked_job_never_counts_as_recovery_coverage() {
    let report = run(&["backup-plan", "--now", "1800000000"], b"", 2);
    let priority = &report["plan"]["schedules"]["hourly_priority"];
    assert_eq!(priority["overdue"], true);
    assert_eq!(priority["covered_by_full"], false);
}
