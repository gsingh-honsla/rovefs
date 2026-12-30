use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::{Builder, TempDir};

const PASSWORD_RANDOM_BYTES: usize = 32;
const MAX_SANITIZED_OUTPUT_CHARS: usize = 400;
const DRILL_HOST: &str = "rovefs-drill";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub snapshots: usize,
    pub files_verified: usize,
    pub integrity_checked: bool,
}

#[derive(Deserialize)]
struct BackupSummary {
    snapshot_id: String,
}

#[derive(Deserialize)]
struct SnapshotEntry {
    id: String,
}

#[derive(Deserialize)]
struct CheckSummary {
    num_errors: usize,
    #[serde(default)]
    broken_packs: Option<Vec<String>>,
    #[serde(default)]
    suggest_repair_index: bool,
    #[serde(default)]
    suggest_prune: bool,
}

struct VolumeSpec {
    name: &'static str,
    v1: BTreeMap<PathBuf, Vec<u8>>,
    v2: BTreeMap<PathBuf, Vec<u8>>,
}

struct VolumeOutcome {
    snapshots: usize,
    files_verified: usize,
    integrity_checked: bool,
}

struct DrillSandbox {
    _temp_dir: TempDir,
    root: PathBuf,
    env: Vec<(String, OsString)>,
    restic_bin: PathBuf,
}

impl DrillSandbox {
    fn new() -> Result<Self> {
        let path_env = env::var_os("PATH")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow!("PATH environment variable is missing or empty"))?;
        let restic_bin = find_binary_on_path("restic", &path_env)?;
        let _rclone_bin = find_binary_on_path("rclone", &path_env)?;

        let temp_dir = Builder::new()
            .prefix("rovefs-recovery-")
            .tempdir()
            .context("create private temporary folder for recovery drill")?;
        set_private_dir_mode(temp_dir.path())?;
        let root = temp_dir
            .path()
            .canonicalize()
            .unwrap_or_else(|_| temp_dir.path().to_path_buf());
        ensure!(
            root.is_absolute(),
            "recovery drill temp folder must be an absolute path"
        );

        for rel in [
            "home",
            "config",
            "cache",
            "cache/restic",
            "cache/rclone",
            "data",
            "tmp",
            "tmp/rclone",
            "secrets",
            "repos",
            "sources",
            "restore",
        ] {
            create_private_dir(&root.join(rel))?;
        }

        write_private_file(&root.join("config/rclone.conf"), b"")?;

        let env = build_isolated_env(&root, path_env);
        Ok(Self {
            _temp_dir: temp_dir,
            root,
            env,
            restic_bin,
        })
    }

    fn run_restic<I, S>(
        &self,
        repo_url: &str,
        password_file: &Path,
        args: I,
        cwd: Option<&Path>,
        secrets: &[&str],
        action: &str,
    ) -> Result<Vec<u8>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(&self.restic_bin);
        cmd.env_clear()
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_os_str())))
            .stdin(Stdio::null())
            .arg("--repo")
            .arg(repo_url)
            .arg("--password-file")
            .arg(password_file)
            .args(args);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }

        let output = cmd
            .output()
            .with_context(|| format!("failed to spawn restic during {action}"))?;
        if !output.status.success() {
            let stderr_clean = sanitize_output(&output.stderr, secrets);
            let detail = if !stderr_clean.is_empty() {
                stderr_clean
            } else {
                sanitize_output(&output.stdout, secrets)
            };
            let code = output
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string());
            if detail.is_empty() {
                bail!("{action} failed (exit {code})");
            }
            bail!("{action} failed (exit {code}): {detail}");
        }
        Ok(output.stdout)
    }
}

pub fn drill() -> Result<Report> {
    let sandbox = DrillSandbox::new()?;
    let specs = volume_specs();

    let internal_password = generate_password()?;
    let external_password = generate_password()?;
    ensure!(
        internal_password != external_password,
        "generated disposable passwords must be distinct"
    );

    let all_secrets = [internal_password.as_str(), external_password.as_str()];
    let passwords = [internal_password.as_str(), external_password.as_str()];

    let mut total_snapshots = 0usize;
    let mut total_files_verified = 0usize;
    let mut all_integrity_checked = true;

    for (spec, password) in specs.iter().zip(passwords.iter()) {
        let outcome = drill_volume(&sandbox, spec, password, &all_secrets)?;
        total_snapshots += outcome.snapshots;
        total_files_verified += outcome.files_verified;
        all_integrity_checked &= outcome.integrity_checked;
    }

    Ok(Report {
        snapshots: total_snapshots,
        files_verified: total_files_verified,
        integrity_checked: all_integrity_checked,
    })
}

fn drill_volume(
    sandbox: &DrillSandbox,
    spec: &VolumeSpec,
    password: &str,
    all_secrets: &[&str],
) -> Result<VolumeOutcome> {
    let repo_dir = sandbox.root.join("repos").join(spec.name);
    create_private_dir(&repo_dir)?;
    let repo_url = format_rclone_local_repo(&repo_dir)?;

    let password_file = sandbox
        .root
        .join("secrets")
        .join(format!("{}.password", spec.name));
    write_private_file(&password_file, format!("{password}\n").as_bytes())?;

    sandbox.run_restic(
        &repo_url,
        &password_file,
        ["init", "--json"],
        None,
        all_secrets,
        &format!("restic init for volume '{}'", spec.name),
    )?;

    let source_dir = sandbox.root.join("sources").join(spec.name);
    reset_source_dir(&source_dir, &spec.v1)?;
    let v1_out = sandbox.run_restic(
        &repo_url,
        &password_file,
        ["backup", "--force", "--host", DRILL_HOST, "--json", "."],
        Some(&source_dir),
        all_secrets,
        &format!("restic backup v1 for volume '{}'", spec.name),
    )?;
    let v1_id = parse_backup_snapshot_id(&v1_out)
        .with_context(|| format!("parse v1 snapshot id for volume '{}'", spec.name))?;

    reset_source_dir(&source_dir, &spec.v2)?;
    let v2_out = sandbox.run_restic(
        &repo_url,
        &password_file,
        ["backup", "--force", "--host", DRILL_HOST, "--json", "."],
        Some(&source_dir),
        all_secrets,
        &format!("restic backup v2 for volume '{}'", spec.name),
    )?;
    let v2_id = parse_backup_snapshot_id(&v2_out)
        .with_context(|| format!("parse v2 snapshot id for volume '{}'", spec.name))?;

    ensure!(
        v1_id != v2_id,
        "expected distinct snapshot ids for volume '{}'",
        spec.name
    );

    let snapshots_out = sandbox.run_restic(
        &repo_url,
        &password_file,
        ["snapshots", "--json"],
        None,
        all_secrets,
        &format!("restic snapshots for volume '{}'", spec.name),
    )?;
    let snapshot_ids = parse_snapshot_ids(&snapshots_out)
        .with_context(|| format!("parse snapshots list for volume '{}'", spec.name))?;
    ensure!(
        snapshot_ids.len() == 2
            && snapshot_ids.iter().any(|id| id == &v1_id)
            && snapshot_ids.iter().any(|id| id == &v2_id),
        "unexpected snapshot set for volume '{}'",
        spec.name
    );

    let check_out = sandbox.run_restic(
        &repo_url,
        &password_file,
        ["check", "--read-data", "--json"],
        None,
        all_secrets,
        &format!("restic full check for volume '{}'", spec.name),
    )?;
    parse_check_summary(&check_out)
        .with_context(|| format!("verify full check summary for volume '{}'", spec.name))?;

    let restore_v1 = sandbox
        .root
        .join("restore")
        .join(format!("{}-v1", spec.name));
    create_private_dir(&restore_v1)?;
    ensure_empty_dir(&restore_v1)?;
    sandbox.run_restic(
        &repo_url,
        &password_file,
        [
            OsStr::new("restore"),
            OsStr::new(&v1_id),
            OsStr::new("--target"),
            restore_v1.as_os_str(),
            OsStr::new("--verify"),
            OsStr::new("--json"),
        ],
        None,
        all_secrets,
        &format!("restic restore v1 for volume '{}'", spec.name),
    )?;
    let v1_verified = verify_tree(&restore_v1, &spec.v1)
        .with_context(|| format!("verify restored v1 files for volume '{}'", spec.name))?;

    let restore_v2 = sandbox
        .root
        .join("restore")
        .join(format!("{}-v2", spec.name));
    create_private_dir(&restore_v2)?;
    ensure_empty_dir(&restore_v2)?;
    sandbox.run_restic(
        &repo_url,
        &password_file,
        [
            OsStr::new("restore"),
            OsStr::new(&v2_id),
            OsStr::new("--target"),
            restore_v2.as_os_str(),
            OsStr::new("--verify"),
            OsStr::new("--json"),
        ],
        None,
        all_secrets,
        &format!("restic restore v2 for volume '{}'", spec.name),
    )?;
    let v2_verified = verify_tree(&restore_v2, &spec.v2)
        .with_context(|| format!("verify restored v2 files for volume '{}'", spec.name))?;

    Ok(VolumeOutcome {
        snapshots: snapshot_ids.len(),
        files_verified: v1_verified + v2_verified,
        integrity_checked: true,
    })
}

fn volume_specs() -> [VolumeSpec; 2] {
    let binary_v1: Vec<u8> = (0u8..=255).collect();
    let binary_v2: Vec<u8> = (0u8..=255).rev().chain([0xde, 0xad, 0xbe, 0xef]).collect();
    let external_chunk: Vec<u8> = (0u16..512).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let external_marker: Vec<u8> = vec![0x00, 0x13, 0x37, 0xff, 0x80, 0x7f, 0x0a, 0x00];

    let internal_v1 = BTreeMap::from([
        (
            PathBuf::from("notes/manifest.txt"),
            b"internal volume version 1\n".to_vec(),
        ),
        (
            PathBuf::from("docs/report.json"),
            b"{\"volume\":\"internal\",\"stable\":true}\n".to_vec(),
        ),
        (PathBuf::from("blobs/sample.bin"), binary_v1),
        (
            PathBuf::from("ephemeral/only-v1.txt"),
            b"present only in internal v1\n".to_vec(),
        ),
    ]);

    let internal_v2 = BTreeMap::from([
        (
            PathBuf::from("notes/manifest.txt"),
            b"internal volume version 2 (updated payload)\n".to_vec(),
        ),
        (
            PathBuf::from("docs/report.json"),
            b"{\"volume\":\"internal\",\"stable\":true}\n".to_vec(),
        ),
        (PathBuf::from("blobs/sample.bin"), binary_v2),
        (
            PathBuf::from("nested/deep/added-v2.txt"),
            b"added in internal v2\n".to_vec(),
        ),
    ]);

    let external_v1 = BTreeMap::from([
        (
            PathBuf::from("archive/index.txt"),
            b"external volume version 1\n".to_vec(),
        ),
        (PathBuf::from("media/chunk.bin"), external_chunk.clone()),
        (
            PathBuf::from("legacy/old.dat"),
            b"external legacy v1 bytes\n".to_vec(),
        ),
    ]);

    let external_v2 = BTreeMap::from([
        (
            PathBuf::from("archive/index.txt"),
            b"external volume version 2 (rotated index)\n".to_vec(),
        ),
        (PathBuf::from("media/chunk.bin"), external_chunk),
        (PathBuf::from("snapshots/v2-marker.bin"), external_marker),
    ]);

    [
        VolumeSpec {
            name: "internal",
            v1: internal_v1,
            v2: internal_v2,
        },
        VolumeSpec {
            name: "external",
            v1: external_v1,
            v2: external_v2,
        },
    ]
}

fn build_isolated_env(root: &Path, path_env: OsString) -> Vec<(String, OsString)> {
    vec![
        ("PATH".to_string(), path_env),
        ("HOME".to_string(), root.join("home").into_os_string()),
        (
            "XDG_CONFIG_HOME".to_string(),
            root.join("config").into_os_string(),
        ),
        (
            "XDG_CACHE_HOME".to_string(),
            root.join("cache").into_os_string(),
        ),
        (
            "XDG_DATA_HOME".to_string(),
            root.join("data").into_os_string(),
        ),
        ("TMPDIR".to_string(), root.join("tmp").into_os_string()),
        (
            "RESTIC_CACHE_DIR".to_string(),
            root.join("cache/restic").into_os_string(),
        ),
        (
            "RCLONE_CONFIG".to_string(),
            root.join("config/rclone.conf").into_os_string(),
        ),
        (
            "RCLONE_CACHE_DIR".to_string(),
            root.join("cache/rclone").into_os_string(),
        ),
        (
            "RCLONE_TEMP_DIR".to_string(),
            root.join("tmp/rclone").into_os_string(),
        ),
    ]
}

fn format_rclone_local_repo(repo_dir: &Path) -> Result<String> {
    ensure!(
        repo_dir.is_absolute(),
        "rclone local repository path must be absolute"
    );
    let path_str = repo_dir
        .to_str()
        .ok_or_else(|| anyhow!("rclone local repository path is not valid UTF-8"))?;
    Ok(format!("rclone::local:{path_str}"))
}

fn generate_password() -> Result<String> {
    let bytes = random_bytes::<PASSWORD_RANDOM_BYTES>()?;
    Ok(encode_hex(&bytes))
}

#[cfg(unix)]
fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    use std::fs::File;
    use std::io::Read;

    let mut buf = [0u8; N];
    let mut urandom =
        File::open("/dev/urandom").context("open /dev/urandom for disposable password")?;
    urandom
        .read_exact(&mut buf)
        .context("read OS randomness from /dev/urandom")?;
    Ok(buf)
}

#[cfg(not(unix))]
fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    bail!("OS randomness via /dev/urandom requires a Unix platform")
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("create directory '{}'", path.display()))?;
    set_private_dir_mode(path)
}

fn set_private_dir_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restrict directory permissions on '{}'", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("create private file '{}'", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("write private file '{}'", path.display()))?;
    file.flush()
        .with_context(|| format!("flush private file '{}'", path.display()))?;
    Ok(())
}

fn ensure_empty_dir(path: &Path) -> Result<()> {
    let mut entries =
        fs::read_dir(path).with_context(|| format!("read destination '{}'", path.display()))?;
    ensure!(
        entries.next().is_none(),
        "restore destination '{}' must be empty",
        path.display()
    );
    Ok(())
}

fn reset_source_dir(source_dir: &Path, files: &BTreeMap<PathBuf, Vec<u8>>) -> Result<()> {
    if source_dir.exists() {
        fs::remove_dir_all(source_dir)
            .with_context(|| format!("reset temp source dir '{}'", source_dir.display()))?;
    }
    create_private_dir(source_dir)?;
    write_fixture_tree(source_dir, files)
}

fn write_fixture_tree(root: &Path, files: &BTreeMap<PathBuf, Vec<u8>>) -> Result<()> {
    for (rel, content) in files {
        validate_relative_path(rel)?;
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create fixture parent '{}'", parent.display()))?;
        }
        fs::write(&full, content).with_context(|| format!("write fixture '{}'", rel.display()))?;
    }
    Ok(())
}

fn validate_relative_path(rel: &Path) -> Result<()> {
    ensure!(
        !rel.as_os_str().is_empty(),
        "fixture path must not be empty"
    );
    for component in rel.components() {
        match component {
            Component::Normal(_) => {}
            _ => bail!("invalid relative fixture path '{}'", rel.display()),
        }
    }
    Ok(())
}

fn verify_tree(root: &Path, expected: &BTreeMap<PathBuf, Vec<u8>>) -> Result<usize> {
    let mut actual_files = BTreeSet::new();
    collect_relative_files(root, root, &mut actual_files)?;

    let expected_paths: BTreeSet<PathBuf> = expected.keys().cloned().collect();
    if actual_files != expected_paths {
        let missing: Vec<String> = expected_paths
            .difference(&actual_files)
            .map(|p| p.display().to_string())
            .collect();
        let extra: Vec<String> = actual_files
            .difference(&expected_paths)
            .map(|p| p.display().to_string())
            .collect();
        bail!(
            "restored file set mismatch (missing: [{}], unexpected: [{}])",
            missing.join(", "),
            extra.join(", ")
        );
    }

    for (rel, expected_bytes) in expected {
        let restored_path = root.join(rel);
        let actual_bytes = fs::read(&restored_path)
            .with_context(|| format!("read restored file '{}'", rel.display()))?;
        let expected_hash = Sha256::digest(expected_bytes);
        let actual_hash = Sha256::digest(&actual_bytes);
        ensure!(
            actual_hash == expected_hash && actual_bytes == *expected_bytes,
            "byte verification failed for restored file '{}'",
            rel.display()
        );
    }

    Ok(expected.len())
}

fn collect_relative_files(root: &Path, current: &Path, out: &mut BTreeSet<PathBuf>) -> Result<()> {
    for entry in
        fs::read_dir(current).with_context(|| format!("read directory '{}'", current.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .context("compute relative path in restored tree")?
            .to_path_buf();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("stat restored entry '{}'", rel.display()))?;
        if meta.file_type().is_symlink() {
            bail!("unexpected symlink in restored tree: '{}'", rel.display());
        } else if meta.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if meta.is_file() {
            out.insert(rel);
        } else {
            bail!(
                "unexpected non-file entry in restored tree: '{}'",
                rel.display()
            );
        }
    }
    Ok(())
}

fn parse_backup_snapshot_id(stdout: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(stdout).context("restic backup output is not valid UTF-8")?;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("message_type").and_then(Value::as_str) == Some("summary") {
            let summary: BackupSummary = serde_json::from_value(value)
                .context("restic backup summary missing snapshot_id")?;
            ensure!(
                !summary.snapshot_id.is_empty(),
                "restic backup summary returned empty snapshot_id"
            );
            return Ok(summary.snapshot_id);
        }
    }
    bail!("restic backup output did not contain a summary snapshot_id")
}

fn parse_snapshot_ids(stdout: &[u8]) -> Result<Vec<String>> {
    let entries: Vec<SnapshotEntry> =
        serde_json::from_slice(stdout).context("invalid restic snapshots JSON")?;
    let ids: Vec<String> = entries
        .into_iter()
        .map(|entry| entry.id)
        .filter(|id| !id.is_empty())
        .collect();
    Ok(ids)
}

fn parse_check_summary(stdout: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(stdout).context("restic check output is not valid UTF-8")?;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("message_type").and_then(Value::as_str) == Some("summary") {
            let summary: CheckSummary =
                serde_json::from_value(value).context("invalid restic check summary JSON")?;
            let broken_count = summary.broken_packs.as_ref().map_or(0, Vec::len);
            ensure!(
                summary.num_errors == 0
                    && broken_count == 0
                    && !summary.suggest_repair_index
                    && !summary.suggest_prune,
                "restic integrity check reported errors (num_errors={}, broken_packs={})",
                summary.num_errors,
                broken_count
            );
            return Ok(());
        }
    }
    bail!("restic check output did not contain a summary message")
}

fn sanitize_output(raw: &[u8], secrets: &[&str]) -> String {
    let mut text = String::from_utf8_lossy(raw).into_owned();
    for secret in secrets {
        if !secret.is_empty() {
            text = text.replace(secret, "[REDACTED]");
        }
    }

    let mut cleaned = String::with_capacity(text.len().min(MAX_SANITIZED_OUTPUT_CHARS + 3));
    let mut prev_space = true;
    let mut char_count = 0usize;
    let mut truncated = false;

    for ch in text.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if char_count >= MAX_SANITIZED_OUTPUT_CHARS {
            truncated = true;
            break;
        }
        cleaned.push(mapped);
        char_count += 1;
    }

    let trimmed = cleaned.trim_end();
    if truncated {
        format!("{trimmed}...")
    } else {
        trimmed.to_string()
    }
}

fn find_binary_on_path(binary: &str, path_env: &OsStr) -> Result<PathBuf> {
    for dir in env::split_paths(path_env) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    bail!("required binary '{binary}' was not found on PATH")
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_password_is_distinct_hex() {
        let a = generate_password().expect("generate first password");
        let b = generate_password().expect("generate second password");
        assert_eq!(a.len(), PASSWORD_RANDOM_BYTES * 2);
        assert_eq!(b.len(), PASSWORD_RANDOM_BYTES * 2);
        assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(a, b);
    }

    #[test]
    fn isolated_env_uses_only_temp_paths_and_allowlist() {
        let root = Path::new("/tmp/rovefs-test-sandbox");
        let env_pairs = build_isolated_env(root, OsString::from("/usr/bin:/bin"));
        let map: BTreeMap<String, OsString> = env_pairs.into_iter().collect();

        assert_eq!(map.get("PATH"), Some(&OsString::from("/usr/bin:/bin")));
        assert!(!map.contains_key("RESTIC_PASSWORD"));
        assert!(!map.contains_key("RESTIC_PASSWORD_FILE"));
        assert!(!map.contains_key("RESTIC_REPOSITORY"));
        assert!(!map.contains_key("RCLONE_CONFIG_PASS"));

        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "TMPDIR",
            "RESTIC_CACHE_DIR",
            "RCLONE_CONFIG",
            "RCLONE_CACHE_DIR",
            "RCLONE_TEMP_DIR",
        ] {
            let value = map.get(key).expect("expected isolated env key");
            assert!(
                Path::new(value).starts_with(root),
                "{key} must stay under temp root"
            );
        }
    }

    #[test]
    fn format_rclone_local_repo_requires_absolute_path() {
        assert!(format_rclone_local_repo(Path::new("relative/repo")).is_err());
        let formatted =
            format_rclone_local_repo(Path::new("/tmp/drill/repo")).expect("absolute path");
        assert_eq!(formatted, "rclone::local:/tmp/drill/repo");
    }

    #[test]
    fn sanitize_output_redacts_secrets_and_truncates() {
        let raw = b"fatal:\x1b[31m bad password supersecret123\nsecond line\r\n";
        let sanitized = sanitize_output(raw, &["supersecret123"]);
        assert!(!sanitized.contains("supersecret123"));
        assert!(sanitized.contains("[REDACTED]"));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\x1b'));

        let long = vec![b'a'; MAX_SANITIZED_OUTPUT_CHARS + 50];
        let truncated = sanitize_output(&long, &[]);
        assert!(truncated.ends_with("..."));
        assert_eq!(truncated.len(), MAX_SANITIZED_OUTPUT_CHARS + 3);
    }

    #[test]
    fn parse_backup_snapshot_id_reads_summary_line() {
        let sample = br#"
{"message_type":"status","percent_done":0.5}
{"message_type":"summary","files_new":2,"snapshot_id":"deadbeef1234"}
"#;
        let id = parse_backup_snapshot_id(sample).expect("parse summary");
        assert_eq!(id, "deadbeef1234");
        assert!(parse_backup_snapshot_id(br#"{"message_type":"status"}"#).is_err());
    }

    #[test]
    fn parse_snapshot_ids_extracts_ids() {
        let sample = br#"[{"id":"aaa111"},{"id":"bbb222"}]"#;
        let ids = parse_snapshot_ids(sample).expect("parse snapshots");
        assert_eq!(ids, vec!["aaa111", "bbb222"]);
    }

    #[test]
    fn parse_check_summary_rejects_errors_and_broken_packs() {
        let ok_sample = br#"{"message_type":"summary","num_errors":0,"broken_packs":null,"suggest_repair_index":false,"suggest_prune":false}"#;
        assert!(parse_check_summary(ok_sample).is_ok());

        let err_sample = br#"{"message_type":"summary","num_errors":1,"broken_packs":null}"#;
        assert!(parse_check_summary(err_sample).is_err());

        let broken_sample =
            br#"{"message_type":"summary","num_errors":0,"broken_packs":["pack1"]}"#;
        assert!(parse_check_summary(broken_sample).is_err());
    }

    #[test]
    fn verify_tree_checks_exact_files_and_bytes() {
        let dir = Builder::new()
            .prefix("verify-tree-test-")
            .tempdir()
            .unwrap();
        let expected = BTreeMap::from([
            (PathBuf::from("a.txt"), b"hello".to_vec()),
            (PathBuf::from("sub/b.bin"), vec![0x00, 0xff, 0x42]),
        ]);
        write_fixture_tree(dir.path(), &expected).unwrap();
        assert_eq!(verify_tree(dir.path(), &expected).unwrap(), 2);

        // Extra file fails
        fs::write(dir.path().join("extra.txt"), b"unexpected").unwrap();
        assert!(verify_tree(dir.path(), &expected).is_err());
        fs::remove_file(dir.path().join("extra.txt")).unwrap();

        // Modified bytes fail
        fs::write(dir.path().join("sub/b.bin"), [0x00, 0xfe, 0x42]).unwrap();
        assert!(verify_tree(dir.path(), &expected).is_err());

        // Missing file fails
        fs::remove_file(dir.path().join("sub/b.bin")).unwrap();
        assert!(verify_tree(dir.path(), &expected).is_err());
    }
}
