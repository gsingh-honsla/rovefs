mod cache;
mod lab;
mod policy;
mod recovery;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::{
    io,
    path::PathBuf,
    process::{Command, ExitCode},
    time::Duration,
};

#[derive(Parser)]
#[command(
    version,
    about = "Experimental local alpha. Work only with disposable local fixtures."
)]
struct Args {
    /// Emit one JSON object per event.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Report local tool availability. No cloud credentials or mounts are used.
    Doctor,
    /// Verify two temporary encrypted archives through rclone's local backend.
    Drill,
    /// Plan cache cleanup from a JSON inventory on stdin. Never deletes files.
    CachePlan {
        #[arg(long)]
        capacity: u64,
        #[arg(long)]
        free: u64,
        #[arg(long, default_value_t = 50_000_000_000)]
        limit: u64,
        #[arg(long, default_value_t = 20)]
        reserve_percent: u8,
    },
    /// Preview a single source's jobs based on successful runs, in Unix seconds.
    BackupPlan {
        #[arg(long)]
        now: u64,
        #[arg(long)]
        last_hourly: Option<u64>,
        #[arg(long)]
        last_nightly: Option<u64>,
        #[arg(long)]
        last_integrity: Option<u64>,
        #[arg(long)]
        source_available: bool,
        #[arg(long)]
        access_ready: bool,
    },
    /// Exercise the durable queue with local test files and a simulated remote.
    Lab {
        #[command(subcommand)]
        action: LabAction,
    },
}

#[derive(Subcommand)]
enum LabAction {
    /// Create a new isolated, private lab directory.
    Init { root: PathBuf },
    /// Read a small test payload from stdin and queue it offline.
    Put { root: PathBuf, name: String },
    /// Check the queue, including the last confirmed version.
    Status { root: PathBuf },
    /// Publish queued objects to the local simulated remote and verify them.
    Sync { root: PathBuf },
    /// Run foreground worker passes under a supervisor. Ctrl-C to stop.
    Worker {
        root: PathBuf,
        #[arg(long, default_value_t=10, value_parser=clap::value_parser!(u64).range(1..=3600))]
        interval: u64,
        #[arg(long)]
        once: bool,
    },
}

fn version(tool: &str) -> Option<String> {
    let dir = tempfile::tempdir().ok()?;
    let result = Command::new(tool)
        .arg("version")
        .env_clear()
        .env("PATH", std::env::var_os("PATH")?)
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .output()
        .ok()?;
    if !result.status.success() {
        return None;
    }
    let text = String::from_utf8(result.stdout).ok()?;
    let mut words = text.lines().next()?.split_whitespace();
    (words.next()? == tool).then(|| words.next().map(str::to_owned))?
}

fn emit(value: &Value, machine: bool) {
    if machine {
        println!("{value}");
    } else {
        println!("{value:#}");
    }
}
fn execute(args: Args) -> Result<bool> {
    match args.command {
        Action::Doctor => {
            let restic = version("restic");
            let rclone = version("rclone");
            let ok = restic.is_some() && rclone.is_some();
            emit(
                &json!({"mode":"local-only","os":std::env::consts::OS,"arch":std::env::consts::ARCH,
                "rclone":rclone,"restic":restic,"recovery_tools_found":ok}),
                args.json,
            );
            Ok(ok)
        }
        Action::Drill => {
            let report = recovery::drill()?;
            emit(
                &json!({"backend":"rclone-local", "result":report}),
                args.json,
            );
            Ok(report.integrity_checked && report.snapshots == 4 && report.files_verified >= 4)
        }
        Action::CachePlan {
            capacity,
            free,
            limit,
            reserve_percent,
        } => {
            let entries: Vec<cache::Entry> =
                serde_json::from_reader(io::BufReader::new(io::stdin().lock()))
                    .context("invalid cache inventory")?;
            let plan = cache::plan(&entries, capacity, free, limit, reserve_percent)
                .map_err(anyhow::Error::msg)?;
            emit(&json!({"dry_run":true,"plan":plan}), args.json);
            Ok(plan.shortfall_bytes == 0)
        }
        Action::BackupPlan {
            now,
            last_hourly,
            last_nightly,
            last_integrity,
            source_available,
            access_ready,
        } => {
            let report = policy::evaluate(
                now,
                last_hourly,
                last_nightly,
                last_integrity,
                source_available,
                access_ready,
            )?;
            emit(&json!({"dry_run":true,"plan":report}), args.json);
            Ok(report.blocked.is_empty())
        }
        Action::Lab { action } => {
            let mut last = None;
            loop {
                let report = lab_pass(&action)?;
                let ok = report.conflicts.is_empty();
                let event = serde_json::to_value(report)?;
                if last.as_ref() != Some(&event) {
                    emit(&event, args.json);
                }
                if let LabAction::Worker {
                    once: false,
                    interval,
                    ..
                } = action
                {
                    last = Some(event);
                    std::thread::sleep(Duration::from_secs(interval));
                } else {
                    return Ok(ok);
                }
            }
        }
    }
}

fn lab_pass(action: &LabAction) -> Result<lab::Report> {
    use lab::Lab;
    match action {
        LabAction::Init { root } => Lab::init(root)?.inspect(false),
        LabAction::Put { root, name } => {
            let mut lab = Lab::open(root)?;
            lab.put(name, io::stdin().lock())
                .context("offline save failed")?;
            Ok(lab.pending())
        }
        LabAction::Status { root } => Lab::open(root)?.inspect(false),
        LabAction::Sync { root } | LabAction::Worker { root, .. } => Lab::open(root)?.inspect(true),
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let machine = args.json;
    match execute(args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(e) => {
            if machine {
                eprintln!("{}", json!({"error":format!("{e:#}")}));
            } else {
                eprintln!("Error: {e:#}");
            }
            ExitCode::FAILURE
        }
    }
}
