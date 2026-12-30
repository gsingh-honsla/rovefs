# RoveFS

A local-first file workspace and encrypted backup tool for macOS and Linux, designed for people and automated agents.

**Development preview. Use disposable test data only.** This version simulates a remote directory on disk. It can run an encrypted recovery drill with real Restic and rclone binaries. It cannot mount Google Drive, protect real files, or replace your current backup.

## Try the offline queue

Build with a current stable Rust toolchain. The queue has no cloud dependencies.

```sh
cargo build --locked
app=./target/debug/rovefs
root="$(mktemp -d)/lab"
"$app" lab init "$root"
printf 'hello from offline storage' | "$app" lab put "$root" hello.txt
"$app" --json lab status "$root"
"$app" --json lab worker "$root" --once
"$app" --json lab status "$root"
```

The first status should show `hello.txt` as queued. After a worker pass, it should appear under `verified`. Each command is a separate process. Omit `--once` for a foreground worker that checks periodically until interrupted. No service is installed.

The lab accepts flat, lowercase names and files up to 32 MiB. It keeps only the latest pending edit per name. Its test objects and simulated remote revisions are plaintext and remain on disk. Use a private directory you control. A conflict preserves the staged bytes and the existing destination. Never use a shared, untrusted directory or rely on this lab as an archive.

## Test an encrypted restore

Install [Restic](https://restic.net/) and [rclone](https://rclone.org/) on your PATH. No cloud sign-in is needed.

```sh
cargo run --locked -- doctor
cargo run --locked -- --json drill
```

The drill generates two sample volumes, separate temporary passwords and two encrypted local repositories via rclone. It backs up two revisions of each volume, reads and checks all repository data, restores all four snapshots into empty folders and compares paths and bytes. It removes its temporary data when it exits normally. Tested locally with Restic 0.20.0 and rclone 1.76.1.

## Preview the policies

These commands only report decisions. They never schedule jobs, prune snapshots or delete files.

```sh
printf '%s' '[{"path":"sample","bytes":100,"last_used":1,"pinned":false,"in_use":false,"pending":false,"verified":true,"backed_up":true}]' |
  cargo run --locked -- --json cache-plan --capacity 1000 --free 120
cargo run --locked -- --json backup-plan --now 1800000000 --source-available --access-ready
```

Space is in bytes. A higher last-used value means a newer access. The cache defaults to 50 GB and a 20% free-space target. The scheduler takes successful completion times in Unix seconds, with missing values treated as never completed. Run each command with `--help` for its options.

For valid commands, exit code 0 means success, 1 signals an operational error, and 2 indicates a conflict, missing prerequisite or capacity shortfall. Invalid command syntax can also return 2. Use `--json` to receive one compact object per result.

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

See [Design and milestones](docs/design.md) for the planned workspace, safety boundaries and outstanding tests. This project uses the [Apache License 2.0](LICENSE).
