# Design and milestones

## Product decisions

The first supported targets are macOS and Linux, including headless Ubuntu. Both need unattended operation and recovery without a desktop session. The implementation starts with Rust, rclone and Restic. Replace a component only when benchmarks and compatibility tests justify it.

- Present a dedicated mounted tree. Keep normal file access for applications and agents. Offer the same status and failure details through a CLI with structured output. Add a local dashboard later.
- Use one configurable cache drive. Adapt cleanup to local pressure. Only evict idle, unpinned, verified and independently backed-up content. Pinned files use real disk space beyond the temporary cache budget.
- Support offline reads for available data and durable offline edits. Report a missing online file promptly. Distinguish queued, uploaded and verified. Keep both copies on a conflict. Local concurrent writers still need the usual application-level coordination.
- Separate workspace and backup access. Allow optional folder encryption in the workspace. Always encrypt backups before upload and keep recovery material independent. Agents with administrator access need a protection boundary beyond local file permissions.
- Back up priority data hourly and all eligible sources nightly. Check integrity weekly. Preview retention at 24 hourly, 30 daily and 12 monthly snapshots. Never remove an old snapshot merely because a job started.
- Recover files, projects, service settings and database exports to empty destinations on a replacement machine. Keep operating system recovery independent. Document all exclusions and protect cloud-only originals separately.

## Development stages

1. **Local lab.** Exercise crash recovery, conflicting writes, cache decisions, missed backups and a complete two-volume recovery drill using synthetic files.
2. **Filesystem prototype.** Test normal file operations against a disposable mount on both platforms. Measure idle CPU and memory, concurrent transfers, disk pressure and restart behavior. Verify that a missing mount never redirects a write into an ordinary directory.
3. **Cloud pilot.** Use narrow permissions for a dedicated test folder. Prove offline reconciliation, quota exhaustion, token renewal and credential isolation. Check that the workspace cannot alter backup history. Compare rclone behavior with the cache policy before enabling automatic eviction.
4. **Recovery trial.** Identify volumes independently of their paths, verify all eligible sources and validate database exports. Restore current and older files on a clean machine with separately held recovery material. Require independent verification before relying on a backup.
5. **Distribution.** Publish installation guidance, compatibility results and resource measurements. Build a Homebrew tap and Linux packages after restore and upgrade tests. Keep provider-specific code separate from the core.

## Limits of the lab

The simulated remote shares a local filesystem with its queue. The worker publishes immutable numbered revisions and checks their contents. An interrupted publication can be replayed if the next revision already matches. Missing or altered baselines are conflicts. The lab lock protects only the local index during each operation. It does not coordinate editors.

Real cloud operations require independent revision checks and failure testing. This build does not provide a real mount, a backup scheduler, continuous synchronization or an automatic conflict resolver.
