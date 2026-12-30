# Contributing to RoveFS

Use disposable fixtures. No cloud access is needed for the test suite. Keep real accounts, backup repositories and production mounts out of development runs.

Run the checks in the [README](README.md) before proposing a change. For the recovery drill, include the Restic and rclone versions in the test report. The default suite runs independently of those executables.

For changes to file handling, include a regression test for interrupted writes or recovery. For performance changes, report workload size, peak memory and elapsed time on the same hardware before and after. For a replacement storage engine, show that existing test archives can still be recovered independently.

Report issues with the smallest reproducible example, OS, CPU architecture, RoveFS version and redacted error output. Never include access tokens, key material, real file contents or personal paths.
