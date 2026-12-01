# Changelog

All notable changes are documented here. This project follows semantic
versioning once published.

## [0.1.0] - 2026-12-01

### Added

- Native Rust CLI `purge` with scan, clean, analyze, doctor, status, history,
  quarantine, restore, find, disk, monitor, report, config, schedule and update
  commands.
- Bounded parallel filesystem walker with profiles (`eco`, `balanced`,
  `performance`), cancellation, hardlink dedup, sparse/allocation tracking,
  external-volume protection, and partial error reporting.
- Deterministic SAFE/REVIEW/HIGH/PROTECTED classification with evidence,
  rule IDs and confidence.
- System cache/log/diagnostic/temporary rules.
- Xcode, Node, Python, Rust, Gradle/Maven/Android, CocoaPods, Flutter, Go,
  Ruby, Composer, Playwright and VS Code/Cursor cache rules.
- Browser cache-only cleanup for Safari, Chrome/Chromium, Firefox, Edge,
  Brave, Arc and Opera; profiles/cookies/history protected.
- Application leftover correlation with installed apps, Info.plist bundle IDs,
  process checks and LaunchAgent evidence; REVIEW-only.
- Duplicate detection by size, partial BLAKE3 and full BLAKE3 with hardlink
  awareness and protected-library exclusions.
- Quarantine by same-volume atomic rename, JSON metadata sidecars, SQLite history,
  operation lock, crash reconciliation, byte-preserving paths, restore without
  overwrite, explicit permanent empty.
- SafetyPolicy allowlists, protected paths/containers, symlink rejection,
  path traversal checks, mount-point deletion refusal, TOCTOU identity
  revalidation, open-file checks.
- APFS/statfs/diskutil inventory, local snapshot inventory (informational).
- LaunchAgent scan-only scheduling with explicit confirmation.
- JSON/CSV/text reporting; last-scan snapshots; no telemetry.
- ratatui dashboard with ten sections, keyboard navigation, selection, search,
  details, background scan/clean, quarantine/history management and settings.
- Integration tests for dry-run isolation, quarantine/restore, Unicode paths,
  symlink attacks, changed identities, open files, protected documents/cloud,
  leftovers, hardlinks, stale plans, duplicate hashing and interrupted records.
- CI workflow, release/universal/checksum/signing scripts, Homebrew formula
  template, threat model, rule catalog, architecture and performance docs.

### Known limitations

- Automatic remote updates disabled.
- Snapshot deletion, browser private-data cleanup, Docker volumes and
  simulator/Xcode Archive deletion deliberately unsupported.
- System-wide `/Library` cleanup is REVIEW and often permission-blocked.
- Incremental scanning is reserved and not trusted for destructive operations.
- Homebrew formula/releases are not published from this repository.
