# Architecture

## Layout

```
src/
├── main.rs                 process entry, exit codes
├── lib.rs                  context construction, signal/logging setup, dispatch
├── cli/                    clap command definitions
├── commands/               one module per CLI command
├── engine/
│   ├── scanner.rs          bounded parallel metadata walker
│   ├── classifier.rs       grouping, deterministic risk rules, evidence
│   ├── cleaner.rs          revalidation + quarantine/permanent actions
│   ├── verifier.rs         identity/open-file/allowlist checks
│   ├── optimizer.rs        advisory suggestions only
│   ├── scheduler.rs        scan-only launchd LaunchAgent
│   └── mod.rs              scan orchestration/report schema
├── modules/                rule/probe modules per ecosystem
├── platform/macos/         statfs, sysctl, APFS/diskutil, processes, access
├── safety/                 protected paths, policy, quarantine, rollback
├── storage/                app paths, SQLite history, operation lock
├── config/                 TOML parsing + invariant enforcement
├── reporting/              JSON/CSV/text report renderers
├── tui/                    ratatui dashboard and selector
└── util/                   bytes, paths, time, exec, output, fs, cancellation
```

The required structure was preserved. Extra modules (`modules/other.rs`,
`storage/lock.rs`, `reporting/csv.rs`, etc.) separate concerns that would
otherwise make the core files unsafe or untestable.

## Scan flow

1. `engine::run` selects rules for the requested targets.
2. Rules are grouped into scan roots; nested roots are deduplicated.
3. The walker scans roots with a fixed worker pool and bounded channels.
4. The classifier maps each entry to a rule-specific *unit*:
   - cache/log/leftover units are usually the immediate child of a root;
   - browser/Xcode roots may be the root itself;
   - project artifacts (`node_modules`, `target`, `__pycache__`) are dynamic
     units under configured developer roots with manifest checks.
5. Group accumulators sum logical/allocated sizes, deduplicate hardlinks and
   remember observation identity/owner/mtime.
6. Finalization applies age, process, manifest, protection, exclusion,
   application-index and mount checks; emits candidates sorted by allocated
   size; caps the report and attaches warnings.
7. The report is saved atomically to `~/Library/Application Support/Purge/`
   `last_scan.json` by commands that scan.

## Why a custom walker

`jwalk` and `walkdir` were evaluated. Purge needs:

- a hard cap on queued work and results (backpressure);
- cancellation checks in the traversal loop;
- per-entry device comparisons for external mounts;
- hardlink identity deduplication;
- no symlink following for roots and entries;
- errors delivered without aborting.

The custom `scanner.rs` uses crossbeam bounded channels and standard library
`read_dir`/`symlink_metadata`. It is a small, auditable surface. Metadata is
read in worker threads; the main thread feeds the classifier and progress
callback. The queue capacity and thread count are profile-controlled and
clamped.

Hardlink accounting uses a mutex-protected `HashSet<(dev, ino)>` only for files
with `nlink > 1`. Directory entries carry allocated blocks; sparse detection
compares logical size vs allocated blocks. A symlink is emitted as an entry but
never traversed.

## Cleaner flow

```
plan candidates
  → filter risk (SAFE unless --deep REVIEW)
  → dedupe overlapping units
  → acquire operation flock
  → reconcile interrupted DB/quarantine
  → for each item:
       verify allowlist/protected/identity/symlink
       lsof open-file check
       quarantine rename transaction + DB record, or explicit permanent delete
       update result
  → finish operation row (counts/sizes/status)
```

Quarantine creates `items/<uuid>/payload` and `meta.json`, inserts a pending DB
row, renames, verifies, commits the DB status, then reports. Any failure rolls
back if the payload was moved. `restore` refuses overwrite and uses the same
atomic rename machinery. `empty` uses a no-follow/no-mount-crossing controlled
delete and updates the DB as deleted.

## Storage

SQLite (WAL, synchronous FULL) stores:

- `operations` — metadata-only audit; statuses running/completed/partial/
  failed/cancelled/interrupted.
- `quarantine` — original path display token + raw bytes, payload relative
  path, identity, risk/rule/reason, sizes, status, timestamps, error.
- `PRAGMA user_version` = 1.

Files are owner-only; the data dir/quarantine are mode 0700. A `flock` lock file
serializes destructive actions. Reports and snapshots are written via a
sibling temp file + fsync + rename.

## TUI threading

The dashboard owns state and a single background job at a time:

- scan thread: `engine::run`, progress atomics, final `ScanOutput` through mpsc;
- clean thread: `cleaner::execute`, progress atomics, final outcome through mpsc;
- restore: synchronous under the operation lock (single item).

Quitting during a clean cancels between atomic items and waits for completion.
The terminal guard restores raw mode/alternate screen on normal exit and unwind.

## Config safety

`Config::load` parses with `serde` then `enforce_safety_invariants` raises or
forces values. Destructive commands fail closed on invalid TOML. Custom paths
add REVIEW-only rule candidates. Excluded paths narrow the scan and also block
cleaning if a path is inside/contains an exclusion.

## Reporting

`report` combines `last_scan.json` with operation rows whose `started_at` is at
or after the scan timestamp. JSON paths use a percent-token encoding that
preserves invalid UTF-8 bytes; CSV/text use lossy display paths. File contents
are never included. `include_paths = false` redacts paths recursively in the
JSON report and primary path fields in CSV/text.

## External tools

All calls use `Command` directly (no shell), bounded output and timeouts.
Docker/Homebrew integrations branch before file cleanup; they never run under a
generic `clean all`. Docker never touches volumes or Desktop's virtual disk.
