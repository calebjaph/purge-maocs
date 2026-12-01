# Purge

**Purge — Reclaim your system.**

Purge is a native macOS storage analysis and cleanup CLI written in Rust. It is
designed as a safety-first alternative to GUI "cleaner" products: metadata-only
scanning, deterministic rules, explicit consent, quarantine by default, local
execution and zero telemetry.

This repository contains a working v0.1.0 implementation — not a mockup.

```
$ purge scan
PURGE  /  DEEP SCAN
2026-12-01T21:07:41Z · profile balanced · 904 ms · 1234 entries
logical 23.2 GB · allocated 24.1 GB · 12 hardlink duplicate(s) · 4 error(s)
candidates: 18 SAFE (3.1 GB), 7 REVIEW (8.4 GB), 3 HIGH (21 GB)
```

## Status

- Targets macOS 13+; this build was developed and tested on macOS 27.0 arm64.
  Intel builds are compile-checked in CI, not runtime-tested on every release.
  Older macOS versions are not independently verified by this repository.
- Rust stable (MSRV 1.88).
- CLI, scan engine, safety engine, quarantine, SQLite history, JSON/CSV/text
  reports, TUI dashboard and automated tests are implemented.
- Purge never asks for administrator rights, disables SIP/TCC/Gatekeeper/
  FileVault, installs a background service without consent, or executes remote
  update code.
- `purge update` explains the manual update policy; automatic remote updates
  are intentionally disabled in this build.
- The Homebrew formula, signed binaries and notarized releases are prepared as
  distribution templates but are **not published** by this repository.

## Why this design

Purge separates four things that cleaner tools often conflate:

1. **Discovery** — metadata-only traversal (`lstat`, allocated blocks, ages,
   ownership, inode identity). File contents are never loaded except for
   duplicate hashing.
2. **Classification** — deterministic rules produce `SAFE`, `REVIEW`, `HIGH` or
   `PROTECTED`, with evidence. Unknown is never `SAFE`.
3. **Decision** — a human confirms a concrete plan. Default plans only contain
   `SAFE` items. Open files and changed identities are rechecked immediately
   before action.
4. **Action** — atomic same-volume rename into quarantine. Permanent deletion is
   a separate, explicit command. Space moved to quarantine is reported
   separately from space actually freed.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
[docs/RULES.md](docs/RULES.md).

## Quick start

```bash
# Build
cargo build --release

# Use the local binary
./target/release/purge --help

# Read-only analysis
purge scan
purge scan --deep
purge scan --json

# Preview exactly what would happen
purge clean --dry-run
purge clean caches --dry-run --json

# Clean SAFE user caches; opens a typed confirmation prompt
purge clean caches

# Review-only developer artifacts
purge clean node --deep --dry-run
```

`purge` with no arguments opens the interactive dashboard when stdin and stdout
are terminals. In a pipeline it prints help instead.

## Install

```bash
cargo install --path .
```

The package is named `purge-cli` and installs the binary `purge`. `cargo
install --path .` works without publishing. A Homebrew tap formula template is
provided under `packaging/homebrew/`; it is not claimed to be available in any
tap.

## Commands

| Command | Behavior |
| --- | --- |
| `purge scan [--deep] [--json]` | Scan authorized cleanup roots, classify and save the last scan locally. |
| `purge clean [TARGET] [--safe] [--deep] [--dry-run] [--interactive] [--yes]` | Preview and clean. Default is SAFE-only and quarantine. |
| `purge analyze [--path DIR] [--json]` | Logical/allocated size breakdown, top files and immediate children. |
| `purge doctor [--json]` | macOS, access, modules, external tools, config, history and quarantine diagnostics. |
| `purge status [--json]` | Storage, last scan, quarantine and latest operation. |
| `purge history [--limit N] [--json]` | Transactional operation history. |
| `purge quarantine [list\|inspect ID\|empty] [--json]` | Inspect quarantine or permanently empty it with confirmation. |
| `purge restore ID [--to PATH] [--json]` | Restore one item without overwriting. |
| `purge restore --all` | Best-effort restore of every non-conflicting item. |
| `purge find large --min-size 1GB [--path DIR]` | Read-only large file inventory. |
| `purge find duplicates [--path DIR] [--min-size 1MB]` | Size grouping → partial BLAKE3 → full BLAKE3. Never deletes. |
| `purge find orphaned` | Application leftovers with evidence; REVIEW only. |
| `purge find stale --days 90` | Age-based read-only inventory. Age alone is not junk. |
| `purge find incomplete` | Partial downloads/old installers in `~/Downloads`; read-only. |
| `purge find projects` | Detect project manifests and artifact presence under developer roots. |
| `purge disk [--json]` | APFS container/volume and local snapshot inventory. |
| `purge monitor [--once] [--interval N] [--json]` | Free-space monitor; Ctrl+C exits. |
| `purge report --format json\|csv\|text [--output PATH]` | Report last scan plus operations since that scan. |
| `purge config [show\|path\|init\|validate]` | Effective configuration and offline initialization. |
| `purge schedule scan [--weekly] [--yes]` | Scan-only LaunchAgent; never cleans. |
| `purge schedule list` / `remove` | Inspect/remove the Purge LaunchAgent. |
| `purge update` | Explains the signed, offline update policy. |

Clean targets: `all`, `system`, `caches`, `logs`, `temporary`, `xcode`,
`docker`, `homebrew`, `node`, `python`, `rust`, `gradle`, `browsers`,
`leftovers`, `other`.

Examples:

```bash
purge clean system --dry-run --json
purge clean xcode --yes
purge clean logs --dry-run
purge clean homebrew            # previews `brew cleanup -n`, then asks
purge clean docker --deep       # builder/image + stopped containers only
purge clean leftovers --deep    # REVIEW items; inspect evidence first
```

Non-interactive JSON cleanup requires `--yes`; `--json --dry-run` does not
mutate targets or overwrite the last scan. `HOME`, `PURGE_HOME`,
`PURGE_DATA_DIR`, `PURGE_CONFIG_DIR` and `PURGE_QUARANTINE_DIR` can relocate
analysis/data paths. Relocation does not
weaken the safety policy. `PURGE_HOME` is primarily for test isolation and
power-user homes.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Operational failure |
| 2 | Invalid usage/configuration |
| 3 | Blocked by safety policy |
| 4 | Permission/access failure |
| 5 | Partial operation (some items failed or were skipped) |
| 130 | Cancelled (Ctrl+C) |

## Risk model

Every candidate contains:

`id`, `path`, `category`, `logical_size`, `allocated_size`,
`last_modified`, `owner`, `risk_level`, `confidence`, `reason`, `rule_id`,
`recommended_action`, plus stable file identity (`dev`, `ino`, size, mtime,
mode, uid/gid, link count) and evidence.

- `SAFE` — a known regenerable location (cache, diagnostic log, Xcode build
  product, package-manager cache, or similar), old enough where required, with
  no related process active. Re-verified at execution.
- `REVIEW` — needs a human decision: project dependencies, virtual
  environments, package caches that may be needed offline, application
  leftovers, system-wide caches, browsers that are running, changed identities.
- `HIGH` — can affect debugging/development workflows (for example old Xcode
  device support). Never automated.
- `PROTECTED` — system/user data, credentials, media libraries, cloud/File
  Provider data, backups, active/open files, Git internals, SDKs/config.

Default `purge clean` selects only `SAFE`. `--deep` adds `REVIEW`; it never adds
`HIGH` or `PROTECTED`. Application leftovers are never `SAFE`.

See [docs/RULES.md](docs/RULES.md) for implemented rule families.

## Safety architecture

- **Allowlist, not denylist.** A candidate must be under a known cleanup root
  and pass built-in protection checks.
- **Protected locations** include `/System`, `/usr`, `/bin`, `/sbin`, `/dev`,
  `/cores`, `/private/var`, `/Library/Keychains`, `/Applications`, `/Volumes`,
  `~/Documents`, `~/Desktop`, `~/Pictures`, `~/Music`, `~/Movies`, `~/Downloads`,
  `~/.ssh`, `~/.gnupg`, Keychains, Mail/Messages/Photos, iCloud/CloudStorage,
  Dropbox/OneDrive/Google Drive/Box/Nextcloud components, iOS backups, Xcode
  archives/provisioning/device data/runtimes, browser profiles, SDK/toolchain
  directories and media libraries. `/Library/Caches` and `/Library/Logs` are
  analysis locations but are `REVIEW` because of privileges/system impact.
- **Symlinks are never followed** during scan or deletion. A symlink candidate is
  rejected.
- **Registry root containers** such as `~/Library/Caches` itself cannot be
  deleted; only classified units beneath them.
- **TOCTOU checks** compare device/inode/size/mtime/mode immediately before
  action. Quarantine rechecks again inside its atomic move transaction.
- **Open files** are checked with `lsof` before cleaning; if the check cannot be
  completed, the item is skipped.
- **Mount points** are never crossed during recursive permanent deletion.
- **No `rm -rf`**. Moves use `rename(2)`; permanent deletion uses a controlled
  no-follow walker that refuses symlinks and device changes.
- **One destructive operation at a time** via an advisory `flock` lock.
- **Crash reconciliation**: abandoned `running` operations are marked
  interrupted; pending quarantine records with a payload are recovered.
- **No privilege escalation.** Destructive operations are refused when running
  as root. System-wide REVIEW items may require manual action.

### Quarantine and space accounting

Default quarantine location:

```
~/Library/Application Support/Purge/Quarantine/items/<uuid>/
├── payload
└── meta.json
```

Metadata is also recorded in SQLite
(`~/Library/Application Support/Purge/history.db`) with original path bytes,
inode identity, mode/ownership, category, rule, risk, reason, sizes and status.
A same-volume move does **not** free space. Purge reports:

- `quarantined_bytes` — data moved, still consuming the volume;
- `freed_bytes` — actual deletion during this operation;
- `quarantine --empty` — explicit permanent deletion of quarantined payloads.

Restore refuses to overwrite an existing path. If the original parent vanished,
restore fails safely; use `--to` for a specific destination when needed. Paths
that are not valid UTF-8 are stored with byte-preserving tokens in reports and
raw bytes in SQLite where supported by the filesystem.

## Developer cleanup

Implemented families include:

- **Xcode** — `DerivedData`, module cache, simulator cache, SwiftPM cache,
  device support (HIGH; review only). Archives, provisioning profiles,
  simulator devices and runtimes are protected/informational. `xcrun simctl` is
  used to count unavailable devices; Purge does not delete simulator internals.
- **Node** — npm/Yarn/pnpm/Bun/node-gyp caches; project `node_modules`,
  Next.js/Turborepo/Parcel caches as REVIEW with manifest checks.
- **Python** — pip/uv/pytest/Ruff/mypy caches; `__pycache__`; virtual
  environments and project caches with manifest checks (venvs REVIEW).
- **Rust** — Cargo registry cache, rustup downloads/temp; Cargo `target` as
  REVIEW only when a sibling `Cargo.toml` exists; toolchains protected.
- **Gradle/Maven/Android** — Gradle caches/wrapper and local Maven repo as
  REVIEW; Android Studio caches; AVDs/SDKs protected.
- **Homebrew** — preview and execute only official `brew cleanup`; no direct
  Cellar manipulation.
- **Docker** — official Docker CLI; dangling images and build cache, plus
  stopped containers only with `--deep`. Dangling volumes and custom networks
  are identified but never pruned. Docker Desktop's disk image is never
  touched.
- **Other caches** — CocoaPods, Flutter/Dart, Go build/module caches, Ruby
  gem/Bundler, Composer, Playwright, VS Code/Cursor caches. SDKs, extensions,
  settings and user data are protected.

The rule engine intentionally classifies project dependencies, virtual
environments and local package stores as REVIEW rather than "junk". Purge does
not mutate source repositories.

## Browsers

Supported cache roots: Safari, Chrome/Chromium, Firefox, Edge, Brave, Arc and
Opera. Only regenerable cache directories are candidates. Cookies, passwords,
sessions, history, profiles, extensions, form data and browser databases are
protected. If a browser process is running, its cache becomes HIGH and is
never automated, even with `--deep`; Purge also rechecks browser/Xcode processes
and open files immediately before action. Cleaning history/private data is not
implemented as an automatic cleanup path.

## APFS reality

Purge distinguishes **logical size**, **allocated blocks**, **quarantine
size**, and **actually freed space**. On APFS, deleting a file does not
necessarily free its logical size because of:

- clones sharing blocks;
- compression and sparse files;
- local/Time Machine snapshots retaining old blocks;
- purgeable space managed by macOS.

Purge never promises to remove the `System Data` category, never deletes
snapshots (informational only), and reports total filesystem free space from
`statfs` plus APFS container data from public `diskutil` output.

## Scanning engine

`src/engine/scanner.rs` implements a custom bounded parallel walker rather than
`jwalk`/`walkdir`:

- fixed worker threads, bounded job and result channels (backpressure);
- per-directory metadata reads in workers, one `lstat` per entry;
- no symlink following; device-change detection to avoid external volumes;
- hardlink dedup via `(dev, ino)` counters;
- sparse-file detection from allocated blocks;
- cancellation polling and partial results;
- Unicode/non-UTF-8 paths using `OsString`/`PathBuf` end-to-end;
- errors are collected, not fatal.

Profiles:

- `eco` — fewer workers, smaller queues (minimum pressure);
- `balanced` — default (half the CPUs, bounded queue);
- `performance` — more workers within fixed safety caps.

`scanner.max_threads` clamps all profiles. Maximum workers are capped at 32.
Incremental scan caching is deliberately not used for destructive plans in this
release; `scanner.incremental` is reserved and reported by `doctor`.

## Duplicate detection

1. Group regular files by logical size (hardlinks are one inode).
2. Hash a 64 KiB prefix and suffix with BLAKE3; small files are fully hashed.
3. Full BLAKE3 only for partial-hash collisions.
4. Revalidate identity before proposing groups.

Protection: Photos libraries, app bundles, Git internals, iOS backups, cloud and
File Provider paths are excluded. Duplicates are advisory only; there is no
automatic deletion. `--max-files` caps metadata memory; the command tells you to
narrow the path when reached.

## TUI

Sections: Overview, Deep Scan, System Junk, Developer Tools, Applications, Large
Files, Duplicates, Quarantine, History, Settings.

Keys:

```
Tab / Shift+Tab  navigate pages      1..9,0  jump to page
Up/Down          move                 Space   select
A / N            select all / none    S       scan
C                clean selection      D       details
R                restore              O       sort size/path
/                search               Esc     back
Q / Ctrl+C       quit
```

The dashboard runs scans and cleanups on background threads and revalidates
every item. Quitting during a cleanup cancels between items and waits for the
current atomic step. Large Files and Duplicates pages intentionally direct you
to their read-only CLI commands instead of showing fabricated data.

## Configuration

`~/.config/purge/config.toml` is optional. Example:

```toml
[general]
profile = "balanced"
telemetry = false

[scanner]
# max_threads = 8
follow_symlinks = false
scan_external_volumes = false
incremental = false
include_hidden = true

[cleanup]
require_confirmation = true
minimum_age_days = 7

[safety]
protect_cloud_storage = true
protect_active_applications = true
allow_unknown_paths = false
excluded_paths = ["~/Library/Caches/MyExcludedCache"]

[[safety.custom_review_paths]]
path = "~/Library/Application Support/MyOldTool"
reason = "Tool was uninstalled manually"
minimum_age_days = 30

[quarantine]
enabled = true
retention_days = 14
automatic_permanent_deletion = false
max_size_bytes = 107374182400

[modules]
developer_roots = []
extra_developer_roots = ["~/Work"]
enable_node = true
enable_python = true
enable_rust = true
enable_gradle = true
enable_homebrew = true
enable_docker = true

[reporting]
include_paths = true
max_candidates = 5000
```

Safety invariants are enforced after parsing: telemetry, symlink following,
unknown-path cleanup, disabling cloud/active-app protection, automatic permanent
deletion and disabling confirmation cannot be enabled. `minimum_age_days` is at
least 1 for SAFE rules. Invalid configuration fails closed for destructive
commands. Custom paths can add REVIEW candidates only; they cannot override
protected paths or built-in deny rules.

```bash
purge config           # effective config
purge config init      # create a commented default file, never overwrites
purge config validate
```

## Doctor

`purge doctor` reports macOS/kernel/architecture/hardware, disk, config validity
and warnings, readable/writable access probes, module availability, external
tools, SQLite integrity, pending operations, quarantine size and last scan. It
never prompts for privileges. If Full Disk Access is limited, Purge continues in
a reduced-capability mode and reports the affected locations. Grant access
manually in System Settings if desired; Purge never bypasses TCC.

## Testing

```bash
cargo test --workspace --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Coverage includes symlink attacks, changed identities between scan/action, open
files, protected documents/cloud paths, hardlinks, Unicode paths, permission
errors, cancellation, sparse files, quarantine/restore/empty, interrupted
quarantine recovery, stale plans, config invariants, duplicate detection,
reports and CLI dry-run isolation. A large-dataset scanner stress test is
provided but ignored by default:

```bash
PURGE_STRESS_FILES=1000000 cargo test --release --test stress -- --ignored --nocapture
``` Destructive tests use isolated
`/private/tmp` home/data directories only; they never touch real user data.

## Performance

Measured on **Apple M6, 12 cores, 16 GiB RAM, macOS 27.0 (26A425), APFS**:

- Synthetic dataset: 50,000 files, 501 directories, 15-byte files, warm cache,
  `/private/tmp`; command:
  `purge --profile performance analyze --path /private/tmp/purge-bench/dataset --json`
  (release build).
- Observed full scan: **24 ms** (`performance`), **95 ms** (`eco`) in a warm
  run; process peak RSS **10.7 MiB** (`performance`), **8.8 MiB** (`eco`).
- Five default-profile runs (`balanced`) observed **33–80 ms** wall time.
- Criterion metadata walk over 20,000 files (8 threads): **69.7–74.0 ms**.
- A real default `purge scan --json` on this machine's actual authorized roots
  (478,260–478,445 entries / 150,994–151,004 directories, permission-denied app
  containers included) completed in **3.75–4.17 s wall** (3.74–4.00 s scan
  time) with **17.0–28.9 MiB max RSS** and 191 candidates. Running apps such as
  Xcode and browsers were correctly classified HIGH. Data/config were relocated to `/private/tmp`.

These are single-machine observations, not general guarantees. Cold caches,
network volumes, permission errors, symlink-heavy trees and millions of files
change the result. See [docs/PERFORMANCE.md](docs/PERFORMANCE.md) and run
`scripts/bench.sh` on your hardware.

## Distribution

- Release profile: LTO fat, one codegen unit, stripped symbols.
- CI: formatting, clippy, tests, arm64 release + x86_64 cross-check.
- `scripts/universal-macos.sh` builds and lipo-merges both architectures when
  both Rust targets are installed.
- `scripts/checksums.sh` writes SHA-256 outputs.
- `scripts/sign-notarize.sh` documents codesign/notarization prerequisites; no
  credentials are committed.
- Homebrew formula template is intentionally marked unpublished.
- Update mechanism: manual only. Verify SHA-256 and code signature; Purge does
  not execute downloaded code.

## Limitations and deliberately disabled features

- Automatic updates, telemetry, privilege escalation and background cleaning
  are disabled.
- APFS/Time Machine snapshot deletion is not implemented; snapshots are
  informational.
- iOS backups and Xcode Archives are protected.
- System-wide `/Library` cleanup is REVIEW and often requires manual
  administrator action; Purge will not elevate.
- Generic Electron app-data caches are not guessed; only known editor caches
  and browser caches are included. Application Support data is never SAFE.
- Leftover correlation uses application bundles, `mdfind`, process tables and
  LaunchAgent plists. It does not parse package receipts or the LaunchServices
  database; evidence is REVIEW-only and never auto-cleaned.
- Maven project `target` directories are not auto-classified; the local Maven
  repository is REVIEW.
- DeviceSupport removal is HIGH and not automated.
- Simulator "unavailable" devices are counted with `xcrun simctl`; Purge does
  not delete simulator internals.
- Docker volumes are never pruned, even with `--deep`.
- Homebrew/Docker operations are recorded in history, but their reclaimed-space
  numbers come from the official tool output and are not parsed into
  `freed_bytes` (no invented accounting).
- The TUI does not embed duplicate/large-file result tables.
- Non-UTF-8 filenames depend on filesystem support; tokens preserve bytes in
  reports and raw bytes in quarantine metadata, but APFS itself may reject such
  names (these tests use Unicode path cases plus byte-token unit tests).
- Homebrew, Docker and releases must be independently verified; this repository
  does not publish them from a local build.

## License

MIT. See [LICENSE](LICENSE).

Security reports: see [SECURITY.md](SECURITY.md).
