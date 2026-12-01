# Classification Rules

Purge's classifier is deterministic. Rule IDs are stable strings recorded in
every candidate, report and quarantine record. A candidate is proposed only when
its path is under a rule root and passes global protection checks.

## Risk levels

| Level | Meaning | In a default clean? | With `--deep`? |
| --- | --- | --- | --- |
| `SAFE` | Known regenerable artifact/cache, age/process requirements met | Yes | Yes |
| `REVIEW` | Requires human judgement (project artifacts, leftovers, system caches, active apps) | No | Yes |
| `HIGH` | Can affect debugging, recovery or workflow state | No | No |
| `PROTECTED` | Never a candidate (policy blocks action) | No | No |

Default clean also excludes any `SAFE` candidate that fails execution-time
revalidation (changed inode, open file, unresolved lsof check, protected path,
quarantine limit, etc.).

## System

| Rule ID | Root | Unit | Risk | Requirements |
| --- | --- | --- | --- | --- |
| `system.user-cache.group` | `~/Library/Caches` | first child | SAFE | mtime age >= `cleanup.minimum_age_days`; otherwise REVIEW |
| `system.library-cache.group` | `/Library/Caches` | first child | REVIEW | age >= max(default, 14d); may require permissions |
| `system.user-log` | `~/Library/Logs` | first child | SAFE | age threshold; open-file recheck |
| `system.diagnostic-reports` | `~/Library/Logs/DiagnosticReports` | first child | SAFE | age threshold |
| `system.system-log` | `/Library/Logs` | first child | REVIEW | age >= max(default, 14d) |
| `system.temporary-items` | `~/Library/Caches/TemporaryItems` | first child | SAFE | age >= 1d |

Purge never traverses `/private/var`, `/private/var/folders` or `$TMPDIR` for
cleaning. `/private/var` is protected for destructive actions.

## Browser caches

Rule IDs: `browser.chrome`, `browser.chrome-alt`, `browser.chromium`,
`browser.brave`, `browser.brave-alt`, `browser.edge`, `browser.edge-legacy`,
`browser.firefox`, `browser.safari`, `browser.arc`, `browser.arc-browser`,
`browser.opera`, `browser.opera-gx`.

- Root: browser-specific cache under `~/Library/Caches`.
- Risk: SAFE normally; HIGH if the matching browser process is running, so
  even `--deep` cannot automate an active browser cache.
- Age is not required because browser caches are expected to be fresh; the
  active-process check and execution-time open-file check are the safeguards.
- Cookies, profiles, history, extensions, sessions and form data are outside
  these roots or protected by policy.

## Xcode

| Rule ID | Risk | Notes |
| --- | --- | --- |
| `xcode.derived-data.group` | SAFE | HIGH while Xcode/xcodebuild/SourceKitService is running |
| `xcode.module-cache` | SAFE | HIGH while Xcode/compiler processes are running |
| `xcode.simulator-cache` | SAFE | HIGH while Simulator/Xcode are running |
| `xcode.swiftpm-cache` | SAFE | HIGH while Xcode/SwiftPM is active; age threshold |
| `xcode.device-support.group` | HIGH | iOS DeviceSupport, review only |
| `xcode.watch-device-support.group` | HIGH | watchOS DeviceSupport, review only |
| `xcode.tv-device-support.group` | HIGH | tvOS DeviceSupport, review only |

Archives, provisioning profiles, simulator Devices, runtimes and Xcode UserData
are protected. `xcrun simctl` is used for read-only counts only.

## Node.js

Caches (SAFE, age threshold, related package-manager processes block SAFE):
`node.npm-cache`, `node.yarn-cache`, `node.yarn-xdg-cache`,
`node.pnpm-store`, `node.pnpm-xdg-store`, `node.pnpm-local-store`,
`node.bun-cache`, `node.bun-library-cache`, `node.gyp-cache`.

Project artifacts (REVIEW, never automatic):
`node.modules` (requires parent `package.json`), `node.next-build`,
`node.turbo-cache`, `node.parcel-cache` (require parent `package.json`).
A 30-day age threshold reduces confidence but is not used as sole evidence.
Git state, manual dependency edits and lockfiles are not mutated; users must
review. Execution-time open-file checks prevent cleaning in-use artifacts.

## Python

Caches (SAFE): `python.pip-cache`, `python.pip-xdg`, `python.uv-cache`,
`python.uv-xdg`, `python.pytest-cache`, `python.ruff-cache`, `python.mypy-cache`.

Project artifacts: `python.pycache` (SAFE, 7d), `python.venv` and
`python.venv-generic` (REVIEW, requires `pyvenv.cfg` or a parent project
manifest), `python.pytest-project`, `python.mypy-project`,
`python.ruff-project` (SAFE with project manifests).

## Rust

- `rust.registry-cache` — SAFE with age threshold; related `cargo`/`rustc`
  process or active use changes it to REVIEW.
- `rust.registry-src` — REVIEW; offline builds may need it.
- `rust.rustup-downloads` — SAFE.
- `rust.rustup-tmp` — SAFE when rustup is not running.
- `rust.target` — REVIEW; only with sibling `Cargo.toml`; never automatic.
- Rustup toolchains and Cargo binaries are protected. Toolchain detection is
  informational only.

## Gradle/Maven/Android

- `gradle.cache`, `gradle.wrapper`, `gradle.maven-repository` — REVIEW.
- `android.cache`, `android.studio-cache` — SAFE with age threshold.
- `gradle.project-cache` — REVIEW with Gradle project manifests.
- Android SDKs and AVDs are protected.

## Other developer caches

Target `other`:

| Rule | Risk |
| --- | --- |
| `cocoapods.cache` | SAFE |
| `flutter.engine-cache` | SAFE |
| `flutter.pub-cache` | REVIEW |
| `go.build-cache` | SAFE |
| `go.module-cache` | REVIEW |
| `ruby.bundler-cache`, `ruby.gem-cache` | SAFE |
| `php.composer-cache`, `php.composer-legacy-cache` | SAFE |
| `playwright.browser-cache` | REVIEW |
| `vscode.cache` | SAFE, app-closed process checks |

VS Code/Cursor User settings and extensions are protected. Flutter/Dart/Go SDKs
are not targeted.

## Homebrew and Docker

- `homebrew.cleanup-notice` is REVIEW and informational. `purge clean homebrew`
  uses only the official `brew cleanup -n` preview and `brew cleanup` action,
  with confirmation.
- Docker has no file candidates. `purge clean docker` uses the official CLI:
  `builder prune -f`, `image prune -f`, and with `--deep`
  `container prune -f`. Volumes are never pruned. Docker Desktop's disk image is
  never manipulated.

## Application leftovers

Rules: `leftovers.application-support`, `leftovers.preferences`,
`leftovers.containers`, `leftovers.group-containers`,
`leftovers.saved-state`, `leftovers.httpstorages`, `leftovers.launch-agents`.

- Unit: immediate child.
- Risk: REVIEW always. Never SAFE.
- Evidence: installed application index (known app directories plus `mdfind`),
  bundle identifiers parsed from `Info.plist`, 10-character team prefixes,
  matching LaunchAgent label/executable, active process table, age, data class.
- If an installed app or running process matches, the unit is withheld.
- Apple-owned identifiers, generic names and unverifiable identifiers are
  withheld.
- If the application index is unavailable/empty, leftovers are withheld —
  absence of evidence is not permission.
- `--deep` is required to select these, and each item still needs confirmation.

## Custom rules

`safety.custom_review_paths` adds REVIEW-only rules (`custom.review-path`).
They cannot mark anything SAFE, cannot override protected paths, cannot enable
unknown-path automation, and still require explicit selection/confirmation.

## Execution-time checks (all rules)

1. Candidate risk is `SAFE` (default) or `REVIEW` when `--deep`.
2. SafetyPolicy allowlist and protected-path checks.
3. `symlink_metadata` identity must equal the scan identity.
4. Candidate must not be a symlink.
5. Open-file check via `lsof`; if unavailable, skip.
6. Quarantine size cap and same-volume rename.
7. Post-move identity check; rollback on failure.
8. SQLite operation/quarantine record reconciliation after interruption.

Age alone never authorizes deletion. Unknown locations are never automatic
candidates.
