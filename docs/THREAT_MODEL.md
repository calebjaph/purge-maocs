# Threat Model

## Goal

Prevent Purge from deleting or damaging user data, system recovery material,
credentials, active application state, backups or synchronized data while still
providing useful cleanup and analysis. Purge is a local user-space tool with no
privilege escalation and no network service.

## Assets

- User documents, media, source code and Git history.
- Credentials, keys, certificates, Keychains, provisioning profiles.
- Browser profiles, cookies, sessions, form data and extensions.
- Application Support, Preferences, Containers and Group Containers.
- iOS backups, Xcode archives, Photos/Music libraries.
- APFS/Time Machine snapshots and system recovery/update data.
- Cloud-synced and File Provider content.
- Open/active files and running application state.
- Purge's own quarantine/history integrity.

## Adversaries and failure modes

1. **User mistakes / ambiguous UX** — selecting the wrong target, stale
   dashboard data, misreading "logical size" as freed space.
2. **Symlink/path traversal attacks** — a cache entry pointing to Documents, a
   parent directory swapped for a symlink, `..` in a path, mount-point traversal.
3. **TOCTOU races** — file replaced after scan/before delete; inode reuse;
   changed permissions or ownership.
4. **Active processes** — caches/build products in use; browser open; database
   corruption if data is moved mid-write.
5. **Malicious or buggy configuration** — disabling protections, unknown paths,
   telemetry, auto-permanent-delete.
6. **External tool compromise/behavior** — Docker/Brew CLI output or actions;
   daemon unavailable; commands that hang.
7. **APFS semantics** — clones/compression/snapshots retaining blocks; logical
   size misleading; sparse files.
8. **Interruption/crash** — process killed during a rename/database update;
   partial quarantine state; orphaned records.
9. **Same-user local attacker** — someone already able to modify the user's
   files tampering with config/DB/report. Purge does not claim to defend against
   a fully compromised same-user account.
10. **Root misuse** — running via `sudo`; root-owned quarantine or accidental
    system changes.

## Controls

- Metadata-only analysis. File contents are read only for duplicate hashing.
- Deterministic rule IDs and explicit allowlists.
- Built-in protected roots/containers cannot be removed by configuration.
- Configuration invariants enforced after parsing; invalid config fails closed
  for destructive commands.
- Default SAFE-only plans; REVIEW requires `--deep`; HIGH/PROTECTED never
  automated.
- Explicit typed confirmation; `--yes` is a deliberate non-interactive opt-in.
- Quarantine by default; permanent deletion is explicit.
- `rename(2)` same-volume atomic moves; no copy/delete fallback.
- Identity checks before action and after move; rollback on failure.
- Symlinks never followed; mount points never crossed by recursive deletion.
- Open files checked via `lsof`; unresolved checks skip.
- Protected path validation canonicalizes allowed roots and checks components.
- Device/inode checks; no path reuse assumptions.
- Operation lock prevents concurrent destructive operations.
- SQLite history/quarantine records; crash reconciliation; doctor integrity
  checks.
- External tools invoked directly (no shell), with timeouts and bounded output.
- Root destructive operations refused; no sudo prompt.
- Purge never disables SIP, Gatekeeper, TCC, FileVault or other macOS
  protections and never evades privacy controls.

## Residual risks

- A same-user attacker can alter Purge's source, config, DB or quarantine. The
  user account is the trust boundary.
- A local race can still occur between the final `lstat` and `rename`; the
  window is small, operations are atomic, and symlink/mount checks reduce
  impact. Purge does not use `openat2`-style resolution because macOS lacks an
  equivalent public API; this is a documented limitation.
- APFS block sharing means freed space can be lower than allocated/logical
  sizes, including after permanent deletion. Purge reports observed block counts,
  not a guarantee.
- System-wide `/Library` actions may fail due permissions; Purge reports them
  rather than escalating.
- Crash after the rename but before the DB commit is reconciled on next
  quarantine operation if the payload is present. A maliciously modified DB or
  quarantine directory can still produce inconsistency; `doctor` inspects
  integrity and `quarantine inspect` shows evidence.
- External tools may change behavior across versions. Purge uses narrow,
  previewed commands and never `docker system prune -a --volumes`.
- Application leftovers are probabilistic evidence, not install receipts. They
  are REVIEW only and never SAFE.
- lsof visibility may be limited in restricted environments/TCC; Purge skips
  candidates when the check cannot complete.
- Non-UTF-8 filenames are represented with byte-preserving tokens and raw bytes
  where possible, but macOS filesystems may reject creating them; behavior is
  filesystem-dependent.

## Explicit non-goals

- Reclaiming all "System Data".
- Deleting snapshots, update/recovery volumes or protected system metadata.
- Bypassing TCC/Full Disk Access, SIP, notarization or code signing.
- Cleaning browser history/cookies/passwords or other private data.
- Automatic deletion of duplicates, project dependencies or application
  leftovers.
- Cross-device quarantine copies (same-volume rename only).
- Network telemetry or remote execution.

## Verification

- Unit + integration tests use isolated `/private/tmp` homes.
- Safety tests cover symlink swaps, identity replacement, open files, protected
  documents/cloud paths, mount constraints, permission errors, cancellation,
  quarantine/restore/empty and interrupted records.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` are part of
  CI.
