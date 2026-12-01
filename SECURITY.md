# Security Policy

Purge is a local data-destruction tool. Security reports are taken seriously.

## Supported versions

`0.1.x` is the current development release and receives security fixes.

## Reporting a vulnerability

Do not open a public issue for a vulnerability that could cause data loss,
privilege bypass, sandbox/TCC evasion, command injection, or silent cleanup of
protected data.

Use a private GitHub security advisory for the repository when available, or
contact the maintainers through the private channel published with the release.
Include:

- macOS version and architecture;
- Purge version/commit;
- exact command and configuration (redact personal paths);
- a minimal reproduction using an isolated `/private/tmp` home if possible;
- whether a file moved/was deleted and from where;
- relevant `doctor` output (redact paths as needed).

Never test on another person's data. Do not run destructive reproduction steps
against a real home directory.

## Scope

Reports with impact such as:

- deletion outside the declared candidate/allowlist;
- symlink/mount traversal or TOCTOU data loss;
- protected-path bypass (Documents, keys, backups, cloud, browser user data);
- quarantine overwrite/restore path traversal;
- command injection through external tool invocation;
- authentication/integrity failure of history/quarantine;
- privilege escalation or TCC/SIP/FileVault manipulation;
- remote code execution/update;
- leakage of file contents or paths to a network destination.

## Out of scope / accepted limitations

- A already-compromised same-user account modifying Purge's DB/config;
- APFS clones/snapshots/purgeable space causing lower-than-expected free space;
- system `/Library` operations failing without administrator permissions;
- lsof unavailability causing conservative skips;
- non-UTF-8 filenames rejected by a filesystem;
- probabilistic application-leftover evidence (always REVIEW);
- lack of automated Maven/Electron/SDK cleanup.

## Safe disclosure

We will acknowledge reports, reproduce in an isolated environment, fix, add a
regression test where possible, and document the change. Do not disclose
publicly until a fix is released unless the maintainers agree otherwise.
