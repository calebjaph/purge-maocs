# Contributing

## Safety rules for contributors

1. Never add a cleanup rule that can delete unknown or user-content paths.
2. Every destructive candidate must be allowlisted, identity-checked and
   revalidated immediately before action.
3. New test cases that delete anything must use isolated `/private/tmp`
   directories, never a real home directory.
4. Do not add telemetry, network calls, sudo escalation, shell command
   construction, or automatic permanent deletion.
5. New dependencies need a clear justification and license review; avoid
   duplicating standard library or existing crate functionality.
6. Update [docs/RULES.md](docs/RULES.md) when rules or risk behavior change.
7. Preserve `--dry-run` as read-only for cleanup targets: no quarantine, no delete, no target mutation, and no last-scan overwrite (Purge may initialize its own log/data layout).
8. Any new external command needs a timeout, bounded output, no shell and a
   preview where mutating.

## Development

```bash
cargo build
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Commit/PR expectations

- Explain the user-facing behavior and safety impact.
- Include tests for failure paths (changed identity, symlink, permission,
  interruption).
- Do not claim measured performance without a reproducible command, dataset and
  hardware.
- Do not publish/claim Homebrew, signing or notarization availability unless it
  actually exists.
