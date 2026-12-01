# Distribution

## Local install

```bash
cargo install --path .
purge --version
```

Cargo package: `purge-cli`; binary: `purge`. This repository does not claim the
name is available on crates.io or Homebrew. Verify before publishing.

## Release builds

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
./scripts/universal-macos.sh
./scripts/checksums.sh
```

`scripts/universal-macos.sh` produces `dist/purge-universal` via `lipo` and a
versioned tarball. Release profile uses fat LTO, one codegen unit and stripped
symbols.

## Signing and notarization

Set `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_TEAM_ID` and
`APPLE_APP_PASSWORD` in the release environment, then:

```bash
./scripts/sign-notarize.sh dist/purge-universal
```

The script refuses to run without credentials, signs with hardened runtime +
timestamp, verifies, submits with `notarytool --wait`, and staples. No keys or
passwords are stored in this repository. Unsigned CI artifacts are explicitly
marked unsigned.

## Checksums

`scripts/checksums.sh` writes `dist/SHA256SUMS`. Publish checksums alongside
binaries. Consumers must verify before running an update. Purge itself never
downloads or executes update code.

## Homebrew

`packaging/homebrew/purge-cli.rb` is a **template only**. Before publishing:

1. Build signed/notarized universal artifacts.
2. Upload them to a release.
3. Compute SHA-256 and replace the template URL/hash.
4. Publish a tap (`brew tap <owner>/<tap>`) and verify
   `brew install <owner>/<tap>/purge-cli`.

Do not advertise `brew install purge-cli` until that tap and formula exist.

## GitHub Releases

CI builds unsigned universal artifacts and checksums. A maintainer must review,
sign, notarize, verify, and attach final artifacts plus `SHA256SUMS` and release
notes. `.github/workflows/release.yml` intentionally does not publish a release
automatically.

## Verification checklist

```bash
shasum -a 256 -c SHA256SUMS
codesign --verify --deep --strict --verbose=2 purge-universal
spctl --assess --type execute --verbose=2 purge-universal
./purge-universal --version
./purge-universal doctor
```

## Compatibility

- macOS 13+ is the intended baseline.
- arm64 prioritized; x86_64 code is build-checked in CI.
- No Linux/Windows support is claimed.
- No automatic privilege escalation, system extension, daemon or helper tool.
- LaunchAgent scheduling is per-user and scan-only.
