#!/usr/bin/env bash
# Codesign + notarize a universal binary. Requires an Apple Developer account
# and secrets supplied via environment; NO credentials are stored in this repo.
#
# Required:
#   APPLE_SIGNING_IDENTITY   e.g. "Developer ID Application: Name (TEAMID)"
#   APPLE_ID
#   APPLE_TEAM_ID
#   APPLE_APP_PASSWORD       app-specific password (or use notarytool keychain profile)
#
# Without these variables the script exits before modifying anything.
set -euo pipefail
cd "$(dirname "$0")/.."
BINARY="${1:-dist/purge-universal}"

for variable in APPLE_SIGNING_IDENTITY APPLE_ID APPLE_TEAM_ID APPLE_APP_PASSWORD; do
  if [[ -z "${!variable:-}" ]]; then
    echo "Missing required environment variable: $variable" >&2
    echo "Signing/notarization is intentionally disabled until credentials are supplied." >&2
    exit 2
  fi
done
if [[ ! -f "$BINARY" ]]; then
  echo "Missing binary: $BINARY (run scripts/universal-macos.sh and verify checksums first)" >&2
  exit 2
fi

codesign --force --options runtime --timestamp \
  --sign "$APPLE_SIGNING_IDENTITY" "$BINARY"
codesign --verify --deep --strict --verbose=2 "$BINARY"
spctl --assess --type execute --verbose=2 "$BINARY" || true

ZIP="${BINARY}.zip"
ditto -c -k --keepParent "$BINARY" "$ZIP"
xcrun notarytool submit "$ZIP" \
  --apple-id "$APPLE_ID" \
  --team-id "$APPLE_TEAM_ID" \
  --password "$APPLE_APP_PASSWORD" \
  --wait
xcrun stapler staple "$BINARY"
xcrun stapler validate "$BINARY"
rm -f "$ZIP"
echo "Signed and notarized: $BINARY"
