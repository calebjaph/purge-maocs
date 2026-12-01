#!/usr/bin/env bash
# Generates SHA-256 checksums for release artifacts. Does not sign anything.
set -euo pipefail
cd "$(dirname "$0")/.."
DIST="${DIST:-dist}"
if [[ ! -d "$DIST" ]]; then
  echo "No $DIST directory" >&2
  exit 1
fi
cd "$DIST"
shasum -a 256 \
  purge-*universal-macos.tar.gz \
  purge-universal 2>/dev/null > SHA256SUMS || shasum -a 256 purge-universal > SHA256SUMS
cat SHA256SUMS
