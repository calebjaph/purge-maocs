#!/usr/bin/env bash
# Builds a universal macOS binary. Requires both Rust targets on an arm64 or
# x86_64 macOS host with lipo available.
set -euo pipefail
cd "$(dirname "$0")/.."

DIST="${DIST:-dist}"
VERSION="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
ARM_DIR="target/aarch64-apple-darwin/release"
INTEL_DIR="target/x86_64-apple-darwin/release"

rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

mkdir -p "$DIST"
lipo -create \
  "$ARM_DIR/purge" \
  "$INTEL_DIR/purge" \
  -output "$DIST/purge-universal"
chmod 0755 "$DIST/purge-universal"
lipo -info "$DIST/purge-universal"
tar -czf "$DIST/purge-${VERSION}-universal-macos.tar.gz" -C "$DIST" purge-universal
echo "Built $DIST/purge-${VERSION}-universal-macos.tar.gz"
