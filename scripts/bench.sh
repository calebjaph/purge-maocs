#!/usr/bin/env bash
# Generates an isolated synthetic dataset and measures the release scanner.
# Nothing outside the temporary directory is read or modified by the dataset.
set -euo pipefail

ROOT="${1:-/private/tmp/purge-bench}"
PURGE_BIN="${PURGE_BIN:-./target/release/purge}"
case "$ROOT" in
  /private/tmp/purge-bench*) ;;
  *) echo "Refusing to remove a dataset outside /private/tmp/purge-bench*: $ROOT" >&2; exit 2 ;;
esac
FILES="${FILES:-50000}"
DIRS="${DIRS:-500}"

if [[ ! -x "$PURGE_BIN" ]]; then
  echo "Build first: cargo build --release" >&2
  exit 1
fi

rm -rf "$ROOT"
mkdir -p "$ROOT/home/Library/Caches" "$ROOT/data" "$ROOT/config" "$ROOT/dataset"
python3 - "$ROOT/dataset" "$FILES" "$DIRS" <<'PY'
import os, sys
root, files, dirs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
per_dir = max(1, files // dirs)
for d in range(dirs):
    path = os.path.join(root, f"dir-{d:04d}")
    os.makedirs(path, exist_ok=True)
    for f in range(per_dir):
        with open(os.path.join(path, f"file-{f:04d}.bin"), "wb") as handle:
            handle.write(b"purge-benchmark")
print(f"dataset files: {min(files, dirs * per_dir)}")
PY

/usr/bin/time -l env \
  PURGE_HOME="$ROOT/home" \
  PURGE_DATA_DIR="$ROOT/data" \
  PURGE_CONFIG_DIR="$ROOT/config" \
  NO_COLOR=1 \
  "$PURGE_BIN" analyze --path "$ROOT/dataset" --json > "$ROOT/analyze.json"

python3 - "$ROOT/analyze.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
print("files:", report["files"])
print("directories:", report["directories"])
print("logical_bytes:", report["logical_bytes"])
print("allocated_bytes:", report["allocated_bytes"])
print("duration_ms:", report["duration_ms"])
PY
