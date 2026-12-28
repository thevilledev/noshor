#!/usr/bin/env bash
# Repeatable mutation fuzzing harness for noshor sans-I/O SSH and SFTP state machines.
# Default: 60s bounded run. For a 24-hour soak: scripts/fuzz.sh --seconds 86400
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FUZZ_BIN="${FUZZ_BIN:-/tmp/noshor-fuzz}"

echo "Building noshor mutation fuzzer (--release --frozen)..."
(cd "$REPO_ROOT" && blood build fuzz.main -o "$FUZZ_BIN" --release --frozen)

exec "$FUZZ_BIN" "$@"
