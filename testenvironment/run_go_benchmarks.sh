#!/usr/bin/env bash
set -uo pipefail

# Runs the Go benchmarks and stores meta-go.txt and the unchanged output in a run directory
# (meta-go.txt, so an existing meta.txt of a test environment run is kept).
# Usage: run_go_benchmarks.sh --out DIR [--count N]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=lib/bench_meta.sh
source "$SCRIPT_DIR/lib/bench_meta.sh"

OUT_DIR=""
COUNT=10
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT_DIR="${2:-}"; shift 2 ;;
        --count) COUNT="${2:-}"; shift 2 ;;
        *) echo "usage: $0 --out DIR [--count N]" >&2; exit 2 ;;
    esac
done
if [[ -z "$OUT_DIR" ]]; then
    echo "usage: $0 --out DIR [--count N]" >&2
    exit 2
fi

mkdir -p "$OUT_DIR"
write_bench_meta "$OUT_DIR" meta-go.txt

cd "$REPO_DIR" || exit 1
go test -run '^$' -bench . -benchmem -count "$COUNT" \
    ./translator/header_parsing/ ./device/ ./flow/ 2>&1 | tee "$OUT_DIR/go-bench.txt"
exit "${PIPESTATUS[0]}"
