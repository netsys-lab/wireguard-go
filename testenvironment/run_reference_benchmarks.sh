#!/usr/bin/env bash
set -uo pipefail

# Runs the complete reference set of benchmarks: all targets with our translator in the client
# (--mode full), then the fair reference with Scitra-TUN in the client (--mode quick). Use it for a
# new machine and after a new SCION or Scitra-TUN version. Takes about 30 minutes.
# Needs sudo (network namespaces). SCION_DIR and LOG_LEVEL (default error) are passed on.
# Usage: run_reference_benchmarks.sh --out DIR
# Result: DIR/full and DIR/reference-client, each a run directory of run_benchmarks.sh.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

OUT_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT_DIR="${2:-}"; shift 2 ;;
        *) echo "usage: $0 --out DIR" >&2; exit 2 ;;
    esac
done
if [[ -z "$OUT_DIR" ]]; then
    echo "usage: $0 --out DIR" >&2
    exit 2
fi

ENV_ARGS=("LOG_LEVEL=${LOG_LEVEL:-error}")
[[ -n "${SCION_DIR:-}" ]] && ENV_ARGS+=("SCION_DIR=$SCION_DIR")

cd "$SCRIPT_DIR" || exit 1

echo "== [1/3] Our translator in the client: full run =="
sudo env "${ENV_ARGS[@]}" ./testenvironment.bash up || exit 1
./run_benchmarks.sh --mode full --out "$OUT_DIR/full" || exit 1

echo "== [2/3] Scitra-TUN in the client: reference run =="
sudo env "${ENV_ARGS[@]}" ./testenvironment.bash up --scitra-client || exit 1
./run_benchmarks.sh --mode quick --out "$OUT_DIR/reference-client" || exit 1

echo "== [3/3] Stopping the environment =="
sudo ./testenvironment.bash down
echo "Results in $OUT_DIR (full, reference-client)"
