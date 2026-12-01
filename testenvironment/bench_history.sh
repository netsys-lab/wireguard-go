#!/usr/bin/env bash
set -uo pipefail

# Appends one line per benchmark run to a history file (one line per commit).
# Usage: bench_history.sh RUN_DIR HISTORY.tsv

if [[ $# -ne 2 ]]; then
    echo "usage: $0 RUN_DIR HISTORY.tsv" >&2
    exit 2
fi
RUN_DIR="$1"
HISTORY="$2"
if [[ ! -r "$RUN_DIR/meta.txt" || ! -r "$RUN_DIR/summary.tsv" ]]; then
    echo "meta.txt or summary.tsv missing in $RUN_DIR" >&2
    exit 1
fi

# meta_value KEY: value of KEY in meta.txt, "n/a" if missing.
meta_value() {
    local v
    v="$(sed -n "s/^$1=//p" "$RUN_DIR/meta.txt" | head -1)"
    echo "${v:-n/a}"
}

# meta_value_na KEY: like meta_value, but "NA" if missing (old meta.txt files without the field).
meta_value_na() {
    local v
    v="$(sed -n "s/^$1=//p" "$RUN_DIR/meta.txt" | head -1)"
    echo "${v:-NA}"
}

# median METRIC TARGET: median column of summary.tsv, "n/a" if missing.
median() {
    local v
    v="$(awk -F'\t' -v m="$1" -v t="$2" '$1 == m && $2 == t { print $3 }' "$RUN_DIR/summary.tsv" | head -1)"
    echo "${v:-n/a}"
}

METRICS=(latency_total_ms bulk_mbps load_rps iperf_tcp_up_mbps iperf_tcp_down_mbps)

if [[ ! -s "$HISTORY" ]]; then
    {
        printf 'date\tcommit\tbranch\tdirty\tlog_level\tclient_mode'
        for target in client plain; do
            for m in "${METRICS[@]}"; do printf '\t%s_%s' "$target" "$m"; done
        done
        printf '\ttopology\tcpu_idle\n'
    } >> "$HISTORY"
fi

{
    printf '%s\t%s\t%s\t%s\t%s\t%s' "$(meta_value date)" "$(meta_value commit)" "$(meta_value branch)" \
        "$(meta_value dirty)" "$(meta_value log_level)" "$(meta_value client_mode)"
    for target in client plain; do
        for m in "${METRICS[@]}"; do printf '\t%s' "$(median "$m" "$target")"; done
    done
    printf '\t%s\t%s\n' "$(meta_value_na topology)" "$(meta_value_na cpu_idle)"
} >> "$HISTORY"
