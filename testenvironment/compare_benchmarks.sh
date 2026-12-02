#!/usr/bin/env bash
set -uo pipefail

# Compares two benchmark run directories side by side.
# Usage: compare_benchmarks.sh OLD NEW
# Reads summary.tsv and meta.txt of both runs; for Go benchmarks (go-bench.txt) calls benchstat
# if installed.

if [[ $# -ne 2 ]]; then
    echo "usage: $0 OLD NEW" >&2
    exit 2
fi
OLD="$1"
NEW="$2"
for d in "$OLD" "$NEW"; do
    if [[ ! -d "$d" ]]; then
        echo "not a directory: $d" >&2
        exit 2
    fi
done

# meta_value DIR KEY: value of KEY in DIR/meta.txt, "n/a" if missing.
meta_value() {
    local v
    v="$(sed -n "s/^$2=//p" "$1/meta.txt" 2>/dev/null | head -1)"
    echo "${v:-n/a}"
}

# warn_if_different KEY: prints a warning if KEY differs between the two runs.
warn_if_different() {
    local a b
    a="$(meta_value "$OLD" "$1")"
    b="$(meta_value "$NEW" "$1")"
    if [[ "$a" != "$b" ]]; then
        echo "WARNING: $1 differs ($a vs $b) - runs are not comparable"
    fi
}

echo "old: $OLD ($(meta_value "$OLD" commit))"
echo "new: $NEW ($(meta_value "$NEW" commit))"
echo "cpu_idle: old $(meta_value "$OLD" cpu_idle)%, new $(meta_value "$NEW" cpu_idle)%"
echo ""

if [[ -r "$OLD/summary.tsv" && -r "$NEW/summary.tsv" ]]; then
    # Metrics ending in _ms and cpu_* (CPU time per megabit): smaller is better; _mbps and _rps:
    # larger is better. With only one
    # successful measurement on either side there is no range, so the note is "single value".
    LC_ALL=C awk -F'\t' '
        FNR == 1 { next }
        NR == FNR { om[$1 FS $2] = $3; omin[$1 FS $2] = $4; omax[$1 FS $2] = $5; ook[$1 FS $2] = $7; next }
        {
            key = $1 FS $2
            if (!(key in om)) next
            seen[key] = 1
            o = om[key]; n = $3
            if (o == "NA" || n == "NA") { change = "n/a"; note = "no data" }
            else {
                change = (o + 0 == 0) ? "n/a" : sprintf("%+.1f%%", (n - o) / o * 100)
                if (ook[key] + 0 <= 1 || $7 + 0 <= 1) note = "single value"
                else if (omax[key] + 0 >= $4 + 0 && $5 + 0 >= omin[key] + 0) note = "within noise"
                else {
                    lower_better = ($1 ~ /_ms$/ || $1 ~ /^cpu_/)
                    improved = (n + 0 < o + 0) ? lower_better : !lower_better
                    note = improved ? "better" : "worse"
                }
            }
            orange = omin[key] "-" omax[key]
            nrange = $4 "-" $5
            printf "%-20s %-10s %12s %12s %9s  %-17s %-17s %s\n", $1, $2, o, n, change, orange, nrange, note
        }' "$OLD/summary.tsv" "$NEW/summary.tsv" | {
        printf "%-20s %-10s %12s %12s %9s  %-17s %-17s %s\n" \
            metric target old_median new_median change old_range new_range note
        cat
    }
else
    echo "summary.tsv missing in one of the runs"
fi

echo ""
for key in log_level client_mode mode scion cpu topology; do
    warn_if_different "$key"
done

if [[ -r "$OLD/go-bench.txt" && -r "$NEW/go-bench.txt" ]]; then
    echo ""
    if command -v benchstat >/dev/null 2>&1; then
        benchstat "$OLD/go-bench.txt" "$NEW/go-bench.txt"
    else
        echo "Go benchmarks: benchstat is not installed; compare $OLD/go-bench.txt and"
        echo "$NEW/go-bench.txt manually or install it (go install golang.org/x/perf/cmd/benchstat@latest)."
    fi
fi
