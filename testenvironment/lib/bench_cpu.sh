#!/usr/bin/env bash
# Helpers to measure the CPU time a translator process needs per transferred megabit.
# Sourced by run_benchmarks.sh, which sets OUT_DIR and prepares cpu.tsv (see bench_cost).

# Fixed sending rate (iperf3 -b syntax, "<n>M") and duration of one cost run, three runs per target.
BENCH_COST_RATE="${BENCH_COST_RATE:-10M}"
BENCH_COST_SECONDS="${BENCH_COST_SECONDS:-20}"
BENCH_COST_RUNS="${BENCH_COST_RUNS:-3}"

# proc_cpu_ticks PID: prints "utime stime" of the process in clock ticks (fields 14 and 15 of
# /proc/PID/stat). The part up to the last ")" is cut off first because the process name may
# contain spaces. Prints nothing and returns 1 if the process does not exist.
proc_cpu_ticks() {
    local stat
    stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
    echo "${stat##*) }" | awk '{ print $12, $13 }'
}

# cpu_cost BYTES TICKS: prints "mbit cpu_ms cpu_ms_per_mbit" for BYTES sent (megabit = bytes * 8 /
# 1e6) and TICKS of CPU time (milliseconds = ticks * 1000 / clock ticks per second). The per
# megabit value is NA if no data was sent.
cpu_cost() {
    local clk
    clk="$(getconf CLK_TCK 2>/dev/null || echo 100)"
    LC_ALL=C awk -v b="$1" -v t="$2" -v c="$clk" 'BEGIN {
        mbit = b * 8 / 1e6; ms = t * 1000 / c
        if (mbit > 0) printf "%.2f\t%.1f\t%.3f\n", mbit, ms, ms / mbit
        else printf "%.2f\t%.1f\tNA\n", mbit, ms
    }'
}

# bench_cost TARGET NS PID LABEL IP IS_V6 PORT: BENCH_COST_RUNS iperf3 TCP upload runs from
# namespace NS to IP:PORT at the fixed rate BENCH_COST_RATE for BENCH_COST_SECONDS each. Around
# every run the CPU ticks of process PID (the translator) are read; one line per run is appended
# to $OUT_DIR/cpu.tsv (columns see bench_cost_header), the iperf3 JSON is kept as
# iperf-TARGET-cost-RUN.json. Prints the median cpu_ms_per_mbit. If PID is empty or not running
# the target is skipped with a note.
bench_cost() {
    local target="$1" ns="$2" pid="$3" label="$4" ip="$5" is_v6="$6" port="$7"
    if [[ -z "$pid" || ! -d "/proc/$pid" ]]; then
        echo "  [cost @ $BENCH_COST_RATE] ${label}: skipped (no running translator process)"
        return 0
    fi
    local proc v6_arg=""
    proc="$(cat "/proc/$pid/comm" 2>/dev/null || echo unknown)"
    [[ "$is_v6" == "true" ]] && v6_arg="-6"
    echo -n "  [cost @ $BENCH_COST_RATE, ${BENCH_COST_SECONDS}s] ${label} (process $proc)... "

    local run json before after bytes cost mbit target_mbit ub sb ua sa
    target_mbit="$(LC_ALL=C awk -v r="${BENCH_COST_RATE%M}" -v s="$BENCH_COST_SECONDS" \
        'BEGIN { print r * s }')"
    for run in $(seq 1 "$BENCH_COST_RUNS"); do
        before="$(proc_cpu_ticks "$pid")" || before=""
        json="$(sudo ip netns exec "$ns" iperf3 $v6_arg -c "$ip" -p "$port" \
            -b "$BENCH_COST_RATE" -t "$BENCH_COST_SECONDS" -J 2>/dev/null || echo "{}")"
        after="$(proc_cpu_ticks "$pid")" || after=""
        bytes="$(echo "$json" | jq -r '.end.sum_sent.bytes // empty' 2>/dev/null || true)"
        if [[ -z "$before" || -z "$after" || -z "$bytes" ]]; then
            printf '%s\t%s\t%d\t%s\t%s\tNA\tNA\tNA\tNA\tNA\tNA\tNA\n' \
                "$target" "$proc" "$run" "$BENCH_COST_RATE" "$BENCH_COST_SECONDS" \
                >> "$OUT_DIR/cpu.tsv"
            continue
        fi
        echo "$json" > "$OUT_DIR/iperf-${target}-cost-${run}.json"
        read -r ub sb <<< "$before"
        read -r ua sa <<< "$after"
        cost="$(cpu_cost "$bytes" "$(( ua + sa - ub - sb ))")"
        printf '%s\t%s\t%d\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n' \
            "$target" "$proc" "$run" "$BENCH_COST_RATE" "$BENCH_COST_SECONDS" \
            "$(echo "$cost" | cut -f1)" "$ub" "$sb" "$ua" "$sa" "$(echo "$cost" | cut -f2,3)" \
            >> "$OUT_DIR/cpu.tsv"
        mbit="$(echo "$cost" | cut -f1)"
        if LC_ALL=C awk -v m="$mbit" -v t="$target_mbit" \
            'BEGIN { d = (m - t) / t; exit !(d > 0.05 || d < -0.05) }'; then
            echo -n "(WARNING: sent ${mbit} Mbit, expected about ${target_mbit}) "
        fi
    done

    local st
    st="$(tsv_stats "$OUT_DIR/cpu.tsv" 1 12 0 "$target")"
    if [[ "$(echo "$st" | cut -f6)" -gt 0 ]]; then
        printf 'cpu_ms_per_mbit %s median (min %s, max %s, %s/%s ok)\n' \
            "$(echo "$st" | cut -f2)" "$(echo "$st" | cut -f3)" "$(echo "$st" | cut -f4)" \
            "$(echo "$st" | cut -f6)" "$BENCH_COST_RUNS"
    else
        echo "FAILED"
    fi
}

# bench_cost_header: prints the header line of cpu.tsv.
bench_cost_header() {
    printf 'target\tprocess\trun\trate\tseconds\tmbit\tutime_before\tstime_before\tutime_after\t'
    printf 'stime_after\tcpu_ms\tcpu_ms_per_mbit\n'
}
