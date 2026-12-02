#!/usr/bin/env bash
set -uo pipefail

# Determine script base directory regardless of where it is invoked
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IP_DOCROOT="$SCRIPT_DIR/website/ip"
SCION_DOCROOT="$SCRIPT_DIR/website/scion"

TARGET_IP_URL="http://10.30.34.100:8080/"

TARGET_IP="10.30.34.100"
SCION_MAPPED_IP="$(cat "$SCRIPT_DIR/.runtime/state/website-ip.txt" 2>/dev/null)"
if [[ -z "$SCION_MAPPED_IP" ]]; then
    echo "website-ip.txt missing or empty; start the test environment first" >&2
    exit 1
fi
SCION_MAPPED_URL="http://[$SCION_MAPPED_IP]:8000/"
IPERF_PORT=5201
IPERF_PLAIN_PORT=5200
IPERF_DURATION=10
IPERF_RUNS=3

ITERATIONS=30
STATE_DIR_BENCH="$SCRIPT_DIR/.runtime/state"
CLIENT_MODE_FILE="$STATE_DIR_BENCH/client-mode"
CLIENT_SCITRA_MODE=0
CLIENT_RESULT_LABEL="Target (Custom Go Translator)"
CLIENT_IPERF_PREFIX="Go Trans"
if [[ -r "$CLIENT_MODE_FILE" ]] && [[ "$(<"$CLIENT_MODE_FILE")" == "scitra" ]]; then
    CLIENT_SCITRA_MODE=1
    CLIENT_RESULT_LABEL="Baseline B (Scitra-TUN in Client)"
    CLIENT_IPERF_PREFIX="Client Scitra"
fi

# shellcheck source=lib/bench_meta.sh
source "$SCRIPT_DIR/lib/bench_meta.sh"
# shellcheck source=lib/bench_cpu.sh
source "$SCRIPT_DIR/lib/bench_cpu.sh"

# Run directory: --out DIR, default .runtime/bench/<date>-<time>-<commit>
# --mode quick|full: quick (default) measures only "client" (our translator, or Scitra-TUN in the
# client in Scitra client mode); full also measures plain, wg-plain and scitra.
# --profile: record a CPU (10 s) and an allocation profile of the client during the bulk transfer.
# --same-as: also measure iperf3 throughput and CPU cost against the reference Scitra-TUN in namespace
# Server, which sits in the source AS of the client: no border router and no path in between, so
# the border routers do not cap the result. Targets client-same-as (our translator) or
# scitra-client-same-as (Scitra-TUN in the client); metrics carry the suffix _same_as.
OUT_DIR=""
MODE="quick"
DO_PROFILE=0
DO_SAME_AS=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT_DIR="${2:-}"; shift 2 ;;
        --mode) MODE="${2:-}"; shift 2 ;;
        --profile) DO_PROFILE=1; shift ;;
        --same-as) DO_SAME_AS=1; shift ;;
        *) echo "usage: $0 [--mode quick|full] [--out DIR] [--profile] [--same-as]" >&2; exit 2 ;;
    esac
done
if [[ "$MODE" != "quick" && "$MODE" != "full" ]]; then
    echo "invalid --mode '$MODE' (use quick or full)" >&2
    exit 2
fi

# Which targets are measured: client always; the others only in full mode.
# wg-plain needs the WireGuard client, which does not run in Scitra client mode.
DO_PLAIN=0
DO_WG_PLAIN=0
DO_SCITRA=0
WG_PLAIN_SKIPPED=0
if [[ "$MODE" == "full" ]]; then
    DO_PLAIN=1
    if [[ "$CLIENT_SCITRA_MODE" == 1 ]]; then
        WG_PLAIN_SKIPPED=1
    else
        DO_WG_PLAIN=1
        DO_SCITRA=1
    fi
fi

# --same-as needs the reference Scitra-TUN in namespace Server (started by 08-scitra-server.sh).
# The process belongs to root, so check /proc instead of "kill -0" (fails without permission).
SAME_AS_IP=""
SAME_AS_PID_FILE="${REFERENCE_SCITRA_PID_FILE:-$STATE_DIR_BENCH/reference-scitra.pid}"
if [[ "$DO_SAME_AS" == 1 ]]; then
    SAME_AS_IP="$(cat "$STATE_DIR_BENCH/reference-scitra-ip.txt" 2>/dev/null || true)"
    if [[ -z "$SAME_AS_IP" || ! -s "$SAME_AS_PID_FILE" ]] \
        || [[ ! -d "/proc/$(head -1 "$SAME_AS_PID_FILE")" ]]; then
        echo "WARNING: --same-as: the reference Scitra-TUN in namespace Server is not running;" \
            "continuing without the same-AS target." >&2
        DO_SAME_AS=0
        SAME_AS_IP=""
    fi
fi
SAME_AS_TARGET="client-same-as"
[[ "$CLIENT_SCITRA_MODE" == 1 ]] && SAME_AS_TARGET="scitra-client-same-as"
if [[ -z "$OUT_DIR" ]]; then
    COMMIT_SHORT="$(git -C "$SCRIPT_DIR" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
    OUT_DIR="$SCRIPT_DIR/.runtime/bench/$(date +%Y%m%d-%H%M%S)-$COMMIT_SHORT"
fi
mkdir -p "$OUT_DIR"
write_bench_meta "$OUT_DIR"
echo "mode=$MODE" >> "$OUT_DIR/meta.txt"
[[ "$DO_SAME_AS" == 1 ]] && echo "same_as=$SAME_AS_IP" >> "$OUT_DIR/meta.txt"

# Keep a copy of the whole output
mkdir -p "$SCRIPT_DIR/.runtime/logs"
BENCH_LOG="$SCRIPT_DIR/.runtime/logs/benchmark-$(date +%Y%m%d-%H%M%S).txt"
exec > >(tee "$BENCH_LOG" "$OUT_DIR/benchmarks.txt") 2>&1

echo "============================================================"
echo " UNIFIED SCION TRANSLATOR BENCHMARK & DIAGNOSTIC SUITE"
echo " Mode: $MODE"
echo " Client result: $CLIENT_RESULT_LABEL"
echo " Run directory: $OUT_DIR"
echo "============================================================"

# Benchmarks are only comparable with the lowest log level.
CURRENT_LOG_LEVEL="unknown"
[[ -r "$STATE_DIR_BENCH/log-level" ]] && CURRENT_LOG_LEVEL="$(<"$STATE_DIR_BENCH/log-level")"
if [[ "$CURRENT_LOG_LEVEL" != "error" ]]; then
    LOG_LEVEL_WARNING="benchmark should run with LOG_LEVEL=error (current: $CURRENT_LOG_LEVEL)"
    echo "WARNING: $LOG_LEVEL_WARNING"
    echo "warning=$LOG_LEVEL_WARNING" >> "$OUT_DIR/meta.txt"
fi

# Benchmarks are only comparable on an idle machine (cpu_idle was measured by write_bench_meta).
CPU_IDLE="$(sed -n 's/^cpu_idle=//p' "$OUT_DIR/meta.txt" | head -1)"
if [[ "$CPU_IDLE" =~ ^[0-9]+$ ]] && (( CPU_IDLE < 50 )); then
    CPU_IDLE_WARNING="CPU only ${CPU_IDLE}% idle - results not comparable"
    echo "[WARN] $CPU_IDLE_WARNING"
    echo "warning=$CPU_IDLE_WARNING" >> "$OUT_DIR/meta.txt"
fi

# tsv_stats FILE KEYCOLS VALCOL CODECOL [KEY]: per key (tab-joined KEYCOLS, e.g. "1,2")
# prints "key<TAB>median<TAB>min<TAB>max<TAB>n<TAB>ok" over column VALCOL, skipping the header.
# A row counts as ok if its value is not "NA" and CODECOL is 0 or an HTTP code 200/301/302.
# With KEY only that key is printed.
tsv_stats() {
    LC_ALL=C awk -F'\t' -v kc="$2" -v vc="$3" -v cc="$4" -v only="${5:-}" '
        BEGIN { nk = split(kc, kcols, ",") }
        NR == 1 { next }
        {
            key = $(kcols[1])
            for (i = 2; i <= nk; i++) key = key "\t" $(kcols[i])
            if (only != "" && key != only) next
            if (!(key in seen)) { seen[key] = 1; order[++nkeys] = key }
            rows[key]++
            good = ($(vc) != "NA" && $(vc) != "" && (cc == 0 || $(cc) ~ /^(200|301|302)$/))
            if (good) { cnt[key]++; vals[key, cnt[key]] = $(vc) + 0 }
        }
        END {
            for (k = 1; k <= nkeys; k++) {
                key = order[k]; n = cnt[key]
                if (n == 0) { printf "%s\tNA\tNA\tNA\t%d\t0\n", key, rows[key]; continue }
                for (a = 2; a <= n; a++) {
                    v = vals[key, a]; b = a - 1
                    while (b >= 1 && vals[key, b] > v) { vals[key, b + 1] = vals[key, b]; b-- }
                    vals[key, b + 1] = v
                }
                if (n % 2) med = vals[key, (n + 1) / 2]
                else med = (vals[key, n / 2] + vals[key, n / 2 + 1]) / 2
                printf "%s\t%.2f\t%.2f\t%.2f\t%d\t%d\n", key, med, vals[key, 1], vals[key, n], rows[key], n
            }
        }' "$1"
}

printf 'target\titeration\tconnect_ms\tttfb_ms\ttotal_ms\thttp_code\n' > "$OUT_DIR/latency.tsv"
printf 'target\trun\tmbps\thttp_code\n' > "$OUT_DIR/bulk.tsv"
printf 'target\telapsed_s\trps\n' > "$OUT_DIR/load.tsv"
printf 'target\tmode\trun\tmbps\tretransmits\trtt_ms\n' > "$OUT_DIR/iperf.tsv"
bench_cost_header > "$OUT_DIR/cpu.tsv"

# --- CLEANUP TRAP ---
PID_CPU_PROF=""
PID_ALLOC_PROF=""
WG_PLAIN_ROUTE_ADDED=0
WG_PLAIN_RETURN_ADDED=0
# WireGuard network of the client and the address of namespace Server on the target link; the
# target namespace has no route back to the WireGuard network by default.
WG_CLIENT_NET="10.0.0.0/24"
SCITRA_GW="10.30.34.254"
# remove_wg_plain_route: removes the routes that this script added for wg-plain (client to target
# through wg-client, and the return route from the target to the WireGuard network).
remove_wg_plain_route() {
    if [[ "$WG_PLAIN_RETURN_ADDED" == 1 ]]; then
        sudo ip netns exec ScitraServer ip route del "$WG_CLIENT_NET" via "$SCITRA_GW" 2>/dev/null || true
        WG_PLAIN_RETURN_ADDED=0
    fi
    [[ "$WG_PLAIN_ROUTE_ADDED" == 1 ]] || return 0
    sudo ip netns exec Client ip route del "$TARGET_IP/32" dev wg-client 2>/dev/null || true
    WG_PLAIN_ROUTE_ADDED=0
}

# stop_same_as_server: stops the iperf3 server of the same-AS target in namespace Server (matched by
# its bind address, so no other iperf3 process is touched).
stop_same_as_server() {
    [[ -n "$SAME_AS_IP" ]] || return 0
    sudo ip netns exec Server pkill -f "iperf3 -s -B $SAME_AS_IP" 2>/dev/null || true
}

cleanup() {
    remove_wg_plain_route
    [[ -n "$PID_CPU_PROF" ]] && kill "$PID_CPU_PROF" 2>/dev/null
    [[ -n "$PID_ALLOC_PROF" ]] && kill "$PID_ALLOC_PROF" 2>/dev/null
    sudo ip netns exec ScitraServer pkill -f "iperf3.*${IPERF_PLAIN_PORT}" 2>/dev/null || true
    sudo ip netns exec ScitraServer pkill -f "iperf3.*${IPERF_PORT}" 2>/dev/null || true
    stop_same_as_server
}
trap cleanup EXIT INT TERM

# --- PROFILING HELPERS ---
# start_profiling: starts the CPU (10 s) and allocation capture from the pprof endpoint of the
# client (127.0.0.1:6060 in namespace Client) into $OUT_DIR/cpu.prof and $OUT_DIR/allocs.prof. Only active
# with --profile; without a reachable endpoint (client started without WG_PPROF_ADDR) it warns
# and the run continues without profiles.
start_profiling() {
    [[ "$DO_PROFILE" -eq 1 && -z "$PID_CPU_PROF" ]] || return 0
    if ! sudo ip netns exec Client curl -s -f --max-time 3 \
        "http://127.0.0.1:6060/debug/pprof/" > /dev/null 2>&1; then
        echo "WARNING: --profile: no pprof endpoint at 127.0.0.1:6060 in namespace Client;"
        echo "         start the test environment with WG_PPROF_ADDR=127.0.0.1:6060."
        echo "         Continuing without profile."
        DO_PROFILE=0
        return 0
    fi
    echo "[PROFILER] Recording CPU (10 s) and allocation profile of the client..."
    sudo ip netns exec Client curl -s -f \
        "http://127.0.0.1:6060/debug/pprof/profile?seconds=10" > "$OUT_DIR/cpu.prof" 2>/dev/null &
    PID_CPU_PROF=$!
    sudo ip netns exec Client curl -s -f \
        "http://127.0.0.1:6060/debug/pprof/allocs" > "$OUT_DIR/allocs.prof" 2>/dev/null &
    PID_ALLOC_PROF=$!
}

# wait_profiling: waits for the captures started by start_profiling and tells where the
# profiles are. Does nothing if none are running.
wait_profiling() {
    [[ -n "$PID_CPU_PROF" ]] || return 0
    echo "[PROFILER] Waiting for the profiles..."
    wait "$PID_CPU_PROF" 2>/dev/null || echo "WARNING: CPU profile capture failed"
    wait "$PID_ALLOC_PROF" 2>/dev/null || echo "WARNING: allocation profile capture failed"
    PID_CPU_PROF=""
    PID_ALLOC_PROF=""
    if [[ -s "$OUT_DIR/cpu.prof" ]]; then
        echo "[PROFILER] CPU profile: $OUT_DIR/cpu.prof (go tool pprof -top, or -http=:8085)"
    fi
    if [[ -s "$OUT_DIR/allocs.prof" ]]; then
        echo "[PROFILER] Allocation profile: $OUT_DIR/allocs.prof"
    fi
}

# --- 0. PREPARE 50MB TEST PAYLOADS ---
prepare_payloads() {
    echo -n "Checking 50MB test payloads in docroots... "
    mkdir -p "$IP_DOCROOT" "$SCION_DOCROOT"
    
    local ip_file="$IP_DOCROOT/test_50mb.bin"
    local scion_file="$SCION_DOCROOT/test_50mb.bin"
    
    local ip_size=0
    if [ -f "$ip_file" ]; then ip_size=$(stat -c%s "$ip_file" 2>/dev/null || echo 0); fi
    
    if [ "$ip_size" -ne 52428800 ]; then
        echo -n "Generating 50MB payload... "
        dd if=/dev/urandom of="$ip_file" bs=1M count=50 status=none
        chmod 644 "$ip_file"
    fi

    # Link to SCION docroot
    if [ ! -f "$scion_file" ] || [ "$(stat -c%s "$scion_file" 2>/dev/null || echo 0)" -ne 52428800 ]; then
        ln -f "$ip_file" "$scion_file" 2>/dev/null || cp "$ip_file" "$scion_file"
        chmod 644 "$scion_file"
    fi
    echo "Ready."
}

prepare_payloads

# --- WG-PLAIN ROUTE ---
# setup_wg_plain_route: the wg-plain target is the plain IPv4 website measured from namespace Client.
# Its traffic has to leave through wg-client; if the route does not already do that, a /32 route is
# added for the duration of the run (and removed again afterwards).
setup_wg_plain_route() {
    [[ "$DO_WG_PLAIN" == 1 ]] || return 0
    if sudo ip netns exec Client ip route get "$TARGET_IP" 2>/dev/null | grep -q 'dev wg-client'; then
        echo "wg-plain: route to $TARGET_IP already goes through wg-client."
        return 0
    fi
    echo "wg-plain: adding route $TARGET_IP/32 via wg-client for this run."
    if sudo ip netns exec Client ip route add "$TARGET_IP/32" dev wg-client; then
        WG_PLAIN_ROUTE_ADDED=1
    else
        echo "WARNING: could not add route to $TARGET_IP via wg-client; skipping wg-plain"
        DO_WG_PLAIN=0
        return 0
    fi
    if ! sudo ip netns exec Client ip route get "$TARGET_IP" 2>/dev/null | grep -q 'dev wg-client'; then
        echo "WARNING: route to $TARGET_IP does not use wg-client; skipping wg-plain"
        remove_wg_plain_route
        DO_WG_PLAIN=0
        return 0
    fi
    if ! sudo ip netns exec ScitraServer ip route get 10.0.0.2 2>/dev/null | grep -q "via $SCITRA_GW"; then
        echo "wg-plain: adding return route $WG_CLIENT_NET via $SCITRA_GW in ScitraServer for this run."
        if sudo ip netns exec ScitraServer ip route add "$WG_CLIENT_NET" via "$SCITRA_GW"; then
            WG_PLAIN_RETURN_ADDED=1
        else
            echo "WARNING: could not add the return route in ScitraServer; skipping wg-plain"
            remove_wg_plain_route
            DO_WG_PLAIN=0
        fi
    fi
}

echo "Mode: $MODE"
if [[ "$WG_PLAIN_SKIPPED" == 1 ]]; then
    echo "wg-plain skipped: Scitra client mode runs no WireGuard client."
fi
setup_wg_plain_route

# --- 1. LATENCY BENCHMARK (HTTP) ---
# measure_latency NETNS URL LABEL TARGET: one unscored warm-up request, then ITERATIONS requests,
# one line each in latency.tsv; prints median (min-max) of connect, TTFB and total time.
measure_latency() {
    local netns="$1"
    local url="$2"
    local label="$3"
    local target="$4"

    echo -n "Measuring Latency: ${label}... "

    # warm-up request, not scored
    sudo ip netns exec "$netns" curl -g -s -o /dev/null \
        --connect-timeout 2 --max-time 4 "$url" >/dev/null 2>&1 || true

    local i res c_time ttfb t_time http_code
    for i in $(seq 1 "$ITERATIONS"); do
        res=$(sudo ip netns exec "$netns" curl -g -s -o /dev/null \
            --connect-timeout 2 --max-time 4 \
            -w "%{time_connect} %{time_starttransfer} %{time_total} %{http_code}" "$url" || echo "0 0 0 000")

        read -r c_time ttfb t_time http_code <<< "$res"
        LC_ALL=C awk -v t="$target" -v i="$i" -v c="$c_time" -v f="$ttfb" -v T="$t_time" -v h="$http_code" \
            'BEGIN { printf "%s\t%d\t%.2f\t%.2f\t%.2f\t%s\n", t, i, c * 1000, f * 1000, T * 1000, h }' \
            >> "$OUT_DIR/latency.tsv"
    done

    local s_conn s_ttfb s_total ok_n
    s_total=$(tsv_stats "$OUT_DIR/latency.tsv" 1 5 6 "$target")
    ok_n=$(echo "$s_total" | cut -f6)
    if [[ "$ok_n" -gt 0 ]]; then
        s_conn=$(tsv_stats "$OUT_DIR/latency.tsv" 1 3 6 "$target")
        s_ttfb=$(tsv_stats "$OUT_DIR/latency.tsv" 1 4 6 "$target")
        echo "Done ($ok_n/$ITERATIONS ok)."
        printf '   -> Median (min-max): TCP Connect: %s ms (%s-%s) | TTFB: %s ms (%s-%s) | Total: %s ms (%s-%s)\n' \
            "$(echo "$s_conn" | cut -f2)" "$(echo "$s_conn" | cut -f3)" "$(echo "$s_conn" | cut -f4)" \
            "$(echo "$s_ttfb" | cut -f2)" "$(echo "$s_ttfb" | cut -f3)" "$(echo "$s_ttfb" | cut -f4)" \
            "$(echo "$s_total" | cut -f2)" "$(echo "$s_total" | cut -f3)" "$(echo "$s_total" | cut -f4)"
    else
        echo "FAILED"
    fi
}

echo ""
echo "--- [1/4] Connection & Processing Latency (HTTP) ---"
[[ "$DO_PLAIN" == 1 ]] && measure_latency "Server" "$TARGET_IP_URL" "Baseline A (Plain IP)" plain
[[ "$DO_WG_PLAIN" == 1 ]] && measure_latency "Client" "$TARGET_IP_URL" "Plain IP through WireGuard" wg-plain
if [[ "$CLIENT_SCITRA_MODE" == 1 ]]; then
    measure_latency "Client" "$SCION_MAPPED_URL" "Baseline B (Scitra-TUN in Client)" client
else
    [[ "$DO_SCITRA" == 1 ]] && measure_latency "Server" "$SCION_MAPPED_URL" "Baseline B (Reference Scitra-TUN)" scitra
    measure_latency "Client" "$SCION_MAPPED_URL" "$CLIENT_RESULT_LABEL" client
fi

# --- 2. HTTP 50MB SUSTAINED THROUGHPUT ---
# measure_throughput NETNS BASE_URL LABEL TARGET: three 50MB downloads, one line each in bulk.tsv;
# prints median (min-max) in Mbps.
measure_throughput() {
    local netns="$1"
    local base_url="$2"
    local label="$3"
    local target="$4"
    local file_url="${base_url%/}/test_50mb.bin"

    echo -n "Measuring 50MB Bulk Transfer: ${label}... "
    local runs=3
    local i speed_res dl_speed http_code mbps

    for i in $(seq 1 "$runs"); do
        speed_res=$(sudo ip netns exec "$netns" curl -g -s -o /dev/null \
            --connect-timeout 3 --max-time 100 \
            -w "%{speed_download} %{http_code}" "$file_url" || echo "0 000")

        read -r dl_speed http_code <<< "$speed_res"

        mbps=$(LC_ALL=C awk -v s="$dl_speed" 'BEGIN { printf "%.2f", (s * 8) / 1000000 }')
        if ! [[ "$http_code" =~ ^(200|301|302)$ ]] || [ "$dl_speed" = "0" ]; then
            mbps="NA"
        fi
        printf '%s\t%d\t%s\t%s\n' "$target" "$i" "$mbps" "$http_code" >> "$OUT_DIR/bulk.tsv"
    done

    local st ok_n
    st=$(tsv_stats "$OUT_DIR/bulk.tsv" 1 3 4 "$target")
    ok_n=$(echo "$st" | cut -f6)
    if [ "$ok_n" -gt 0 ]; then
        echo "Done (${ok_n}/${runs} ok)."
        printf '   -> Sustained Throughput: %s Mbps median (min %s, max %s)\n' \
            "$(echo "$st" | cut -f2)" "$(echo "$st" | cut -f3)" "$(echo "$st" | cut -f4)"
    else
        echo "FAILED (HTTP Code: ${http_code:-None})"
    fi
}

echo ""
echo "--- [2/4] Sustained HTTP Bulk Throughput (50MB Transfer) ---"
[[ "$DO_PLAIN" == 1 ]] && measure_throughput "Server" "$TARGET_IP_URL" "Baseline A (Plain IP)" plain
[[ "$DO_WG_PLAIN" == 1 ]] && measure_throughput "Client" "$TARGET_IP_URL" "Plain IP through WireGuard" wg-plain
if [[ "$CLIENT_SCITRA_MODE" == 1 ]]; then
    start_profiling
    measure_throughput "Client" "$SCION_MAPPED_URL" "Baseline B (Scitra-TUN in Client)" client
    wait_profiling
else
    [[ "$DO_SCITRA" == 1 ]] && measure_throughput "Server" "$SCION_MAPPED_URL" "Baseline B (Reference Scitra-TUN)" scitra
    start_profiling
    measure_throughput "Client" "$SCION_MAPPED_URL" "$CLIENT_RESULT_LABEL" client
    wait_profiling
fi

# --- 3. CONCURRENT LOAD / REQUEST RATE ---
# run_load_test NETNS URL LABEL TARGET: 200 requests with 10 parallel clients; one line in load.tsv.
run_load_test() {
    local netns="$1"
    local url="$2"
    local label="$3"
    local target="$4"

    echo "Running Concurrency Test: ${label} (10 parallel clients, 200 total requests)..."
    
    local start_time
    start_time=$(date +%s%N)

    sudo ip netns exec "$netns" bash -c "seq 200 | xargs -P 10 -I{} curl -g -s -o /dev/null --max-time 3 '$url'" || true

    local end_time
    end_time=$(date +%s%N)
    local elapsed_sec
    elapsed_sec=$(awk "BEGIN {printf \"%.3f\", ($end_time - $start_time) / 1000000000}")
    local rps
    rps=$(awk "BEGIN {printf \"%.1f\", 200 / $elapsed_sec}")
    
    printf '%s\t%s\t%s\n' "$target" "$elapsed_sec" "$rps" >> "$OUT_DIR/load.tsv"
    echo "   -> Completed 200 requests in ${elapsed_sec}s (${rps} Req/Sec)"
}

echo ""
echo "--- [3/4] Concurrency & Flow Scaling ---"
[[ "$DO_PLAIN" == 1 ]] && run_load_test "Server" "$TARGET_IP_URL" "Baseline A (Plain IP)" plain
[[ "$DO_WG_PLAIN" == 1 ]] && run_load_test "Client" "$TARGET_IP_URL" "Plain IP through WireGuard" wg-plain
if [[ "$CLIENT_SCITRA_MODE" == 1 ]]; then
    run_load_test "Client" "$SCION_MAPPED_URL" "Baseline B (Scitra-TUN in Client)" client
else
    [[ "$DO_SCITRA" == 1 ]] && run_load_test "Server" "$SCION_MAPPED_URL" "Baseline B (Reference Scitra-TUN)" scitra
    run_load_test "Client" "$SCION_MAPPED_URL" "$CLIENT_RESULT_LABEL" client
fi

# --- 4. L4 TRANSPORT & PACKET LOSS DIAGNOSTICS (iperf3) ---
echo ""
echo "--- [4/4] L4 Transport Layer Diagnostics (iperf3 on Ports $IPERF_PLAIN_PORT/$IPERF_PORT) ---"

# 1. Clean up any existing iperf3 servers on both ports
sudo ip netns exec ScitraServer pkill -f "iperf3.*$IPERF_PLAIN_PORT" 2>/dev/null || true
sudo ip netns exec ScitraServer pkill -f "iperf3.*$IPERF_PORT" 2>/dev/null || true
sleep 1

# 2. Start iperf3 servers: plain IP on IPERF_PLAIN_PORT, SCION-mapped on IPERF_PORT
sudo ip netns exec ScitraServer iperf3 -s -B "$TARGET_IP" -p "$IPERF_PLAIN_PORT" -D
sudo ip netns exec ScitraServer iperf3 -s -B "$SCION_MAPPED_IP" -p "$IPERF_PORT" -D
sleep 1

# run_iperf_tcp NETNS IP MODE IS_V6 LABEL PORT TARGET: IPERF_RUNS TCP runs; the JSON of each run is
# kept as iperf-TARGET-MODE-RUN.json, one line each in iperf.tsv. Mode "upload" or "download".
# The RTT is only meaningful for upload and is reported as n/a for download.
run_iperf_tcp() {
    local netns="$1"
    local target_ip="$2"
    local mode="$3"
    local is_v6="$4"
    local label="$5"
    local port="${6:-$IPERF_PORT}"
    local target="$7"

    local v6_arg=""
    if [ "$is_v6" = "true" ]; then v6_arg="-6"; fi

    local r_arg=""
    if [ "$mode" = "download" ]; then r_arg="-R"; fi

    echo -n "  [TCP $mode] ${label}... "

    local run json_output error_msg mbps retransmits mean_rtt
    for run in $(seq 1 "$IPERF_RUNS"); do
        json_output=$(sudo ip netns exec "$netns" iperf3 $v6_arg -c "$target_ip" -p "$port" \
            -t "$IPERF_DURATION" $r_arg -J 2>/dev/null || echo "{}")

        error_msg=$(echo "$json_output" | jq -r '.error // empty' 2>/dev/null || true)
        if [ -n "$error_msg" ] || [ "$json_output" = "{}" ]; then
            printf '%s\t%s\t%d\tNA\tNA\tNA\n' "$target" "$mode" "$run" >> "$OUT_DIR/iperf.tsv"
            continue
        fi
        echo "$json_output" > "$OUT_DIR/iperf-${target}-${mode}-${run}.json"

        mbps=$(echo "$json_output" | jq -r '((.end.sum_received.bits_per_second // 0) / 1e6 * 100 | floor) / 100')
        retransmits=$(echo "$json_output" | jq -r '.end.sum_sent.retransmits // 0')
        if [ "$mode" = "upload" ]; then
            mean_rtt=$(echo "$json_output" | jq -r '((.end.streams[0].sender.mean_rtt // 0) / 1000 * 100 | floor) / 100')
        else
            mean_rtt="NA"
        fi
        printf '%s\t%s\t%d\t%s\t%s\t%s\n' "$target" "$mode" "$run" "$mbps" "$retransmits" "$mean_rtt" \
            >> "$OUT_DIR/iperf.tsv"
    done

    local st ok_n rtt_text="n/a"
    st=$(tsv_stats "$OUT_DIR/iperf.tsv" 1,2 4 0 "$(printf '%s\t%s' "$target" "$mode")")
    ok_n=$(echo "$st" | cut -f7)
    if [ "$ok_n" -le 0 ]; then
        echo "FAILED (Connection Timeout/Refused)"
        return
    fi
    retransmits=$(tsv_stats "$OUT_DIR/iperf.tsv" 1,2 5 0 "$(printf '%s\t%s' "$target" "$mode")" | cut -f3)
    if [ "$mode" = "upload" ]; then
        rtt_text="$(tsv_stats "$OUT_DIR/iperf.tsv" 1,2 6 0 "$(printf '%s\t%s' "$target" "$mode")" | cut -f3) ms"
    fi

    printf "Throughput: %'8.2f Mbps (min %'.2f, max %'.2f, %d/%d ok) | Retransmits: %'4d | Avg RTT: %s\n" \
        "$(echo "$st" | cut -f3)" "$(echo "$st" | cut -f4)" "$(echo "$st" | cut -f5)" \
        "$ok_n" "$IPERF_RUNS" "${retransmits%.*}" "$rtt_text"
}

# run_iperf_udp NETNS IP BANDWIDTH IS_V6 LABEL PORT TARGET: one UDP run, diagnostic only; the JSON is
# kept as iperf-TARGET-udp-1.json and one line is added to iperf.tsv.
run_iperf_udp() {
    local netns="$1"
    local target_ip="$2"
    local target_bw="$3"
    local is_v6="$4"
    local label="$5"
    local port="${6:-$IPERF_PORT}"
    local target="$7"

    local v6_arg=""
    if [ "$is_v6" = "true" ]; then v6_arg="-6"; fi

    echo -n "  [UDP @ $target_bw, diagnostic only] ${label}... "

    local json_output
    json_output=$(sudo ip netns exec "$netns" iperf3 $v6_arg -c "$target_ip" -p "$port" \
        -u -b "$target_bw" -t "$IPERF_DURATION" -J 2>/dev/null || echo "{}")

    local error_msg
    error_msg=$(echo "$json_output" | jq -r '.error // empty' 2>/dev/null || true)
    if [ -n "$error_msg" ] || [ "$json_output" = "{}" ]; then
        printf '%s\tudp\t1\tNA\tNA\tNA\n' "$target" >> "$OUT_DIR/iperf.tsv"
        echo "FAILED (${error_msg:-Connection Timeout/Refused})"
        return
    fi
    echo "$json_output" > "$OUT_DIR/iperf-${target}-udp-1.json"

    local actual_mbps loss_pct jitter_ms
    actual_mbps=$(echo "$json_output" | jq -r '((.end.sum.bits_per_second // 0) / 1e6 * 100 | floor) / 100')
    loss_pct=$(echo "$json_output" | jq -r '((.end.sum.lost_percent // 0) * 100 | floor) / 100')
    jitter_ms=$(echo "$json_output" | jq -r '((.end.sum.jitter_ms // 0) * 100 | floor) / 100')
    printf '%s\tudp\t1\t%s\t%s\t%s\n' "$target" "$actual_mbps" "$loss_pct" "$jitter_ms" >> "$OUT_DIR/iperf.tsv"

    printf "Delivered: %'7.2f Mbps | Loss: %'5.2f%% | Jitter: %'5.2f ms\n" "$actual_mbps" "$loss_pct" "$jitter_ms"
}

if [[ "$DO_PLAIN" == 1 ]]; then
    echo "1. Baseline A (Plain IP):"
    run_iperf_tcp "Server" "$TARGET_IP" "download" "false" "Plain IP Download" "$IPERF_PLAIN_PORT" plain
    run_iperf_tcp "Server" "$TARGET_IP" "upload"   "false" "Plain IP Upload  " "$IPERF_PLAIN_PORT" plain
    run_iperf_udp "Server" "$TARGET_IP" "30M"      "false" "Plain IP Stream  " "$IPERF_PLAIN_PORT" plain
fi

if [[ "$DO_WG_PLAIN" == 1 ]]; then
    echo "1b. Plain IP through WireGuard (from Client):"
    run_iperf_tcp "Client" "$TARGET_IP" "download" "false" "WG Plain Download" "$IPERF_PLAIN_PORT" wg-plain
    run_iperf_tcp "Client" "$TARGET_IP" "upload"   "false" "WG Plain Upload  " "$IPERF_PLAIN_PORT" wg-plain
    run_iperf_udp "Client" "$TARGET_IP" "30M"      "false" "WG Plain Stream  " "$IPERF_PLAIN_PORT" wg-plain
fi

if [[ "$CLIENT_SCITRA_MODE" == 1 ]]; then
    echo "2. Baseline B (Scitra-TUN in Client):"
    run_iperf_tcp "Client" "$SCION_MAPPED_IP" "download" "true" "Client Scitra Download" "$IPERF_PORT" client
    run_iperf_tcp "Client" "$SCION_MAPPED_IP" "upload"   "true" "Client Scitra Upload  " "$IPERF_PORT" client
    run_iperf_udp "Client" "$SCION_MAPPED_IP" "10M"      "true" "Client Scitra Stream  " "$IPERF_PORT" client
else
    if [[ "$DO_SCITRA" == 1 ]]; then
        echo "2. Baseline B (Reference Scitra-TUN):"
        run_iperf_tcp "Server" "$SCION_MAPPED_IP" "download" "true" "Scitra Download" "$IPERF_PORT" scitra
        run_iperf_tcp "Server" "$SCION_MAPPED_IP" "upload"   "true" "Scitra Upload  " "$IPERF_PORT" scitra
        run_iperf_udp "Server" "$SCION_MAPPED_IP" "10M"      "true" "Scitra Stream  " "$IPERF_PORT" scitra
    fi

    echo "3. $CLIENT_RESULT_LABEL:"
    run_iperf_tcp "Client" "$SCION_MAPPED_IP" "download" "true" "$CLIENT_IPERF_PREFIX Download" "$IPERF_PORT" client
    run_iperf_tcp "Client" "$SCION_MAPPED_IP" "upload"   "true" "$CLIENT_IPERF_PREFIX Upload  " "$IPERF_PORT" client
    run_iperf_udp "Client" "$SCION_MAPPED_IP" "10M"      "true" "$CLIENT_IPERF_PREFIX Stream  " "$IPERF_PORT" client
fi

# --- 4a. SAME-AS TARGET (--same-as) ---
# The reference Scitra-TUN in namespace Server has the address of the source AS, so the translators
# send to it with an empty path and without border routers in between. The iperf3 server must
# start here, after the cleanup above, because pkill matches processes of all namespaces.
if [[ "$DO_SAME_AS" == 1 ]]; then
    echo ""
    echo "--- [4a] Same-AS target ($SAME_AS_IP, no border router, no path) ---"
    sudo ip netns exec Server iperf3 -s -B "$SAME_AS_IP" -p "$IPERF_PORT" -D
    sleep 1
    run_iperf_tcp "Client" "$SAME_AS_IP" "download" "true" "$CLIENT_IPERF_PREFIX Same-AS Download" "$IPERF_PORT" "$SAME_AS_TARGET"
    run_iperf_tcp "Client" "$SAME_AS_IP" "upload"   "true" "$CLIENT_IPERF_PREFIX Same-AS Upload  " "$IPERF_PORT" "$SAME_AS_TARGET"
fi

# --- 4b. COST AT A FIXED RATE ---
# read_pid FILE: prints the process id stored in FILE; nothing if the file is missing or empty.
read_pid() {
    [[ -s "$1" ]] && head -1 "$1" || true
}

# cost_target TARGET NS PIDFILE LABEL IP IS_V6 PORT: bench_cost for the process in PIDFILE; a
# missing PID file skips the target with a note.
cost_target() {
    local pid
    pid="$(read_pid "$3")"
    if [[ -z "$pid" ]]; then
        echo "  [cost] $4: skipped ($3 missing; start the environment again)"
        return 0
    fi
    bench_cost "$1" "$2" "$pid" "$4" "$5" "$6" "$7"
}

WG_CLIENT_PID_FILE="${WG_CLIENT_PID_FILE:-$STATE_DIR_BENCH/wg-client.pid}"
SCITRA_CLIENT_PID_FILE="${SCITRA_CLIENT_PID_FILE:-$STATE_DIR_BENCH/client-scitra.pid}"
REFERENCE_SCITRA_PID_FILE="${REFERENCE_SCITRA_PID_FILE:-$STATE_DIR_BENCH/reference-scitra.pid}"
echo ""
echo "--- [4b] CPU time per megabit at a fixed rate" \
    "($BENCH_COST_RATE, ${BENCH_COST_SECONDS}s x $BENCH_COST_RUNS) ---"
if [[ "$DO_WG_PLAIN" == 1 ]]; then
    cost_target wg-plain Client "$WG_CLIENT_PID_FILE" "Plain IP through WireGuard" \
        "$TARGET_IP" false "$IPERF_PLAIN_PORT"
fi
if [[ "$DO_SCITRA" == 1 ]]; then
    cost_target scitra Server "$REFERENCE_SCITRA_PID_FILE" "Reference Scitra-TUN" \
        "$SCION_MAPPED_IP" true "$IPERF_PORT"
fi
if [[ "$CLIENT_SCITRA_MODE" == 1 ]]; then
    cost_target client Client "$SCITRA_CLIENT_PID_FILE" "Scitra-TUN in Client" \
        "$SCION_MAPPED_IP" true "$IPERF_PORT"
else
    cost_target client Client "$WG_CLIENT_PID_FILE" "$CLIENT_RESULT_LABEL" \
        "$SCION_MAPPED_IP" true "$IPERF_PORT"
fi
if [[ "$DO_SAME_AS" == 1 ]]; then
    if [[ "$CLIENT_SCITRA_MODE" == 1 ]]; then
        cost_target "$SAME_AS_TARGET" Client "$SCITRA_CLIENT_PID_FILE" "Scitra-TUN in Client (same AS)" \
            "$SAME_AS_IP" true "$IPERF_PORT"
    else
        cost_target "$SAME_AS_TARGET" Client "$WG_CLIENT_PID_FILE" "$CLIENT_RESULT_LABEL (same AS)" \
            "$SAME_AS_IP" true "$IPERF_PORT"
    fi
fi

# Stop the iperf3 servers
sudo ip netns exec ScitraServer pkill -f "iperf3.*$IPERF_PLAIN_PORT" 2>/dev/null || true
sudo ip netns exec ScitraServer pkill -f "iperf3.*$IPERF_PORT" 2>/dev/null || true
stop_same_as_server
remove_wg_plain_route

# --- SUMMARY ---
# write_summary: computes median, min, max per metric and target from the TSV files into
# summary.tsv (columns: metric target median min max n ok; n = measurements, ok = successful ones).
# cpu_ms_per_mbit (CPU milliseconds of the translator process per megabit sent; smaller is better)
# comes from cpu.tsv.
write_summary() {
    local out="$OUT_DIR/summary.tsv"
    printf 'metric\ttarget\tmedian\tmin\tmax\tn\tok\n' > "$out"

    # one metric over all targets of a single-key file: FILE VALCOL CODECOL METRIC
    summarize() {
        tsv_stats "$1" 1 "$2" "$3" | awk -F'\t' -v m="$4" 'BEGIN { OFS = "\t" } { print m, $0 }' >> "$out"
    }
    summarize "$OUT_DIR/latency.tsv" 3 6 latency_connect_ms
    summarize "$OUT_DIR/latency.tsv" 4 6 latency_ttfb_ms
    summarize "$OUT_DIR/latency.tsv" 5 6 latency_total_ms
    summarize "$OUT_DIR/bulk.tsv" 3 4 bulk_mbps
    summarize "$OUT_DIR/load.tsv" 3 0 load_rps
    # cpu cost: the same-AS targets get their own metric name
    tsv_stats "$OUT_DIR/cpu.tsv" 1 12 0 | awk -F'\t' 'BEGIN { OFS = "\t" }
        { m = "cpu_ms_per_mbit"; if ($1 ~ /-same-as$/) m = m "_same_as"; print m, $0 }' >> "$out"

    # iperf: one metric per mode and target: MODE METRIC
    local mode metric target line
    for mode in upload:iperf_tcp_up_mbps download:iperf_tcp_down_mbps udp:iperf_udp_mbps; do
        metric="${mode#*:}"
        mode="${mode%%:*}"
        for target in plain wg-plain scitra client; do
            line=$(tsv_stats "$OUT_DIR/iperf.tsv" 1,2 4 0 "$(printf '%s\t%s' "$target" "$mode")")
            [[ -z "$line" ]] && continue
            printf '%s\t%s\n' "$metric" "$(echo "$line" | cut -f1,3-)" >> "$out"
        done
    done

    # same-AS iperf: own metric names, only present with --same-as
    for mode in upload:iperf_tcp_up_mbps_same_as download:iperf_tcp_down_mbps_same_as; do
        metric="${mode#*:}"
        mode="${mode%%:*}"
        for target in client-same-as scitra-client-same-as; do
            line=$(tsv_stats "$OUT_DIR/iperf.tsv" 1,2 4 0 "$(printf '%s\t%s' "$target" "$mode")")
            [[ -z "$line" ]] && continue
            printf '%s\t%s\n' "$metric" "$(echo "$line" | cut -f1,3-)" >> "$out"
        done
    done
}

wait_profiling
write_summary
{
    echo "loadavg=$(cat /proc/loadavg 2>/dev/null || echo NA)"
    echo "cpu_idle=$(machine_cpu_idle)"
    echo "--- vmstat 1 3"
    vmstat 1 3 2>&1
} > "$OUT_DIR/load-after.txt"
echo ""
echo "Results written to $OUT_DIR (summary.tsv, meta.txt, raw TSV and JSON files)"
