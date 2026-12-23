#!/usr/bin/env bash
# Shared helpers for the path policy tests (sourced, not executed).
#
# Expects the testenvironment config (config.sh) to be sourced already. Each
# test calls pp_init with its work directory, restarts the translator client
# with its own policy (pp_use_policy) and finds the paths the client used in a
# capture of its SCION packets (pp_start_capture, pp_paths). On exit the
# client runs again with the policy of the test environment and stopped
# border routers are started again, whatever the test result is.
#
# Path summaries (pp_paths) have one line per protocol, port and path:
#   <count> <proto> <port> ias=<AS,...> ifs=<interface ID,...>

PP_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PP_DEFAULT_POLICY="$SCION_POLICY_FILE"
PP_DIR=""
PP_RUN=0
PP_CAPTURE_PID=""
PP_PING_PID=""
PP_PING_START=""
PP_STOP_TS=""
PP_STOPPED_BRS=()
PP_FAILED=0

# pp_init <work-dir>
# Creates the work directory, removes the files of an earlier run from it,
# empties its result file and installs the exit trap that restores the test
# environment.
pp_init() {
    PP_DIR="$1"
    [[ -n "$PP_DIR" ]] || return 1
    mkdir -p "$PP_DIR"
    find "$PP_DIR" -mindepth 1 -delete
    : > "$PP_DIR/result.txt"
    trap pp_cleanup EXIT
}

# pp_use_policy <json>
# Writes the policy to $PP_DIR/policy-<n>.json and restarts the client with
# it. The client log of the previous run is kept in $PP_DIR.
pp_use_policy() {
    PP_RUN=$((PP_RUN + 1))
    printf '%s\n' "$1" > "$PP_DIR/policy-$PP_RUN.json"
    echo "Policy $PP_RUN: $1"
    pp_restart_client "$PP_DIR/policy-$PP_RUN.json"
}

# pp_restart_client <policy-file>
# Restarts the translator client with the policy file via 06-wireguard.sh
# (which empties wg-client.log); the log so far is copied to $PP_DIR first.
pp_restart_client() {
    cp "$LOGS_DIR/wg-client.log" "$PP_DIR/wg-client-before-$PP_RUN.log" 2>/dev/null || true
    SCION_POLICY_FILE="$1" bash "$TESTENV_DIR/06-wireguard.sh" client-up \
        > "$PP_DIR/client-up-$PP_RUN.txt" 2>&1
}

# pp_wait_ping <timeout-s>
# Pings the target once per second until a reply arrives. Returns 1 if none
# arrived within the timeout.
pp_wait_ping() {
    local end=$((SECONDS + $1))
    while (( SECONDS < end )); do
        if ip netns exec "$CLIENT_NS" ping -6 -c 1 -W 1 "$TARGET_IP" > /dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# pp_ping <count> <interval-s>
# Pings the target <count> times into $PP_DIR/ping-<n>.txt; returns the exit
# status of ping (0 if at least one reply arrived).
pp_ping() {
    ip netns exec "$CLIENT_NS" ping -6 -c "$1" -i "$2" -W 1 "$TARGET_IP" \
        > "$PP_DIR/ping-$PP_RUN.txt" 2>&1
}

# pp_ping_replies
# Prints the number of replies in $PP_DIR/ping-<n>.txt.
pp_ping_replies() {
    grep -c 'time=' "$PP_DIR/ping-$PP_RUN.txt" 2>/dev/null || true
}

# pp_http
# Fetches the test page of the target over TCP port 8000 into
# $PP_DIR/http-<n>.html; returns 0 if the page arrived.
pp_http() {
    ip netns exec "$CLIENT_NS" curl -g -6 --fail --max-time 5 -sS \
        "http://[$TARGET_IP]:8000/" > "$PP_DIR/http-$PP_RUN.html" 2>&1 &&
        grep -q "This page was delivered through Scitra-TUN" "$PP_DIR/http-$PP_RUN.html"
}

# pp_udp_echo
# Sends one UDP datagram to port 32002 of the target, where nc listens in the
# target namespace; returns 0 if it arrived.
pp_udp_echo() {
    local got="$PP_DIR/udp-$PP_RUN.txt" pid
    : > "$got"
    ip netns exec "$SCITRA_NS" nc -u -l -p 32002 > "$got" &
    pid=$!
    sleep 1
    echo "SCION-POLICY-UDP" | ip netns exec "$CLIENT_NS" nc -u -w 2 "$TARGET_IP" 32002 || true
    sleep 0.5
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    grep -q "SCION-POLICY-UDP" "$got"
}

# pp_udp_flows <n> <packets>
# Sends <packets> UDP datagrams on each of <n> flows to port 32003 of the
# target, one flow per source port (40001, 40002, ...), the flows interleaved,
# one round every 50 ms. Nothing listens on the port; only the SCION packets
# the client sends count.
pp_udp_flows() {
    ip netns exec "$CLIENT_NS" python3 -I - "$TARGET_IP" "$1" "$2" <<'PY'
import socket, sys, time

dst, n, packets = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
socks = []
for i in range(n):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind(("::", 40001 + i))
    socks.append(s)
for k in range(packets):
    for i, s in enumerate(socks):
        s.sendto(f"SCION-POLICY-FLOW {i} {k}".encode(), (dst, 32003))
    time.sleep(0.05)
PY
}

# pp_start_capture
# Captures the UDP packets on the server side of the tunnel, i.e. the SCION
# packets the client sends to the border routers of its AS, into
# $PP_DIR/scion-<n>.pcap.
pp_start_capture() {
    ip netns exec "$SERVER_NS" tcpdump -ni "$WG_SERVER_IFACE" -U -w - udp \
        > "$PP_DIR/scion-$PP_RUN.pcap" 2> "$PP_DIR/tcpdump-$PP_RUN.err" &
    PP_CAPTURE_PID=$!
    sleep 1
}

# pp_stop_capture
# Ends the capture started by pp_start_capture, by its process ID.
pp_stop_capture() {
    [[ -n "$PP_CAPTURE_PID" ]] || return 0
    sleep 1
    kill -INT "$PP_CAPTURE_PID" 2>/dev/null || true
    wait "$PP_CAPTURE_PID" 2>/dev/null || true
    PP_CAPTURE_PID=""
}

# pp_start_ping
# Starts "ping -6 -D -i 0.2" to the target in the background, writes to
# $PP_DIR/ping-<n>.txt and stores the start time in PP_PING_START.
pp_start_ping() {
    PP_PING_START="$(date +%s.%N)"
    ip netns exec "$CLIENT_NS" ping -6 -D -i 0.2 -W 1 "$TARGET_IP" \
        > "$PP_DIR/ping-$PP_RUN.txt" 2>&1 &
    PP_PING_PID=$!
}

# pp_stop_ping
# Ends the ping started by pp_start_ping, by its process ID.
pp_stop_ping() {
    [[ -n "$PP_PING_PID" ]] || return 0
    kill -INT "$PP_PING_PID" 2>/dev/null || true
    wait "$PP_PING_PID" 2>/dev/null || true
    PP_PING_PID=""
}

# pp_replies_after <epoch>
# Prints how many replies of the ping started by pp_start_ping answer requests
# sent after <epoch> (one request every 0.2 s from PP_PING_START).
pp_replies_after() {
    python3 - "$PP_DIR/ping-$PP_RUN.txt" "$PP_PING_START" "$1" <<'PY'
import math, re, sys

path, t0, t = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
first_seq = math.floor((t - t0) / 0.2) + 1
n = 0
for line in open(path, errors="replace"):
    m = re.search(r"icmp_seq=(\d+)", line)
    if m and "time=" in line and int(m.group(1)) > first_seq:
        n += 1
print(n)
PY
}

# pp_paths [<from-epoch>]
# Writes the path summary of the current capture (packets to the target AS,
# optionally only those captured at or after <from-epoch>) to
# $PP_DIR/paths-<n>[-after].txt and prints the file name.
pp_paths() {
    local out="$PP_DIR/paths-$PP_RUN.txt" args=()
    if [[ -n "${1:-}" ]]; then
        out="$PP_DIR/paths-$PP_RUN-after-${1%.*}.txt"
        args=(--after "$1")
    fi
    python3 "$PP_LIB_DIR/scion_paths.py" "$PP_DIR/scion-$PP_RUN.pcap" "$SCION_DIR/gen" \
        "$TARGET_IA" "${args[@]}" > "$out"
    echo "$out"
}

# pp_flow_paths
# Writes the path summary of the current capture by source port (one line per
# protocol, source port and path) to $PP_DIR/flows-<n>.txt and prints the file
# name.
pp_flow_paths() {
    local out="$PP_DIR/flows-$PP_RUN.txt"
    python3 "$PP_LIB_DIR/scion_paths.py" "$PP_DIR/scion-$PP_RUN.pcap" "$SCION_DIR/gen" \
        "$TARGET_IA" --by-src-port > "$out"
    echo "$out"
}

# pp_count <summary-file> <awk-condition>
# Prints the number of packets on the summary lines that match the awk
# condition ($2 proto, $3 port, $4 "ias=...", $5 "ifs=...").
pp_count() {
    awk "\$1 ~ /^[0-9]+\$/ && ($2) {n += \$1} END {print n + 0}" "$1"
}

# pp_br_with_ifid <interface-id>
# Prints "<supervisor-group> <br-name>" of the border router that owns the
# interface ID in the generated topology; returns 1 if there is none.
pp_br_with_ifid() {
    python3 - "$SCION_DIR/gen" "$1" <<'PY'
import glob, json, sys

gen, want = sys.argv[1], sys.argv[2]
for path in sorted(glob.glob(f"{gen}/AS*/topology.json")):
    topo = json.load(open(path))
    for name, br in topo.get("border_routers", {}).items():
        if want in br.get("interfaces", {}):
            isd, asn = topo["isd_as"].split("-")
            print(f"as{isd}-{asn.replace(':', '_')}", name)
            sys.exit(0)
sys.exit(1)
PY
}

# pp_stop_br_with_ifid <interface-id>
# Stops the border router that owns the interface ID via supervisor.sh,
# remembers it for pp_start_brs and stores the stop time (epoch seconds) in
# PP_STOP_TS. Call it directly, not in a subshell.
pp_stop_br_with_ifid() {
    local group name
    read -r group name <<< "$(pp_br_with_ifid "$1")"
    [[ -n "$name" ]] || return 1
    PP_STOP_TS="$(date +%s.%N)"
    (cd "$SCION_DIR" && ./tools/supervisor.sh mstop "$group:$name") > /dev/null
    PP_STOPPED_BRS+=("$group:$name")
    echo "Stopped border router $name ($group), owner of interface $1"
}

# pp_start_brs
# Starts the border routers stopped by pp_stop_br_with_ifid again.
pp_start_brs() {
    local br
    for br in "${PP_STOPPED_BRS[@]:-}"; do
        [[ -n "$br" ]] || continue
        (cd "$SCION_DIR" && ./tools/supervisor.sh mstart "$br") > /dev/null || true
    done
    PP_STOPPED_BRS=()
}

# pp_log_count <regex>
# Prints how many lines of the current client log match the extended regex.
pp_log_count() {
    grep -cE "$1" "$LOGS_DIR/wg-client.log" 2>/dev/null || true
}

# pp_logs_checked
# Returns 0 if the client logs warnings (LOG_LEVEL verbose or debug), so that
# log lines can be required.
pp_logs_checked() {
    [[ "${LOG_LEVEL:-verbose}" == verbose || "${LOG_LEVEL:-verbose}" == debug ]]
}

# pp_check <name> <value> <ok>
# Appends "name=value" to $PP_DIR/result.txt and prints it; if <ok> is not
# "yes" the test fails.
pp_check() {
    echo "$1=$2" | tee -a "$PP_DIR/result.txt"
    if [[ "$3" != yes ]]; then
        echo "  check failed: $1" | tee -a "$PP_DIR/result.txt"
        PP_FAILED=1
    fi
}

# yes_if <arithmetic-expression>
# Prints "yes" if the bash arithmetic expression is true, else "no".
yes_if() {
    if (( $1 )); then echo yes; else echo no; fi
}

# pp_cleanup
# Exit trap: ends capture and ping, keeps the client log, starts stopped
# border routers and restarts the client with the test environment's policy.
pp_cleanup() {
    pp_stop_ping
    pp_stop_capture
    cp "$LOGS_DIR/wg-client.log" "$PP_DIR/wg-client-$PP_RUN.log" 2>/dev/null || true
    pp_start_brs
    pp_restart_client "$PP_DEFAULT_POLICY" || true
    pp_wait_ping 90 || echo "warning: target not reachable after restoring the client"
}

# pp_finish
# Prints the verdict and returns 1 if a check failed.
pp_finish() {
    if (( PP_FAILED )); then
        echo "verdict=FAIL" | tee -a "$PP_DIR/result.txt"
        return 1
    fi
    echo "verdict=PASS" | tee -a "$PP_DIR/result.txt"
}
