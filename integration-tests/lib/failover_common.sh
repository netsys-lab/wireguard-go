#!/usr/bin/env bash
# Shared helpers for failover measurements (sourced, not executed).
#
# Expects the testenvironment config (config.sh) to be sourced already and
# FO_DIR to point to a writable work directory. State is kept in FO_* globals.

FO_PIDS=()
FO_BR_STOPPED=""
FO_BR_GROUP=""
FO_PING_START=""
FO_STOP_TS=""

# fo_br_map <topology.json> <outfile>
# Writes one line "<br-name> <internal-ip> <interfaces>" per border router.
fo_br_map() {
    python3 - "$1" > "$2" <<'PY'
import json, sys
t = json.load(open(sys.argv[1]))
for k, v in t["border_routers"].items():
    ifs = ",".join(f'{i}->{x["isd_as"]}' for i, x in v["interfaces"].items())
    print(k, v["internal_addr"].rsplit(":", 1)[0], ifs)
PY
}

# fo_start_captures
# Starts tcpdump in the Server namespace (UDP towards any border router listed
# in $FO_DIR/br-map.txt) and in the Client namespace (ICMP on the client tunnel
# interface). Output goes to $FO_DIR/tcpdump.txt and $FO_DIR/client-icmp.txt;
# the PIDs are remembered for fo_stop_all.
fo_start_captures() {
    local filter
    filter="udp and ($(awk '{printf "%sdst host %s", (NR>1?" or ":""), $2}' \
        "$FO_DIR/br-map.txt"))"
    ip netns exec "$SERVER_NS" tcpdump -ni "$WG_SERVER_IFACE" -tt -l "$filter" \
        > "$FO_DIR/tcpdump.txt" 2> "$FO_DIR/tcpdump.err" &
    FO_PIDS+=($!)
    ip netns exec "$CLIENT_NS" tcpdump -ni "$WG_CLIENT_IFACE" -tt -l icmp \
        > "$FO_DIR/client-icmp.txt" 2> "$FO_DIR/client-icmp.err" &
    FO_PIDS+=($!)
    sleep 1
}

# fo_start_ping <target-ip>
# Starts "ping -6 -D -i 0.2" in the Client namespace, writes to $FO_DIR/ping.txt
# and stores the start time in FO_PING_START (epoch seconds).
fo_start_ping() {
    FO_PING_START="$(date +%s.%N)"
    ip netns exec "$CLIENT_NS" ping -6 -D -i 0.2 -W 1 "$1" \
        > "$FO_DIR/ping.txt" 2>&1 &
    FO_PIDS+=($!)
}

# fo_active_br
# Prints the name of the border router that received most of the captured UDP
# packets so far; prints nothing if the capture is empty or unmapped.
fo_active_br() {
    local ip
    ip="$(awk '{for (i = 1; i <= NF; i++) if ($i == ">") {
            split($(i+1), a, "."); print a[1] "." a[2] "." a[3] "." a[4] } }' \
        "$FO_DIR/tcpdump.txt" | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')"
    [[ -n "$ip" ]] || return 0
    awk -v ip="$ip" '$2 == ip {print $1}' "$FO_DIR/br-map.txt"
}

# fo_stop_br <br-name> [<supervisor-group>]
# Stops the border router via supervisor.sh and stores the stop time in
# FO_STOP_TS (taken just before the call). The group defaults to the source AS
# ("as<isd>-<asn>"); pass another group to stop a border router of a
# neighbouring AS.
fo_stop_br() {
    FO_STOP_TS="$(date +%s.%N)"
    FO_BR_STOPPED="$1"
    FO_BR_GROUP="${2:-as${SOURCE_ISD:-1}-$SOURCE_ASN}"
    (cd "$SCION_DIR" && ./tools/supervisor.sh mstop "$FO_BR_GROUP:$1")
}

# fo_start_br
# Starts the border router stopped by fo_stop_br again (no-op if none was
# stopped) and prints the supervisor status for it.
fo_start_br() {
    [[ -n "$FO_BR_STOPPED" ]] || return 0
    (cd "$SCION_DIR" && ./tools/supervisor.sh mstart \
        "$FO_BR_GROUP:$FO_BR_STOPPED") || true
    (cd "$SCION_DIR" && ./tools/supervisor.sh status 2>/dev/null \
        | grep -F "$FO_BR_STOPPED") || true
    FO_BR_STOPPED=""
    FO_BR_GROUP=""
}

# fo_link_neighbor_br <source-topology.json> <active-br>
# Finds the border router on the far side of the first inter-AS interface of
# the active border router. The far side is the border router in
# $SCION_DIR/gen/AS<neighbour>/topology.json that has an interface whose local
# underlay address equals the remote underlay address of the active interface.
# Prints "<supervisor-group> <br-name>" (e.g. "as1-64513 br1-64513-1"); prints
# nothing and returns 1 if the neighbour cannot be determined.
fo_link_neighbor_br() {
    python3 - "$1" "$2" "$SCION_DIR/gen" <<'PY'
import json, os, sys

topo_file, active, gen = sys.argv[1], sys.argv[2], sys.argv[3]
br = json.load(open(topo_file))["border_routers"].get(active)
if not br or not br["interfaces"]:
    sys.exit(1)
ifid = next(iter(br["interfaces"]))
iface = br["interfaces"][ifid]
isd, asn = iface["isd_as"].split("-")
asn = asn.replace(":", "_")
neighbor = os.path.join(gen, f"AS{asn}", "topology.json")
if not os.path.exists(neighbor):
    sys.exit(1)
want_local = iface["underlay"]["remote"]
want_remote = iface["underlay"]["local"]
for name, nbr in json.load(open(neighbor))["border_routers"].items():
    for i in nbr["interfaces"].values():
        u = i["underlay"]
        if u["local"] == want_local and u["remote"] == want_remote:
            print(f"as{isd}-{asn}", name)
            sys.exit(0)
sys.exit(1)
PY
}

# fo_count_log <regex> <from-epoch> [<to-epoch>]
# Prints how many lines of $LOGS_DIR/wg-client.log match the extended regex and
# carry a timestamp ("YYYY/MM/DD HH:MM:SS", local time) between the two epoch
# values (default: no upper bound). Lines without a timestamp are ignored.
fo_count_log() {
    python3 - "$LOGS_DIR/wg-client.log" "$1" "$2" "${3:-}" <<'PY'
import re, sys, time

path, pattern = sys.argv[1], re.compile(sys.argv[2])
t_from = float(sys.argv[3])
t_to = float(sys.argv[4]) if sys.argv[4] else None
stamp = re.compile(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)")
n = 0
try:
    lines = open(path, errors="replace")
except OSError:
    print(0)
    sys.exit(0)
for line in lines:
    m = stamp.search(line)
    if not m or not pattern.search(line):
        continue
    t = time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S"))
    if t >= t_from and (t_to is None or t <= t_to):
        n += 1
print(n)
PY
}

# fo_log_lines <regex> <from-epoch>
# Prints the lines of $LOGS_DIR/wg-client.log that match the extended regex and
# carry a timestamp ("YYYY/MM/DD HH:MM:SS", local time) at or after <from-epoch>,
# so that a failed run keeps the client's view of the failure.
fo_log_lines() {
    python3 - "$LOGS_DIR/wg-client.log" "$1" "$2" <<'PY'
import re, sys, time

path, pattern, t_from = sys.argv[1], re.compile(sys.argv[2]), float(sys.argv[3])
stamp = re.compile(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)")
try:
    lines = open(path, errors="replace")
except OSError:
    sys.exit(0)
for line in lines:
    m = stamp.search(line)
    if not m or not pattern.search(line):
        continue
    if time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")) >= t_from:
        sys.stdout.write(line)
PY
}

# fo_append_check <key> <value> <ok>
# Appends "key=value" to $FO_DIR/result.txt. If <ok> is not "yes" the verdict
# line is changed to verdict=FAIL. Returns 0 if the verdict is PASS afterwards.
fo_append_check() {
    echo "$1=$2" >> "$FO_DIR/result.txt"
    if [[ "$3" != "yes" ]]; then
        sed -i 's/^verdict=.*/verdict=FAIL/' "$FO_DIR/result.txt"
    fi
    grep -q '^verdict=PASS$' "$FO_DIR/result.txt"
}

# fo_stop_all
# Ends the background ping and tcpdump processes started by this library, by
# their remembered PIDs.
fo_stop_all() {
    local pid
    for pid in "${FO_PIDS[@]:-}"; do
        [[ -n "$pid" ]] || continue
        kill -INT "$pid" 2>/dev/null || true
    done
    sleep 1
    for pid in "${FO_PIDS[@]:-}"; do
        [[ -n "$pid" ]] || continue
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    FO_PIDS=()
}

# fo_evaluate <active-br> <observe-s>
# Evaluates the captures in $FO_DIR against FO_PING_START and FO_STOP_TS and
# writes the result lines to $FO_DIR/result.txt. Sequence numbers are mapped to
# send times (one request every 0.2 s from FO_PING_START); a reply counts as
# "after stop" if its icmp_seq was sent after the stop. Returns 0 for
# verdict=PASS (other border router received UDP after the stop and a reply to
# a request sent after the stop arrived; with FAILOVER_MAX_SWITCH_S set, the
# switch time must not exceed it) and 1 for verdict=FAIL.
fo_evaluate() {
    python3 - "$FO_DIR" "$1" "$2" "$FO_PING_START" "$FO_STOP_TS" \
        "${FAILOVER_MAX_SWITCH_S:-}" > "$FO_DIR/result.txt" <<'PY'
import math, re, sys

out, active, observe = sys.argv[1], sys.argv[2], sys.argv[3]
t0, t_stop = float(sys.argv[4]), float(sys.argv[5])
max_switch = float(sys.argv[6]) if sys.argv[6] else None

ips = {}
for line in open(f"{out}/br-map.txt"):
    p = line.split()
    if len(p) >= 2:
        ips[p[0]] = p[1]
active_ip = ips.get(active)

other = False
for line in open(f"{out}/tcpdump.txt"):
    p = line.split()
    if len(p) < 5 or ">" not in p:
        continue
    try:
        t = float(p[0])
    except ValueError:
        continue
    dst = ".".join(p[p.index(">") + 1].split(".")[:4])
    if t > t_stop and dst != active_ip and dst in ips.values():
        other = True
        break

seq_stop = math.floor((t_stop - t0) / 0.2) + 1
first_reply = None
for line in open(f"{out}/ping.txt"):
    m = re.match(r"\[(\d+\.\d+)\].*icmp_seq=(\d+)", line)
    if m and "time=" in line and int(m.group(2)) > seq_stop:
        t = float(m.group(1))
        if first_reply is None or t < first_reply:
            first_reply = t
reply = first_reply is not None
switch = (first_reply - t_stop) if reply else None

icmp = sum(1 for l in open(f"{out}/client-icmp.txt") if re.match(r"\d+\.\d+ ", l))

ok = other and reply
if ok and max_switch is not None and switch > max_switch:
    ok = False
print(f"active_br={active}")
print(f"observe_s={observe}")
print(f"other_br_traffic={'yes' if other else 'no'}")
print(f"reply_after_stop={'yes' if reply else 'no'}")
print(f"switch_time_s={switch:.2f}" if reply else "switch_time_s=none")
print(f"icmp_on_client={icmp}")
print(f"verdict={'PASS' if ok else 'FAIL'}")
PY
    grep -q '^verdict=PASS$' "$FO_DIR/result.txt"
}

# fo_write_result [<file-name>]
# Prints $FO_DIR/result.txt and copies it to $LOGS_DIR/<file-name> (default
# failover-result.txt).
fo_write_result() {
    cat "$FO_DIR/result.txt"
    cp "$FO_DIR/result.txt" "$LOGS_DIR/${1:-failover-result.txt}"
}
