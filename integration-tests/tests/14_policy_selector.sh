#!/usr/bin/env bash
# Path of a flow in real traffic: each UDP flow (own source port) keeps one
# path for all its packets, also with "ordering": ["random"], which mixes the
# order of the paths for every path choice. The selector "random" spreads the
# flows, not the packets, over the paths.
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/policy_common.sh"

PACKETS=20

# flow_stats <summary-file> <flows>
# Prints "<seen> <split> <ways>" for the UDP flows from the source ports
# 40001 ... 40000+<flows> in a summary by source port: how many flows sent
# packets, how many of them used more than one path and how many different
# paths they used together.
flow_stats() {
    awk -v n="$2" '$2 == "udp" && $3 >= 40001 && $3 <= 40000 + n {
        lines[$3]++; ways[$5] = 1
    } END {
        for (p in lines) { seen++; if (lines[p] > 1) multi++ }
        for (w in ways) used++
        print seen + 0, multi + 0, used + 0
    }' "$1"
}

# run_flows <name> <flows>
# Sends <PACKETS> datagrams on each of <flows> flows while capturing, prints
# the summary by source port and checks that every flow sent and kept one path.
# Leaves the number of paths used in WAYS.
run_flows() {
    local summary seen split
    pp_start_capture
    pp_udp_flows "$2" "$PACKETS"
    pp_stop_capture
    summary="$(pp_flow_paths)"
    cat "$summary"
    read -r seen split WAYS <<< "$(flow_stats "$summary" "$2")"
    pp_check "$1_flows_seen" "$seen" "$(yes_if "seen == $2")"
    pp_check "$1_flows_with_more_than_one_path" "$split" "$(yes_if "split == 0")"
}

pp_init "$LOGS_DIR/policy-selector"

echo "Part 1: ordering random, first path"
pp_use_policy '{"policies": {"default": {"ordering": ["random"]}}}'
reachable=no
pp_wait_ping 60 && reachable=yes
pp_check ordering_reachable "$reachable" "$reachable"
run_flows ordering 8
pp_check ordering_paths_used "$WAYS" yes

echo "Part 2: selector random"
pp_use_policy '{"policies": {"default": {"selector": "random"}}}'
reachable=no
pp_wait_ping 60 && reachable=yes
pp_check selector_reachable "$reachable" "$reachable"
run_flows selector 12
pp_check selector_paths_used "$WAYS" "$(yes_if "WAYS >= 2")"
pp_finish
