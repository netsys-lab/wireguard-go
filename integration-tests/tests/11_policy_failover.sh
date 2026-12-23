#!/usr/bin/env bash
# Failover rule in real traffic: a policy that finds no path (min_mtu above
# every path MTU) hands over to its failover policy, the implicit default.
# Without a failover policy the same policy blocks the traffic.
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/policy_common.sh"

pp_init "$LOGS_DIR/policy-failover"

echo "Part 1: strict policy with failover policy default"
pp_use_policy '{"matchers": [{"policy": "strict"}], "policies": {"strict":
    {"requirements": {"min_mtu": 9000}, "failover": "default"}}}'
reachable=no
pp_wait_ping 60 && reachable=yes
pp_check failover_reachable "$reachable" "$reachable"
pp_start_capture
pp_ping 10 0.2 || true
pp_stop_capture
paths="$(pp_paths)"
cat "$paths"
total="$(pp_count "$paths" 1)"
pp_check failover_scion_packets "$total" "$(yes_if "total > 0")"
if pp_logs_checked; then
    failover="$(pp_log_count 'policy="strict" allows no path, using failover policy "default"')"
    pp_check failover_logged "$failover" "$(yes_if "failover > 0")"
fi

echo "Part 2: strict policy without failover policy"
pp_use_policy '{"matchers": [{"policy": "strict"}], "policies": {"strict":
    {"requirements": {"min_mtu": 9000}}}}'
pp_start_capture
pp_ping 60 0.5 || true
pp_stop_capture
paths="$(pp_paths)"
cat "$paths"
total="$(pp_count "$paths" 1)"
replies="$(pp_ping_replies)"
pp_check blocked_ping_replies "$replies" "$(yes_if "replies == 0")"
pp_check blocked_scion_packets "$total" "$(yes_if "total == 0")"
if pp_logs_checked; then
    blocked="$(pp_log_count 'blocked: policy="strict" allows no path')"
    pp_check blocked_logged "$blocked" "$(yes_if "blocked > 0")"
fi
pp_finish
