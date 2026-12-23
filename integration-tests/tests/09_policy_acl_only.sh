#!/usr/bin/env bash
# Path policy with an allow list that leaves exactly one way: every data packet
# of the client takes 1-64512 -> 3-64531 -> 3-64533 -> 3-64534. The policy
# sorts by most hops, which would prefer a longer way if the list let one pass.
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/policy_common.sh"

ONLY_WAY="ias=1-64512,3-64531,3-64533,3-64534"

pp_init "$LOGS_DIR/policy-acl-only"
pp_use_policy '{"matchers": [], "policies": {"default":
    {"acl": ["+ 1", "+ 3-64531", "+ 3-64533", "+ 3-64534", "-"], "ordering": ["hops_desc"]}}}'
reachable=no
pp_wait_ping 60 && reachable=yes
pp_check reachable "$reachable" "$reachable"

pp_start_capture
ping_ok=no
http_ok=no
pp_ping 20 0.2 && ping_ok=yes
pp_http && http_ok=yes
pp_stop_capture

paths="$(pp_paths)"
cat "$paths"
total="$(pp_count "$paths" 1)"
other="$(pp_count "$paths" "\$4 != \"$ONLY_WAY\"")"
pp_check ping "$ping_ok" "$ping_ok"
pp_check http "$http_ok" "$http_ok"
pp_check scion_packets "$total" "$(yes_if "total > 0")"
pp_check packets_on_other_ways "$other" "$(yes_if "other == 0")"
pp_finish
