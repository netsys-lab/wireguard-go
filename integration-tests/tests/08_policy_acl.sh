#!/usr/bin/env bash
# Path policy with an ACL that excludes ISD 2: ping and HTTP keep working and
# no data packet of the client takes a path through ISD 2. Both policies sort
# by most hops, which prefers the long ways through ISD 2; a control run
# without the ACL must use such a way, so that the ACL makes the difference.
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/policy_common.sh"

pp_init "$LOGS_DIR/policy-acl"

echo "Control: most hops first, without ACL"
pp_use_policy '{"matchers": [], "policies": {"default": {"ordering": ["hops_desc"]}}}'
reachable=no
pp_wait_ping 60 && reachable=yes
pp_check control_reachable "$reachable" "$reachable"
pp_start_capture
pp_ping 10 0.2 || true
pp_stop_capture
paths="$(pp_paths)"
cat "$paths"
control_isd2="$(pp_count "$paths" '$4 ~ /[=,]2-/')"
pp_check control_packets_through_isd2 "$control_isd2" "$(yes_if "control_isd2 > 0")"

echo "ACL without ISD 2, most hops first"
pp_use_policy '{"matchers": [], "policies": {"default":
    {"acl": ["- 2", "+"], "ordering": ["hops_desc"]}}}'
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
isd2="$(pp_count "$paths" '$4 ~ /[=,]2-/')"
pp_check ping "$ping_ok" "$ping_ok"
pp_check http "$http_ok" "$http_ok"
pp_check scion_packets "$total" "$(yes_if "total > 0")"
pp_check packets_through_isd2 "$isd2" "$(yes_if "isd2 == 0")"
pp_finish
