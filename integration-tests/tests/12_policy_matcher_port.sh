#!/usr/bin/env bash
# Matcher on the destination port in real traffic: HTTP to port 8000 uses the
# policy "direct" (only 1-64512 -> 3-64531 -> 3-64533 -> 3-64534); other
# traffic, here a UDP datagram, uses default, which never leaves through
# interface 1-64512#12.
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/policy_common.sh"

DIRECT_WAY="ias=1-64512,3-64531,3-64533,3-64534"

pp_init "$LOGS_DIR/policy-matcher-port"
pp_use_policy '{"matchers": [{"destination": "[3-64534,0]:8000", "policy": "direct"}],
    "policies": {"direct": {"acl": ["+ 1", "+ 3-64531", "+ 3-64533", "+ 3-64534", "-"]},
    "default": {"acl": ["- 1-64512#12", "+"]}}}'
reachable=no
pp_wait_ping 60 && reachable=yes
pp_check reachable "$reachable" "$reachable"

pp_start_capture
http_ok=no
udp_ok=no
pp_http && http_ok=yes
pp_udp_echo && udp_ok=yes
pp_stop_capture

paths="$(pp_paths)"
cat "$paths"
http="$(pp_count "$paths" '$2 == "tcp" && $3 == 8000')"
http_other="$(pp_count "$paths" "\$2 == \"tcp\" && \$3 == 8000 && \$4 != \"$DIRECT_WAY\"")"
udp="$(pp_count "$paths" '$2 == "udp" && $3 == 32002')"
udp_direct="$(pp_count "$paths" '$2 == "udp" && $3 == 32002 && $5 ~ /[=,]12(,|$)/')"
pp_check http "$http_ok" "$http_ok"
pp_check udp_echo "$udp_ok" "$udp_ok"
pp_check http_packets "$http" "$(yes_if "http > 0")"
pp_check http_packets_off_direct_way "$http_other" "$(yes_if "http_other == 0")"
pp_check udp_packets "$udp" "$(yes_if "udp > 0")"
pp_check udp_packets_via_interface_12 "$udp_direct" "$(yes_if "udp_direct == 0")"
pp_finish
