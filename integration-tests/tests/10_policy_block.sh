#!/usr/bin/env bash
# Path policy that allows no path and has no failover policy: the client
# blocks the traffic (fail-closed). Ping gets no reply and no SCION packet to
# the target leaves the client.
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/policy_common.sh"

pp_init "$LOGS_DIR/policy-block"
pp_use_policy '{"matchers": [], "policies": {"default": {"acl": ["-"]}}}'

# The client first looks up paths, then blocks; 30 s of pings cover both.
pp_start_capture
pp_ping 60 0.5 || true
pp_stop_capture

paths="$(pp_paths)"
cat "$paths"
total="$(pp_count "$paths" 1)"
replies="$(pp_ping_replies)"
pp_check ping_replies "$replies" "$(yes_if "replies == 0")"
pp_check scion_packets "$total" "$(yes_if "total == 0")"
if pp_logs_checked; then
    blocked="$(pp_log_count 'blocked: policy="default" allows no path')"
    pp_check blocked_logged "$blocked" "$(yes_if "blocked > 0")"
fi
pp_finish
