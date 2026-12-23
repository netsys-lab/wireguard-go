#!/usr/bin/env bash
# Link failure and path policy together. The ACL excludes ISD 2, which leaves
# two ways: direct (1-64512#12 -> 3-64531#62) and the chord
# (1-64513#23 -> 3-64530#53). The test stops the far end of the way in use:
# the client must switch to the other allowed way. Then it stops the far end
# of that way too: the client must block the traffic instead of falling back
# to a path through ISD 2.
#
# Under load the test network sometimes stalls and all border routers report
# their links down for a moment; the client then marks every path broken until
# the next refresh and cannot react to the stop. If such a report arrives
# before the first stop, the test restarts the client (at most three tries).
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/policy_common.sh"

OBSERVE_S="${POLICY_LINK_OBSERVE_S:-60}"
BLOCK_OBSERVE_S="${POLICY_BLOCK_OBSERVE_S:-40}"

FAULT_LINE='SCMP path fault .*marked paths'

pp_init "$LOGS_DIR/policy-link-down"
for try in 1 2 3; do
    pp_use_policy '{"matchers": [], "policies": {"default": {"acl": ["- 2", "+"]}}}'
    reachable=no
    pp_wait_ping 60 && reachable=yes
    if [[ "$reachable" != yes ]]; then
        break
    fi
    pp_start_capture
    pp_start_ping
    sleep 10
    faults=0
    if pp_logs_checked; then
        faults="$(pp_log_count "$FAULT_LINE")"
    fi
    if (( faults == 0 )); then
        break
    fi
    echo "Try $try: path faults before the first stop (test network stalled); restarting"
    pp_stop_ping
    pp_stop_capture
done
pp_check reachable "$reachable" "$reachable"
if [[ "$reachable" != yes ]]; then
    pp_finish
fi
pp_check faults_before_first_stop "$faults" "$(yes_if "faults == 0")"
if (( faults > 0 )); then
    pp_finish
fi

paths="$(pp_paths)"
cat "$paths"
active="$(awk '$1 ~ /^[0-9]+$/ {print $5; exit}' "$paths")"
if [[ "$active" =~ [=,]12(,|$) ]]; then
    first=62; second=53; other_way=23
elif [[ "$active" =~ [=,]23(,|$) ]]; then
    first=53; second=62; other_way=12
else
    pp_check active_way "$active" no
    pp_finish
fi
echo "Active path $active; stopping the far end of interface $first"

pp_stop_br_with_ifid "$first"
t1="$PP_STOP_TS"
sleep "$OBSERVE_S"
after1="$(pp_paths "$t1")"
cat "$after1"
switched="$(pp_count "$after1" "\$5 ~ /[=,]$other_way(,|$)/")"
replies1="$(pp_replies_after "$t1")"
pp_check packets_on_other_way "$switched" "$(yes_if "switched > 0")"
pp_check replies_after_first_stop "$replies1" "$(yes_if "replies1 > 0")"

echo "Stopping the far end of interface $second"
pp_stop_br_with_ifid "$second"
t2="$PP_STOP_TS"
sleep "$BLOCK_OBSERVE_S"
pp_stop_ping
pp_stop_capture

paths="$(pp_paths)"
after2="$(pp_paths "$t2")"
cat "$after2"
isd2="$(pp_count "$paths" '$4 ~ /[=,]2-/')"
settled="$(awk -v t="$t2" 'BEGIN {printf "%.3f", t + 5}')"
replies2="$(pp_replies_after "$settled")"
pp_check packets_through_isd2 "$isd2" "$(yes_if "isd2 == 0")"
pp_check replies_after_second_stop "$replies2" "$(yes_if "replies2 == 0")"
if pp_logs_checked; then
    blocked="$(pp_log_count 'blocked: policy="default" allows no path')"
    pp_check blocked_logged "$blocked" "$(yes_if "blocked > 0")"
fi
pp_finish
