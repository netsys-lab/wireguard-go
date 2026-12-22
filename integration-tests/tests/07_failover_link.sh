#!/usr/bin/env bash
# Failover when an inter-AS link of the active path goes down: instead of the
# first border router, the border router at the far end of its first inter-AS
# link is stopped, so the neighbouring AS reports ExternalInterfaceDown (SCMP).
set -euo pipefail

if [[ -z "${TARGET_IP:-}" ]]; then
    echo "TARGET_IP not set"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTENV_DIR="$(realpath "$SCRIPT_DIR/../../testenvironment")"
source "$TESTENV_DIR/config.sh"
source "$SCRIPT_DIR/../lib/failover_common.sh"

FAILOVER_OBSERVE_S="${FAILOVER_OBSERVE_S:-150}"
FO_DIR="$LOGS_DIR/failover-link"
mkdir -p "$FO_DIR"
SOURCE_TOPOLOGY="$SCION_DIR/gen/AS$SOURCE_ASN/topology.json"

# Restores the topology: ends the capture/ping processes and starts the
# stopped border router again, whatever the test result is.
cleanup() {
    fo_stop_all
    fo_start_br
}
trap cleanup EXIT

fo_br_map "$SOURCE_TOPOLOGY" "$FO_DIR/br-map.txt"
cat "$FO_DIR/br-map.txt"

fo_start_captures
fo_start_ping "$TARGET_IP"
sleep 10

ACTIVE_BR="$(fo_active_br)"
if [[ -z "$ACTIVE_BR" ]]; then
    echo "no active BR detected"
    exit 2
fi
echo "Active border router: $ACTIVE_BR"

if ! NEIGHBOR="$(fo_link_neighbor_br "$SOURCE_TOPOLOGY" "$ACTIVE_BR")"; then
    echo "no neighbouring border router found for $ACTIVE_BR"
    exit 2
fi
read -r NEIGHBOR_GROUP NEIGHBOR_BR <<< "$NEIGHBOR"
echo "Stopping border router $NEIGHBOR_BR ($NEIGHBOR_GROUP) at the far end of the link..."
fo_stop_br "$NEIGHBOR_BR" "$NEIGHBOR_GROUP"

echo "Observing for ${FAILOVER_OBSERVE_S}s..."
sleep "$FAILOVER_OBSERVE_S"

# Stop the measurement before evaluating so the capture files are complete.
fo_stop_all
rc=0
fo_evaluate "$ACTIVE_BR" "$FAILOVER_OBSERVE_S" || rc=1
echo "stopped_br=$NEIGHBOR_BR" >> "$FO_DIR/result.txt"
SCMP_LINES="$(fo_count_log 'ExternalInterfaceDown' "${FO_STOP_TS%.*}")"
SCMP_SEEN=no
if (( SCMP_LINES > 0 )); then
    SCMP_SEEN=yes
fi
echo "scmp_extifdown_lines=$SCMP_LINES" >> "$FO_DIR/result.txt"
fo_log_lines 'SCION-FAILOVER|PATHPOOL' "${FO_STOP_TS%.*}" > "$FO_DIR/client-log.txt"
fo_append_check scmp_extifdown_seen "$SCMP_SEEN" "$SCMP_SEEN" || rc=1
fo_write_result failover-link-result.txt
if (( rc != 0 )); then
    echo "Link failover failed: no switch to another path or no SCMP seen."
fi
exit "$rc"
