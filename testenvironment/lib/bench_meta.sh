#!/usr/bin/env bash
# Helper to describe the environment of a benchmark run.

# machine_cpu_idle: prints the mean CPU idle percentage (column "id" of vmstat 1 3, without the
# first line, which shows the average since boot) as an integer; "NA" if it cannot be determined.
machine_cpu_idle() {
    vmstat 1 3 2>/dev/null | awk '
        /(^|[[:space:]])id([[:space:]]|$)/ { for (i = 1; i <= NF; i++) if ($i == "id") col = i; hdr = NR; next }
        hdr && NR > hdr + 1 && $col ~ /^[0-9]+$/ { sum += $col; n++ }
        END { if (n > 0) printf "%d\n", sum / n + 0.5; else print "NA" }'
}

# machine_top_cpu: prints the five programs with the highest CPU share as one line
# "name:percent ...". Shares of processes with the same name are summed; ps itself is left out.
# Prints "NA" if ps fails.
machine_top_cpu() {
    local out
    out="$(ps -eo pcpu=,comm= 2>/dev/null | awk '
        { p = $1; $1 = ""; sub(/^ +/, ""); gsub(/ /, "_"); if ($0 != "ps") s[$0] += p }
        END { for (k in s) printf "%d %s\n", s[k] + 0.5, k }' |
        sort -rn | head -5 | awk '{ printf "%s%s:%s", (NR > 1 ? " " : ""), $2, $1 }')"
    echo "${out:-NA}"
}

# write_bench_meta DIR [FILE]: writes DIR/FILE (default meta.txt) with key=value lines (commit,
# versions, host, topology, machine load: loadavg, cpu_idle, top_cpu). The client mode "custom"
# of the test environment is reported as "translator".
write_bench_meta() {
    local dir="$1"
    local file="${2:-meta.txt}"
    local testenv_dir repo_dir state_dir
    testenv_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    repo_dir="$(cd "$testenv_dir/.." && pwd)"
    state_dir="${STATE_DIR:-$testenv_dir/.runtime/state}"
    local scion_dir="${SCION_DIR:-$(realpath "$repo_dir/../scion" 2>/dev/null || echo "$HOME/scion")}"

    local dirty="nein"
    if [[ -n "$(git -C "$repo_dir" status --porcelain 2>/dev/null | grep -v '\.runtime/')" ]]; then
        dirty="ja"
    fi

    local log_level="unknown"
    [[ -r "$state_dir/log-level" ]] && log_level="$(<"$state_dir/log-level")"
    local client_mode="translator"
    [[ -r "$state_dir/client-mode" ]] && client_mode="$(<"$state_dir/client-mode")"
    [[ "$client_mode" == "custom" ]] && client_mode="translator"

    local governor="n/a"
    if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]]; then
        governor="$(</sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
    fi
    local virt
    virt="$(systemd-detect-virt 2>/dev/null)" || true
    [[ -z "$virt" ]] && virt="n/a"

    local topology="unknown"
    [[ -n "${SCION_TOPOLOGY:-}" ]] && topology="$(basename "$SCION_TOPOLOGY")"
    local loadavg
    loadavg="$(cat /proc/loadavg 2>/dev/null)" || true
    [[ -z "$loadavg" ]] && loadavg="NA"

    mkdir -p "$dir"
    {
        echo "date=$(date -Iseconds)"
        echo "commit=$(git -C "$repo_dir" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
        echo "branch=$(git -C "$repo_dir" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
        echo "dirty=$dirty"
        echo "go=$(go version 2>/dev/null || echo unknown)"
        echo "scion=$(git -C "$scion_dir" describe --tags --always 2>/dev/null || echo unknown)"
        echo "scitra_tun=$(dpkg-query -W -f='${Version}' scitra-tun 2>/dev/null || echo unknown)"
        echo "log_level=$log_level"
        echo "build_tags=${WG_BUILD_TAGS-debug}"
        echo "client_mode=$client_mode"
        echo "cpu=$(lscpu 2>/dev/null | sed -n 's/^Model name:[[:space:]]*//p' | head -1)"
        echo "cores=$(nproc 2>/dev/null || echo unknown)"
        echo "governor=$governor"
        echo "virt=$virt"
        echo "kernel=$(uname -r)"
        echo "topology=$topology"
        echo "loadavg=$loadavg"
        echo "cpu_idle=$(machine_cpu_idle)"
        echo "top_cpu=$(machine_top_cpu)"
    } > "$dir/$file"
}
