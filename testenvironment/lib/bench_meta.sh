#!/usr/bin/env bash
# Helper to describe the environment of a benchmark run.

# write_bench_meta DIR [FILE]: writes DIR/FILE (default meta.txt) with key=value lines (commit,
# versions, host). The client mode "custom" of the test environment is reported as "translator".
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
    } > "$dir/$file"
}
