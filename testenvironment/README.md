# SCION / WireGuard / Scitra Test Environment

A local SCION network on one Linux machine to test and measure the SCION-IP translator in `wireguard-go` without a phone and
without access to a real SCION network. It is used for

- **integration tests** – does translation work end to end?
- **benchmarks** – how fast is it compared to plain IP and to the reference implementation Scitra-TUN?
- **CI** – the same checks run on GitHub for pushes and pull requests.

Everything runs in Linux network namespaces (`ip netns`); nothing is installed system-wide by the scripts.

---

## 1. Overview

```mermaid
flowchart LR
  subgraph C["Client namespace (plays the phone)"]
    C1["app traffic to fc00::/8"] --> C2["our wireguard-go<br/>(translator, wg-client)"]
  end
  subgraph S["Server namespace (plays the access AS)"]
    S1["wg-server"]
    S2["SCION border routers, control services,<br/>daemons (3 ISDs, ring topology)"]
    S3["bootstrap server 10.0.0.1:8042"]
    S4["reference Scitra-TUN"]
  end
  subgraph T["ScitraServer namespace (plays the destination)"]
    T1["target Scitra-TUN"] --> T2["website :8000, iperf3"]
    T3["plain website 10.30.34.100:8080"]
  end
  C2 -- WireGuard --> S1
  S1 --> S2
  S2 -- SCION --> T1
  C2 -. "topology and TRCs" .-> S3
  S4 --> S2
```

- **Topology:** `../topology/scion-ring-3isd.topo`; source AS `1-64512`, destination AS `3-64534`.
- **System under test:** our `wireguard-go` in `Client`. It is started last, after everything else has been verified.
- **Reference:** a second Scitra-TUN in `Server` proves that the SCION path works without our code.

## 2. Prerequisites

Linux (Ubuntu/Debian), root via `sudo`.

**Packages** (the pre-flight check in `00-dependencies.sh` tests for exactly these tools):

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl iproute2 iputils-ping procps wireguard-tools \
    socat jq xxd tcpdump netcat-openbsd iperf3 supervisor python3 python3-pip python3-yaml
```

**Go:** the version required by the `go` line in `../go.mod`.

**SCION source checkout** at the version pinned in `../go.mod` (the CI does the same):

```bash
git clone https://github.com/scionproto/scion.git
cd scion
git checkout "$(awk '$1=="github.com/scionproto/scion"{print $2}' ../wireguard-go/go.mod | sed 's/.*-//')"
go build -o bin/ ./router/... ./control/... ./dispatcher/... ./daemon/... ./scion/... ./scion-pki/...
python3 -m pip install --break-system-packages -r tools/env/pip3/requirements.txt
ln -sf ../tools/topogen.py bin/topogen
ln -sf "$(which supervisord)" bin/supervisord
ln -sf "$(which supervisorctl)" bin/supervisorctl
```

Pass the checkout with `SCION_DIR=/path/to/scion`. Default: a `scion` directory next to this repository.

**Scitra-TUN** (reference translator):

```bash
sudo curl -fsSL https://lcschulz.de/scion/gpg/scion-lcschulz -o /usr/share/keyrings/scion-lcschulz.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/scion-lcschulz.gpg] https://lcschulz.de/scion/apt $(lsb_release -cs) main" \
  | sudo tee /etc/apt/sources.list.d/scion-lcschulz.list
sudo apt-get update
sudo apt-get install -y scitra-tun scion2ip
```

`scion2ip` used to be part of the package `scion++-tools`; remove that package first if it is still installed. If `apt-get
update` reports `NO_PUBKEY` for this repository, download the key again (first command above); it was renewed in November 2026.
Scitra-TUN 0.2 and later need named options (`--interface`, `--address`); the scripts use them and also work with 0.0.4.

## 3. Start and stop

```bash
cd testenvironment
sudo SCION_DIR=/path/to/scion ./testenvironment.bash up      # build and start everything (about 2 minutes)
sudo ./testenvironment.bash status
sudo ./testenvironment.bash down                             # stop, keep build caches and logs
sudo ./testenvironment.bash clean                            # down + remove generated topology and runtime state
```

| Option | Effect |
|---|---|
| `LOG_LEVEL=error\|verbose\|debug` | log level of our client (default `verbose`; use `error` for benchmarks) |
| `up --scitra-client` | runs the official Scitra-TUN in `Client` instead of our translator (fair baseline for benchmarks) |
| `SCION_PATH_READY_TIMEOUT`, `SCION_PATH_READY_INTERVAL` | how long to wait for SCION paths at start-up (default 180 s, every 5 s) |
| `WG_BUILD_TAGS=` | build tags of our client (default `debug`, which keeps trace and debug logs); set it empty (`WG_BUILD_TAGS=`) to build like a release, which is what benchmarks should measure |
| `WG_PPROF_ADDR=127.0.0.1:6060` | starts a pprof endpoint in our client (needed for `run_benchmarks.sh --profile`) |

`up` prints a summary at the end. A manual check:

```bash
TARGET="$(cat .runtime/state/website-ip.txt)"
sudo ip netns exec Client curl -g -6 "http://[$TARGET]:8000/"   # through our translator
sudo ip netns exec Server curl -g -6 "http://[$TARGET]:8000/"   # through the reference Scitra-TUN
```

## 4. Integration tests

```bash
sudo ../integration-tests/run_all.sh
```

`run_all.sh` (re)starts the environment itself with `testenvironment.bash up` and then runs every script in
`../integration-tests/tests/`:

| Test | Checks |
|---|---|
| `01_ping.sh` | ICMPv6 echo to the SCION destination (translated to SCMP and back) |
| `02_tcp_http.sh` | HTTP request over TCP |
| `03_tcp_throughput.sh` | iperf3 TCP transfer (temporarily MTU 1500, so path MTU discovery is exercised) |
| `04_udp_echo.sh` | UDP request/response |
| `05_mtu_fragmentation.sh` | an oversized ping (1450 bytes) must be answered with ICMPv6 Packet Too Big (MTU 1280) |
| `06_concurrent_streams.sh` | 8 parallel iperf3 TCP streams |
| `07_failover_link.sh` | the far end of the active path's first inter-AS link is stopped; the client switches after the SCMP report |
| `08_policy_acl.sh` | path policy excluding ISD 2: traffic flows, no data packet crosses ISD 2 |
| `09_policy_acl_only.sh` | path policy allow list: every data packet takes the one allowed way |
| `10_policy_block.sh` | path policy without allowed paths or failover: no reply, no SCION packet leaves the client |
| `11_policy_failover.sh` | path policy without paths uses its failover policy; without one it blocks |
| `12_policy_matcher_port.sh` | matcher on the destination port: HTTP and UDP take different ways |
| `13_policy_link_down.sh` | link losses with a path policy: switch only to allowed ways, block when none is left |
| `14_policy_selector.sh` | each UDP flow keeps one path, also with a random path order; the selector `random` spreads flows |

The policy tests restart the client with their own policy and restore it afterwards; details in
`../integration-tests/README.md`.

Expected result: `Results: 14 passed, 0 failed.`

## 5. Benchmarks

### Topology and machine load

Benchmarks need an idle machine: the SCION infrastructure of the large ring topology (`topology/scion-ring-3isd.topo`, 12 ASes,
the default for the integration tests) keeps most cores busy even without traffic, so the numbers mostly reflect CPU shortage.
For benchmarks start the environment with the small topology (4 ASes, two paths; no path diversity for policy and failover tests):

```bash
sudo SCION_TOPOLOGY=$PWD/topology/scion-bench-small.topo LOG_LEVEL=error SCION_DIR=/path/to/scion ./testenvironment.bash up
```

Rule: CPU idle at least 50 %, better at least 90 %, and run nothing else on the machine meanwhile. `run_benchmarks.sh` measures the
idle share before the run and prints `[WARN] CPU only N% idle - results not comparable` below 50 % (it still runs).

### Run

```bash
sudo LOG_LEVEL=error SCION_DIR=/path/to/scion ./testenvironment.bash up   # low log level, otherwise logging is measured
./run_benchmarks.sh --out ../bench-runs/<name>                             # --mode quick, about 5 minutes
./run_benchmarks.sh --mode full --out ../bench-runs/<name>                 # all targets, about 15 minutes
./run_reference_benchmarks.sh --out ../bench-runs/<name>                   # full set, about 30 minutes
./run_go_benchmarks.sh --out ../bench-runs/<name>                          # Go micro-benchmarks, no environment needed
```

The test environment builds our client with `-tags debug` by default; for measurements like a release build, pass `WG_BUILD_TAGS=` (empty) to `up`, and `meta.txt` records `build_tags=`.

Do **not** run `run_all.sh` between `up` and the benchmark: it restarts the environment with the default log level.

Without `--out`, results go to `.runtime/bench/<date>-<time>-<commit>/`. `--profile` additionally records a CPU and allocation
profile of our client (start the environment with `WG_PPROF_ADDR=127.0.0.1:6060`); view it with
`go tool pprof -top <dir>/cpu.prof`.

### Modes

- `--mode quick` (default, about 5 minutes): measures only `client`, i.e. our translator (or Scitra-TUN in the client with
  `up --scitra-client`). Use it after each change.
- `--mode full` (about 15 minutes): measures `plain`, `wg-plain`, `scitra` and `client`. With `up --scitra-client` there is no
  WireGuard client, so `wg-plain` and `scitra` are skipped and only `plain` and `client` are measured.
- `run_reference_benchmarks.sh --out DIR` (about 30 minutes): starts the environment, runs `--mode full` into `DIR/full`,
  restarts it with `--scitra-client`, runs `--mode quick` into `DIR/reference-client` and stops the environment. Use it on a new
  machine and after a new SCION or Scitra-TUN version. `SCION_DIR`, `SCION_TOPOLOGY`, `WG_BUILD_TAGS` and `LOG_LEVEL`
  (default `error`) are passed on. It ends with `DIR/overview.tsv`: all five targets side by side, plus `wg_cost` (what the
  WireGuard tunnel costs against plain IP) and `vs_scitra_client` (our translator against Scitra-TUN in the client, the fair
  comparison).

The mode is recorded as `mode=` in `meta.txt`.

### What a run directory contains

| File | Content |
|---|---|
| `meta.txt` | commit, branch, uncommitted changes, Go, SCION and Scitra-TUN versions, log level, client mode, CPU, cores, governor, virtualisation, kernel, topology, load average (`loadavg`), CPU idle in % (`cpu_idle`), the five busiest programs (`top_cpu`) |
| `load-after.txt` | load average and CPU idle after the run |
| `benchmarks.txt` | the console output, unchanged |
| `latency.tsv`, `bulk.tsv`, `load.tsv`, `iperf.tsv` | one line per single measurement |
| `iperf-<target>-<mode>-<run>.json` | iperf3 output, unchanged |
| `cpu.tsv` | one line per cost run: target, process, rate, seconds, megabit sent, utime and stime before and after (clock ticks), `cpu_ms`, `cpu_ms_per_mbit` |
| `iperf-<target>-cost-<run>.json` | iperf3 output of the cost runs |
| `summary.tsv` | per metric and target: median, min, max, number of measurements, successful ones |
| `go-bench.txt` | output of `go test -bench`, unchanged (from `run_go_benchmarks.sh`) |

| Target | What is measured |
|---|---|
| `plain` | plain IPv4 in `Server`, no WireGuard, no SCION |
| `wg-plain` | plain IPv4 from `Client` through WireGuard – isolates the WireGuard cost |
| `scitra` | reference Scitra-TUN in `Server` (different starting point, not a fair comparison) |
| `client` | our translator (or Scitra-TUN in the client with `--scitra-client`) |

`wg-plain` needs the route to `10.30.34.100` in `Client` to go through `wg-client`. If it does not, the benchmark adds a `/32`
route for the duration of the run and removes it afterwards.

### Decomposition

The targets split the cost step by step: `plain` → `wg-plain` adds WireGuard; `wg-plain` → `client` adds the SCION translator and
the SCION path. As a reference, `plain` → Scitra-TUN in the client (`reference-client`) shows what the official translator
costs when it also runs in the client.

### Measurements

| Metric | How | Better |
|---|---|---|
| `latency_connect_ms`, `latency_ttfb_ms`, `latency_total_ms` | 30 HTTP requests, each a new connection (includes flow set-up and path lookup), after one warm-up request | lower |
| `bulk_mbps` | three 50 MB HTTP downloads | higher |
| `load_rps` | 200 requests, 10 in parallel | higher |
| `iperf_tcp_up_mbps`, `iperf_tcp_down_mbps` | iperf3 TCP, 3 × 10 s per direction | higher |
| `iperf_udp_mbps` | iperf3 UDP, one run – diagnostic only, also loses packets on plain IP | – |
| `cpu_ms_per_mbit` | CPU milliseconds (user + system, read from `/proc/<pid>/stat` before and after) of the translator process per megabit sent: iperf3 TCP upload at a fixed rate (`BENCH_COST_RATE`, default `10M`) for `BENCH_COST_SECONDS` (default 20), 3 runs. The process is `wireguard-go` for `wg-plain` and `client`, the Scitra-TUN of the client in `--scitra-client` mode, or the reference Scitra-TUN for `scitra`. Independent of the SCION path limit | lower |

Go micro-benchmarks (`go-bench.txt`): `BenchmarkTranslateEgress…`/`BenchmarkTranslateIngress…` (our translator without the
environment), plus the upstream WireGuard benchmarks in `device/` and the flow manager in `flow/`.

### Cost per megabit

Throughput over SCION is capped by the border routers and namespaces (about 25 Mbit/s in the small topology), so a faster
translator hardly shows in Mbit/s. `cpu_ms_per_mbit` removes that limit: all targets send at the same fixed rate (10 Mbit/s, below
the cap), and the CPU time of the translator process is divided by the megabits sent. Smaller is better. The rate must be reached
(the run prints a warning if the megabits sent are more than 5 % off rate × seconds); lower `BENCH_COST_RATE` otherwise.
With `LOG_LEVEL=error` all Scitra-TUN instances also log only errors (`SCITRA_LOG_LEVEL`, otherwise `debug`), so both
translators pay the same logging cost.

`wg-plain` is the same `wireguard-go` process carrying plain IPv4, so it contains WireGuard but no translation. The pure
translation cost of our translator is therefore `client − wg-plain`, the row `cpu_translation_ms_per_mbit` in `overview.tsv`;
Scitra-TUN translates without WireGuard, so its `cpu_ms_per_mbit` (column `scitra-client`) is the comparable value, and
`vs_scitra_client` is our cost as a share of it (over 100 % = we need more CPU). The runs need the process ids written by
the environment (`wg-client.pid`, `client-scitra.pid`, `reference-scitra.pid` in `.runtime/state/`); a target without a PID
file is skipped with a note. Use the whole set (`run_reference_benchmarks.sh`) to get all rows.

SCION keeps building paths for a while after `up`, which loads the machine (measured: 43–49 % idle instead of about 70 %).
`run_reference_benchmarks.sh` therefore waits `BENCH_SETTLE_SECONDS` (default 120) after each `up`.

### Same-AS target (`--same-as`)

The border routers cap both translators at about 25 Mbit/s in the small topology, which hides their real limits. With
`--same-as` (also for `run_reference_benchmarks.sh`) the benchmark additionally measures against the reference Scitra-TUN in
`Server`. It has an address in the **source AS** (`10.0.0.100`, mapped to an IPv6 address; an iperf3 server listens there), so
our translator uses the empty path and sends directly to the host: no border router, no path lookup, no path switch.

```bash
./run_benchmarks.sh --mode full --same-as --out ../bench-runs/<name>
./run_reference_benchmarks.sh --same-as --out ../bench-runs/<name>
```

It adds the targets `client-same-as` (our translator) and `scitra-client-same-as` (Scitra-TUN in the client) and the metrics
`iperf_tcp_up_mbps_same_as`, `iperf_tcp_down_mbps_same_as` and `cpu_ms_per_mbit_same_as` (rows of the same names in
`overview.tsv`, with `vs_scitra_client` as usual). Limits: SCION path selection, path switching and the border routers are not
exercised; Scitra-TUN in the client runs without WireGuard, our client with it, so the comparison is only fair together with
`wg_cost`. Without `--same-as` nothing changes. `up --scitra-client` now also starts the reference Scitra-TUN in `Server`
(needed as the target) and adds a route to its address in `Client`.

### Compare

```bash
./compare_benchmarks.sh ../bench-runs/<old> ../bench-runs/<new>
./bench_history.sh ../bench-runs/<new> ../bench-runs/HISTORY.tsv   # one line per commit
```

`compare_benchmarks.sh` prints old and new median, the change in percent and both ranges per metric. `within noise` means the
min–max ranges overlap; otherwise `better` or `worse`. It warns if log level, client mode, mode, SCION version, CPU or topology differ (only targets present in both runs are compared), and runs
`benchstat` on the Go results if it is installed (`go install golang.org/x/perf/cmd/benchstat@latest`).

### Reading the numbers

- Reliable: allocations per operation (`allocs/op`, `B/op`) of the Go benchmarks; how many requests succeeded.
- Rough: milliseconds and Mbit/s of the environment. All components share one machine; compare only runs with the same
  `meta.txt` values (log level, client mode, SCION version, machine).
- The SCION path itself limits throughput (the reference Scitra-TUN reaches about the same order as our translator); improvements
  in the translator show up more clearly in the Go benchmarks than in Mbit/s.
- The fair comparison with Scitra-TUN is `up --scitra-client`: both then start in `Client`. Otherwise our translator additionally
  goes through WireGuard.
- Not meaningful: nanoseconds per operation on a busy or virtual machine; UDP loss.

## 6. CI

`.github/workflows/ci.yml` runs on pushes and pull requests to `develop`, `integration` and `feature/manual-path-override`:

- **Unit tests:** `gofmt`, `go vet`, `go test -race ./...`.
- **Integration tests:** builds SCION at the version from `go.mod`, installs Scitra-TUN, starts this environment and runs
  `run_all.sh`; logs and a packet capture are uploaded on failure.

- **Benchmark smoke test:** `go test -run '^$' -bench . -benchtime 1x ./translator/header_parsing/ ./flow/` runs each Go
  benchmark once, to check that they still compile and run. The numbers are not evaluated.

Benchmark numbers are **not** evaluated in CI (shared runners give no stable numbers). Run them locally and paste the output of
`compare_benchmarks.sh` into the pull request.

## 7. Troubleshooting

**Logs** in `.runtime/logs/`: `wg-client.log` (our translator), `wg-server.log`, `scion-start.log`, `bootstrap.log`,
`scitra-tun.log`, `reference-source-scitra.log`, `scion-path-*.log` (path readiness), `wireguard-build.log`.

**Packet captures:**

```bash
sudo ip netns exec Client tcpdump -ni wg-client -w client.pcap        # IPv6 from the app side
sudo ip netns exec Server tcpdump -ni any udp -w server.pcap          # SCION underlay
sudo ip netns exec ScitraServer tcpdump -ni any -w target.pcap
```

**No SCION paths after start-up:** a fresh topology needs time; `up` waits until paths are alive in both directions twice in a
row (up to 180 s). Increase `SCION_PATH_READY_TIMEOUT` on slow machines.

## 8. Internals

### Start-up order

```text
0  dependency check
1  namespaces Client, Server, ScitraServer and veth links
2  SCION topology generation (gen/)
3  build wireguard-go in the project root (persistent caches in .deps/), keys
4  patch generated SCION addresses (source BRs on wg-server, daemons, target BRs, source control service on 10.0.0.6)
5  start a plain WireGuard server (wg-server, 10.0.0.1)
6  start SCION and wait for path convergence in both directions
7  start the bootstrap server on 10.0.0.1:8042
8  start the target Scitra-TUN and verify the reference path
9  start our wg-client last (WireGuard handshake and bootstrap reachable; no fc00::/8 request is sent)
```

### Why the reference Scitra-TUN keeps running

It proves the SCION path to the destination works without our code and stays available for side-by-side comparison. It runs in
`Server` and does not interfere with our client in `Client`.

### Source control service across namespaces

The generated topology advertises the source control service on a loopback address that the `Client` namespace cannot reach.
Step 4 moves it to `10.0.0.6:<port>`, which step 5 places on `wg-server`; start-up verifies that `Client` reaches it through
WireGuard.
