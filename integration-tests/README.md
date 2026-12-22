# Integration Test Suite

This suite verifies the WireGuard-to-SCION translation layer using black-box network testing across isolated Linux network namespaces (`Client` and `ScitraServer`).

## How to Run

Ensure the test topology is up, then run the full suite:

```bash
sudo ./testenvironment.bash up
sudo ./run_all.sh
```

---

## Architecture & Test Rationales

Standard network tools (`ping`, `curl`, `nc`, `iperf3`) run inside the `Client` namespace. Traffic is intercepted by `wireguard-go`, translated into SCION packets, forwarded across the local SCION topology, and returned via `ScitraServer`.

| Test Script | Focus Area | Protocol Verification |
| :--- | :--- | :--- |
| `01_ping.sh` | Basic Connectivity | Validates ICMP reachability and SCMP/ICMP ID mapping. |
| `02_tcp_http.sh` | TCP Handshake | Validates three-way handshake (`SYN`, `SYN-ACK`, `ACK`) and small HTTP payloads. |
| `03_tcp_throughput.sh` | PMTUD & Throughput | Validates dynamic Path MTU Discovery and MSS translation under bulk transfer. |
| `04_udp_echo.sh` | Datagram Translation | Validates connectionless UDP encapsulation and payload integrity. |
| `05_mtu_fragmentation.sh` | IP Layer Fragmentation | Validates IP fragmentation handling when payloads exceed tunnel MTU. |
| `06_concurrent_streams.sh` | NAT Table Concurrency | Validates concurrent connection tracking, multiplexing, and state locking. |
| `07_failover_link.sh` | Link Loss Rerouting | Validates failover when the inter-AS link of the active path goes down and a router reports it (SCMP). |

---

## Design Decisions & Pitfalls Addressed

### 1. Dynamic PMTUD vs. MSS Handshake Clamping (`03_tcp_throughput.sh`)
* **The Issue:** If the client tunnel interface MTU is configured to a conservative value (e.g., `1280` or `1420`), TCP sets its MSS to that threshold at connection startup. This bypasses runtime Path MTU Discovery entirely.
* **Design Decision:** The test ensures the client MTU is larger than the underlying SCION path capacity (accounting for SCION's larger, variable-length headers). This forces the translation layer to handle packets exceeding path capacity and signal ICMP/SCMP "Packet Too Big" back to the client stack.

### 2. UDP Echo Race Conditions & File Caching (`04_udp_echo.sh`)
* **The Issue:** Standard OpenBSD `netcat` in UDP listen mode (`nc -u -l`) does not cleanly exit and suffers from stdio buffer delays. Additionally, leftover test artifacts from prior runs could yield false positives on subsequent runs.
* **Design Decision:** Temporary verification files are wiped before execution and monitored via explicit exit traps. Socket reads are forced to flush before asserting payload equality.

### 3. Enforcing IP-Level UDP Fragmentation (`05_mtu_fragmentation.sh`)
* **The Issue:** UDP lacks Layer 4 segmentation. A 1450-byte UDP payload (`1478` bytes with IP/UDP headers) only fragments if the local interface MTU is $\le 1420$ bytes. If the interface defaults to 1500 bytes, no fragmentation occurs and the test passes without testing the translator's fragmentation pipeline.
* **Design Decision:** The test explicitly verifies that the client interface MTU is configured $\le 1420$ bytes before transmitting, preventing invalid runs.

### 4. Concurrency & State Churn (`06_concurrent_streams.sh`)
* **What is it?**: Translating between plain IP and SCION requires a stateful NAT (Network Address Translation) table. Because SCION addresses don't map 1:1 to IPv4/IPv6, the translator must multiplex multiple TCP/UDP flows over the same SCION tunnels by dynamically mapping ports. 
* **The Issue:** A naive NAT table might work for a single connection but fail under load. "NAT table concurrency" refers to the ability of the translator to safely handle multiple packets arriving at the exact same time that need to update or read the state table. If the code isn't thread-safe (e.g. missing mutex locks), it will crash or corrupt connections. "Port multiplexing" is the ability to assign unique ports to outgoing traffic and reliably map incoming traffic back to the correct original socket.
* **Design Decision:** The test elevates the `iperf3` parallel stream count (`-P 8`) and payload size (`-n 1M`). This fires 8 simultaneous, heavy TCP streams through the translator. By doing this, we aggressively stress the concurrent read/write state locks of the NAT table. It verifies that port multiplexing correctly isolates the 8 streams from each other without cross-talk, and that the state table doesn't leak memory or exhaust ports during rapid connection creation and teardown.

### 5. Failover on Inter-AS Link Loss (`07_failover_link.sh`)
* **The Issue:** When an inter-AS link of the active path goes down, the border router in front of it reports
  `ExternalInterfaceDown` (SCMP). The client must move its traffic to a path that avoids the failed interface.
  The client marks the paths through the reported interface as broken until the next path refresh and switches.
* **Design Decision:** The test captures traffic to the source AS border routers, finds the router the client actually uses
  and stops the border router in the neighbouring AS that terminates the first inter-AS interface of that router (matching
  the underlay addresses in both `topology.json` files). Router restoration is bound to a Bash `EXIT` trap, so the SCION
  topology returns to an operational state whether the test passes, fails or is interrupted. The shared measuring functions
  live in `lib/failover_common.sh`.
* **What it checks:** While pinging every 0.2 s, it passes only if, within `FAILOVER_OBSERVE_S` seconds (default 150),
  traffic goes to another border router, a reply arrives for a ping sent after the stop **and** the client log contains
  `ExternalInterfaceDown` lines after the stop (`scmp_extifdown_seen=yes`). The switch time is printed and written to
  `failover-link-result.txt` in the log directory; it does not decide the result unless `FAILOVER_MAX_SWITCH_S` is set.
  The client logs one line for every report that marks paths for the first time, so the check does not depend on
  earlier reports. The failover lines of the client log after the stop are kept in `failover-link/client-log.txt`.
* **Expected:** green. The client blocks the paths through the reported interface and switches.
