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
| `08_policy_acl.sh` | Path Policy ACL | A policy that excludes ISD 2: traffic keeps flowing, no data packet crosses ISD 2. |
| `09_policy_acl_only.sh` | Path Policy Allow List | An allow list that leaves one way: every data packet takes exactly that way. |
| `10_policy_block.sh` | Path Policy Fail-Closed | A policy without allowed paths and without failover blocks: no reply, no SCION packet leaves the client. |
| `11_policy_failover.sh` | Path Policy Failover | A policy that finds no path hands over to its failover policy; without one it blocks. |
| `12_policy_matcher_port.sh` | Path Policy Matchers | A matcher on the destination port sends HTTP over one way and other traffic over another. |
| `13_policy_link_down.sh` | Path Policy and Link Loss | After a link loss the client only switches to allowed ways; with all allowed ways down it blocks. |
| `14_policy_selector.sh` | Path of a Flow and Selector | Each UDP flow keeps one path, also with a random path order; the selector `random` spreads flows over several paths. |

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

### 6. Path Policies in Real Traffic (`08`–`14`, `lib/policy_common.sh`)
* **The Issue:** Unit tests show that a policy filters and sorts paths, but not that the client really sends its packets
  over the chosen path, that it blocks instead of taking a forbidden path, or that a link loss does not lead it around
  the policy.
* **Design Decision:** Each test writes its policy to its work directory under the log directory and restarts the
  translator client with it (`06-wireguard.sh client-up` with `SCION_POLICY_FILE`). On exit, whatever the result, it
  starts stopped border routers again and restarts the client with the policy of the test environment. The path a
  packet takes is read from the packet itself: the tests capture the SCION packets the client sends through the tunnel
  (`tcpdump` on `wg-server`) and `lib/scion_paths.py` decodes their hop fields. Interface IDs are unique in the ring
  topology, so they name the ASes and links of each path. Ping, HTTP (TCP port 8000) and a UDP datagram (port 32002)
  are told apart by the protocol and port in the SCION packet.
* **What they check:** the counts and paths of the captured packets, ping replies, HTTP and UDP delivery, and, when the
  client logs warnings (`LOG_LEVEL` `verbose` or `debug`), the client's warning when a flow uses its failover policy or
  is blocked. Each test writes `result.txt` with one line per check to its work directory (`policy-acl`,
  `policy-acl-only`, `policy-block`, `policy-failover`, `policy-matcher-port`, `policy-link-down`,
  `policy-selector`).
* **Path of a flow:** `14_policy_selector.sh` sends 20 UDP datagrams on each of several flows, one flow per source
  port (40001, 40002, ...), to a port of the target where nothing listens, and reads the path of every packet from the
  capture by source port (`scion_paths.py --by-src-port`). With `"ordering": ["random"]` (8 flows) every flow must keep
  one path, although the order of the paths is mixed for every path choice; with `"selector": "random"` (12 flows)
  every flow must keep one path and the flows together must use at least two of the eight paths to the target.
* **Longest paths first:** `08` and `09` sort by most hops (`hops_desc`), which prefers the long ways through ISD 2.
  `08` first runs without the ACL and requires packets through ISD 2, so that the ACL, not the ordering, makes the
  difference.
* **Stalls of the test network:** under load all border routers sometimes report their links down for a moment, and
  the client marks every path broken until the next refresh. `13_policy_link_down.sh` restarts the client (at most three
  tries) if such a report arrives before its first stop, because the client could not react to the stop.
* **Timing:** `13_policy_link_down.sh` observes `POLICY_LINK_OBSERVE_S` (default 60) seconds after the first and
  `POLICY_BLOCK_OBSERVE_S` (default 40) seconds after the second stop.
* **Expected:** green.
