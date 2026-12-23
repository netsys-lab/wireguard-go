#!/usr/bin/env python3
"""Summarise the SCION paths of the data packets in a packet capture.

Usage: scion_paths.py <pcap> <scion-gen-dir> <dst-ia> [--after <epoch>] [--by-src-port]

Reads a pcap file (written by tcpdump -w) with the UDP packets the client sends
to the border routers of its AS, decodes the SCION header of each packet and
keeps those with a SCION path to <dst-ia>. The interface IDs of the hop fields
are mapped to ASes with the topology.json files below <scion-gen-dir>; this
assumes interface IDs are unique across the topology, as in the test topology.

Prints one line per distinct combination of protocol, port and path:
    <count> <proto> <port> ias=<AS,...> ifs=<ifid,...>
proto is tcp, udp, scmp or the next-header number; port is the destination
port (tcp, udp) or the SCMP type. With --by-src-port, port is the source port
(tcp, udp), so that the lines tell the flows of one destination apart. ias
lists the ASes of the path sorted, ifs the interface IDs in packet order. The
last line is "total=<count>". --after leaves out the packets captured before
<epoch>.
"""

import glob
import json
import struct
import sys

LINK_HEADER = {0: 4, 1: 14, 12: 0, 101: 0, 113: 16, 228: 0, 276: 20}
PROTO = {6: "tcp", 17: "udp", 202: "scmp"}
EXTENSIONS = (200, 201)


def ifid_map(gen_dir):
    """Returns {interface ID: ISD-AS} from all topology.json files."""
    ifids = {}
    for path in glob.glob(f"{gen_dir}/AS*/topology.json"):
        topo = json.load(open(path))
        for br in topo.get("border_routers", {}).values():
            for ifid in br.get("interfaces", {}):
                ifids[int(ifid)] = topo["isd_as"]
    return ifids


def format_ia(isd, asn):
    """Formats an ISD-AS like SCION does: decimal below 2^32, else hex groups."""
    if asn < 1 << 32:
        return f"{isd}-{asn}"
    return f"{isd}-{asn >> 32:x}:{(asn >> 16) & 0xffff:x}:{asn & 0xffff:x}"


def packets(pcap_file):
    """Yields (timestamp, IP packet) for each complete record of a pcap file;
    a record cut off at the end (capture still running) is left out."""
    data = open(pcap_file, "rb").read()
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise SystemExit(f"{pcap_file}: not a pcap file")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype not in LINK_HEADER:
        raise SystemExit(f"{pcap_file}: unsupported link type {linktype}")
    skip = LINK_HEADER[linktype]
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        if off + 16 + incl > len(data):
            return
        frame = data[off + 16:off + 16 + incl]
        off += 16 + incl
        yield sec + frac / (1e9 if nano else 1e6), frame[skip:]


def udp_payload(ip):
    """Returns the UDP payload of an IPv4 or IPv6 packet, or None."""
    if len(ip) >= 20 and ip[0] >> 4 == 4 and ip[9] == 17:
        start = (ip[0] & 0x0F) * 4 + 8
        return ip[start:]
    if len(ip) >= 48 and ip[0] >> 4 == 6 and ip[6] == 17:
        return ip[48:]
    return None


def decode_scion(pkt):
    """Returns (dst IA, proto, src port, port, [ifid, ...]) of a SCION packet
    with a SCION path, or None for anything else, including truncated packets.
    port is the destination port (tcp, udp) or the SCMP type; src port is None
    unless the packet is tcp or udp."""
    try:
        return _decode_scion(pkt)
    except (struct.error, IndexError):
        return None


def _decode_scion(pkt):
    if len(pkt) < 12 or pkt[0] >> 4 != 0 or pkt[8] != 1:
        return None
    next_hdr, hdr_len = pkt[4], pkt[5] * 4
    dl, sl = (pkt[9] >> 4) & 0x3, pkt[9] & 0x3
    if len(pkt) < hdr_len or hdr_len < 28:
        return None
    dst_isd = struct.unpack(">H", pkt[12:14])[0]
    dst_as = int.from_bytes(pkt[14:20], "big")
    off = 28 + 4 * (dl + 1) + 4 * (sl + 1)
    meta = struct.unpack(">I", pkt[off:off + 4])[0]
    seg_lens = [(meta >> 12) & 0x3F, (meta >> 6) & 0x3F, meta & 0x3F]
    num_inf = sum(1 for s in seg_lens if s)
    off += 4 + 8 * num_inf
    ifids = []
    for _ in range(sum(seg_lens)):
        ingress, egress = struct.unpack(">HH", pkt[off + 2:off + 6])
        ifids += [i for i in (ingress, egress) if i]
        off += 12
    l4 = hdr_len
    while next_hdr in EXTENSIONS and l4 + 2 <= len(pkt):
        next_hdr, l4 = pkt[l4], l4 + (pkt[l4 + 1] + 1) * 4
    src_port = port = None
    if next_hdr in (6, 17) and l4 + 4 <= len(pkt):
        src_port, port = struct.unpack(">HH", pkt[l4:l4 + 4])
    elif next_hdr == 202 and l4 < len(pkt):
        port = pkt[l4]
    proto = PROTO.get(next_hdr, str(next_hdr))
    return format_ia(dst_isd, dst_as), proto, src_port, port, ifids


def parse_args(argv):
    """Returns (pcap, gen dir, dst IA, after, by source port) or exits with
    the usage text."""
    if len(argv) < 4:
        raise SystemExit(__doc__)
    after, by_src_port = 0.0, False
    rest = argv[4:]
    while rest:
        if rest[0] == "--after" and len(rest) > 1:
            after, rest = float(rest[1]), rest[2:]
        elif rest[0] == "--by-src-port":
            by_src_port, rest = True, rest[1:]
        else:
            raise SystemExit(__doc__)
    return argv[1], argv[2], argv[3], after, by_src_port


def main(argv):
    pcap_file, gen_dir, dst_ia, after, by_src_port = parse_args(argv)
    ifids = ifid_map(gen_dir)
    counts = {}
    for ts, ip in packets(pcap_file):
        payload = udp_payload(ip)
        if ts < after or payload is None:
            continue
        decoded = decode_scion(payload)
        if decoded is None or decoded[0] != dst_ia:
            continue
        _, proto, src_port, port, path = decoded
        if by_src_port:
            port = src_port
        key = (proto, port, tuple(path))
        counts[key] = counts.get(key, 0) + 1
    for (proto, port, path), n in sorted(counts.items(), key=lambda kv: -kv[1]):
        ias = ",".join(sorted({ifids.get(i, f"?{i}") for i in path}))
        print(f"{n} {proto} {port} ias={ias} ifs={','.join(map(str, path))}")
    print(f"total={sum(counts.values())}")


if __name__ == "__main__":
    main(sys.argv)
