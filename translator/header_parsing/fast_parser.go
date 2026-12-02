package header_parsing

import (
	"encoding/binary"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	ipv6HeaderLen   = 40
	tcpMinHeaderLen = 20
	udpHeaderLen    = 8
	// tcpOptionKindMPTCP is the TCP option kind of Multipath TCP, which
	// gopacket decodes with its own rules.
	tcpOptionKindMPTCP = 30
)

// egressHeaders holds the headers of a plain IPv6 packet with a TCP or UDP
// header right after the IPv6 base header, read by parseEgressHeaders. All
// byte slices point into the parsed packet.
type egressHeaders struct {
	// ip6 holds the IPv6 base header fields as gopacket would decode them;
	// HopByHop is nil.
	ip6 layers.IPv6
	// tcp holds the TCP header fields if ip6.NextHeader is TCP. Options is
	// nil; the option bytes are in tcpOptions.
	tcp layers.TCP
	// udp holds the UDP header fields if ip6.NextHeader is UDP.
	udp layers.UDP
	// tcpOptions holds the raw TCP option bytes (including any padding), or
	// nil for UDP and TCP headers without options.
	tcpOptions []byte
	// payload holds the TCP or UDP payload, or nil if it is empty.
	payload []byte
}

// parseEgressHeaders reads the IPv6 base header and the TCP or UDP header of
// pkt at fixed byte offsets, without allocating. It returns ok=false, and
// the caller has to decode pkt in another way, unless all of the following
// hold: pkt has an IPv6 version nibble and a payload length of at least one
// byte that fits into pkt; the next header is TCP or UDP (so no extension
// header, no ICMPv6); a TCP header has a data offset of at least 5 that fits
// into the IPv6 payload and options that gopacket decodes without error and
// without Multipath TCP; a UDP header has a length between 8 and the IPv6
// payload length and both ports are ports that gopacket decodes as plain
// payload. For these packets the result holds the values that
// gopacket.NewPacket with gopacket.Default would decode, except that the
// TCP options are left as raw bytes. Bytes after the IPv6 payload length are
// ignored. pkt is not changed.
func parseEgressHeaders(pkt []byte) (egressHeaders, bool) {
	var h egressHeaders
	if len(pkt) < ipv6HeaderLen || pkt[0]>>4 != 6 {
		return h, false
	}
	payloadLen := binary.BigEndian.Uint16(pkt[4:6])
	if payloadLen == 0 || ipv6HeaderLen+int(payloadLen) > len(pkt) {
		return h, false
	}
	h.ip6 = layers.IPv6{
		BaseLayer: layers.BaseLayer{
			Contents: pkt[:ipv6HeaderLen],
			Payload:  pkt[ipv6HeaderLen : ipv6HeaderLen+int(payloadLen)],
		},
		Version:      6,
		TrafficClass: uint8(binary.BigEndian.Uint16(pkt[0:2]) >> 4),
		FlowLabel:    binary.BigEndian.Uint32(pkt[0:4]) & 0x000FFFFF,
		Length:       payloadLen,
		NextHeader:   layers.IPProtocol(pkt[6]),
		HopLimit:     pkt[7],
		SrcIP:        pkt[8:24],
		DstIP:        pkt[24:40],
	}
	l4 := h.ip6.Payload

	switch h.ip6.NextHeader {
	case layers.IPProtocolTCP:
		return h, parseFastTCP(l4, &h)
	case layers.IPProtocolUDP:
		return h, parseFastUDP(l4, &h)
	default:
		return h, false
	}
}

// parseFastTCP reads the TCP header in l4 into h.tcp, h.tcpOptions and
// h.payload. It returns false if the header is shorter than 20 bytes, its
// data offset is below 5 or beyond l4, or its options are not accepted by
// validTCPOptions.
func parseFastTCP(l4 []byte, h *egressHeaders) bool {
	if len(l4) < tcpMinHeaderLen {
		return false
	}
	dataOffset := l4[12] >> 4
	hdrLen := int(dataOffset) * 4
	if dataOffset < 5 || hdrLen > len(l4) {
		return false
	}
	options := l4[tcpMinHeaderLen:hdrLen]
	if !validTCPOptions(options) {
		return false
	}
	flags := l4[13]
	h.tcp = layers.TCP{
		BaseLayer: layers.BaseLayer{
			Contents: l4[:hdrLen],
			Payload:  l4[hdrLen:],
		},
		SrcPort:    layers.TCPPort(binary.BigEndian.Uint16(l4[0:2])),
		DstPort:    layers.TCPPort(binary.BigEndian.Uint16(l4[2:4])),
		Seq:        binary.BigEndian.Uint32(l4[4:8]),
		Ack:        binary.BigEndian.Uint32(l4[8:12]),
		DataOffset: dataOffset,
		FIN:        flags&0x01 != 0,
		SYN:        flags&0x02 != 0,
		RST:        flags&0x04 != 0,
		PSH:        flags&0x08 != 0,
		ACK:        flags&0x10 != 0,
		URG:        flags&0x20 != 0,
		ECE:        flags&0x40 != 0,
		CWR:        flags&0x80 != 0,
		NS:         l4[12]&0x01 != 0,
		Window:     binary.BigEndian.Uint16(l4[14:16]),
		Checksum:   binary.BigEndian.Uint16(l4[16:18]),
		Urgent:     binary.BigEndian.Uint16(l4[18:20]),
	}
	if len(options) > 0 {
		h.tcpOptions = options
	}
	if hdrLen < len(l4) {
		h.payload = l4[hdrLen:]
	}
	return true
}

// parseFastUDP reads the UDP header in l4 into h.udp and h.payload. It
// returns false if the header is shorter than 8 bytes, its length field is
// below 8 or beyond l4, or one of its ports is a port for which gopacket
// decodes the payload as a protocol of its own (for example DNS).
func parseFastUDP(l4 []byte, h *egressHeaders) bool {
	if len(l4) < udpHeaderLen {
		return false
	}
	srcPort := layers.UDPPort(binary.BigEndian.Uint16(l4[0:2]))
	dstPort := layers.UDPPort(binary.BigEndian.Uint16(l4[2:4]))
	length := binary.BigEndian.Uint16(l4[4:6])
	if length < udpHeaderLen || int(length) > len(l4) {
		return false
	}
	if dstPort.LayerType() != gopacket.LayerTypePayload ||
		srcPort.LayerType() != gopacket.LayerTypePayload {
		return false
	}
	h.udp = layers.UDP{
		BaseLayer: layers.BaseLayer{
			Contents: l4[:udpHeaderLen],
			Payload:  l4[udpHeaderLen:length],
		},
		SrcPort:  srcPort,
		DstPort:  dstPort,
		Length:   length,
		Checksum: binary.BigEndian.Uint16(l4[6:8]),
	}
	if int(length) > udpHeaderLen {
		h.payload = l4[udpHeaderLen:length]
	}
	return true
}

// nextTCPOption reads the first TCP option in opts the way gopacket does and
// returns it, the bytes after it and whether it ends the option list (End of
// Option List; the remaining bytes are then padding and rest is nil). It
// returns ok=false for a Multipath TCP option, a truncated option and an
// option length below 2. OptionData points into opts.
func nextTCPOption(opts []byte) (opt layers.TCPOption, rest []byte, end, ok bool) {
	opt.OptionType = layers.TCPOptionKind(opts[0])
	switch opt.OptionType {
	case layers.TCPOptionKindEndList:
		opt.OptionLength = 1
		return opt, nil, true, true
	case layers.TCPOptionKindNop:
		opt.OptionLength = 1
		return opt, opts[1:], false, true
	case tcpOptionKindMPTCP:
		return opt, nil, false, false
	}
	if len(opts) < 2 {
		return opt, nil, false, false
	}
	opt.OptionLength = opts[1]
	if opt.OptionLength < 2 || int(opt.OptionLength) > len(opts) {
		return opt, nil, false, false
	}
	opt.OptionData = opts[2:opt.OptionLength]
	return opt, opts[opt.OptionLength:], false, true
}

// validTCPOptions reports whether every option in opts up to the end of the
// list is accepted by nextTCPOption.
func validTCPOptions(opts []byte) bool {
	for len(opts) > 0 {
		_, rest, end, ok := nextTCPOption(opts)
		if !ok {
			return false
		}
		if end {
			return true
		}
		opts = rest
	}
	return true
}

// appendTCPOptions appends the options in opts, which validTCPOptions must
// have accepted, to dst and returns the extended slice. The result holds the
// same options as gopacket's TCP.Options; their OptionData points into opts.
func appendTCPOptions(dst []layers.TCPOption, opts []byte) []layers.TCPOption {
	for len(opts) > 0 {
		opt, rest, end, ok := nextTCPOption(opts)
		if !ok {
			return dst
		}
		dst = append(dst, opt)
		if end {
			return dst
		}
		opts = rest
	}
	return dst
}

// fastTCPOptions returns the options in opts, which parseEgressHeaders has
// accepted, as gopacket TCP options in a newly allocated slice, or nil if
// opts is empty. OptionData points into opts, except for MSS options, whose
// data is copied so that a caller can change it without changing the packet.
func fastTCPOptions(opts []byte) []layers.TCPOption {
	if len(opts) == 0 {
		return nil
	}
	out := appendTCPOptions(make([]layers.TCPOption, 0, 4), opts)
	for i := range out {
		if out[i].OptionType == layers.TCPOptionKindMSS {
			out[i].OptionData = append([]byte(nil), out[i].OptionData...)
		}
	}
	return out
}
