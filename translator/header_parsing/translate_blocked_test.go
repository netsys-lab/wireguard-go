package header_parsing

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/scionproto/scion/pkg/addr"

	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// blockAllPolicy denies every path for all traffic and has no failover
// policy, so the engine blocks every flow (ReasonBlockedFallback).
const blockAllPolicy = `{"matchers":[],"policies":{"default":{"acl":["-"]}}}`

// newBlockingTranslator returns a translator for srcIA whose path pool returns
// one path, with blockAllPolicy and with debug output on for all components,
// so the debug branches of the path lookup run in builds with the debug tag.
func newBlockingTranslator(t *testing.T, srcIA, dstIA addr.IA) *Translator {
	t.Helper()
	log := scionlog.NewLogger(func(string, ...any) {}, func(string, ...any) {})
	log.SetConfig(scionlog.LogConfig{Level: scionlog.LogTrace})
	pool := &mockPool{paths: []pathpool.CachedPath{makeTestPathWithLatency(srcIA, dstIA, 10, 5)}}
	tr := NewTranslator(pool, srcIA, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 9), Port: 31002}, "", log)

	pf, err := pathpolicy.ParsePolicyFile([]byte(blockAllPolicy))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := pathpolicy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	tr.SetPolicyEngine(engine)
	return tr
}

// expectBlocked fails unless err reports a flow blocked by the policy, and
// logs input and result.
func expectBlocked(t *testing.T, input string, err error) {
	t.Helper()
	if !errors.Is(err, ErrBlockedByPolicy) {
		t.Fatalf("\ninput: %s\nwant:  error wrapping ErrBlockedByPolicy\ngot:   %v", input, err)
	}
	t.Logf("\ninput: %s\ngot:   %v", input, err)
}

// TestBlockedFlowReturnsBlockedError verifies that the path lookup for a flow
// that the policy blocks returns ErrBlockedByPolicy, also with debug output
// on, instead of failing on the empty path.
func TestBlockedFlowReturnsBlockedError(t *testing.T) {
	srcIA := addr.MustParseIA("1-ff00:0:110")
	dstIA := addr.MustParseIA("1-ff00:0:111")
	tr := newBlockingTranslator(t, srcIA, dstIA)
	input := fmt.Sprintf("policy %s, one path %s -> %s, debug output on",
		blockAllPolicy, srcIA, dstIA)

	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("\ninput: %s\nwant:  error wrapping ErrBlockedByPolicy\ngot:   panic: %v",
					input, r)
			}
		}()
		_, _, err = tr.getPathFromCacheWithOverride(
			pathpolicy.PacketInfo{SrcIA: srcIA, DstIA: dstIA}, "", "")
	}()

	expectBlocked(t, input, err)
}

// TestBlockedFlowInDataPath verifies that translating a packet of a blocked
// flow fails with an error that still wraps ErrBlockedByPolicy.
func TestBlockedFlowInDataPath(t *testing.T) {
	pkts := LoadPackets(t, "../data/translate_udp_ipv4.bin")
	srcIA := mustIA(t, 1, 64496)
	tr := newBlockingTranslator(t, srcIA, mustIA(t, 2, 64497))
	input := fmt.Sprintf("UDP packet from translate_udp_ipv4.bin, policy %s, debug output on",
		blockAllPolicy)

	_, _, err := tr.TranslateEgressWithOverride(pkts[0], mustParseIP(t, "10.0.0.1"), 35000, nil, "")

	expectBlocked(t, input, err)
}
