package header_parsing

import (
	"fmt"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"

	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// benchPolicy sends UDP to ISD 2 through a policy that avoids ISD 3 and sorts
// by latency; other traffic gets the default policy.
const benchPolicy = `{"matchers": [{"destination": "2", "protocol": "udp", "policy": "p"}],
	"policies": {"p": {"acl": ["- 3", "+"], "ordering": ["meta_latency_asc"]}}}`

// benchPaths returns n paths from the test data path, each with its own
// fingerprint, four interfaces and a latency, so that ACL and ordering work.
func benchPaths(b *testing.B, n int) []pathpool.CachedPath {
	base := loadTestPath(b, 0)
	srcIA, dstIA := base.Src, base.Dst
	mid := addr.MustIAFrom(1, addr.AS(64600))
	out := make([]pathpool.CachedPath, n)
	for i := range out {
		p := base
		p.Meta = snet.PathMetadata{
			Interfaces: []snet.PathInterface{
				{IA: srcIA, ID: iface.ID(10*i + 1)},
				{IA: mid, ID: iface.ID(10*i + 2)},
				{IA: mid, ID: iface.ID(10*i + 3)},
				{IA: dstIA, ID: iface.ID(10*i + 4)},
			},
			MTU:     1280,
			Expiry:  time.Now().Add(time.Hour),
			Latency: []time.Duration{time.Duration(10+i%7) * time.Millisecond},
		}
		out[i] = pathpool.WrapSnetPath(srcIA, dstIA, p)
	}
	return out
}

// installProdLikePolicyLog installs a debug sink like device.applyInitPolicy
// (level check inside the logger, debug off).
func installProdLikePolicyLog() {
	pathpolicy.SetDebugLogger(func(f string, a ...any) {
		noopLog.Debugf(scionlog.ComponentPathEngine, f, a...)
	})
}

// benchEngine loads the policy file js; an empty js returns no engine.
func benchEngine(b *testing.B, js string) *pathpolicy.Engine {
	if js == "" {
		return nil
	}
	pf, err := pathpolicy.ParsePolicyFile([]byte(js))
	if err != nil {
		b.Fatal(err)
	}
	e, err := pathpolicy.NewEngine(pf)
	if err != nil {
		b.Fatal(err)
	}
	return e
}

// BenchmarkPathChoicePerPacket measures what the data path does for every
// packet to choose a path: path pool lookup (copy of the path list),
// policy filter and sort, first path.
func BenchmarkPathChoicePerPacket(b *testing.B) {
	installProdLikePolicyLog()
	defer pathpolicy.SetDebugLogger(nil)
	for _, n := range []int{4, 16, 64} {
		paths := benchPaths(b, n)
		srcIA, dstIA := paths[0].Src, paths[0].Dst
		info := pathpolicy.PacketInfo{SrcIA: srcIA, DstIA: dstIA, Protocol: "udp", DstPort: 443}
		for _, pc := range []struct{ name, js string }{
			{"nopolicy", ""},
			{"policy", benchPolicy},
		} {
			pool := pathpool.NewPathPool(nil, noopLog)
			snetPaths := make([]snet.Path, n)
			for i := range paths {
				snetPaths[i] = paths[i].Path
			}
			pool.Add(srcIA, dstIA, snetPaths)
			tr := NewTranslator(pool, srcIA, nil, "", noopLog)
			tr.SetPolicyEngine(benchEngine(b, pc.js))
			b.Run(fmt.Sprintf("%s/paths=%d", pc.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if _, _, err := tr.getPathFromCacheWithOverride(info, "", ""); err != nil {
						b.Fatal(err)
					}
				}
			})
			// The flow's path from a first full choice, taken while it is
			// valid: what most packets of a flow do.
			_, first, err := tr.pathForFlow(info, "", FlowContext{})
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("%s-flow-path/paths=%d", pc.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					_, _, err := tr.pathForFlow(info, "", FlowContext{Path: &first})
					if err != nil {
						b.Fatal(err)
					}
				}
			})
			pool.Close()
		}
	}
}

// BenchmarkEgressWholePacket measures the whole egress translation of one UDP
// packet: with the path from a callback (no pool, no policy) and with the
// path from the pool with and without policy, 16 paths.
func BenchmarkEgressWholePacket(b *testing.B) {
	installProdLikePolicyLog()
	defer pathpolicy.SetDebugLogger(nil)
	pkts := LoadPackets(b, "../data/translate_udp_ipv4.bin")
	input := pkts[0]
	hostIP := mustParseIP(b, "10.0.0.1")
	paths := benchPaths(b, 16)
	srcIA := paths[0].Src

	b.Run("callback", func(b *testing.B) {
		tr := NewTranslator(nil, srcIA, nil, "", noopLog)
		fake := paths[0].Path.(path.Path)
		cb := func(_, _ addr.IA) (path.Path, error) { return fake, nil }
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, _, err := tr.TranslateEgress(input, hostIP, 35000, cb); err != nil {
				b.Fatal(err)
			}
		}
	})
	for _, pc := range []struct{ name, js string }{
		{"pool-nopolicy", ""},
		{"pool-policy", benchPolicy},
	} {
		b.Run(pc.name+"-flow-path", func(b *testing.B) {
			pool := pathpool.NewPathPool(nil, noopLog)
			defer pool.Close()
			snetPaths := make([]snet.Path, len(paths))
			for i := range paths {
				snetPaths[i] = paths[i].Path
			}
			pool.Add(srcIA, paths[0].Dst, snetPaths)
			tr := NewTranslator(pool, srcIA, nil, "", noopLog)
			tr.SetPolicyEngine(benchEngine(b, pc.js))
			var fc FlowContext
			var fp FlowPath
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, _, err := tr.translateEgress(input, hostIP, 35000, nil, fc, &fp); err != nil {
					b.Fatal(err)
				}
				fc.Path = &fp
			}
		})
		b.Run(pc.name, func(b *testing.B) {
			tr := NewTranslator(&mockPool{paths: paths}, srcIA, nil, "", noopLog)
			tr.SetPolicyEngine(benchEngine(b, pc.js))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_, _, err := tr.TranslateEgressWithOverride(input, hostIP, 35000, nil, "")
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
