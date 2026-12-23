package device

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"

	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
)

// Bandwidths of the flow path tests: path b declares more than path a.
const (
	flowPathBWA = 100
	flowPathBWB = 1000
)

// highestBandwidthPolicy lets every flow choose the path with the largest
// declared bandwidth.
const highestBandwidthPolicy = `{"policies": {"default": {"selector": "highest_bandwidth"}}}`

// flowPathTo returns a TCP packet from local port srcPort to port 443 of
// 10.0.0.5 in 1-64513.
func flowPathTo(t *testing.T, srcPort uint16) []byte {
	p := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443)
	p.srcPort = srcPort
	return p.build(t)
}

// sendPath sends pkt as the send path does and returns the path it took.
func (e *policyTestEnv) sendPath(t *testing.T, pkt []byte) (flow.ID, string) {
	t.Helper()
	id, err := e.send(t, pkt)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := e.d.pathChoice(id)
	if !ok {
		t.Fatalf("flow %d: no path choice", id)
	}
	return id, c.Fingerprint
}

// loadPolicy replaces the policy of the test device, as a reload does.
func (e *policyTestEnv) loadPolicy(t *testing.T, policyJSON string) {
	t.Helper()
	pf, err := pathpolicy.ParsePolicyFile([]byte(policyJSON))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := pathpolicy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	e.tr.SetPolicyEngine(engine)
}

// addPathC adds a third path to 1-64513, leaving through interface 5 and
// declaring bw kbit/s, valid for an hour, and returns its fingerprint.
func (e *policyTestEnv) addPathC(t *testing.T, bw uint64) string {
	t.Helper()
	return e.addPathCExpiring(t, bw, time.Hour)
}

// addPathCExpiring is addPathC with a path that expires after life.
func (e *policyTestEnv) addPathCExpiring(t *testing.T, bw uint64, life time.Duration) string {
	t.Helper()
	dst := policyTestDstIAs[0]
	e.pool.Add(policyTestSrc, dst, []snet.Path{path.Path{
		Src:     policyTestSrc,
		Dst:     dst,
		NextHop: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 30005},
		Meta: snet.PathMetadata{
			Interfaces: []snet.PathInterface{
				{IA: policyTestSrc, ID: iface.ID(5)},
				{IA: dst, ID: iface.ID(6)},
			},
			MTU:       1400,
			Expiry:    time.Now().Add(life),
			Bandwidth: []uint64{bw},
		},
	}})
	for _, p := range e.pool.GetCached(policyTestSrc, dst) {
		if p.NextHop.Port == 30005 {
			return p.Fingerprint
		}
	}
	t.Fatal("path c not in the pool")
	return ""
}

// TestFlowKeepsItsPath verifies that all packets of a flow take the same
// path, also when the policy orders the paths at random.
func TestFlowKeepsItsPath(t *testing.T) {
	e := newPolicyTestEnv(t, `{"policies": {"default": {"ordering": ["random"]}}}`)
	pkt := flowPathTo(t, 40000)
	seen := map[string]int{}
	for range 50 {
		_, fp := e.sendPath(t, pkt)
		seen[fp]++
	}
	if len(seen) != 1 {
		t.Fatalf("50 packets of one flow: want one path, got %v", seen)
	}
}

// TestRandomSpreadsFlows verifies that the random selector chooses per flow:
// each flow keeps one path, and 20 flows do not all take the same one.
func TestRandomSpreadsFlows(t *testing.T) {
	e := newPolicyTestEnv(t, `{"policies": {"default": {"selector": "random"}}}`)
	paths := map[string]int{}
	for i := range 20 {
		pkt := flowPathTo(t, uint16(41000+i))
		_, first := e.sendPath(t, pkt)
		for range 4 {
			if _, fp := e.sendPath(t, pkt); fp != first {
				t.Fatalf("flow %d: want its path %s for every packet, got %s", i, first, fp)
			}
		}
		paths[first]++
	}
	if len(paths) < 2 {
		t.Fatalf("20 flows: want at least two paths, got %v", paths)
	}
	t.Logf("20 flows: %v", paths)
}

// TestNewChoiceWhenPathBroken verifies that a flow whose path is marked
// broken takes another allowed path, and keeps that one when the mark is
// cleared.
func TestNewChoiceWhenPathBroken(t *testing.T) {
	e := newPolicyTestEnvBandwidth(t, highestBandwidthPolicy, flowPathBWA, flowPathBWB)
	dst := policyTestDstIAs[0]
	fpA, fpB := e.fingerprint(t, dst, "a"), e.fingerprint(t, dst, "b")
	pkt := flowPathTo(t, 40000)
	if _, fp := e.sendPath(t, pkt); fp != fpB {
		t.Fatalf("first packet: want path b (largest bandwidth), got %s", fp)
	}
	e.pool.MarkBroken(policyTestSrc, dst, fpB, pathcache.BlockSourceSCMP)
	if _, fp := e.sendPath(t, pkt); fp != fpA {
		t.Fatalf("path b broken: want path a, got %s", fp)
	}
	e.pool.ClearBroken(policyTestSrc, dst, fpB)
	if _, fp := e.sendPath(t, pkt); fp != fpA {
		t.Fatalf("mark cleared: want the flow to keep path a, got %s", fp)
	}
}

// TestNewChoiceAfterReload verifies that a new policy makes every flow
// choose again, also if its path is still allowed, and that the flow keeps
// the new path.
func TestNewChoiceAfterReload(t *testing.T) {
	e := newPolicyTestEnvBandwidth(t, `{"policies": {"default": {}}}`, flowPathBWA, flowPathBWB)
	dst := policyTestDstIAs[0]
	fpA, fpB := e.fingerprint(t, dst, "a"), e.fingerprint(t, dst, "b")
	pkt := flowPathTo(t, 40000)
	if _, fp := e.sendPath(t, pkt); fp != fpA {
		t.Fatalf("first policy: want the first path a, got %s", fp)
	}
	e.loadPolicy(t, `{"policies": {"default": {"selector": "highest_bandwidth"}}}`)
	for n := range 3 {
		if _, fp := e.sendPath(t, pkt); fp != fpB {
			t.Fatalf("packet %d after the reload: want path b, got %s", n+1, fp)
		}
	}
}

// TestOverrideReplacesFlowPath verifies that a manual override replaces the
// path of the flow while it is set and that the flow takes its path again
// once the override is removed.
func TestOverrideReplacesFlowPath(t *testing.T) {
	e := newPolicyTestEnvBandwidth(t, highestBandwidthPolicy, flowPathBWA, flowPathBWB)
	dst := policyTestDstIAs[0]
	fpA, fpB := e.fingerprint(t, dst, "a"), e.fingerprint(t, dst, "b")
	pkt := flowPathTo(t, 40000)
	id, fp := e.sendPath(t, pkt)
	if fp != fpB {
		t.Fatalf("first packet: want path b, got %s", fp)
	}
	if err := e.d.SetFlowPathOverride(id, fpA); err != nil {
		t.Fatal(err)
	}
	if _, fp := e.sendPath(t, pkt); fp != fpA {
		t.Fatalf("override on a: want path a, got %s", fp)
	}
	e.d.ClearFlowPathOverride(id)
	if _, fp := e.sendPath(t, pkt); fp != fpB {
		t.Fatalf("override removed: want the path of the flow b again, got %s", fp)
	}
}

// TestHighestBandwidthIsKept verifies that a flow keeps the path with the
// largest bandwidth it chose, also when a path with more bandwidth appears,
// while a new flow takes the new path.
func TestHighestBandwidthIsKept(t *testing.T) {
	e := newPolicyTestEnvBandwidth(t, highestBandwidthPolicy, flowPathBWA, flowPathBWB)
	fpB := e.fingerprint(t, policyTestDstIAs[0], "b")
	old := flowPathTo(t, 40000)
	if _, fp := e.sendPath(t, old); fp != fpB {
		t.Fatalf("first flow: want path b, got %s", fp)
	}
	fpC := e.addPathC(t, 5000)
	if _, fp := e.sendPath(t, old); fp != fpB {
		t.Fatalf("first flow after path c appeared: want path b kept, got %s", fp)
	}
	if _, fp := e.sendPath(t, flowPathTo(t, 40001)); fp != fpC {
		t.Fatalf("new flow: want path c (largest bandwidth), got %s", fp)
	}
}

// countingPool is the path pool of a test device that counts the lookups of
// the full path choice.
type countingPool struct {
	*pathcache.PathPool
	gets atomic.Int64
}

// Get counts the lookup and asks the pool.
func (c *countingPool) Get(ctx context.Context, src, dst addr.IA) ([]pathcache.CachedPath, error) {
	c.gets.Add(1)
	return c.PathPool.Get(ctx, src, dst)
}

// newCountingEnv returns a flow path test device (paths a and b with the
// bandwidths of the flow path tests, policyJSON loaded) whose translator asks
// a counting pool.
func newCountingEnv(t *testing.T, policyJSON string) (*policyTestEnv, *countingPool) {
	t.Helper()
	e := newPolicyTestEnvBandwidth(t, policyJSON, flowPathBWA, flowPathBWB)
	cp := &countingPool{PathPool: e.pool}
	tr := header_parsing.NewTranslator(cp, policyTestSrc,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 9), Port: 31002}, "", e.d.scionLog)
	tr.SetConfiguredIPv4(policyTestLocal)
	tr.SetPolicyEngine(e.tr.PolicyEngine())
	e.tr = tr
	e.d.translator.Store(tr)
	return e, cp
}

// TestFlowPathSkipsLookup verifies that the packets of a flow take the path
// of the flow without the full path choice while nothing changed: 1 000
// packets ask the pool once, and a reload at packet 500 once more.
func TestFlowPathSkipsLookup(t *testing.T) {
	e, cp := newCountingEnv(t, highestBandwidthPolicy)
	fpB := e.fingerprint(t, policyTestDstIAs[0], "b")
	pkt := flowPathTo(t, 40000)
	for n := 1; n <= 1000; n++ {
		if n == 500 {
			if got := cp.gets.Load(); got != 1 {
				t.Fatalf("499 packets: want one full path choice, got %d", got)
			}
			e.loadPolicy(t, highestBandwidthPolicy)
		}
		if _, fp := e.sendPath(t, pkt); fp != fpB {
			t.Fatalf("packet %d: want path b, got %s", n, fp)
		}
	}
	if got := cp.gets.Load(); got != 2 {
		t.Fatalf("1 000 packets, reload at 500: want two full path choices, got %d", got)
	}
}

// TestFlowPathCheckedAgain verifies that every change the path of a flow
// depends on leads to a full path choice for the next packet: a broken mark
// set or cleared, an override set or removed, a new path, another traffic
// class; and that a path close to its expiry is chosen fully every time.
func TestFlowPathCheckedAgain(t *testing.T) {
	dst := policyTestDstIAs[0]
	tests := []struct {
		name   string
		change func(t *testing.T, e *policyTestEnv, id flow.ID)
		pkt    func(t *testing.T) []byte
	}{
		{"broken mark set", func(t *testing.T, e *policyTestEnv, _ flow.ID) {
			e.pool.MarkBroken(policyTestSrc, dst, e.fingerprint(t, dst, "a"),
				pathcache.BlockSourceSCMP)
		}, nil},
		{"override set", func(t *testing.T, e *policyTestEnv, id flow.ID) {
			if err := e.d.SetFlowPathOverride(id, e.fingerprint(t, dst, "a")); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"new path", func(t *testing.T, e *policyTestEnv, _ flow.ID) {
			e.addPathC(t, 10)
		}, nil},
		{"other traffic class", func(*testing.T, *policyTestEnv, flow.ID) {},
			func(t *testing.T) []byte {
				p := tcpTo(dst, "10.0.0.5", 443)
				p.dscp = 46
				return p.build(t)
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, cp := newCountingEnv(t, highestBandwidthPolicy)
			pkt := flowPathTo(t, 40000)
			id, _ := e.sendPath(t, pkt)
			e.sendPath(t, pkt)
			if got := cp.gets.Load(); got != 1 {
				t.Fatalf("two packets: want one full path choice, got %d", got)
			}
			tc.change(t, e, id)
			if tc.pkt != nil {
				pkt = tc.pkt(t)
			}
			e.sendPath(t, pkt)
			if got := cp.gets.Load(); got != 2 {
				t.Fatalf("packet after the change: want a second full path choice, got %d", got)
			}
		})
	}

	t.Run("override removed", func(t *testing.T) {
		e, cp := newCountingEnv(t, highestBandwidthPolicy)
		pkt := flowPathTo(t, 40000)
		id, _ := e.sendPath(t, pkt)
		if err := e.d.SetFlowPathOverride(id, e.fingerprint(t, dst, "a")); err != nil {
			t.Fatal(err)
		}
		e.sendPath(t, pkt)
		e.sendPath(t, pkt)
		before := cp.gets.Load()
		e.d.ClearFlowPathOverride(id)
		if _, fp := e.sendPath(t, pkt); fp != e.fingerprint(t, dst, "b") ||
			cp.gets.Load() != before+1 {
			t.Fatalf("override removed: want path b after a full choice, got %s, %d -> %d",
				fp, before, cp.gets.Load())
		}
	})

	t.Run("path close to its expiry", func(t *testing.T) {
		e, cp := newCountingEnv(t, highestBandwidthPolicy)
		fpC := e.addPathCExpiring(t, 5000, 10*time.Second)
		pkt := flowPathTo(t, 40000)
		for n := 1; n <= 3; n++ {
			if _, fp := e.sendPath(t, pkt); fp != fpC {
				t.Fatalf("packet %d: want path c, got %s", n, fp)
			}
		}
		if got := cp.gets.Load(); got != 3 {
			t.Fatalf("path c expires in 10s: want a full path choice per packet, got %d of 3",
				got)
		}
	})
}
