package device

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
)

// Policies of the display tests: "default" allows only path a, "via-b" only
// path b, "strict" none.
const (
	defaultOnlyA = `"default": {"acl": ["- 1-64512#3", "+"]}`
	viaBOnlyB    = `"via-b": {"acl": ["- 1-64512#1", "+"]}`
	strictNone   = `"strict": {"acl": ["+ 5", "-"]}`
)

// matcherPolicy returns a policy file whose matchers (JSON objects without
// "policy") send matching traffic to via-b; other traffic gets default.
func matcherPolicy(matchers ...string) string {
	list := make([]string, len(matchers))
	for i, m := range matchers {
		m = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m), "}"))
		sep := ", "
		if m == "{" {
			sep = ""
		}
		list[i] = m + sep + `"policy": "via-b"}`
	}
	return fmt.Sprintf(`{"matchers": [%s], "policies": {%s, %s}}`,
		strings.Join(list, ", "), defaultOnlyA, viaBOnlyB)
}

// expectedMode returns the policy mode the display shows for a policy that
// finds paths.
func expectedMode(policy string) PolicyMode {
	if policy == "default" {
		return PolicyDefault
	}
	return PolicyConfigured
}

// TestDisplayAndDataPathAgree sends each matcher case of the topic's test
// table through the data path and reads the flow through the display: both
// must use the same path, and the display must name the policy the data path
// used. Path a stands for default, path b for the matched policy.
func TestDisplayAndDataPathAgree(t *testing.T) {
	dst := policyTestDstIAs[0] // 1-64513
	other := policyTestDstIAs[1]
	isd2 := policyTestDstIAs[2]
	udp := testPacket{proto: layers.IPProtocolUDP, dstIA: dst, dstHost: "10.0.0.5",
		srcPort: 40000, dstPort: 53}
	ping := testPacket{proto: layers.IPProtocolICMPv6, dstIA: dst, dstHost: "10.0.0.5",
		echoID: 7, echoSeqN: 1}
	reply := tcpTo(dst, "10.0.0.5", 40000)
	reply.srcPort = 443
	remotePortOnly := tcpTo(dst, "10.0.0.5", 40000)
	remotePortOnly.srcPort = 50000
	dscp46 := tcpTo(dst, "10.0.0.5", 443)
	dscp46.dscp = 46

	tests := []struct {
		name       string
		policy     string
		pkt        testPacket
		wantPolicy string
		wantPath   string
	}{
		{"destination IA matches", matcherPolicy(`{"destination": "1-64513"}`),
			tcpTo(dst, "10.0.0.5", 443), "via-b", "b"},
		{"destination IA does not match", matcherPolicy(`{"destination": "1-64513"}`),
			tcpTo(other, "10.0.0.5", 443), "default", "a"},
		{"ISD matches", matcherPolicy(`{"destination": "1"}`),
			tcpTo(other, "10.0.0.5", 443), "via-b", "b"},
		{"ISD does not match", matcherPolicy(`{"destination": "1"}`),
			tcpTo(isd2, "10.0.0.5", 443), "default", "a"},
		{"destination IP matches", matcherPolicy(`{"destination": "[1-64513,10.0.0.5]"}`),
			tcpTo(dst, "10.0.0.5", 443), "via-b", "b"},
		{"destination IP does not match", matcherPolicy(`{"destination": "[1-64513,10.0.0.5]"}`),
			tcpTo(dst, "10.0.0.6", 443), "default", "a"},
		{"destination port matches", matcherPolicy(`{"destination": "[1-64513,0]:443"}`),
			tcpTo(dst, "10.0.0.5", 443), "via-b", "b"},
		{"destination port does not match", matcherPolicy(`{"destination": "[1-64513,0]:443"}`),
			tcpTo(dst, "10.0.0.5", 80), "default", "a"},
		{"packet from local port 443 does not match",
			matcherPolicy(`{"destination": "[1-64513,0]:443"}`), reply, "default", "a"},
		{"source with port matches", matcherPolicy(`{"source": "[1-64512,10.0.0.2]:40000"}`),
			tcpTo(dst, "10.0.0.5", 443), "via-b", "b"},
		{"only the remote port is 40000", matcherPolicy(`{"source": "[1-64512,10.0.0.2]:40000"}`),
			remotePortOnly, "default", "a"},
		{"protocol udp matches", matcherPolicy(`{"protocol": "udp"}`), udp, "via-b", "b"},
		{"protocol udp, TCP does not match", matcherPolicy(`{"protocol": "udp"}`),
			tcpTo(dst, "10.0.0.5", 443), "default", "a"},
		{"protocol scmp matches a ping", matcherPolicy(`{"protocol": "scmp"}`), ping, "via-b", "b"},
		{"protocol scmp, TCP does not match", matcherPolicy(`{"protocol": "scmp"}`),
			tcpTo(dst, "10.0.0.5", 443), "default", "a"},
		{"DSCP 46 matches", matcherPolicy(`{"traffic_class": 46}`), dscp46, "via-b", "b"},
		{"DSCP 46, DSCP 0 does not match", matcherPolicy(`{"traffic_class": 46}`),
			tcpTo(dst, "10.0.0.5", 443), "default", "a"},
		{"no matcher", matcherPolicy(), tcpTo(dst, "10.0.0.5", 443), "default", "a"},
		{"upper matcher wins",
			`{"matchers": [{"protocol": "tcp", "policy": "default"},
				{"destination": "1-64513", "policy": "via-b"}],
				"policies": {` + defaultOnlyA + `, ` + viaBOnlyB + `}}`,
			tcpTo(dst, "10.0.0.5", 443), "default", "a"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newPolicyTestEnv(t, tt.policy)
			pkt := tt.pkt.build(t)
			wantFP := e.fingerprint(t, tt.pkt.dstIA, tt.wantPath)
			wantPort := map[string]int{"a": 30001, "b": 30003}[tt.wantPath]

			id, err := e.send(t, pkt)
			if err != nil {
				t.Fatalf("send: %v", err)
			}
			_, nextHop, err := e.tr.TranslateEgressWithOverride(pkt, policyTestInner,
				int(header_parsing.DefaultSCIONEndhostPort), nil, "")
			if err != nil || nextHop.Port != wantPort {
				t.Fatalf("data path: want next hop port %d (path %s), got %v (err %v)",
					wantPort, tt.wantPath, nextHop, err)
			}

			res := e.d.SCIONPathsForFlow(id)
			if res.State != FlowPathsReady || res.EffectiveFingerprint != wantFP ||
				res.PolicyName != tt.wantPolicy || res.PolicyMode != expectedMode(tt.wantPolicy) {
				t.Fatalf("\ninput:   %s, %+v\nwant:    path %s, policy %q, mode %s"+
					"\ndisplay: state %s, effective is path a=%v b=%v, policy %q, mode %s",
					tt.policy, tt.pkt, tt.wantPath, tt.wantPolicy, expectedMode(tt.wantPolicy),
					res.State, res.EffectiveFingerprint == e.fingerprint(t, tt.pkt.dstIA, "a"),
					res.EffectiveFingerprint == e.fingerprint(t, tt.pkt.dstIA, "b"),
					res.PolicyName, res.PolicyMode)
			}
			t.Logf("path %s, policy %q, mode %s", tt.wantPath, res.PolicyName, res.PolicyMode)
		})
	}
}

// TestDisplayShowsFailoverRule checks what the display shows for the states
// of the failover rule, each after a packet went through the data path.
func TestDisplayShowsFailoverRule(t *testing.T) {
	dst := policyTestDstIAs[0]
	pkt := tcpTo(dst, "10.0.0.5", 443)

	t.Run("failover policy", func(t *testing.T) {
		e := newPolicyTestEnv(t, `{"matchers": [{"policy": "strict"}], "policies": {`+
			viaBOnlyB+`, "strict": {"acl": ["+ 5", "-"], "failover": "via-b"}}}`)
		id, err := e.send(t, pkt.build(t))
		if err != nil {
			t.Fatal(err)
		}
		res := e.d.SCIONPathsForFlow(id)
		if res.PolicyMode != PolicyFailover || res.PolicyName != "strict" ||
			!res.PolicyFallbackApplied || res.ActivePolicyName != "via-b" ||
			res.EffectiveFingerprint != e.fingerprint(t, dst, "b") || len(res.Paths) != 1 {
			t.Fatalf("want failover from strict on path b, got %+v", res)
		}
		raw, err := json.Marshal(res)
		if err != nil || !strings.Contains(string(raw), `"activePolicyName":"via-b"`) {
			t.Fatalf("JSON must name the failover policy: %s (%v)", raw, err)
		}
	})

	t.Run("blocked", func(t *testing.T) {
		e := newPolicyTestEnv(t, `{"matchers": [{"policy": "strict"}], "policies": {`+
			strictNone+`}}`)
		id, err := e.send(t, pkt.build(t))
		if !errors.Is(err, header_parsing.ErrBlockedByPolicy) {
			t.Fatalf("send: want blocked, got %v", err)
		}
		res := e.d.SCIONPathsForFlow(id)
		if res.State != FlowPathsReady || res.PolicyMode != PolicyBlocked ||
			res.PolicyName != "strict" || res.PolicyFallbackApplied ||
			res.ActivePolicyName != "strict" || res.EffectiveFingerprint != "" ||
			len(res.Paths) != 0 {
			t.Fatalf("want blocked by strict without paths, got %+v", res)
		}
	})

	// Decision of 2026-12-22: when every allowed path is marked broken, the
	// policy finds no path; the flow is blocked although a forbidden path works.
	t.Run("all allowed paths broken", func(t *testing.T) {
		e := newPolicyTestEnv(t, `{"matchers": [{"policy": "only-a"}], "policies": {
			"only-a": {"acl": ["- 1-64512#3", "+"]}}}`)
		build := pkt.build(t)
		id, err := e.send(t, build)
		if err != nil {
			t.Fatal(err)
		}
		fpA := e.fingerprint(t, dst, "a")
		e.pool.MarkBroken(policyTestSrc, dst, fpA, pathcache.BlockSourceSCMP)

		_, err = e.send(t, build)
		if !errors.Is(err, header_parsing.ErrBlockedByPolicy) {
			t.Fatalf("send after the outage: want blocked, got %v", err)
		}
		res := e.d.SCIONPathsForFlow(id)
		if res.PolicyMode != PolicyBlocked || res.ActivePolicyName != "only-a" ||
			res.EffectiveFingerprint != "" || len(res.Paths) != 1 ||
			res.Paths[0].Fingerprint != fpA || res.Paths[0].BrokenSince == "" {
			t.Fatalf("want blocked with broken path a listed, got %+v", res)
		}
	})

	t.Run("override beats the policy", func(t *testing.T) {
		e := newPolicyTestEnv(t, matcherPolicy(`{}`))
		build := pkt.build(t)
		id, err := e.send(t, build)
		if err != nil {
			t.Fatal(err)
		}
		fpA := e.fingerprint(t, dst, "a")
		if err := e.d.SetFlowPathOverride(id, fpA); err != nil {
			t.Fatal(err)
		}
		if _, err := e.send(t, build); err != nil {
			t.Fatal(err)
		}
		res := e.d.SCIONPathsForFlow(id)
		if res.OverrideState != OverrideActive || res.EffectiveFingerprint != fpA ||
			res.PolicyName != "via-b" || res.PolicyMode != PolicyConfigured ||
			res.ActivePolicyName != "" {
			t.Fatalf("want override on path a with policy via-b shown, got %+v", res)
		}
	})

	t.Run("no packet decided yet", func(t *testing.T) {
		e := newPolicyTestEnv(t, matcherPolicy(`{}`))
		id := e.observe(t, pkt.build(t))
		if res := e.d.SCIONPathsForFlow(id); res.State != FlowPathsPending {
			t.Fatalf("want pending until the data path decided, got %+v", res)
		}
	})
}

// TestPolicyStateChangeWarns verifies that a flow logs one warning when it
// moves to its failover policy or is blocked, and none for further packets in
// the same state or for a policy that finds paths.
func TestPolicyStateChangeWarns(t *testing.T) {
	pkt := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443)

	for _, tt := range []struct {
		name, policy, want string
	}{
		{"policy finds paths", matcherPolicy(`{}`), ""},
		{"failover", `{"matchers": [{"policy": "strict"}], "policies": {` + viaBOnlyB +
			`, "strict": {"acl": ["+ 5", "-"], "failover": "via-b"}}}`,
			`policy="strict" allows no path, using failover policy "via-b"`},
		{"blocked", `{"matchers": [{"policy": "strict"}], "policies": {` + strictNone + `}}`,
			`blocked: policy="strict" allows no path (last tried "strict")`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newPolicyTestEnv(t, tt.policy)
			var lines []string
			e.d.scionLog = scionlog.NewLogger(func(f string, a ...any) {
				lines = append(lines, fmt.Sprintf(f, a...))
			}, func(string, ...any) {})

			build := pkt.build(t)
			for i := 0; i < 3; i++ {
				_, _ = e.send(t, build)
			}

			var warnings []string
			for _, l := range lines {
				if strings.Contains(l, "[PATHPOLICY]") {
					warnings = append(warnings, l)
				}
			}
			if tt.want == "" && len(warnings) != 0 ||
				tt.want != "" && (len(warnings) != 1 || !strings.Contains(warnings[0], tt.want)) {
				t.Fatalf("after three packets want one warning with %q, got %q", tt.want, warnings)
			}
			t.Logf("warnings: %q", warnings)
		})
	}
}

// flowPathsJSON returns the flow paths of flow id as the app reads them: the
// JSON text and its fields.
func flowPathsJSON(t *testing.T, d *Device, id flow.ID) (string, map[string]any) {
	t.Helper()
	data, err := json.Marshal(d.SCIONPathsForFlow(id))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	return string(data), fields
}

// TestDisplayPolicySourceApp verifies that the flow paths name the app as the
// source of the policy when the matcher that chose it has an app condition,
// and leave the field out otherwise.
func TestDisplayPolicySourceApp(t *testing.T) {
	e := newAppFlowEnv(t, appPolicy, answer(nil, "m2"))
	byApp, _ := e.packet(t, tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t), 1)
	byPort, _ := e.packet(t, tcpTo(policyTestDstIAs[0], "10.0.0.5", 22).build(t), 2)
	e.waitSent(t, 2)

	text, f := flowPathsJSON(t, e.d, byApp)
	if f["policySource"] != "app" || f["policyName"] != "via-b" ||
		f["policyMode"] != "configured" || f["policyBlockReason"] != nil {
		t.Fatalf("app matcher: want policySource app, policy via-b, got %s", text)
	}
	t.Logf("app matcher: %s", text)
	text, f = flowPathsJSON(t, e.d, byPort)
	if _, ok := f["policySource"]; ok || f["policyMode"] != "default" {
		t.Fatalf("matcher without app: want no policySource, mode default, got %s", text)
	}
}

// TestDisplayWaitingForApp verifies that a flow waiting for the app's answer
// shows as blocked with the reason waiting_for_app and no paths, and shows
// its policy once the answer came.
func TestDisplayWaitingForApp(t *testing.T) {
	open := make(chan struct{})
	var calls atomic.Int32
	e := newAppFlowEnv(t, appPolicy, gated(open, &calls, "m2"))
	id, _ := e.packet(t, tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t), 1)

	text, _ := flowPathsJSON(t, e.d, id)
	want := fmt.Sprintf(`{"flowId":%d,"state":"pending","paths":[],"policyMode":"blocked",`+
		`"policyFallbackApplied":false,"policyBlockReason":"waiting_for_app",`+
		`"overrideState":"inactive"}`, id)
	if text != want {
		t.Fatalf("waiting flow:\nwant: %s\ngot:  %s", want, text)
	}
	t.Logf("waiting: %s", text)

	close(open)
	e.waitSent(t, 1)
	text, f := flowPathsJSON(t, e.d, id)
	if f["policyMode"] != "configured" || f["policyBlockReason"] != nil {
		t.Fatalf("after the answer: want mode configured without block reason, got %s", text)
	}
}

// TestDisplayBlockReasonNoPath verifies that a flow whose policy allows no
// path shows the reason no_path, and that flows that send show no reason.
func TestDisplayBlockReasonNoPath(t *testing.T) {
	dst := policyTestDstIAs[0]
	e := newPolicyTestEnv(t, `{"matchers": [{"destination": "[1-64513,0]:443",
		"policy": "strict"}], "policies": {`+strictNone+`, `+defaultOnlyA+`}}`)
	blocked, err := e.send(t, tcpTo(dst, "10.0.0.5", 443).build(t))
	if !errors.Is(err, header_parsing.ErrBlockedByPolicy) {
		t.Fatalf("want blocked, got %v", err)
	}
	sending, err := e.send(t, tcpTo(dst, "10.0.0.5", 80).build(t))
	if err != nil {
		t.Fatal(err)
	}

	text, f := flowPathsJSON(t, e.d, blocked)
	if f["policyMode"] != "blocked" || f["policyBlockReason"] != "no_path" {
		t.Fatalf("blocked flow: want reason no_path, got %s", text)
	}
	t.Logf("blocked: %s", text)
	text, f = flowPathsJSON(t, e.d, sending)
	if _, ok := f["policyBlockReason"]; ok {
		t.Fatalf("sending flow: want no block reason, got %s", text)
	}
}

// TestDisplaySelectorAndFlowPath verifies that the flow paths name the
// selector of the policy that applies and the path of the flow, which stays
// shown while a manual override replaces it; without a policy the selector
// is left out, for a blocked flow both are.
func TestDisplaySelectorAndFlowPath(t *testing.T) {
	dst := policyTestDstIAs[0]
	pkt := tcpTo(dst, "10.0.0.5", 443).build(t)

	t.Run("highest bandwidth with override", func(t *testing.T) {
		e := newPolicyTestEnvBandwidth(t, highestBandwidthPolicy, flowPathBWA, flowPathBWB)
		fpA, fpB := e.fingerprint(t, dst, "a"), e.fingerprint(t, dst, "b")
		id, err := e.send(t, pkt)
		if err != nil {
			t.Fatal(err)
		}
		text, f := flowPathsJSON(t, e.d, id)
		if f["selector"] != "highest_bandwidth" || f["selectorFingerprint"] != fpB ||
			f["effectiveFingerprint"] != fpB {
			t.Fatalf("want selector highest_bandwidth on path b, got %s", text)
		}
		if err := e.d.SetFlowPathOverride(id, fpA); err != nil {
			t.Fatal(err)
		}
		if _, err := e.send(t, pkt); err != nil {
			t.Fatal(err)
		}
		text, f = flowPathsJSON(t, e.d, id)
		if f["selectorFingerprint"] != fpB || f["effectiveFingerprint"] != fpA ||
			f["overrideState"] != "active" {
			t.Fatalf("override on a: want path of the flow b, effective a, got %s", text)
		}
		t.Logf("override: %s", text)
	})

	t.Run("policy without selector", func(t *testing.T) {
		e := newPolicyTestEnv(t, `{"policies": {"default": {}}}`)
		id, _ := e.send(t, pkt)
		text, f := flowPathsJSON(t, e.d, id)
		if f["selector"] != "first" || f["selectorFingerprint"] != f["effectiveFingerprint"] {
			t.Fatalf("want selector first on the effective path, got %s", text)
		}
	})

	t.Run("no policy", func(t *testing.T) {
		e := newPolicyTestEnv(t, "")
		id, _ := e.send(t, pkt)
		text, f := flowPathsJSON(t, e.d, id)
		if _, ok := f["selector"]; ok || f["selectorFingerprint"] != e.fingerprint(t, dst, "a") {
			t.Fatalf("want no selector, path of the flow a, got %s", text)
		}
	})

	t.Run("blocked", func(t *testing.T) {
		e := newPolicyTestEnv(t, `{"matchers": [{"policy": "strict"}], "policies": {`+
			strictNone+`}}`)
		id, _ := e.send(t, pkt)
		text, f := flowPathsJSON(t, e.d, id)
		_, hasSelector := f["selector"]
		_, hasFlowPath := f["selectorFingerprint"]
		if hasSelector || hasFlowPath || f["policyMode"] != "blocked" {
			t.Fatalf("blocked: want neither selector nor path of the flow, got %s", text)
		}
	})
}
