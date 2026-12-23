// Package pathpolicy implements the scitra-policy.json(5) SCION path policy
// configuration system. It provides matcher-based policy selection, ACL and
// sequence filtering, requirements checking, and multi-key path ordering.
package pathpolicy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// PolicyFile is the top-level JSON structure of a scitra-policy.json file.
type PolicyFile struct {
	Matchers []Matcher          `json:"matchers"`
	Policies map[string]*Policy `json:"policies"`

	// policyOrder preserves document order for validation of extends/failover.
	policyOrder []string
}

// Matcher selects a policy based on packet/flow attributes.
// Matchers are tried in document order; the first full match wins.
// AppMatch is the ID of the matcher's app condition: the app, which knows
// the owner of a flow, names the IDs whose condition the flow fulfils (see
// PacketInfo.AppMatches).
type Matcher struct {
	Destination  string `json:"destination,omitempty"`   // [ISD-ASN,IP]:Port
	Source       string `json:"source,omitempty"`        // [ISD-ASN,IP]:Port
	Protocol     string `json:"protocol,omitempty"`      // "tcp", "udp" or "scmp"
	TrafficClass *uint8 `json:"traffic_class,omitempty"` // 6-bit DSCP value
	AppMatch     string `json:"app_match,omitempty"`     // ID of the app condition
	PolicyName   string `json:"policy"`

	// hasAppMatch is true if the document has the field app_match, also
	// when it is empty (which validateSyntax rejects).
	hasAppMatch bool
}

// Policy defines filtering and sorting rules for SCION paths.
type Policy struct {
	Extends      string        `json:"extends,omitempty"`
	Failover     string        `json:"failover,omitempty"`
	ACL          []string      `json:"acl,omitempty"`
	Sequence     string        `json:"sequence,omitempty"`
	Requirements *Requirements `json:"requirements,omitempty"`
	Ordering     []string      `json:"ordering,omitempty"`
	// Selector chooses the path of a flow among the allowed paths (see
	// ChoosePath): empty for the first path, SelectorHighestBandwidth or
	// SelectorRandom.
	Selector string `json:"selector,omitempty"`
}

// Requirements specifies minimum/maximum thresholds for path metadata.
type Requirements struct {
	MinMTU     uint16 `json:"min_mtu,omitempty"`      // minimum SCION path MTU in bytes
	MaxMetaLat uint64 `json:"max_meta_lat,omitempty"` // maximum path latency in ms (static metadata)
	MinMetaBW  uint64 `json:"min_meta_bw,omitempty"`  // minimum path bandwidth in kbit/s (static metadata)
}

// ResolvedPolicy is a fully resolved policy with all inherited rules applied,
// including the selector (a policy's own selector wins over the inherited one).
type ResolvedPolicy struct {
	Name         string
	ACL          []string
	Sequence     string
	Requirements *Requirements
	Ordering     []string
	Failover     string
	Selector     string
}

// LoadPolicyFile reads and parses a scitra-policy.json file from disk.
func LoadPolicyFile(path string) (*PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %s: %w", path, err)
	}

	return ParsePolicyFile(data)
}

// ParsePolicyFile parses a scitra-policy.json document from raw bytes.
// It validates structure and ordering constraints. Matchers and failover
// policies may name "default" without defining it (see isPolicyTarget).
func ParsePolicyFile(data []byte) (*PolicyFile, error) {
	var pf PolicyFile
	if err := json.Unmarshal(data, &pf); err != nil {
		return nil, fmt.Errorf("parse policy JSON: %w", err)
	}
	if err := checkMatcherFields(data, pf.Matchers); err != nil {
		return nil, err
	}

	// Extract document order for policies from the raw JSON.
	// Go maps don't preserve insertion order, so we re-parse to get ordering.
	order, err := extractPolicyOrder(data)
	if err != nil {
		return nil, fmt.Errorf("extract policy order: %w", err)
	}
	pf.policyOrder = order
	if err := checkPolicyFields(data, order); err != nil {
		return nil, err
	}

	if pf.Matchers == nil {
		pf.Matchers = []Matcher{}
	}
	if pf.Policies == nil {
		pf.Policies = map[string]*Policy{}
	}

	// Validate matchers reference existing policies.
	for i, m := range pf.Matchers {
		if m.PolicyName == "" {
			return nil, fmt.Errorf("matcher[%d]: missing 'policy' attribute", i)
		}
		if !pf.isPolicyTarget(m.PolicyName) {
			return nil, fmt.Errorf("matcher[%d]: references undefined policy %q", i, m.PolicyName)
		}
	}

	// Validate extends/failover reference ordering.
	if err := pf.validateReferences(); err != nil {
		return nil, fmt.Errorf("validate policy references: %w", err)
	}

	// Validate matcher addresses, protocols, ACL rules and sequences.
	if err := pf.validateSyntax(); err != nil {
		return nil, fmt.Errorf("validate policy syntax: %w", err)
	}

	return &pf, nil
}

// matcherFields are the fields a matcher may have.
var matcherFields = map[string]bool{
	"destination": true, "source": true, "protocol": true, "traffic_class": true,
	"app_match": true, "policy": true,
}

// checkMatcherFields returns an error naming the index and the fields of the
// first matcher in data that has a field the format does not know, such as
// "app_name". Such a field would otherwise be dropped, and a matcher left
// without a condition matches every packet. It marks each of matchers (the
// matchers decoded from data, in the same order) whose object has the field
// app_match. data must be valid JSON.
func checkMatcherFields(data []byte, matchers []Matcher) error {
	var raw struct {
		Matchers []map[string]json.RawMessage `json:"matchers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parse policy JSON: %w", err)
	}
	for i, m := range raw.Matchers {
		if _, ok := m["app_match"]; ok && i < len(matchers) {
			matchers[i].hasAppMatch = true
		}
		var unknown []string
		for k := range m {
			if !matcherFields[k] {
				unknown = append(unknown, strconv.Quote(k))
			}
		}
		switch len(unknown) {
		case 0:
		case 1:
			return fmt.Errorf("matcher[%d]: unknown field %s", i, unknown[0])
		default:
			sort.Strings(unknown)
			return fmt.Errorf("matcher[%d]: unknown fields %s", i, strings.Join(unknown, ", "))
		}
	}
	return nil
}

// policyFields are the fields a policy may have.
var policyFields = map[string]bool{
	"extends": true, "failover": true, "acl": true, "sequence": true, "requirements": true,
	"ordering": true, "selector": true,
}

// checkPolicyFields returns an error naming the policy and the fields of the
// first policy in order (the policy names in document order) that has a field
// the format does not know, such as a misspelt "selektor", which would
// otherwise be dropped. Fields inside "requirements" are not checked. data
// must be valid JSON.
func checkPolicyFields(data []byte, order []string) error {
	var raw struct {
		Policies map[string]map[string]json.RawMessage `json:"policies"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parse policy JSON: %w", err)
	}
	for _, name := range order {
		var unknown []string
		for k := range raw.Policies[name] {
			if !policyFields[k] {
				unknown = append(unknown, strconv.Quote(k))
			}
		}
		switch len(unknown) {
		case 0:
		case 1:
			return fmt.Errorf("policy %q: unknown field %s", name, unknown[0])
		default:
			sort.Strings(unknown)
			return fmt.Errorf("policy %q: unknown fields %s", name, strings.Join(unknown, ", "))
		}
	}
	return nil
}

// validateReferences ensures extends only references policies that precede the
// referencing policy in document order, that failover references an existing
// policy or the implicit default, and that no failover chain forms a cycle.
func (pf *PolicyFile) validateReferences() error {
	seen := map[string]bool{}

	for _, name := range pf.policyOrder {
		p, ok := pf.Policies[name]
		if !ok {
			continue
		}

		if p.Extends != "" {
			if !seen[p.Extends] {
				return fmt.Errorf("policy %q extends %q which is not defined before it", name, p.Extends)
			}
		}

		if p.Failover != "" {
			if !pf.isPolicyTarget(p.Failover) {
				return fmt.Errorf("policy %q failover references undefined policy %q", name, p.Failover)
			}
		}

		seen[name] = true
	}

	return pf.validateFailoverCycles()
}

// isPolicyTarget reports whether name may be the target of a matcher or a
// failover: a defined policy, or "default", which the engine always has (an
// empty policy that allows every path, unless the file defines it).
func (pf *PolicyFile) isPolicyTarget(name string) bool {
	_, ok := pf.Policies[name]
	return ok || name == "default"
}

// validateFailoverCycles follows the failover chain of every policy in
// document order and returns an error naming the chain (for example
// "a -> b -> a") for the first policy whose chain revisits a policy. Failover
// targets must already be known to exist.
func (pf *PolicyFile) validateFailoverCycles() error {
	for _, name := range pf.policyOrder {
		visited := map[string]bool{name: true}
		chain := []string{name}

		cur := pf.Policies[name]
		for cur != nil && cur.Failover != "" {
			chain = append(chain, cur.Failover)
			if visited[cur.Failover] {
				return fmt.Errorf("policy %q: failover cycle %s", name, strings.Join(chain, " -> "))
			}
			visited[cur.Failover] = true
			cur = pf.Policies[cur.Failover]
		}
	}

	return nil
}

// validateSyntax checks the syntax of every matcher (destination, source,
// protocol and app_match) and of every policy (ACL with validateACL, ordering
// keys from orderingKeys, sequence, and selector: empty, highest_bandwidth or
// random; lowest_rtt is not supported yet). Empty values are accepted, except
// an empty app_match. Protocol must be "tcp", "udp" or "scmp" (case-insensitive).
// An app_match must be 1 to 64 letters, digits, '.', '_' or '-' and must not
// be used by two matchers. The first problem is returned, with the matcher
// index or policy name.
func (pf *PolicyFile) validateSyntax() error {
	appMatchUser := map[string]int{}
	for i, m := range pf.Matchers {
		if _, err := parseSCIONAddr(m.Destination); err != nil {
			return fmt.Errorf("matcher[%d]: invalid destination %q: %w", i, m.Destination, err)
		}
		if _, err := parseSCIONAddr(m.Source); err != nil {
			return fmt.Errorf("matcher[%d]: invalid source %q: %w", i, m.Source, err)
		}
		switch strings.ToLower(m.Protocol) {
		case "", "tcp", "udp", "scmp":
		default:
			return fmt.Errorf("matcher[%d]: invalid protocol %q: want tcp, udp or scmp",
				i, m.Protocol)
		}
		if !m.hasAppMatch && m.AppMatch == "" {
			continue
		}
		if !validAppMatch(m.AppMatch) {
			return fmt.Errorf("matcher[%d]: invalid app_match %q: "+
				"want 1 to 64 letters, digits, '.', '_' or '-'", i, m.AppMatch)
		}
		if first, ok := appMatchUser[m.AppMatch]; ok {
			return fmt.Errorf("matcher[%d]: app_match %q is also used by matcher[%d]",
				i, m.AppMatch, first)
		}
		appMatchUser[m.AppMatch] = i
	}

	for _, name := range pf.policyOrder {
		p, ok := pf.Policies[name]
		if !ok || p == nil {
			continue
		}
		if err := validateACL(p.ACL); err != nil {
			return fmt.Errorf("policy %q: %w", name, err)
		}
		for j, key := range p.Ordering {
			if !slices.Contains(orderingKeys, key) {
				return fmt.Errorf("policy %q: unknown ordering[%d] %q: want one of %s",
					name, j, key, strings.Join(orderingKeys, ", "))
			}
		}
		if p.Sequence != "" {
			if _, err := parseSequence(p.Sequence); err != nil {
				return fmt.Errorf("policy %q: invalid sequence %q: %w", name, p.Sequence, err)
			}
		}
		switch p.Selector {
		case SelectorFirst, SelectorHighestBandwidth, SelectorRandom:
		case selectorLowestRTT:
			return fmt.Errorf("policy %q: selector %q is not supported yet", name, p.Selector)
		default:
			return fmt.Errorf("policy %q: unknown selector %q: want %s or %s",
				name, p.Selector, SelectorHighestBandwidth, SelectorRandom)
		}
	}

	return nil
}

// validAppMatch reports whether id is 1 to 64 ASCII letters, digits, '.',
// '_' or '-'.
func validAppMatch(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// ResolvePolicies resolves all policy inheritance chains and returns a map
// of fully resolved policies.
func (pf *PolicyFile) ResolvePolicies() (map[string]*ResolvedPolicy, error) {
	resolved := make(map[string]*ResolvedPolicy, len(pf.Policies))

	// Resolve in document order so that base policies are resolved first.
	for _, name := range pf.policyOrder {
		if err := pf.resolveOne(name, resolved); err != nil {
			return nil, fmt.Errorf("resolve policies: %w", err)
		}
	}

	// Ensure "default" exists (implicitly defined as empty if not explicit).
	if _, ok := resolved["default"]; !ok {
		resolved["default"] = &ResolvedPolicy{Name: "default"}
	}

	return resolved, nil
}

// resolveOne resolves a single policy, recursing into its base if needed.
func (pf *PolicyFile) resolveOne(name string, resolved map[string]*ResolvedPolicy) error {
	if _, done := resolved[name]; done {
		return nil
	}

	p, ok := pf.Policies[name]
	if !ok {
		return fmt.Errorf("undefined policy: %q", name)
	}

	rp := &ResolvedPolicy{
		Name:     name,
		Failover: p.Failover,
	}

	// Start from base policy if extends is set.
	if p.Extends != "" {
		base, ok := resolved[p.Extends]
		if !ok {
			// Should have been resolved already due to document order.
			return fmt.Errorf("policy %q extends %q which was not resolved", name, p.Extends)
		}
		// Inherit from base.
		rp.ACL = copyStrings(base.ACL)
		rp.Sequence = base.Sequence
		if base.Requirements != nil {
			req := *base.Requirements
			rp.Requirements = &req
		}
		rp.Ordering = copyStrings(base.Ordering)
		rp.Selector = base.Selector
	}

	// Override with own rules (non-empty values override inherited ones).
	if len(p.ACL) > 0 {
		rp.ACL = p.ACL
	}
	if p.Sequence != "" {
		rp.Sequence = p.Sequence
	}
	if p.Requirements != nil {
		if rp.Requirements == nil {
			rp.Requirements = &Requirements{}
		}
		// Merge: non-zero values in extending policy override.
		if p.Requirements.MinMTU != 0 {
			rp.Requirements.MinMTU = p.Requirements.MinMTU
		}
		if p.Requirements.MaxMetaLat != 0 {
			rp.Requirements.MaxMetaLat = p.Requirements.MaxMetaLat
		}
		if p.Requirements.MinMetaBW != 0 {
			rp.Requirements.MinMetaBW = p.Requirements.MinMetaBW
		}
	}
	if len(p.Ordering) > 0 {
		rp.Ordering = p.Ordering
	}
	if p.Selector != "" {
		rp.Selector = p.Selector
	}

	resolved[name] = rp
	return nil
}

// extractPolicyOrder parses the JSON to determine the document order of
// policy names inside the "policies" object.
func extractPolicyOrder(data []byte) ([]string, error) {
	// Use json.Decoder to extract key order from the "policies" object.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode policy file: %w", err)
	}

	policiesRaw, ok := raw["policies"]
	if !ok {
		return nil, nil
	}

	// Decode the policies object preserving key order via the decoder.
	dec := json.NewDecoder(jsonReader(policiesRaw))
	// Read opening brace.
	t, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("expected '{': %w", err)
	}
	if delim, ok := t.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("expected '{', got %v", t)
	}

	var order []string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("read policy order token: %w", err)
		}
		key, ok := t.(string)
		if !ok {
			return nil, fmt.Errorf("expected string key, got %T", t)
		}
		order = append(order, key)
		// Skip the value.
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, fmt.Errorf("skip policy value: %w", err)
		}
	}

	return order, nil
}

// jsonReader wraps raw JSON bytes into an io.Reader for json.NewDecoder.
type jsonReaderWrapper struct {
	data []byte
	pos  int
}

func jsonReader(data json.RawMessage) *jsonReaderWrapper {
	return &jsonReaderWrapper{data: data}
}

func (r *jsonReaderWrapper) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func copyStrings(s []string) []string {
	if s == nil {
		return nil
	}
	cp := make([]string, len(s))
	copy(cp, s)
	return cp
}
