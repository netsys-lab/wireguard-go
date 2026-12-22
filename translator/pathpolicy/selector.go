package pathpolicy

import (
	"math/rand/v2"

	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// Values of the policy field "selector". An empty selector chooses the first
// path.
const (
	SelectorFirst            = ""
	SelectorHighestBandwidth = "highest_bandwidth"
	SelectorRandom           = "random"
	// selectorLowestRTT is written by the app's editor but needs runtime
	// measurements the backend does not make yet; it is a load error.
	selectorLowestRTT = "lowest_rtt"
)

// SelectorName returns the name the flow paths show for selector: "first"
// for the empty selector, else the selector itself.
func SelectorName(selector string) string {
	if selector == SelectorFirst {
		return "first"
	}
	return selector
}

// ChoosePath returns the path a flow takes from allowed, the paths its policy
// allows in the policy's order, which must not be empty. If the path of the
// flow (flowFP) is still among them, it stays. Otherwise selector chooses: the
// first path (empty selector), the path with the largest declared bandwidth
// (SelectorHighestBandwidth: the smallest bandwidth along the path, 0 if none
// is declared; the first of equal paths) or a path at random
// (SelectorRandom, uniformly).
func ChoosePath(selector string, allowed []pathpool.CachedPath, flowFP string,
) pathpool.CachedPath {
	if flowFP != "" {
		for _, p := range allowed {
			if p.Fingerprint == flowFP {
				return p
			}
		}
	}
	switch selector {
	case SelectorHighestBandwidth:
		best, bestBW := 0, pathBandwidth(allowed[0])
		for i := 1; i < len(allowed); i++ {
			if bw := pathBandwidth(allowed[i]); bw > bestBW {
				best, bestBW = i, bw
			}
		}
		return allowed[best]
	case SelectorRandom:
		return allowed[rand.IntN(len(allowed))]
	default:
		return allowed[0]
	}
}
