package device

import (
	"encoding/json"
	"fmt"
)

// SCIONInfo is the local SCION identity and the state of the SCION start and
// of the path policy. The state fields are always present; the identity
// fields are filled once SCION has started.
type SCIONInfo struct {
	LocalIA   string `json:"localIA"`
	LocalIPv4 string `json:"localIPv4,omitempty"`
	LocalIPv6 string `json:"localIPv6,omitempty"`
	BRAddr    string `json:"brAddr,omitempty"`
	PortRange string `json:"portRange,omitempty"`

	// InitState is idle, initializing, ready or failed.
	InitState SCIONInitState `json:"initState"`
	// InitAttempt is the number of the current or last start attempt.
	InitAttempt int `json:"initAttempt"`
	// InitErrorCode is the code of the bootstrap error of the last attempt
	// (for example "unreachable" or "scion_init_failed"), or "".
	InitErrorCode string `json:"initErrorCode"`
	// InitError is the text of the last start error, for details only.
	InitError string `json:"initError"`
	// PolicyState is none, pending, active or error.
	PolicyState SCIONPolicyState `json:"policyState"`
	// PolicyLoadError is the text of the last policy load error, or "".
	PolicyLoadError string `json:"policyLoadError"`
}

// SCIONInfoJSON returns SCIONInfo as JSON. A nil device gives "{}".
func (device *Device) SCIONInfoJSON() (string, error) {
	if device == nil {
		return "{}", nil
	}
	st := device.scionStatusSnapshot()
	info := SCIONInfo{
		InitState:       st.InitState,
		InitAttempt:     st.InitAttempt,
		InitErrorCode:   st.InitErrorCode,
		InitError:       st.InitError,
		PolicyState:     st.PolicyState,
		PolicyLoadError: st.PolicyLoadError,
	}

	tr := device.scionTranslator()
	if tr == nil {
		return marshalSCIONInfo(info)
	}
	info.LocalIA = tr.LocalIA().String()

	ipv4, err := tr.WGSrcIPv4()
	if err == nil && ipv4 != nil {
		info.LocalIPv4 = ipv4.String()
	}

	ipv6, err := tr.WGSrcIPv6()
	if err == nil && ipv6 != nil {
		info.LocalIPv6 = ipv6.String()
	}

	if br := tr.BRAddr(); br != nil {
		info.BRAddr = br.String()
	}

	if dp := tr.DispatchedPorts(); dp.Valid {
		info.PortRange = fmt.Sprintf("%d-%d", dp.Start, dp.End)
	}

	return marshalSCIONInfo(info)
}

// marshalSCIONInfo returns info as JSON.
func marshalSCIONInfo(info SCIONInfo) (string, error) {
	raw, err := json.Marshal(info)
	if err != nil {
		return "", fmt.Errorf("marshal SCION info: %w", err)
	}
	return string(raw), nil
}

func (device *Device) MustSCIONInfoJSON() string {
	out, err := device.SCIONInfoJSON()
	if err != nil {
		if device != nil && device.log != nil {
			device.log.Errorf("[SCION-INFO] failed to marshal SCION info: %v", err)
		}
		return "{}"
	}
	return out
}
