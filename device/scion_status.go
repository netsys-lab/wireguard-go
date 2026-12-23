package device

import (
	"errors"
	"sync"

	bootstrap "golang.zx2c4.com/wireguard/translator/bootstrap"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
)

// SCIONInitState is the state of the SCION start, as shown in SCIONInfo.
type SCIONInitState string

const (
	SCIONInitIdle         SCIONInitState = "idle"
	SCIONInitInitializing SCIONInitState = "initializing"
	SCIONInitReady        SCIONInitState = "ready"
	SCIONInitFailed       SCIONInitState = "failed"
)

// SCIONPolicyState is the state of the path policy, as shown in SCIONInfo.
type SCIONPolicyState string

const (
	SCIONPolicyNone    SCIONPolicyState = "none"
	SCIONPolicyPending SCIONPolicyState = "pending"
	SCIONPolicyActive  SCIONPolicyState = "active"
	SCIONPolicyError   SCIONPolicyState = "error"
)

// ErrPolicyPending is returned by ReloadPathPolicyFromJSON when SCION has not
// started yet: the policy is valid and kept, and the start applies it.
var ErrPolicyPending = errors.New("path policy pending until SCION has started")

// scionStatus is a copy of the SCION start and policy state.
type scionStatus struct {
	InitState       SCIONInitState
	InitAttempt     int
	InitErrorCode   string
	InitError       string
	PolicyState     SCIONPolicyState
	PolicyLoadError string
}

// pendingPolicy is a policy reload that arrived before SCION started. A nil
// engine means that the user removed the policy.
type pendingPolicy struct {
	engine *pathpolicy.Engine
}

// scionStatusBox holds the SCION status and a pending policy under one lock.
type scionStatusBox struct {
	mu      sync.Mutex
	status  scionStatus
	pending *pendingPolicy
}

// scionStatusSnapshot returns a copy of the SCION status. Before anything was
// recorded the start is idle and there is no policy.
func (device *Device) scionStatusSnapshot() scionStatus {
	b := &device.scionState
	b.mu.Lock()
	st := b.status
	b.mu.Unlock()
	if st.InitState == "" {
		st.InitState = SCIONInitIdle
	}
	if st.PolicyState == "" {
		st.PolicyState = SCIONPolicyNone
	}
	return st
}

// updateSCIONStatus changes the SCION status with f under the lock.
func (device *Device) updateSCIONStatus(f func(*scionStatus)) {
	b := &device.scionState
	b.mu.Lock()
	f(&b.status)
	b.mu.Unlock()
}

// setPendingPolicy keeps engine (nil: no policy) for the next SCION start,
// replacing an earlier pending policy, and reports the policy as pending.
func (device *Device) setPendingPolicy(engine *pathpolicy.Engine) {
	b := &device.scionState
	b.mu.Lock()
	b.pending = &pendingPolicy{engine: engine}
	b.status.PolicyState = SCIONPolicyPending
	b.status.PolicyLoadError = ""
	b.mu.Unlock()
}

// takePendingPolicy returns the pending policy and forgets it, or returns nil
// if there is none.
func (device *Device) takePendingPolicy() *pendingPolicy {
	b := &device.scionState
	b.mu.Lock()
	p := b.pending
	b.pending = nil
	b.mu.Unlock()
	return p
}

// setPolicyApplied reports that a policy (active true) or no policy is in
// effect, without a load error.
func (device *Device) setPolicyApplied(active bool) {
	device.updateSCIONStatus(func(st *scionStatus) {
		st.PolicyState = SCIONPolicyNone
		if active {
			st.PolicyState = SCIONPolicyActive
		}
		st.PolicyLoadError = ""
	})
}

// setPolicyLoadError records err as the last policy load error. With failed
// set, the policy state becomes error; otherwise it stays as it is, because
// the policy in effect or pending did not change.
func (device *Device) setPolicyLoadError(err error, failed bool) {
	device.updateSCIONStatus(func(st *scionStatus) {
		st.PolicyLoadError = err.Error()
		if failed {
			st.PolicyState = SCIONPolicyError
		}
	})
}

// startAttempt records that attempt n of the SCION start begins.
func (device *Device) startAttempt(n int) {
	device.updateSCIONStatus(func(st *scionStatus) {
		st.InitState = SCIONInitInitializing
		st.InitAttempt = n
		st.InitErrorCode = ""
		st.InitError = ""
	})
}

// startAttemptFailed records err as the error of the current attempt; more
// attempts may follow.
func (device *Device) startAttemptFailed(err error) {
	device.updateSCIONStatus(func(st *scionStatus) {
		st.InitErrorCode = startErrorCode(err)
		st.InitError = err.Error()
	})
}

// startReady records that SCION has started.
func (device *Device) startReady() {
	device.updateSCIONStatus(func(st *scionStatus) {
		st.InitState = SCIONInitReady
		st.InitErrorCode = ""
		st.InitError = ""
	})
}

// startFailed records that a SCION start ended without success, with err. A
// pending policy stays for a later start and is reported as not applied.
func (device *Device) startFailed(err error) {
	b := &device.scionState
	b.mu.Lock()
	b.status.InitState = SCIONInitFailed
	b.status.InitErrorCode = startErrorCode(err)
	b.status.InitError = err.Error()
	if b.pending != nil {
		b.status.PolicyState = SCIONPolicyError
		b.status.PolicyLoadError = "SCION init failed; pending policy not applied: " + err.Error()
	}
	b.mu.Unlock()
}

// restoreStartStatus sets the start part of the SCION status back to prev.
func (device *Device) restoreStartStatus(prev scionStatus) {
	device.updateSCIONStatus(func(st *scionStatus) {
		st.InitState = prev.InitState
		st.InitAttempt = prev.InitAttempt
		st.InitErrorCode = prev.InitErrorCode
		st.InitError = prev.InitError
	})
}

// startErrorCode returns the code of the *bootstrap.Error in err, or "".
func startErrorCode(err error) string {
	var be *bootstrap.Error
	if errors.As(err, &be) {
		return string(be.Code)
	}
	return ""
}
