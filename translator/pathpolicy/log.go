package pathpolicy

import "sync/atomic"

// debugLog holds the optional debug sink; nil means logging is disabled.
var debugLog atomic.Pointer[func(string, ...any)]

// SetDebugLogger installs the function that receives debug output of the
// policy engine. Passing nil disables the output.
func SetDebugLogger(f func(string, ...any)) {
	if f == nil {
		debugLog.Store(nil)
		return
	}
	debugLog.Store(&f)
}

// logf forwards to the installed debug logger, if any.
func logf(format string, args ...any) {
	if p := debugLog.Load(); p != nil {
		(*p)(format, args...)
	}
}
