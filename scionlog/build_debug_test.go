//go:build debug

package scionlog

import "testing"

// TestDebugBuildKeepsTraceAndDebug checks that a debug build emits trace and
// debug messages according to the configured level.
func TestDebugBuildKeepsTraceAndDebug(t *testing.T) {
	l, verbose, _ := captureLogger()
	l.SetConfig(LogConfig{Level: LogTrace})

	l.Tracef(ComponentPath, "trace message")
	l.Debugf(ComponentPath, "debug message")
	if len(*verbose) != 2 {
		t.Fatalf("expected trace and debug output, got %v", *verbose)
	}
	if !l.Enabled(LogTrace, ComponentPath) || !l.Enabled(LogDebug, ComponentPath) {
		t.Error("Enabled must be true for trace and debug in a debug build")
	}
}
