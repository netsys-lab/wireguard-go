//go:build !debug

package scionlog

import "testing"

// TestReleaseDropsTraceAndDebug checks that a release build emits nothing for
// trace and debug, even at level trace, while info, warn and error still appear.
func TestReleaseDropsTraceAndDebug(t *testing.T) {
	l, verbose, errs := captureLogger()
	l.SetConfig(LogConfig{Level: LogTrace})

	l.Tracef(ComponentPath, "trace message")
	l.Debugf(ComponentPath, "debug message")
	if len(*verbose) != 0 {
		t.Fatalf("trace/debug must be dropped in release, got %v", *verbose)
	}
	if l.Enabled(LogTrace, ComponentPath) || l.Enabled(LogDebug, ComponentPath) {
		t.Error("Enabled must be false for trace and debug in release")
	}

	l.Infof(ComponentPath, "info message")
	l.Warnf(ComponentPath, "warn message")
	l.Errorf(ComponentPath, "error message")
	if len(*verbose) != 2 {
		t.Errorf("expected info and warn, got %v", *verbose)
	}
	if len(*errs) != 1 {
		t.Errorf("expected one error, got %v", *errs)
	}
	if !l.Enabled(LogInfo, ComponentPath) || !l.Enabled(LogWarn, ComponentPath) {
		t.Error("Enabled must stay true for info and warn in release")
	}
}
