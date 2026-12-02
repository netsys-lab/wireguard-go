//go:build !debug

package scionlog

// compiledDebug is false in builds without the "debug" build tag: Tracef and
// Debugf return immediately and Enabled reports false for trace and debug.
const compiledDebug = false
