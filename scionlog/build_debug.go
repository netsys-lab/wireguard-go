//go:build debug

package scionlog

// compiledDebug is true in builds with the "debug" build tag: Tracef and
// Debugf follow the configured level and component filter.
const compiledDebug = true
