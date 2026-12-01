package scionlog

import (
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync/atomic"
)

// LogLevel orders the SCION log levels from most (LogTrace) to least verbose
// (LogError). A message is emitted when its level is >= the configured level.
type LogLevel int

const (
	LogTrace LogLevel = iota
	LogDebug
	LogInfo
	LogWarn
	LogError
)

// Component tags a log message with the subsystem it belongs to. The configured
// component filter decides which components are emitted.
type Component string

const (
	ComponentInit            Component = "init"
	ComponentPath            Component = "path"
	ComponentPathEngine      Component = "path-engine"
	ComponentPending         Component = "pending"
	ComponentTranslateEgress Component = "translate-egress"
	ComponentWireguardEgress Component = "wireguard-egress"
	ComponentEgressLifecycle Component = "egress-lifecycle"
	ComponentFlow            Component = "flow"
)

// LogConfig holds the active level and component filter.
// Components == nil means all components, an empty map means none.
type LogConfig struct {
	Level      LogLevel
	Components map[Component]struct{}
}

// shouldComponentLog applies the component filter (nil = all, empty = none).
func (c *LogConfig) shouldComponentLog(comp Component) bool {
	if c.Components == nil {
		return true
	}
	if len(c.Components) == 0 {
		return false
	}
	_, ok := c.Components[comp]
	return ok
}

// Logger is a level- and component-filtered wrapper around the WireGuard
// device.Logger functions. All non-error levels are written through verbosef
// (on Android: logcat priority DEBUG), errors through errorf (priority ERROR).
// The config is stored atomically so it can be swapped at runtime.
type Logger struct {
	verbosef func(string, ...any)
	errorf   func(string, ...any)
	config   atomic.Pointer[LogConfig]
}

// NewLogger creates a Logger that writes through the given functions and starts
// with DefaultConfig. If verbosef is a discard function (wireguardCoreLogLevel
// error/silent), all trace/debug/info/warn output is discarded as well.
func NewLogger(verbosef, errorf func(string, ...any)) *Logger {
	l := &Logger{verbosef: verbosef, errorf: errorf}
	cfg := DefaultConfig()
	l.config.Store(&cfg)
	return l
}

// SetConfig atomically replaces the active logging configuration.
func (l *Logger) SetConfig(cfg LogConfig) {
	l.config.Store(&cfg)
}

// Config returns a copy of the active logging configuration.
func (l *Logger) Config() LogConfig {
	return *l.config.Load()
}

// shouldLog reports whether a message of the given level and component passes
// both the level threshold and the component filter.
func (l *Logger) shouldLog(level LogLevel, comp Component) bool {
	cfg := l.config.Load()
	if level < cfg.Level {
		return false
	}
	return cfg.shouldComponentLog(comp)
}

// Enabled reports whether a message of the given level and component would be
// emitted by Tracef, Debugf, Infof or Warnf. Callers use it to skip expensive
// argument preparation. Trace, debug and info messages depend on the level and the
// component filter; warnings and errors depend only on the level, like Warnf and
// Errorf. In builds without the "debug" build tag it reports false for LogTrace
// and LogDebug.
func (l *Logger) Enabled(level LogLevel, comp Component) bool {
	if !compiledDebug && level < LogInfo {
		return false
	}
	if level >= LogWarn {
		return l.config.Load().Level <= level
	}
	return l.shouldLog(level, comp)
}

// Tracef logs very detailed diagnostics (per packet / per path) via verbosef.
// It does nothing in builds without the "debug" build tag.
func (l *Logger) Tracef(comp Component, format string, args ...any) {
	if !compiledDebug {
		return
	}
	if l.shouldLog(LogTrace, comp) {
		l.verbosef(format, args...)
	}
}

// Debugf logs debug information via verbosef. It does nothing in builds without
// the "debug" build tag.
func (l *Logger) Debugf(comp Component, format string, args ...any) {
	if !compiledDebug {
		return
	}
	if l.shouldLog(LogDebug, comp) {
		l.verbosef(format, args...)
	}
}

// Infof logs informational state changes via verbosef.
func (l *Logger) Infof(comp Component, format string, args ...any) {
	if l.shouldLog(LogInfo, comp) {
		l.verbosef(format, args...)
	}
}

// Warnf logs recoverable problems. It uses verbosef, so on Android it appears
// with logcat priority DEBUG, not WARN. Warnings ignore the component filter so
// that they also appear when no component is enabled (release); only the level
// threshold applies.
func (l *Logger) Warnf(comp Component, format string, args ...any) {
	if l.config.Load().Level <= LogWarn {
		l.verbosef(format, args...)
	}
}

// always writes a message via verbosef regardless of level and component filter.
func (l *Logger) always(format string, args ...any) {
	l.verbosef(format, args...)
}

// Errorf always logs via errorf. It ignores both the level threshold and the
// component filter.
func (l *Logger) Errorf(comp Component, format string, args ...any) {
	l.errorf(format, args...)
}

// buildInfoFields returns the VCS revision (first 12 characters), the VCS
// modified flag and the build tags recorded in the binary. Missing values are
// reported as "unknown" (commit, modified) and "none" (tags).
func buildInfoFields() (commit, modified, tags string) {
	commit, modified, tags = "unknown", "unknown", "none"
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if setting.Value != "" {
				commit = setting.Value
				if len(commit) > 12 {
					commit = commit[:12]
				}
			}
		case "vcs.modified":
			if setting.Value != "" {
				modified = setting.Value
			}
		case "-tags":
			if setting.Value != "" {
				tags = setting.Value
			}
		}
	}
	return
}

// LogEffectiveConfig emits one "[SCION-LOG-CONFIG]" line describing the active
// configuration and the build (commit, modified flag, Go version, build tags).
// The line is written regardless of the configured level and component filter,
// so it also appears in release configurations.
func LogEffectiveConfig(l *Logger, source string, debugBuild bool) {
	cfg := l.Config()

	levelStr := "info"
	switch cfg.Level {
	case LogTrace:
		levelStr = "trace"
	case LogDebug:
		levelStr = "debug"
	case LogInfo:
		levelStr = "info"
	case LogWarn:
		levelStr = "warn"
	case LogError:
		levelStr = "error"
	}

	var compNames []string
	if cfg.Components == nil {
		compNames = []string{"all"}
	} else if len(cfg.Components) == 0 {
		compNames = []string{"none"}
	} else {
		for c := range cfg.Components {
			compNames = append(compNames, string(c))
		}
		sort.Strings(compNames)
	}

	commit, modified, tags := buildInfoFields()
	l.always(
		"[SCION-LOG-CONFIG] source=%s level=%s components=%s debugBuild=%v "+
			"commit=%s modified=%s go=%s tags=%s",
		source, levelStr, strings.Join(compNames, ","), debugBuild,
		commit, modified, runtime.Version(), tags)
}
