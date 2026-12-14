package asn

import (
	"context"
	"log/slog"
	"strings"
	"sync"
)

// logCatcher is a slog.Handler that records each log line, its message
// followed by its attributes, for a test to look for.
type logCatcher struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCatcher) Enabled(context.Context, slog.Level) bool { return true }
func (l *logCatcher) Handle(_ context.Context, r slog.Record) error {
	line := r.Message
	r.Attrs(func(a slog.Attr) bool {
		line += " " + a.Key + "=" + a.Value.String()
		return true
	})
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
	return nil
}
func (l *logCatcher) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logCatcher) WithGroup(string) slog.Handler      { return l }

// linesWith returns the lines that start with msg.
func (l *logCatcher) linesWith(msg string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range l.lines {
		if strings.HasPrefix(line, msg) {
			out = append(out, line)
		}
	}
	return out
}
