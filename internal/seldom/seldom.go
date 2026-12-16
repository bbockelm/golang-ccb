// Package seldom logs what a peer can cause as often as it likes.
package seldom

import (
	"log/slog"
	"sync"
	"time"
)

// every is how often one Log writes a line.
const every = time.Minute

// Log writes at most one line a minute, which says how many were left out
// since the one before. The zero value is ready to use.
type Log struct {
	mu   sync.Mutex
	next time.Time
	left int
}

// Warn logs msg to log, or counts it as left out.
func (l *Log) Warn(log *slog.Logger, msg string, args ...any) {
	l.mu.Lock()
	now := time.Now()
	if now.Before(l.next) {
		l.left++
		l.mu.Unlock()
		return
	}
	left := l.left
	l.next, l.left = now.Add(every), 0
	l.mu.Unlock()
	if left > 0 {
		args = append(args, "others_not_logged", left)
	}
	log.Warn(msg, args...)
}
