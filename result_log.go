package ccbserver

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// At most resultLogLines request results are logged per resultLogWindow.
const (
	resultLogLines  = 20
	resultLogWindow = 10 * time.Second
)

// resultLog writes one debug line for each request the broker finishes, up to
// resultLogLines per resultLogWindow. It counts the rest, and logs the count
// when the window ends.
type resultLog struct {
	log *slog.Logger

	mu      sync.Mutex
	start   time.Time // of the current window
	logged  int
	omitted int // a timer is pending to report these while it is not 0
	failed  int // of those omitted, the ones that did not end in TraceOK
}

// allow reports whether the result of a request may be logged now, counting
// it as omitted if not.
func (l *resultLog) allow(o TraceOutcome) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.omitted == 0 && now.Sub(l.start) >= resultLogWindow {
		l.start, l.logged = now, 0
	}
	if l.logged < resultLogLines {
		l.logged++
		return true
	}
	if l.omitted == 0 {
		time.AfterFunc(resultLogWindow-now.Sub(l.start), l.endWindow)
	}
	l.omitted++
	if o != TraceOK {
		l.failed++
	}
	return false
}

// endWindow reports what the window omitted, and lets a new one start.
func (l *resultLog) endWindow() {
	l.mu.Lock()
	omitted, failed := l.omitted, l.failed
	l.start, l.logged, l.omitted, l.failed = time.Time{}, 0, 0, 0
	l.mu.Unlock()
	l.log.Debug("request results omitted", "omitted", omitted, "omitted_not_ok", failed, "logged", resultLogLines, "window", resultLogWindow)
}

// record logs the result of the request rt traced.
func (l *resultLog) record(rt *requestTrace) {
	if l == nil || !l.log.Enabled(context.Background(), slog.LevelDebug) || !l.allow(rt.res.Outcome) {
		return
	}
	res := &rt.res
	args := []any{"op", rt.op, "outcome", res.Outcome.String(), "remote", rt.remote}
	if rt.id != 0 {
		args = append(args, "request", rt.id)
	}
	if res.CCBID != 0 {
		args = append(args, "ccbid", res.CCBID)
	}
	if res.Mode != "" {
		args = append(args, "mode", res.Mode)
	}
	if res.Transport != "" {
		args = append(args, "transport", res.Transport, "dial", res.Dial.Round(time.Millisecond))
	}
	if rt.answer != "" {
		args = append(args, "target_result", rt.answer)
	}
	if res.Await != 0 {
		args = append(args, "await", res.Await.Round(time.Millisecond))
	}
	if rt.reason != "" {
		args = append(args, "reason", clip(rt.reason))
	}
	if rt.limitErr != nil {
		args = append(args, "reason", rt.limitErr.Error())
	}
	l.log.Debug("request finished", args...)
}
