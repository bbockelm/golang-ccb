package wtcarrier

import (
	"testing"
	"time"
)

// TestHealthSchedule drives the client's decisions through time by hand.
func TestHealthSchedule(t *testing.T) {
	cfg := healthConfig{interval: 20 * time.Second, wait: 2 * time.Second, tries: 3, stall: 3 * time.Second}
	start := time.Unix(1000, 0)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	type step struct {
		s              int
		sent, received uint64
		answer         bool
		ask, failed    bool
	}
	for name, steps := range map[string][]step{
		"answered": {
			{s: 1, sent: 1, received: 1},
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, answer: true},
			{s: 22, sent: 2, received: 2},
			{s: 23, sent: 2, received: 2, ask: true},
		},
		"full-size packets lost": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, sent: 5, received: 5},
			{s: 4, sent: 6, received: 6, ask: true},
			{s: 6, sent: 7, received: 7, ask: true},
			{s: 8, sent: 8, received: 8, failed: true},
		},
		"one lost": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 4, sent: 2, received: 2, ask: true},
			{s: 5, answer: true},
			{s: 24, sent: 3, received: 3},
			{s: 25, sent: 3, received: 3, ask: true},
			{s: 27, sent: 4, received: 4, ask: true},
			{s: 29, sent: 4, received: 4, ask: true},
			{s: 31, sent: 4, received: 4, failed: true},
		},
		"asked early while sending into silence": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, answer: true},
			{s: 4, sent: 2, received: 2},
			{s: 6, sent: 9, received: 2},
			{s: 7, sent: 9, received: 2, ask: true},
		},
		"not asked early while quiet": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, answer: true},
			{s: 4, sent: 2, received: 2},
			{s: 12, sent: 2, received: 2},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHealth(cfg, start)
			for _, st := range steps {
				if st.answer {
					h.answered(at(st.s))
					continue
				}
				ask, failed := h.tick(at(st.s), st.sent, st.received)
				if ask != st.ask || failed != st.failed {
					t.Fatalf("at %d s: ask %v, failed %v; want %v, %v", st.s, ask, failed, st.ask, st.failed)
				}
			}
		})
	}
}
