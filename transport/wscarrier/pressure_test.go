package wscarrier

import (
	"testing"
	"time"
)

// fakeClock is a clock the test moves.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

// Rare refusals get one second; a burst gets one more second per
// PressureStep refusals a second over the window, up to the cap; and the
// value falls back to one second once refusals stop.
func TestPressureScalesWithRefusals(t *testing.T) {
	clk := newFakeClock()
	p := NewPressure(clk.now)
	if d := p.RetryAfter(); d != time.Second {
		t.Fatalf("with no refusals: %v, want 1s", d)
	}
	for range 60 {
		if d := p.Refuse(); d != time.Second {
			t.Fatalf("one refusal a second gave %v, want 1s", d)
		}
		clk.advance(time.Second)
	}
	clk.advance(10 * time.Minute)
	var last time.Duration
	for range 1000 { // 1000 in an instant: 100 a second over the window
		last = p.Refuse()
	}
	if last != 21*time.Second {
		t.Fatalf("after 1000 refusals at once: %v, want 21s", last)
	}
	for range 10000 {
		last = p.Refuse()
	}
	if last != MaxPressureRetryAfter {
		t.Fatalf("after 11000 refusals at once: %v, want the cap", last)
	}
	clk.advance(time.Minute)
	if d := p.RetryAfter(); d >= 10*time.Second {
		t.Fatalf("a minute after the burst: %v, want it falling", d)
	}
	clk.advance(2 * time.Minute)
	if d := p.RetryAfter(); d != time.Second {
		t.Fatalf("three minutes after the burst: %v, want 1s", d)
	}
	var nilP *Pressure
	if d := nilP.Refuse(); d != DefaultRetryAfter {
		t.Fatalf("a nil Pressure gave %v", d)
	}
}
