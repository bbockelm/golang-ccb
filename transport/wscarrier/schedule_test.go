package wscarrier

import (
	"fmt"
	"math"
	"net/http"
	"testing"
	"time"
)

// spacing is the time between returns a schedule gives at rate places a
// second.
func spacing(rate float64) time.Duration {
	return time.Duration(float64(time.Second) / (rate * overbook))
}

// Refusals are given times at the schedule's tail, which moves on at the
// rate the limit can admit -- capacity over the average hold -- times
// overbook; at least a second away, and no more than the cap. Once the
// queue's time has passed, the next refusal is given a second again.
func TestScheduleSpreadsRefusals(t *testing.T) {
	clk := newFakeClock()
	s := NewSchedule(clk.now, 100)
	s.Held(time.Second) // 100 places held a second each: 100 a second
	gap := spacing(100)
	for i := range 301 {
		want := time.Second + time.Duration(i)*gap
		if d := s.Refuse(); d != want {
			t.Fatalf("refusal %d: %v, want %v", i, d, want)
		}
	}
	clk.advance(time.Hour)
	if d := s.RetryAfter(); d != MinRetryAfter {
		t.Fatalf("after the queue's time passed: %v, want %v", d, MinRetryAfter)
	}
	// Holds averaged: the rate follows them.
	for range 1000 {
		s.Held(10 * time.Second)
	}
	first, second := s.Refuse(), s.Refuse()
	if got, want := second-first, spacing(10); math.Abs(float64(got-want)) > float64(want)/50 {
		t.Fatalf("after holds of 10s, refusals %v apart, want about %v", got, want)
	}
	// A limit whose places are held for long still spreads refusals.
	slow := NewSchedule(clk.now, 1)
	slow.Held(time.Hour)
	a, b := slow.Refuse(), slow.Refuse()
	if b-a != spacing(minAdmitRate) {
		t.Fatalf("a slow limit spaces refusals %v apart, want %v", b-a, spacing(minAdmitRate))
	}
	for range 100000 {
		b = slow.Refuse()
	}
	if b != MaxScheduledRetryAfter {
		t.Fatalf("a very long queue: %v, want the cap %v", b, MaxScheduledRetryAfter)
	}
	var nilS *Schedule
	nilS.Held(time.Second)
	if d := nilS.Refuse(); d != DefaultRetryAfter {
		t.Fatalf("a nil Schedule gave %v", d)
	}
}

// A hold of zero is a sample like any other: places let go at once are
// spaced not at all.
func TestScheduleCountsAZeroHold(t *testing.T) {
	clk := newFakeClock()
	s := NewSchedule(clk.now, 100)
	s.Held(0)
	if a, b := s.Refuse(), s.Refuse(); a != b {
		t.Fatalf("places let go at once spaced refusals %v apart", b-a)
	}
}

// A schedule for places held a long time -- sessions -- spaces refusals at
// the rate places have lately been let go, not at capacity over the average
// of the holds that ended, which leaves out those still held.
func TestReleaseScheduleFollowsReleases(t *testing.T) {
	clk := newFakeClock()
	s := NewReleaseSchedule(clk.now, 1024)
	for range 120 { // 120 let go in the last instant, after short holds
		s.Held(time.Second)
	}
	// 120 over the minute's window: 2 a second.
	if a, b := s.Refuse(), s.Refuse(); b-a != spacing(2) {
		t.Fatalf("refusals %v apart, want %v at two releases a second", b-a, spacing(2))
	}
	clk.advance(10 * time.Minute)
	if a, b := s.Refuse(), s.Refuse(); b-a != spacing(minAdmitRate) {
		t.Fatalf("with no recent releases, refusals %v apart, want the floor's %v", b-a, spacing(minAdmitRate))
	}
}

// SetCapacity applies a reconfigured limit to the spacing.
func TestScheduleSetCapacity(t *testing.T) {
	clk := newFakeClock()
	s := NewSchedule(clk.now, 100)
	s.Held(time.Second)
	s.SetCapacity(200)
	if a, b := s.Refuse(), s.Refuse(); b-a != spacing(200) {
		t.Fatalf("after SetCapacity(200), refusals %v apart, want %v", b-a, spacing(200))
	}
}

// Each source refused at its own cap has its own schedule; one source's
// refusals do not move another's. The table is bounded: once full, a new
// source is told the default, and sources whose refusals are behind them
// are forgotten -- at most once a second, so a refusal does not scan the
// table each time.
func TestSourceSchedules(t *testing.T) {
	clk := newFakeClock()
	ss := NewSourceSchedules(clk.now, 3)
	for range 50 {
		ss.Refuse("busy", 1)
	}
	if d := ss.Refuse("quiet", 1); d != MinRetryAfter {
		t.Fatalf("another source was told %v after one source's refusals", d)
	}
	ss.Refuse("third", 1)
	if d := ss.Refuse("fourth", 1); d != DefaultRetryAfter || ss.Len() != 3 {
		t.Fatalf("a source past a full table was told %v (%d kept)", d, ss.Len())
	}
	// "quiet" and "third" are behind them a second on; "busy" is not.
	clk.advance(2 * time.Second)
	ss.Refuse("fifth", 1)
	if ss.Len() != 2 {
		t.Fatalf("%d sources kept after the sweep, want busy and fifth", ss.Len())
	}
	// Full again: within the second no sweep runs, however many refusals.
	ss.Refuse("sixth", 1)
	ss.mu.Lock()
	swept := ss.swept
	ss.mu.Unlock()
	clk.advance(500 * time.Millisecond)
	for i := range 100 {
		ss.Refuse(fmt.Sprintf("new %d", i), 1)
	}
	ss.mu.Lock()
	again := ss.swept
	ss.mu.Unlock()
	if again != swept {
		t.Fatal("the table was swept again within a second")
	}
}

// The jitter a client adds is at most a tenth of the wait, and at most
// RetryJitterMax: an hour's lockout is not stretched by half an hour.
func TestRetryJitterBounds(t *testing.T) {
	for _, d := range []time.Duration{0, time.Second, time.Minute, time.Hour} {
		for range 2000 {
			j := RetryJitter(d)
			if j < 0 || j > min(d/10, RetryJitterMax) {
				t.Fatalf("RetryJitter(%v) = %v", d, j)
			}
		}
	}
}

// A Retry-After too large to hold reads as the cap, an HTTP date as the time
// until it, and anything else as none.
func TestParseRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want time.Duration
	}{
		{"", 0}, {"30", 30 * time.Second}, {"0", 0}, {"-5", 0}, {"soon", 0},
		{"86400", MaxRetryAfter}, {"99999999999999999999999", MaxRetryAfter},
		{time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat), 0},
	} {
		h := http.Header{}
		h.Set("Retry-After", tc.v)
		if got := ParseRetryAfter(h); got != tc.want {
			t.Errorf("Retry-After %q = %v, want %v", tc.v, got, tc.want)
		}
	}
	h := http.Header{}
	h.Set("Retry-After", time.Now().Add(10*time.Minute).UTC().Format(http.TimeFormat))
	if got := ParseRetryAfter(h); got < 9*time.Minute || got > 10*time.Minute {
		t.Errorf("an HTTP date ten minutes ahead = %v", got)
	}
}
