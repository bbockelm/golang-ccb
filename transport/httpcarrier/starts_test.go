package httpcarrier

import (
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// One source starting sessions as fast as it may fills at most an eighth of
// the used-ID set in any ID lifetime, while its bucket still holds every
// session the HTTPS limit allows.
func TestSourceStartsBoundOneSourcesShare(t *testing.T) {
	limit := usedIDLimit(DefaultMaxSessions)
	s := newSourceStarts(limit)
	if s.burst < 4*DefaultMaxSessions {
		t.Fatalf("a source's burst of %v is less than four times the HTTPS limit", s.burst)
	}
	now := time.Unix(1_000_000, 0)
	var started []time.Time
	for range 600 * 1000 { // ten minutes, a start attempt every millisecond
		if s.room("198.51.100.7", now) {
			s.take("198.51.100.7", now)
			started = append(started, now)
		}
		now = now.Add(time.Millisecond)
	}
	// The most IDs held at once: starts within any sessionIDLifetime.
	most, lo := 0, 0
	for hi := range started {
		for started[hi].Sub(started[lo]) >= sessionIDLifetime {
			lo++
		}
		most = max(most, hi-lo+1)
	}
	if most > limit/8+1 {
		t.Fatalf("one source held %d of the %d used IDs at once, want at most an eighth", most, limit)
	}
	if most < limit/8-limit/100 {
		t.Fatalf("one source held at most %d used IDs; the bucket is smaller than designed (%d)", most, limit/8)
	}
	// A bucket refilled is forgotten.
	s.sweep(now)
	if len(s.m) != 1 {
		t.Fatalf("%d buckets after a sweep while the source's is not full, want 1", len(s.m))
	}
	s.sweep(now.Add(sessionIDLifetime))
	if len(s.m) != 0 {
		t.Fatalf("%d buckets after the source's refilled, want none", len(s.m))
	}
}

// startSource counts an IPv6 source by its /64 and an IPv4 one by its address.
func TestStartSource(t *testing.T) {
	for from, want := range map[string]string{
		"198.51.100.7:1":             "198.51.100.7",
		"[2001:db8:1:2:aaaa::1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9]:1":   "2001:db8:1:2::/64",
		"[::ffff:198.51.100.7]:1":    "198.51.100.7",
		"not an address":             "not an address",
	} {
		r := &http.Request{RemoteAddr: from}
		if got := startSource(r); got != want {
			t.Errorf("startSource(%q) = %q, want %q", from, got, want)
		}
	}
}

// A source that has started its share of sessions is refused a SYN, and a
// first request for an ID it was issued earlier, until its bucket refills;
// another source is not.
func TestSourceStartLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		b.srv.starts = &sourceStarts{burst: 2, rate: 2 / sessionIDLifetime.Seconds(), m: map[string]*startBucket{}}
		const src = "198.51.100.7:1"
		first := func(as bubbleSession) int {
			rec := b.post(t, as, ackParams{limit: DefaultWindow}.frame())
			if rec.Code == http.StatusOK {
				<-b.conns
			}
			return rec.Code
		}
		a := b.openAs(t, bubbleSession{from: src})
		early := b.openAs(t, bubbleSession{from: "198.51.100.7:2"}) // issued while there is room
		if code := first(a); code != http.StatusOK {
			t.Fatalf("first session answered %d", code)
		}
		if code := first(b.openAs(t, bubbleSession{from: src})); code != http.StatusOK {
			t.Fatalf("second session answered %d", code)
		}
		rec := b.syn(t, bubbleSession{from: src})
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), (&sourceBusyError{}).Error()) {
			t.Fatalf("a SYN past the source's starts answered %d %q, want 503", rec.Code, rec.Body.String())
		}
		if ra := rec.Header().Get("Retry-After"); ra != "15" {
			t.Fatalf("the refused SYN told Retry-After %q, want 15: when the source's bucket next holds a token", ra)
		}
		if code := first(early); code != http.StatusServiceUnavailable {
			t.Fatalf("a first request past the source's starts answered %d, want 503", code)
		}
		if code := first(b.openAs(t, bubbleSession{from: "198.51.100.8:1"})); code != http.StatusOK {
			t.Fatalf("another source's session answered %d", code)
		}
		time.Sleep(sessionIDLifetime / 2)
		if code := first(b.openAs(t, bubbleSession{from: src})); code != http.StatusOK {
			t.Fatalf("a session once the bucket refilled answered %d", code)
		}
	})
}

// A source refused a start is told when its bucket next holds a token, and
// its later refusals one token's worth apart, up to the schedule's cap.
func TestSourceStartRefusalsAreSpread(t *testing.T) {
	s := &sourceStarts{burst: 10, rate: 10, m: map[string]*startBucket{}}
	now := time.Unix(1_000_000, 0)
	const src = "198.51.100.7"
	for range 10 {
		s.take(src, now)
	}
	if s.room(src, now) {
		t.Fatal("room after the burst was spent")
	}
	var prev time.Duration
	for i := range 200 {
		d := s.refuse(src, now)
		want := min(time.Duration(i+1)*100*time.Millisecond, wscarrier.MaxScheduledRetryAfter)
		if d < want-time.Millisecond || d > want+time.Millisecond {
			t.Fatalf("refusal %d told %v, want %v", i, d, want)
		}
		if d < prev {
			t.Fatalf("refusal %d told %v, sooner than the one before (%v)", i, d, prev)
		}
		prev = d
	}
}
