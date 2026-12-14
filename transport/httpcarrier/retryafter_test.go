package httpcarrier

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// The wait for a Retry-After is never shorter than it, and at most a tenth
// longer, capped at wscarrier.RetryJitterMax.
func TestRetryWaitIsAMinimum(t *testing.T) {
	for _, d := range []time.Duration{time.Second, 7 * time.Second, time.Minute, time.Hour} {
		for range 2000 {
			if w := retryWait(d); w < d || w > d+min(d/10, wscarrier.RetryJitterMax) {
				t.Fatalf("retryWait(%v) = %v", d, w)
			}
		}
	}
}

// secs renders d as the Retry-After the broker sends for it.
func secs(d time.Duration) string {
	return strconv.FormatInt(int64((max(d, time.Second)+time.Second-1)/time.Second), 10)
}

// Refusals for capacity are given the times of the schedule for the limit
// that refused them: a first request with no session slot free, and a SYN
// with none, what the listener's SessionRefused gives for the source; a
// first request with the sessions not yet authorized at their limit, the
// schedule for those.
func TestBusyRetryAfterIsScheduled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		// The bubble's clock is frozen; ref replays what each schedule gives.
		sessions := wscarrier.NewSchedule(nil, 1)
		var refusedFor []string
		b.srv.cfg.Admission.SessionRefused = func(source string) time.Duration {
			refusedFor = append(refusedFor, source)
			return sessions.Refuse()
		}
		b.srv.cfg.Admission.UnauthorizedSchedule = wscarrier.NewSchedule(nil, 1)
		ref := wscarrier.NewSchedule(nil, 1)
		b.refuse.Store(true)
		for i := range 30 {
			rec := b.post(t, b.open(t), ackParams{limit: DefaultWindow}.frame())
			if want := secs(ref.Refuse()); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != want {
				t.Fatalf("first request %d answered %d, Retry-After %q; want 503, %q", i, rec.Code, rec.Header().Get("Retry-After"), want)
			}
		}
		b.srv.cfg.Admission.Available = func(string) bool { return false }
		if rec, want := b.syn(t, bubbleSession{}), secs(ref.Refuse()); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != want {
			t.Fatalf("a SYN with no slot free answered %d, Retry-After %q; want 503, %q", rec.Code, rec.Header().Get("Retry-After"), want)
		}
		b.srv.cfg.Admission.Available = nil
		if len(refusedFor) != 31 || refusedFor[0] != refusedFor[30] || refusedFor[0] == "" {
			t.Fatalf("SessionRefused was asked for %d refusals, sources %q..%q; want 31 for the request's source", len(refusedFor), refusedFor[0], refusedFor[len(refusedFor)-1])
		}
		b.refuse.Store(false)
		b.full.Store(true)
		unauth := wscarrier.NewSchedule(nil, 1)
		for i := range 5 {
			rec := b.post(t, b.open(t), ackParams{limit: DefaultWindow}.frame())
			if want := secs(unauth.Refuse()); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != want {
				t.Fatalf("unauthorized refusal %d answered %d, Retry-After %q; want 503, %q", i, rec.Code, rec.Header().Get("Retry-After"), want)
			}
		}
	})
}

// First requests refused because too many sessions started lately are each
// told when the next place in the used set frees, in the order the IDs in it
// expire: one place per refusal, the last told the latest expiry.
func TestUsedIDsFullRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		now := time.Now()
		b.srv.mu.Lock()
		b.srv.used = newUsedIDs(3, now)
		b.srv.used.add("a", now.Add(20*time.Second))
		b.srv.used.add("b", now.Add(20*time.Second))
		b.srv.used.add("c", now.Add(25*time.Second))
		b.srv.mu.Unlock()
		for i, want := range []string{"21", "21", "26", "26"} {
			rec := b.post(t, b.open(t), ackParams{limit: DefaultWindow}.frame())
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != want {
				t.Fatalf("refusal %d with the used-ID set full: %d, Retry-After %q; want 503, %s", i, rec.Code, rec.Header().Get("Retry-After"), want)
			}
		}
		// Once the first two have expired and been forgotten, the two
		// refusals told their time have had their places: the next is told
		// the third place after those still promised, not the fifth.
		time.Sleep(22 * time.Second) // the janitor prunes them, in the bubble's time
		synctest.Wait()
		now = time.Now()
		b.srv.mu.Lock()
		b.srv.used.max = 5
		for i, after := range []time.Duration{40, 45, 50, 55} {
			b.srv.used.add(fmt.Sprintf("later %d", i), now.Add(after*time.Second))
		}
		b.srv.mu.Unlock()
		rec := b.post(t, b.open(t), ackParams{limit: DefaultWindow}.frame())
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "46" {
			t.Fatalf("after two places freed: %d, Retry-After %q; want 503, 46", rec.Code, rec.Header().Get("Retry-After"))
		}
	})
}

// A SYN refused with a Retry-After longer than what is left of the retry
// budget is not retried: Dial returns the refusal, with the ask, at once. One
// that fits is retried no sooner than it asks.
func TestSynRetryHonoursTheAsk(t *testing.T) {
	var syns atomic.Int64
	var ask atomic.Value // string
	var mu sync.Mutex
	var times []time.Time
	var refuseFirst atomic.Bool
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(wscarrier.MarkerHeader, "1")
		_, _ = io.Copy(io.Discard, r.Body)
		n := syns.Add(1)
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		if n == 1 || !refuseFirst.Load() {
			w.Header().Set("Retry-After", ask.Load().(string))
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(errorFrame("busy").AppendTo(nil))
			return
		}
		ans := synParams{version: protocolVersion, window: DefaultWindow, maxBody: DefaultUnauthMaxBody, session: newSessionID(time.Now().Add(time.Minute))}
		_, _ = w.Write((&frame.Frame{Type: frame.SYN, Payload: ans.encode()}).AppendTo(nil))
	}))
	defer hs.Close()
	cfg := DialConfig{URL: hs.URL + wscarrier.DefaultPath, Unauthenticated: true, Proxy: wscarrier.NoProxy, synRetryBudget: 5 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ask.Store("30")
	start := time.Now()
	_, err := openSessionRetrying(ctx, resolveDial(cfg), hs.Client())
	var se *StatusError
	if !errors.As(err, &se) || se.BrokerRetryAfter() != 30*time.Second {
		t.Fatalf("openSessionRetrying = %v, want the broker's refusal asking for 30s", err)
	}
	if n := syns.Load(); n != 1 {
		t.Fatalf("%d SYNs against a Retry-After past the budget, want 1", n)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("returned after %v, want at once", d)
	}

	syns.Store(0)
	mu.Lock()
	times = nil
	mu.Unlock()
	refuseFirst.Store(true)
	ask.Store("1")
	if _, err := openSessionRetrying(ctx, resolveDial(cfg), hs.Client()); err != nil {
		t.Fatalf("a SYN refused with Retry-After 1 within a 5s budget: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(times) != 2 {
		t.Fatalf("%d SYNs, want 2", len(times))
	}
	if gap := times[1].Sub(times[0]); gap < time.Second {
		t.Fatalf("retried %v after a Retry-After of 1s", gap)
	}
}

// Refusals at the HTTPS carrier's own session limit -- a SYN, and a first
// request with an ID issued before the limit was reached -- are given times
// on that limit's own schedule.
func TestHTTPSSessionLimitIsScheduled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		b.srv.maxSessions = 1
		b.srv.sched = wscarrier.NewReleaseSchedule(nil, 1) // the bubble's frozen clock
		ref := wscarrier.NewReleaseSchedule(nil, 1)
		first, waiting := b.open(t), b.open(t)
		if rec := b.post(t, first, ackParams{limit: DefaultWindow}.frame()); rec.Code != http.StatusOK {
			t.Fatalf("the first session's first request answered %d", rec.Code)
		}
		<-b.conns
		for i := range 5 {
			if rec, want := b.syn(t, bubbleSession{}), secs(ref.Refuse()); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != want {
				t.Fatalf("SYN %d past the HTTPS limit: %d, Retry-After %q; want 503, %q", i, rec.Code, rec.Header().Get("Retry-After"), want)
			}
		}
		if rec, want := b.post(t, waiting, ackParams{limit: DefaultWindow}.frame()), secs(ref.Refuse()); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != want {
			t.Fatalf("a first request past the HTTPS limit: %d, Retry-After %q; want 503, %q", rec.Code, rec.Header().Get("Retry-After"), want)
		}
	})
}
