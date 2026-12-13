package httpcarrier

import (
	"context"
	"errors"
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
// with none, the session schedule; a first request with the sessions not yet
// authorized at their limit, the schedule for those.
func TestBusyRetryAfterIsScheduled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		// The bubble's clock is frozen; ref replays what each schedule gives.
		b.srv.cfg.Admission.SessionSchedule = wscarrier.NewSchedule(nil, 1)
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

// A first request refused because too many sessions started lately is told
// when the earliest of them can no longer be replayed, and a session can
// start.
func TestUsedIDsFullRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		b.srv.mu.Lock()
		b.srv.used = newUsedIDs(1, time.Now())
		b.srv.used.add("an earlier session", time.Now().Add(20*time.Second))
		b.srv.mu.Unlock()
		rec := b.post(t, s, ackParams{limit: DefaultWindow}.frame())
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "21" {
			t.Fatalf("with the used-ID set full: %d, Retry-After %q; want 503, 21", rec.Code, rec.Header().Get("Retry-After"))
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
