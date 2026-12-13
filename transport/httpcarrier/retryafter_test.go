package httpcarrier

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// The wait for a Retry-After is never shorter than it, and at most half as
// long again.
func TestRetryWaitIsAMinimum(t *testing.T) {
	for _, d := range []time.Duration{time.Second, 7 * time.Second, time.Minute} {
		for range 2000 {
			if w := retryWait(d); w < d || w > d+d/2+1 {
				t.Fatalf("retryWait(%v) = %v, want %v to %v", d, w, d, d+d/2)
			}
		}
	}
}

// First requests refused for want of a slot get a Retry-After that grows with
// how many are refused: 1 s at first, one more second per five refusals a
// second over the last ten seconds.
func TestBusyRetryAfterGrows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		b.srv.cfg.Admission.Pressure = wscarrier.NewPressure(nil) // the bubble's frozen clock
		b.refuse.Store(true)
		var first, last string
		for i := range 300 {
			rec := b.post(t, b.open(t), ackParams{limit: DefaultWindow}.frame())
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("first request %d answered %d, want 503", i, rec.Code)
			}
			if i == 0 {
				first = rec.Header().Get("Retry-After")
			}
			last = rec.Header().Get("Retry-After")
		}
		if first != "1" || last != "7" {
			t.Fatalf("Retry-After went from %q to %q over 300 refusals in an instant, want 1 to 7", first, last)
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
