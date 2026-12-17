package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// fakePath is a network whose WebTransport and WebSocket work or not as the
// test says, under synctest's clock.
type fakePath struct {
	wtErr, wsErr   error
	dials, wsDials []time.Duration // since the start
	start          time.Time

	mu       sync.Mutex // the source asks from a goroutine of its own
	reachErr error
	asks     []time.Duration
}

func (f *fakePath) asked() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asks)
}

func (f *fakePath) source() *webTransportSource {
	f.start = time.Now()
	pipe := func() net.Conn { c, _ := net.Pipe(); return c }
	c := &carrierClient{log: slog.New(slog.DiscardHandler), closed: make(chan struct{})}
	c.wt = &webTransportSource{
		c:       c,
		label:   "wts://broker/x",
		changed: make(chan struct{}, 1),
		dial: func(context.Context) (net.Conn, error) {
			f.dials = append(f.dials, time.Since(f.start))
			if f.wtErr != nil {
				return nil, f.wtErr
			}
			return pipe(), nil
		},
		reach: func(context.Context) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.asks = append(f.asks, time.Since(f.start))
			return f.reachErr
		},
		next: carrier.Dialing("wss://broker/x", func(context.Context) (net.Conn, error) {
			f.wsDials = append(f.wsDials, time.Since(f.start))
			if f.wsErr != nil {
				return nil, f.wsErr
			}
			return pipe(), nil
		}),
	}
	return c.wt
}

func noUDP() error {
	return &wtcarrier.DialError{URL: "wts://broker/x", Stage: wtcarrier.StageHandshake, Err: context.DeadlineExceeded}
}

// TestWebTransportFallbackSchedule follows a node whose UDP is blocked for
// three hours: what it tries, and when.
func TestWebTransportFallbackSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakePath{wtErr: noUDP(), reachErr: noUDP()}
		w := f.source()
		defer close(w.c.closed)
		dial := func() {
			t.Helper()
			if _, err := w.Pipe(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		dial()
		if tr, why, _, falls := w.state(); tr != "websocket" || why == "" || falls != 1 {
			t.Fatalf("state %s, %q, %d", tr, why, falls)
		}
		for range 6 { // dials while it is blocked do not try UDP again
			time.Sleep(30 * time.Minute)
			dial()
		}
		synctest.Wait()
		if len(f.dials) != 1 || len(f.wsDials) != 7 {
			t.Errorf("%d WebTransport dials and %d WebSocket dials; want 1 and 7", len(f.dials), len(f.wsDials))
		}
		// 5, 10, 20, 40, 60, 60 minutes apart, each within a fifth.
		want := wtRetryMin
		var last time.Duration
		asks := f.asked()
		for i, at := range asks {
			if gap := at - last; gap < want-want/5 || gap > want+want/5 {
				t.Errorf("question %d came %s after the one before it, want about %s", i, gap, want)
			}
			last, want = at, min(2*want, wtRetryMax)
		}
		if n := len(asks); n < 4 || n > 6 {
			t.Errorf("asked %d times in three hours: %v", n, asks)
		}

		// UDP works again: the next question notices, and the next pipe is
		// WebTransport. Until then nothing else is dialed.
		f.wtErr = nil
		f.mu.Lock()
		f.reachErr = nil
		f.mu.Unlock()
		time.Sleep(80 * time.Minute)
		synctest.Wait()
		if !w.canReturn() || len(f.dials) != 1 {
			t.Fatalf("can return: %v, after %d dials", w.canReturn(), len(f.dials))
		}
		dial()
		if tr, why, _, _ := w.state(); tr != "webtransport" || why != "" {
			t.Errorf("state %s, %q", tr, why)
		}
		asked := len(f.asked())
		time.Sleep(5 * time.Hour)
		synctest.Wait()
		if len(f.asked()) != asked {
			t.Error("it went on asking after it had returned")
		}
	})
}

// TestWebTransportFlapping: a path that carries a session for a while and then
// breaks is tried less and less often, and afresh once a session has lasted.
func TestWebTransportFlapping(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakePath{}
		w := f.source()
		defer close(w.c.closed)
		for i, tc := range []struct {
			lasts, want time.Duration
		}{{time.Minute, wtRetryMin}, {time.Minute, 2 * wtRetryMin}, {time.Minute, 4 * wtRetryMin}, {wtSettled, wtRetryMin}} {
			if _, err := w.Pipe(t.Context()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(tc.lasts)
			w.down(errors.New("broken"))
			broke := time.Now()
			for !w.canReturn() {
				time.Sleep(time.Second)
				synctest.Wait()
			}
			if gap := time.Since(broke); gap < tc.want-tc.want/5 || gap > tc.want+tc.want/5+time.Second {
				t.Errorf("break %d: UDP tried again after %s, want about %s", i, gap, tc.want)
			}
		}
	})
}

func TestWebTransportFallbackDecision(t *testing.T) {
	refused := &wtcarrier.DialError{Stage: wtcarrier.StageSession, StatusCode: http.StatusServiceUnavailable, FromBroker: true, RetryAfter: 9 * time.Second, Err: errors.New("503")}
	t.Run("the broker's refusal is not a fallback", func(t *testing.T) {
		f := &fakePath{wtErr: refused}
		w := f.source()
		_, err := w.Pipe(t.Context())
		if maxBrokerRetryAfter(err) != 9*time.Second || len(f.wsDials) != 0 {
			t.Errorf("%v, with %d WebSocket dials", err, len(f.wsDials))
		}
	})
	t.Run("a broker that is down is not a UDP failure", func(t *testing.T) {
		f := &fakePath{wtErr: noUDP(), wsErr: errors.New("connection refused")}
		w := f.source()
		for range 2 {
			if _, err := w.Pipe(t.Context()); !errors.Is(err, f.wsErr) || !errors.Is(err, f.wtErr) {
				t.Errorf("got %v", err)
			}
		}
		if tr, _, _, falls := w.state(); tr != "webtransport" || falls != 0 || len(f.dials) != 2 {
			t.Errorf("state %s, %d falls, %d dials", tr, falls, len(f.dials))
		}
	})
	t.Run("no fallback", func(t *testing.T) {
		f := &fakePath{wtErr: noUDP()}
		w := f.source()
		w.next = nil
		if _, err := w.Pipe(t.Context()); !errors.Is(err, f.wtErr) || len(f.wsDials) != 0 {
			t.Errorf("%v, with %d WebSocket dials", err, len(f.wsDials))
		}
	})
	t.Run("a caller that gave up starts nothing", func(t *testing.T) {
		f := &fakePath{wtErr: noUDP()}
		w := f.source()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := w.Pipe(ctx); err == nil || len(f.wsDials) != 0 {
			t.Errorf("%v, with %d WebSocket dials", err, len(f.wsDials))
		}
	})
}

// TestParseWebTransportRef: the scheme parses, and its URL in the other
// carriers' spellings is the same endpoint.
func TestParseWebTransportRef(t *testing.T) {
	const u = "wts://h.example:8443/ccb/tunnel"
	r, ok := parseCarrierRef(u)
	if !ok || r.scheme != "wts" || !r.tls || r.describe() != u || checkBrokerAddr(u) != nil {
		t.Fatalf("%+v, %v", r, ok)
	}
	cc, err := newCarrierClient(r, Config{}, slog.New(slog.DiscardHandler), &carrier.HumanGate{})
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(cc.wsDialConfig().URL, " ", cc.httpDialConfig(pollURL(r.url)).URL, " ", cc.wtDialConfig().URL, " ", webTransportURL(cc.wsDialConfig().URL))
	if want := "wss://h.example:8443/ccb/tunnel https://h.example:8443/ccb/tunnel " + u + " " + u; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if PublishableAddress("wts://user:secret@h.example/x") != "wts://h.example" {
		t.Errorf("published as %q", PublishableAddress("wts://user:secret@h.example/x"))
	}
}
