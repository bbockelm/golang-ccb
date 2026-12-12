package httpcarrier

import (
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/carrier"
)

// yamuxConfig mirrors transport/carrier's: the write timeout, which is also how
// long a keepalive ping waits for its answer, is no longer than the interval.
func yamuxConfig(keepalive time.Duration) *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	c.KeepAliveInterval = keepalive
	if c.ConnectionWriteTimeout > keepalive {
		c.ConnectionWriteTimeout = keepalive
	}
	return c
}

// keepaliveScale shrinks the production timings by a constant factor, keeping
// their ratios: a 25 s hold and a 1 s buffering threshold against yamux's
// keepalive and ping wait, and the stall bound derived from them as htc-ccb
// derives it.
const keepaliveScale = 5

// Through a proxy that buffers responses, downstream bytes wait for the poll
// they ride in to end. A keepalive ping answered inside a full streamed hold
// would outlive its ping wait and kill the session. A streamed poll that
// delivers nothing for half the ping wait is dropped for buffered mode, where
// responses end as soon as there is data, so the session survives -- through
// the first polls of a session, through every later return to streaming, and
// with a keepalive short enough that the ping wait is the keepalive itself.
func TestYamuxKeepaliveSurvivesABufferingPath(t *testing.T) {
	for _, tc := range []struct {
		name      string
		keepalive time.Duration // production value; the ping wait is min(this, 10 s)
		retry     time.Duration // the return to streaming, scaled; 0 keeps the default
		run       time.Duration // how long to watch, scaled
	}{
		{"keepalive 10s", 10 * time.Second, 0, 15 * time.Second},
		{"keepalive 20s with returns to streaming", 20 * time.Second, 3 * time.Second, 45 * time.Second},
		{"keepalive 5s", 5 * time.Second, 0, 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := startServer(t, serverOpts{tls: true})
			proxy, siteTLS := interceptingProxy(t, ts, proxytest.HTTPOptions{Buffer: true})
			c := dial(t, ts, DialConfig{
				TLS:             siteTLS,
				Proxy:           proxy.ProxyFunc(),
				Hold:            DefaultHold / keepaliveScale,
				MaxStall:        carrier.PingWait(tc.keepalive) / 2 / keepaliveScale,
				bufferDetectMin: bufferDetectMin / keepaliveScale,
				bufferedRetry:   tc.retry,
			})
			sc := ts.accept(t)
			cfg := yamuxConfig(tc.keepalive / keepaliveScale)
			cfg.ConnectionWriteTimeout = carrier.PingWait(tc.keepalive) / keepaliveScale
			cs, err := yamux.Client(c, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cs.Close() }()
			ss, err := yamux.Server(sc, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ss.Close() }()
			began := time.Now()
			select {
			case <-cs.CloseChan():
				t.Fatalf("the client's yamux session died after %s: a keepalive answer waited out its ping", time.Since(began).Round(100*time.Millisecond))
			case <-ss.CloseChan():
				t.Fatalf("the broker's yamux session died after %s", time.Since(began).Round(100*time.Millisecond))
			case <-time.After(tc.run):
			}
			if cl := asClient(t, c); !cl.buffered.Load() && cl.stalls.Load() == 0 {
				t.Error("the client never noticed the path buffers")
			}
		})
	}
}

// A path can start holding responses back in the middle of a session -- a
// different member of a proxy pool, a route change. The next streamed poll
// stalls, the client drops it for buffered mode, and no keepalive answer waits
// past its ping.
func TestPathThatStartsBufferingMidSession(t *testing.T) {
	const keepalive = 20 * time.Second
	ts := startServer(t, serverOpts{})
	front := proxytest.StartHTTP(t, proxytest.HTTPOptions{Buffer: true})
	var buffering atomic.Bool
	proxyFn := func(r *http.Request) (*url.URL, error) {
		if buffering.Load() {
			return front.ProxyFunc()(r)
		}
		return nil, nil
	}
	c := dial(t, ts, DialConfig{
		Proxy:           proxyFn,
		Hold:            DefaultHold / keepaliveScale,
		MaxStall:        carrier.PingWait(keepalive) / 2 / keepaliveScale,
		bufferDetectMin: bufferDetectMin / keepaliveScale,
	})
	sc := ts.accept(t)
	cl := asClient(t, c)
	cfg := yamuxConfig(keepalive / keepaliveScale)
	cfg.ConnectionWriteTimeout = carrier.PingWait(keepalive) / keepaliveScale
	cs, err := yamux.Client(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	ss, err := yamux.Server(sc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Streaming at first: a couple of full holds pass with no stall.
	before := ts.requests.Load()
	eventually(t, 20*time.Second, "two held polls on the direct path", func() bool { return ts.requests.Load() >= before+2 })
	if cl.buffered.Load() || cl.stalls.Load() != 0 {
		t.Fatal("a path that streams was taken for one that buffers")
	}

	buffering.Store(true)
	cl.ownTr.CloseIdleConnections()
	began := time.Now()
	select {
	case <-cs.CloseChan():
		t.Fatalf("the client's yamux session died %s after the path began buffering", time.Since(began).Round(100*time.Millisecond))
	case <-ss.CloseChan():
		t.Fatalf("the broker's yamux session died %s after the path began buffering", time.Since(began).Round(100*time.Millisecond))
	case <-time.After(30 * time.Second):
	}
	if !cl.buffered.Load() {
		t.Error("the client never noticed the path began buffering")
	}
}

// A bulk download through a path that buffers every response: each poll fills
// its 4 MiB cap at once, so the responses come back quickly whole and look
// prompt. Once the bulk stops, small downstream writes -- what a keepalive
// answer is -- must still arrive within the stall bound, not a hold.
func TestIdleBytesAfterABulkDownloadOnABufferingPath(t *testing.T) {
	const window = 8 << 20
	hold := DefaultHold / keepaliveScale
	maxStall := DefaultMaxStall / keepaliveScale
	ts := startServer(t, serverOpts{tls: true, window: window})
	proxy, siteTLS := interceptingProxy(t, ts, proxytest.HTTPOptions{Buffer: true})
	c := dial(t, ts, DialConfig{
		TLS: siteTLS, Proxy: proxy.ProxyFunc(), Window: window, Token: "x",
		Hold: hold, MaxStall: maxStall, bufferDetectMin: bufferDetectMin / keepaliveScale,
		bufferedRetry: 2 * time.Second, // keep returning to streaming during the test
	})
	sc := ts.accept(t)

	marker := make(chan struct{}, 16)
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, err := c.Read(b)
			if n > 0 && b[n-1] == 0xff {
				marker <- struct{}{}
			}
			if err != nil {
				return
			}
		}
	}()
	// Bulk for a while, ending with a marker byte.
	buf := make([]byte, 256<<10)
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		if _, err := sc.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sc.Write([]byte{0xff}); err != nil {
		t.Fatal(err)
	}
	<-marker

	var worst time.Duration
	for range 6 {
		start := time.Now()
		if _, err := sc.Write([]byte{0xff}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-marker:
		case <-time.After(3 * hold):
			t.Fatal("a small write never arrived")
		}
		worst = max(worst, time.Since(start))
		time.Sleep(700 * time.Millisecond) // spread the writes across poll phases
	}
	if limit := maxStall + time.Second; worst > limit {
		t.Fatalf("after a bulk download through a buffering proxy, a small write took up to %s to arrive; want under %s (the hold is %s)", worst.Round(10*time.Millisecond), limit, hold)
	}
	t.Logf("worst small-write latency %s", worst.Round(10*time.Millisecond))
}

// delayTransport adds a fixed delay before each request is sent, standing in
// for a round trip through a distant or slow proxy.
type delayTransport struct {
	base  http.RoundTripper
	delay time.Duration
	n     atomic.Int64
}

func (d *delayTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	d.n.Add(1)
	t := time.NewTimer(d.delay)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	return d.base.RoundTrip(r)
}

// A first byte slower than a second -- a long round trip through a distant
// proxy -- is not mistaken for buffering, and polls keep the configured hold.
func TestSlowFirstByteKeepsTheFullHold(t *testing.T) {
	const hold = 10 * time.Second
	ts := startServer(t, serverOpts{})
	dt := &delayTransport{base: &http.Transport{}, delay: 1200 * time.Millisecond}
	c := dial(t, ts, DialConfig{Transport: dt, Hold: hold})
	_ = ts.accept(t)
	cl := asClient(t, c)
	time.Sleep(hold + 2*time.Second) // observe one full hold
	// The SYN, the first poll, and at most the second.
	if n := dt.n.Load(); n > 3 || cl.buffered.Load() {
		t.Fatalf("on a streaming path with a 1.2 s round trip: %d requests in %s, buffered=%v; want at most 3 and streaming", n, hold+2*time.Second, cl.buffered.Load())
	}
}
