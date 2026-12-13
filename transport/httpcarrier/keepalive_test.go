package httpcarrier

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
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
				MaxStall:        StallBound(carrier.PingWait(tc.keepalive)) / keepaliveScale,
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
		MaxStall:        StallBound(carrier.PingWait(keepalive)) / keepaliveScale,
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

// hiccupFront relays requests to backend, streaming responses, and when armed
// holds one response chunk back for pause: one heartbeat arrives late, as
// after a retransmitted segment or a briefly busy proxy.
type hiccupFront struct {
	backend string
	pause   time.Duration
	armed   atomic.Bool
	fired   atomic.Bool
	tr      *http.Transport
}

func (h *hiccupFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme, out.URL.Host = "http", h.backend
	resp, err := h.tr.RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for k, vs := range resp.Header {
		w.Header()[k] = vs
	}
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	chunks := 0
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			chunks++
			if chunks == 3 && h.armed.Load() && h.fired.CompareAndSwap(false, true) {
				time.Sleep(h.pause)
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

// One late heartbeat on a path that streams drops that poll, as it must, but
// the client is back to streaming soon after rather than for ten minutes.
func TestOneLateHeartbeatBuffersOnlyBriefly(t *testing.T) {
	const keepalive = 2 * time.Second
	ts := startServer(t, serverOpts{})
	h := &hiccupFront{backend: ts.hs.Listener.Addr().String(), pause: 800 * time.Millisecond, tr: &http.Transport{}}
	front := httptest.NewServer(h)
	t.Cleanup(front.Close)
	c := dial(t, ts, DialConfig{URL: "http://" + front.Listener.Addr().String() + wscarrier.DefaultPath,
		MaxStall: StallBound(carrier.PingWait(keepalive)), Hold: 5 * time.Second, stallRetry: 2 * time.Second})
	_ = ts.accept(t)
	cl := asClient(t, c)
	h.armed.Store(true)
	eventually(t, 15*time.Second, "the late heartbeat", h.fired.Load)
	eventually(t, 5*time.Second, "the stall", func() bool { return cl.stalls.Load() == 1 })
	eventually(t, 10*time.Second, "streaming again", func() bool { return !cl.buffered.Load() })
	before := ts.requests.Load()
	eventually(t, 15*time.Second, "two more streamed polls", func() bool { return ts.requests.Load() >= before+2 })
	if cl.buffered.Load() || cl.stalls.Load() != 1 {
		t.Fatalf("after one late heartbeat: buffered=%v, %d stalls; want streaming and the one stall", cl.buffered.Load(), cl.stalls.Load())
	}
}

// Stalls in a row stay in buffered mode longer each time, up to the ten-minute
// retry; a streamed poll that completes starts the count over.
func TestStallBackoffDoublesAndResets(t *testing.T) {
	c := &client{cfg: resolveDial(DialConfig{URL: "https://cm.example.org/ccb/tunnel"}), log: slog.New(slog.DiscardHandler)}
	var got []time.Duration
	for range 7 {
		c.noteStall(time.Second)
		got = append(got, c.bufferedFor)
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("buffered-mode spans after stalls in a row: %v, want %v", got, want)
		}
	}
	c.stallBackoff = 0 // what a completed streamed poll does
	c.noteStall(time.Second)
	if c.bufferedFor != 30*time.Second {
		t.Fatalf("after a streamed poll completed, the next stall buffered for %s, want 30s", c.bufferedFor)
	}
}

// Keepalives over a buffering path with a real round trip in each request, at
// short keepalive settings, in real time: the stall bound leaves room for the
// buffered poll that follows a stall to answer a ping in time.
func TestKeepaliveOverABufferingPathWithARoundTrip(t *testing.T) {
	for _, k := range []time.Duration{time.Second, 2 * time.Second} {
		t.Run(k.String(), func(t *testing.T) {
			t.Parallel()
			ts := startServer(t, serverOpts{})
			front := proxytest.StartHTTP(t, proxytest.HTTPOptions{Buffer: true})
			tr := &delayTransport{base: &http.Transport{Proxy: front.ProxyFunc()}, delay: 100 * time.Millisecond}
			c := dial(t, ts, DialConfig{Transport: tr, MaxStall: StallBound(carrier.PingWait(k)), bufferedRetry: 5 * time.Second, stallRetry: 3 * time.Second})
			sc := ts.accept(t)
			cs, err := yamux.Client(c, yamuxConfig(k))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cs.Close() }()
			ss, err := yamux.Server(sc, yamuxConfig(carrier.DefaultKeepalive)) // as the broker's MuxListener
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ss.Close() }()
			began := time.Now()
			select {
			case <-cs.CloseChan():
				t.Fatalf("keepalive %s: the client's session died after %s (%d stalls)", k, time.Since(began).Round(100*time.Millisecond), asClient(t, c).stalls.Load())
			case <-ss.CloseChan():
				t.Fatalf("keepalive %s: the broker's session died after %s", k, time.Since(began).Round(100*time.Millisecond))
			case <-time.After(20 * time.Second):
			}
		})
	}
}
