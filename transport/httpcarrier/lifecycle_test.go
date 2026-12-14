package httpcarrier

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Data written before Close still reaches the peer, with EOF after it, even
// when the peer's window holds it back at the moment of Close: the client keeps
// polling after Close, which is how it hears the window open.
func TestCloseDeliversDataHeldBackByTheWindow(t *testing.T) {
	const window = 64 << 10
	ts := startServer(t, serverOpts{window: window})
	c := dial(t, ts, DialConfig{Window: window, Hold: time.Second})
	sc := ts.accept(t)

	payload := randomBytes(21, 2*window)
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = c.Close()
	// The scenario: a reader that starts late, after the poll held at Close
	// has ended, but well inside the 5 s closing grace.
	time.Sleep(1500 * time.Millisecond)
	_ = sc.SetReadDeadline(time.Now().Add(8 * time.Second))
	got, err := io.ReadAll(sc)
	if err != nil {
		t.Fatalf("server read %d of %d bytes, then %v; want all of them and EOF", len(got), len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("server read %d bytes, differing from the %d written", len(got), len(payload))
	}
}

// The broker side closes a pipe it had stopped reading, its receive buffer
// full, and the client then closes too. Closing discards the unread data and
// opens the window, so the client's remaining data and FIN go out and the
// session and its admission slot end promptly, as a WebSocket's do.
func TestSessionEndsWhenBothCloseWithUnreadData(t *testing.T) {
	const window = 64 << 10
	ts := startServer(t, serverOpts{window: window})
	c := dial(t, ts, DialConfig{Window: window, Hold: time.Second})
	sc := ts.accept(t)
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(randomBytes(51, window+1000)); err != nil {
		t.Fatal(err)
	}
	_ = sc.Close()
	_ = c.Close()
	eventually(t, 10*time.Second, "the session and its slot to go", func() bool {
		return ts.srv.Sessions() == 0 && ts.held.Load() == 0
	})
}

// One-way bulk transfers with a small window, where the reader's window
// updates -- the client's standalone ACK upstream, the broker's ACK inside a
// held poll downstream -- are the only thing that moves the writer. With a hold
// much longer than the transfer should take, a missing or late window update
// shows up as a stall of one hold per window.
func TestOneWayTransfersAreNotPacedByTheHold(t *testing.T) {
	const window = 64 << 10
	const hold = 5 * time.Second
	payload := randomBytes(31, 2<<20)
	for _, dir := range []string{"downstream", "upstream"} {
		t.Run(dir, func(t *testing.T) {
			ts := startServer(t, serverOpts{window: window})
			c := dial(t, ts, DialConfig{Window: window, Hold: hold})
			sc := ts.accept(t)
			w, r := sc, c
			if dir == "upstream" {
				w, r = c, sc
			}
			start := time.Now()
			go func() { _, _ = w.Write(payload) }()
			got := make([]byte, len(payload))
			_ = r.SetReadDeadline(time.Now().Add(60 * time.Second))
			if _, err := io.ReadFull(r, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("bytes differ")
			}
			if d := time.Since(start); d > hold {
				t.Fatalf("%d bytes through a %d-byte window took %s, more than one %s hold", len(payload), window, d.Round(time.Millisecond), hold)
			} else {
				t.Logf("took %s", d.Round(time.Millisecond))
			}
		})
	}
}

// slowTransport delivers response bodies at about rate bytes/second, as a slow
// link does.
type slowTransport struct {
	base http.RoundTripper
	rate int
}

func (s slowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &slowBody{ReadCloser: resp.Body, rate: s.rate}
	return resp, nil
}

type slowBody struct {
	io.ReadCloser
	rate int
}

func (b *slowBody) Read(p []byte) (int, error) {
	if len(p) > 8<<10 {
		p = p[:8<<10]
	}
	n, err := b.ReadCloser.Read(p)
	time.Sleep(time.Duration(n) * time.Second / time.Duration(b.rate))
	return n, err
}

// A bulk download over a link far slower than the 4 MiB response cap can fill
// in a hold: streamed polls end at the hold and the next takes over, and
// frames that arrive count as progress, so the grace period never runs out
// while data is moving. (Grace is lowered to keep the test short.)
func TestSlowLinkBulkDownstreamSurvives(t *testing.T) {
	ts := startServer(t, serverOpts{window: 32 << 20})
	c := dial(t, ts, DialConfig{
		Transport: slowTransport{base: &http.Transport{}, rate: 120 << 10},
		Hold:      time.Second,
		Grace:     10 * time.Second,
		Window:    32 << 20,
	})
	sc := ts.accept(t)
	payload := randomBytes(41, 5<<20)
	go func() { _, _ = sc.Write(payload) }()
	got := make([]byte, len(payload))
	_ = c.SetReadDeadline(time.Now().Add(90 * time.Second))
	start := time.Now()
	n, err := io.ReadFull(c, got)
	if err != nil {
		t.Fatalf("after %s and %d of %d bytes: %v", time.Since(start).Round(time.Second), n, len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the bytes downloaded differ from those sent")
	}
	// Every poll ended cleanly: none ran into a timeout on either side.
	if f := asClient(t, c).failures.Load(); f != 0 {
		t.Errorf("%d exchanges failed during a healthy download", f)
	}
}

// Sessions closed from either end leave no goroutines behind.
func TestNoGoroutineLeakAcrossSessions(t *testing.T) {
	for _, who := range []string{"client-first", "server-first"} {
		t.Run(who, func(t *testing.T) {
			ts := startServer(t, serverOpts{})
			// warm up the server's janitor and the test server
			before := runtime.NumGoroutine()
			for i := range 10 {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				c, err := Dial(ctx, DialConfig{URL: ts.url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				var sc net.Conn
				select {
				case sc = <-ts.conns:
				case <-time.After(10 * time.Second):
					t.Fatal("no accept")
				}
				echo(sc)
				roundTrip(t, c, randomBytes(uint64(i), 10<<10), 10*time.Second)
				if who == "client-first" {
					_ = c.Close()
					_ = sc.Close()
				} else {
					_ = sc.Close()
					_ = c.Close()
				}
			}
			eventually(t, 15*time.Second, "sessions to end", func() bool { return ts.srv.Sessions() == 0 && ts.held.Load() == 0 })
			deadline := time.Now().Add(15 * time.Second)
			for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
			}
			if n := runtime.NumGoroutine(); n > before+2 {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Fatalf("%d goroutines before, %d after 10 sessions\n%s", before, n, buf)
			}
		})
	}
}

// Full duplex bulk with tiny windows, both directions at once, plain and
// lossy: no deadlock, no lost or duplicated bytes.
func TestFullDuplexTinyWindows(t *testing.T) {
	for _, lossySeed := range []uint64{0, 7, 8} {
		t.Run(fmt.Sprint("lossy", lossySeed), func(t *testing.T) {
			const window = 16 << 10
			ts := startServer(t, serverOpts{window: window})
			cfg := DialConfig{Window: window, Hold: time.Second, Grace: 30 * time.Second}
			var lossy *lossyTransport
			if lossySeed != 0 {
				lossy = newLossy(lossySeed)
				cfg.Transport = lossy
			}
			c := dial(t, ts, cfg)
			sc := ts.accept(t)
			if lossy != nil {
				lossy.enabled.Store(true)
				defer lossy.stop(t, c)
			}
			up, down := randomBytes(lossySeed+100, 1<<20), randomBytes(lossySeed+200, 1<<20)
			var wg sync.WaitGroup
			check := func(name string, w, r net.Conn, p []byte) {
				defer wg.Done()
				go func() { _, _ = w.Write(p) }()
				got := make([]byte, len(p))
				_ = r.SetReadDeadline(time.Now().Add(60 * time.Second))
				if _, err := io.ReadFull(r, got); err != nil {
					t.Errorf("%s: %v", name, err)
					return
				}
				if !bytes.Equal(got, p) {
					t.Errorf("%s: bytes differ", name)
				}
			}
			wg.Add(2)
			go check("up", c, sc, up)
			go check("down", sc, c, down)
			wg.Wait()
		})
	}
}

// A broker restart: a few hundred nodes with tokens redial within one round
// trip. Sessions opened with a token are bounded only by the shared session
// limit while they wait for their first request, so none is refused.
func TestReconnectBurstWithTokensIsNotRefused(t *testing.T) {
	ts := startServer(t, serverOpts{verify: func(context.Context, string) (string, error) { return "pilot", nil }})
	go func() {
		for c := range ts.conns {
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c); _ = c.Close() }(c)
		}
	}()
	const nodes = 300
	var refused, other atomic.Int64
	var wg sync.WaitGroup
	var conns sync.Map
	for i := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Every SYN arrives within one 100 ms round trip, spread across it
			// rather than in one instant, which would overflow the loopback
			// listen queue -- a property of the test host, not the carrier.
			time.Sleep(time.Duration(i) * 100 * time.Millisecond / nodes)
			dt := &delayTransport{base: &http.Transport{}, delay: 100 * time.Millisecond}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cfg := DialConfig{URL: ts.url, Token: "pilot-token", Proxy: wscarrier.NoProxy, Transport: dt, Hold: time.Second}
			c, err := Dial(ctx, cfg)
			var se *StatusError
			// Redial a connect the test host's listen queue refused, as the
			// carrier does (see the burst without tokens).
			for attempt := 0; err != nil && !errors.As(err, &se) && attempt < 5; attempt++ {
				time.Sleep(200 * time.Millisecond)
				c, err = Dial(ctx, cfg)
			}
			switch {
			case errors.As(err, &se) && se.StatusCode == http.StatusServiceUnavailable:
				refused.Add(1)
			case err != nil:
				if other.Add(1) <= 3 {
					t.Logf("node %d: %v", i, err)
				}
			default:
				conns.Store(i, c)
			}
		}()
	}
	wg.Wait()
	conns.Range(func(_, c any) bool { _ = c.(net.Conn).Close(); return true })
	if refused.Load() > 0 || other.Load() > 0 {
		t.Errorf("%d of %d nodes with tokens redialling within one round trip were refused (%d other errors)", refused.Load(), nodes, other.Load())
	}
}

// A proxy that passes only the request headers it knows drops the session
// key's header; the key also leads every request's body, so the session works.
func TestThroughAProxyThatDropsUnknownHeaders(t *testing.T) {
	ts := startServer(t, serverOpts{})
	proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{NoConnect: true, DropHeaders: []string{KeyHeader}})
	c := dial(t, ts, DialConfig{Proxy: proxy.ProxyFunc(), Hold: time.Second})
	echo(ts.accept(t))
	roundTrip(t, c, randomBytes(61, 256<<10), 20*time.Second)
}

// A client with a token (8 MiB window) and a broker serving without one
// (1 MiB) still move data both ways, each side within its own window.
func TestMismatchedWindowsStillCarryData(t *testing.T) {
	ln, err := wscarrier.Listen(wscarrier.ListenConfig{
		Addr: "127.0.0.1:0", AllowUnauthenticated: true,
		Mount: func(a wscarrier.Admission) http.Handler { return Handler(ServerConfig{Admission: a}) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{URL: "http://" + ln.Addr().String() + wscarrier.DefaultPath, Token: "unchecked", Proxy: wscarrier.NoProxy, Hold: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	sc := <-accepted
	defer func() { _ = sc.Close() }()
	echo(sc)
	roundTrip(t, c, randomBytes(77, 6<<20), 30*time.Second)
}

// A broker restart: 300 nodes without tokens, all from one address (as behind
// a site proxy or an ingress), redial within one round trip. The broker keeps
// nothing for a session until its first request, so none is turned away for
// arriving together, and every one gets in within seconds.
func TestReconnectBurstWithoutTokensGetsIn(t *testing.T) {
	ts := startServer(t, serverOpts{})
	go func() {
		for c := range ts.conns {
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c); _ = c.Close() }(c)
		}
	}()
	const nodes = 300
	var failed atomic.Int64
	var wg sync.WaitGroup
	var conns sync.Map
	start := time.Now()
	for i := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i) * 100 * time.Millisecond / nodes) // see the token burst
			dt := &delayTransport{base: &http.Transport{}, delay: 100 * time.Millisecond}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cfg := DialConfig{URL: ts.url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Transport: dt, Hold: time.Second}
			c, err := Dial(ctx, cfg)
			// A connection the test host's listen queue refused is redialled,
			// as the carrier does after any failed dial; that queue's size is
			// the host's, not the broker's. A refusal from the broker is not.
			var se *StatusError
			for attempt := 0; err != nil && !errors.As(err, &se) && attempt < 5; attempt++ {
				time.Sleep(200 * time.Millisecond)
				c, err = Dial(ctx, cfg)
			}
			if err != nil {
				if failed.Add(1) <= 3 {
					t.Logf("node %d: %v", i, err)
				}
				return
			}
			conns.Store(i, c)
		}()
	}
	wg.Wait()
	took := time.Since(start)
	conns.Range(func(_, c any) bool { _ = c.(net.Conn).Close(); return true })
	if failed.Load() > 0 {
		t.Fatalf("%d of %d nodes without tokens failed to get in", failed.Load(), nodes)
	}
	if took > 8*time.Second {
		t.Errorf("all %d nodes got in, but it took %s", nodes, took.Round(100*time.Millisecond))
	}
	t.Logf("%d nodes in %s", nodes, took.Round(100*time.Millisecond))
}

// A client whose first request finds no slot free keeps retrying it, and gets
// in once a slot frees up: the broker made nothing for the refused request,
// so retrying it is the same as sending it for the first time.
func TestClientGetsInOnceASlotFrees(t *testing.T) {
	var full atomic.Bool
	full.Store(true)
	ts := startServer(t, serverOpts{refuse: full.Load})
	c := dial(t, ts, DialConfig{Hold: time.Second})
	before := ts.requests.Load()
	eventually(t, 10*time.Second, "first requests to be refused", func() bool { return ts.requests.Load() >= before+3 })
	if ts.srv.Sessions() != 0 || ts.held.Load() != 0 {
		t.Fatal("a refused first request made a session")
	}
	full.Store(false)
	echo(ts.accept(t))
	roundTrip(t, c, []byte("in at last"), 15*time.Second)
}

// A broker that restarts no longer knows its sessions: the client's pipe ends
// with the broker's 404, and dialling again -- what the carrier does next --
// gets a new session from the restarted broker.
func TestClientRedialsAfterABrokerRestart(t *testing.T) {
	ts := startServer(t, serverOpts{})
	var current atomic.Pointer[Server]
	current.Store(ts.srv)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().ServeHTTP(w, r) }))
	t.Cleanup(front.Close)
	u := "http://" + front.Listener.Addr().String() + wscarrier.DefaultPath

	c := dial(t, ts, DialConfig{URL: u, Hold: time.Second})
	echo(ts.accept(t))
	roundTrip(t, c, []byte("before"), 10*time.Second)

	restarted := Handler(ServerConfig{Admission: wscarrier.Admission{
		Path:    wscarrier.DefaultPath,
		Acquire: func(string) bool { return true },
		Release: func(string) {},
		Deliver: func(ctx context.Context, conn net.Conn) error {
			select {
			case ts.conns <- conn:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Done: ts.done,
	}})
	current.Store(restarted)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusNotFound || !se.FromBroker {
		t.Fatalf("after the broker restarted the pipe ended with %v, want the broker's 404", err)
	}
	c2 := dial(t, ts, DialConfig{URL: u, Hold: time.Second})
	echo(ts.accept(t))
	roundTrip(t, c2, []byte("after"), 10*time.Second)
}

// A first request that finds no slot free is retried after the broker's
// Retry-After rather than on the client's own, quicker backoff.
func TestFirstRequestRetryHonoursRetryAfter(t *testing.T) {
	var full atomic.Bool
	full.Store(true)
	ts := startServer(t, serverOpts{refuse: full.Load})
	_ = dial(t, ts, DialConfig{Hold: time.Second})
	start := ts.requests.Load()
	time.Sleep(1200 * time.Millisecond) // the window being measured
	n := ts.requests.Load() - start
	full.Store(false)
	// Retry-After: 1, with jitter of half either way: the first request and at
	// most two retries. The client's own backoff alone would make five.
	if n > 3 {
		t.Fatalf("%d first requests in 1.2 s against Retry-After: 1; want at most 3", n)
	}
	_ = ts.accept(t)
}

// takeWholeTransport reads each response whole, as a buffering proxy does,
// then hands it on at about rate bytes/second, as a slow link does: the broker
// is done with the response long before the client has it.
type takeWholeTransport struct {
	base http.RoundTripper
	rate int
}

func (s takeWholeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = &slowBody{ReadCloser: io.NopCloser(bytes.NewReader(b)), rate: s.rate}
	return resp, nil
}

// A response that takes longer than a session's idle lifetime to reach the
// client, after the broker has finished sending it, does not end the session:
// the client, still receiving, sends an ACK. (Lifetimes are shortened to keep
// the test short.)
func TestSlowDeliveryOfATakenResponseKeepsTheSession(t *testing.T) {
	ts := startServer(t, serverOpts{window: 32 << 20, expirySlack: 3 * time.Second})
	c := dial(t, ts, DialConfig{
		Transport:        takeWholeTransport{base: &http.Transport{}, rate: 128 << 10},
		Hold:             time.Second,
		Grace:            10 * time.Second,
		Window:           32 << 20,
		receiveKeepalive: time.Second,
	})
	sc := ts.accept(t)
	payload := randomBytes(43, 1<<20) // 8 s at the link's rate; the idle lifetime is 5 s
	go func() { _, _ = sc.Write(payload) }()
	got := make([]byte, len(payload))
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	start := time.Now()
	n, err := io.ReadFull(c, got)
	if err != nil {
		t.Fatalf("after %s and %d of %d bytes: %v", time.Since(start).Round(time.Second), n, len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the bytes downloaded differ from those sent")
	}
	// The session is still there: an exchange after the delivery works.
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write after the delivery: %v", err)
	}
	ping := make([]byte, 4)
	_ = sc.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(sc, ping); err != nil || string(ping) != "ping" {
		t.Fatalf("the broker side read %q, %v after the delivery", ping, err)
	}
}

// The keepalive counts bytes as they arrive, not whole frames: a link so slow
// that one 256 KiB frame takes longer than the idle lifetime still keeps the
// session. (6.4 s a frame here, against a 5 s lifetime.)
func TestKeepaliveCountsBytesNotFrames(t *testing.T) {
	ts := startServer(t, serverOpts{window: 32 << 20, expirySlack: 3 * time.Second})
	c := dial(t, ts, DialConfig{
		Transport:        takeWholeTransport{base: &http.Transport{}, rate: 40 << 10},
		Hold:             time.Second,
		Grace:            10 * time.Second,
		Window:           32 << 20,
		receiveKeepalive: time.Second,
	})
	sc := ts.accept(t)
	payload := randomBytes(44, 512<<10)
	go func() { _, _ = sc.Write(payload) }()
	got := make([]byte, len(payload))
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	start := time.Now()
	n, err := io.ReadFull(c, got)
	if err != nil {
		t.Fatalf("after %s and %d of %d bytes: %v", time.Since(start).Round(time.Second), n, len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the bytes downloaded differ from those sent")
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write after the delivery: %v", err)
	}
	ping := make([]byte, 4)
	_ = sc.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(sc, ping); err != nil || string(ping) != "ping" {
		t.Fatalf("the broker side read %q, %v after the delivery", ping, err)
	}
}

// On a healthy streamed session, where every poll ends within its hold, the
// keepalive adds no requests.
func TestKeepaliveAddsNothingToAHealthySession(t *testing.T) {
	const hold = 2 * time.Second
	count := func(keepalive time.Duration) int64 {
		ts := startServer(t, serverOpts{})
		c := dial(t, ts, DialConfig{Hold: hold, receiveKeepalive: keepalive})
		sc := ts.accept(t)
		go func() { _, _ = io.Copy(io.Discard, c) }()
		before := ts.requests.Load()
		for end := time.Now().Add(5 * hold); time.Now().Before(end); {
			if _, err := sc.Write(make([]byte, 1024)); err != nil {
				t.Errorf("write: %v", err)
				return 0
			}
			time.Sleep(hold / 8) // a trickle of downstream data
		}
		return ts.requests.Load() - before
	}
	var with, without int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); with = count(100 * time.Millisecond) }()
	go func() { defer wg.Done(); without = count(time.Hour) }()
	wg.Wait()
	if with > without+1 {
		t.Fatalf("%d session requests with the keepalive, %d without", with, without)
	}
}
