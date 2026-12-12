package httpcarrier

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

func TestEchoPlainAndTLS(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts serverOpts
	}{
		{"http", serverOpts{}},
		{"https", serverOpts{tls: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := startServer(t, tc.opts)
			cfg := DialConfig{}
			if tc.opts.tls {
				cfg.TLS = ts.clientTLS()
			}
			c := dial(t, ts, cfg)
			echo(ts.accept(t))
			roundTrip(t, c, randomBytes(1, 3<<20), 30*time.Second)
		})
	}
}

// The client offers HTTP/2, and over it the poll and the sender are two
// streams on one connection. Nothing in the carrier may assume HTTP/1.1.
func TestEchoOverHTTP2(t *testing.T) {
	ts := startServer(t, serverOpts{tls: true, h2: true})
	c := dial(t, ts, DialConfig{TLS: ts.clientTLS()})
	echo(ts.accept(t))
	roundTrip(t, c, randomBytes(2, 2<<20), 30*time.Second)
	if _, ok := ts.protos.Load("HTTP/2.0"); !ok {
		var seen []string
		ts.protos.Range(func(k, _ any) bool { seen = append(seen, k.(string)); return true })
		t.Fatalf("no request arrived over HTTP/2; saw %v", seen)
	}
}

func TestTokenIsCheckedOnTheSYN(t *testing.T) {
	verify := func(_ context.Context, tok string) (string, error) {
		if tok == "good" {
			return "pilot", nil
		}
		return "", errors.New("bad token")
	}
	ts := startServer(t, serverOpts{tls: true, verify: verify})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Dial(ctx, DialConfig{URL: ts.url, Token: "bad", TLS: ts.clientTLS(), Proxy: wscarrier.NoProxy})
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized || !se.FromBroker {
		t.Fatalf("a bad token: got %v, want a 401 from the broker", err)
	}
	if !strings.Contains(err.Error(), "unauthorized") {
		t.Errorf("the error does not say unauthorized: %v", err)
	}
	if ts.held.Load() != 0 {
		t.Errorf("a refused SYN took a session slot")
	}

	c := dial(t, ts, DialConfig{Token: "good", TLS: ts.clientTLS()})
	echo(ts.accept(t))
	roundTrip(t, c, []byte("hello"), 10*time.Second)
}

// lossyTransport injects the failures a proxied path produces into a client's
// exchanges, at random from a seed: requests that never arrive, answers that
// are lost after the server acted on the request, responses cut off part way,
// stale copies of earlier requests arriving late (a duplicate, and a reorder),
// and delays.
type lossyTransport struct {
	base    http.RoundTripper
	enabled atomic.Bool

	mu      sync.Mutex
	rng     *rand.Rand
	actions map[string]int
	replays sync.WaitGroup
}

var errInjected = fmt.Errorf("injected failure: %w", syscall.ECONNRESET)

func newLossy(seed uint64) *lossyTransport {
	return &lossyTransport{
		base:    &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8},
		rng:     rand.New(rand.NewPCG(seed, 99)),
		actions: map[string]int{},
	}
}

func (l *lossyTransport) pick() (string, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.rng.IntN(100)
	var a string
	switch {
	case r < 50:
		a = "pass"
	case r < 60:
		a = "drop-request"
	case r < 70:
		a = "drop-response"
	case r < 80:
		a = "cut-body"
	case r < 92:
		a = "replay"
	default:
		a = "delay"
	}
	l.actions[a]++
	return a, l.rng.IntN(4096)
}

func (l *lossyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !l.enabled.Load() {
		return l.base.RoundTrip(req)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(body))
	action, n := l.pick()
	switch action {
	case "drop-request":
		return nil, errInjected
	case "drop-response":
		resp, err := l.base.RoundTrip(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		return nil, errInjected
	case "cut-body":
		resp, err := l.base.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		resp.Body = &cutBody{rc: resp.Body, left: n}
		return resp, nil
	case "replay":
		l.replays.Add(1)
		u, hdr := req.URL.String(), req.Header.Clone()
		go func() {
			defer l.replays.Done()
			time.Sleep(time.Duration(n%300) * time.Millisecond) // arrive late
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r2, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
			r2.Header = hdr
			if resp, err := l.base.RoundTrip(r2); err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
	case "delay":
		time.Sleep(time.Duration(n%100) * time.Millisecond)
	}
	return l.base.RoundTrip(req)
}

// stop ends injection, closes c, and waits for the client's loops and then for
// any late replays still in flight. Only once the loops have stopped can no new
// replay start, which is what makes waiting for the replays sound.
func (l *lossyTransport) stop(t *testing.T, c net.Conn) {
	t.Helper()
	l.enabled.Store(false)
	_ = c.Close()
	asClient(t, c).wg.Wait()
	l.replays.Wait()
}

// cutBody fails like a reset connection after left bytes.
type cutBody struct {
	rc   io.ReadCloser
	left int
}

func (b *cutBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errInjected
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= n
	return n, err
}

func (b *cutBody) Close() error { return b.rc.Close() }

// TestReliabilityUnderInjectedFailures is the property the carrier rests on:
// whatever the path does to individual exchanges -- drops them before or
// after the server acts, cuts responses off mid-stream, delivers stale
// duplicates late -- the byte stream that comes out is exactly the one that
// went in, in both directions. Small windows make retransmission and flow
// control interact.
func TestReliabilityUnderInjectedFailures(t *testing.T) {
	for _, tc := range []struct {
		seed   uint64
		window int
		size   int
	}{
		{1, 0, 1 << 20},
		{2, 0, 1 << 20},
		{3, 64 << 10, 512 << 10},
		{4, 64 << 10, 512 << 10},
		{5, 16 << 10, 256 << 10},
	} {
		t.Run(fmt.Sprintf("seed%d-window%d", tc.seed, tc.window), func(t *testing.T) {
			ts := startServer(t, serverOpts{window: tc.window})
			lossy := newLossy(tc.seed)
			c := dial(t, ts, DialConfig{Transport: lossy, Window: tc.window, Hold: time.Second, Grace: 30 * time.Second})
			echo(ts.accept(t))
			lossy.enabled.Store(true)
			// One bulk transfer, then many small exchanges in lockstep, so the
			// faults land on every kind of request many times over.
			roundTrip(t, c, randomBytes(tc.seed, tc.size), 90*time.Second)
			for i := range 60 {
				roundTrip(t, c, randomBytes(tc.seed+uint64(i)<<8, 1+i*97), 30*time.Second)
			}
			lossy.enabled.Store(false)
			lossy.mu.Lock()
			t.Logf("injected: %v", lossy.actions)
			faults := len(lossy.actions)
			lossy.mu.Unlock()
			if faults < 6 {
				t.Errorf("only %d kinds of fault were injected; the test exercised too little", faults)
			}
			lossy.stop(t, c)
		})
	}
}

// Write blocks once the window is full -- this side's buffer of unacknowledged
// data and the peer's receive buffer both -- and unblocks as the peer reads.
func TestWindowBlocksAndUnblocks(t *testing.T) {
	const window = 64 << 10
	ts := startServer(t, serverOpts{window: window})
	c := dial(t, ts, DialConfig{Window: window, Hold: time.Second})
	sc := ts.accept(t)
	cl := asClient(t, c)
	sp := sc.(*pipe)

	payload := randomBytes(9, 1<<20)
	done := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		done <- err
	}()
	eventually(t, 10*time.Second, "both windows to fill", func() bool {
		cl.mu.Lock()
		sent := len(cl.sbuf)
		cl.mu.Unlock()
		sp.mu.Lock()
		got := len(sp.rbuf)
		sp.mu.Unlock()
		return sent == window && got == window
	})
	select {
	case err := <-done:
		t.Fatalf("Write returned (%v) with the peer's window full and nothing read", err)
	default:
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("reading at the server: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the server read different bytes than were written")
	}
}

// A path that buffers responses is detected from the first streamed response,
// and buffered mode then delivers a burst in one round trip rather than one
// hold time.
func TestBufferingPathIsDetected(t *testing.T) {
	ts := startServer(t, serverOpts{tls: true})
	proxy, siteTLS := interceptingProxy(t, ts, proxytest.HTTPOptions{Buffer: true})
	const hold = 3 * time.Second
	c := dial(t, ts, DialConfig{TLS: siteTLS, Proxy: proxy.ProxyFunc(), Hold: hold})
	sc := ts.accept(t)
	echo(sc)
	cl := asClient(t, c)
	eventually(t, 3*hold, "the client to notice buffering", cl.buffered.Load)

	start := time.Now()
	roundTrip(t, c, []byte("ping"), 10*time.Second)
	if d := time.Since(start); d > hold/2 {
		t.Errorf("an echo through the buffering path took %s in buffered mode; want well under the %s hold", d, hold)
	}
	if len(proxy.Connects()) == 0 {
		t.Error("the carrier did not go through the proxy")
	}
}

func TestStreamingPathIsNotMistakenForBuffering(t *testing.T) {
	ts := startServer(t, serverOpts{})
	c := dial(t, ts, DialConfig{Hold: time.Second + 200*time.Millisecond})
	_ = ts.accept(t)
	cl := asClient(t, c)
	before := ts.requests.Load()
	eventually(t, 15*time.Second, "three held polls to complete", func() bool { return ts.requests.Load() >= before+3 })
	if cl.buffered.Load() {
		t.Fatal("a path that streams was judged to buffer")
	}
}

// After bufferedRetry the client tries streaming again, so a path that stops
// buffering is picked up.
func TestBufferedModeRetriesStreaming(t *testing.T) {
	ts := startServer(t, serverOpts{})
	var buffering atomic.Bool
	buffering.Store(true)
	front := proxytest.StartHTTP(t, proxytest.HTTPOptions{Buffer: true})
	direct := wscarrier.NoProxy
	// Route through the buffering proxy until the path "changes".
	proxyFn := func(r *http.Request) (*url.URL, error) {
		if buffering.Load() {
			return front.ProxyFunc()(r)
		}
		return direct(r)
	}
	c := dial(t, ts, DialConfig{Proxy: proxyFn, Hold: 1500 * time.Millisecond, bufferedRetry: 2 * time.Second})
	_ = ts.accept(t)
	cl := asClient(t, c)
	eventually(t, 10*time.Second, "the client to notice buffering", cl.buffered.Load)
	buffering.Store(false)
	cl.ownTr.CloseIdleConnections() // new requests take the new route
	eventually(t, 15*time.Second, "the client to resume streaming", func() bool { return !cl.buffered.Load() })
}

// Held polls that something cuts at a consistent elapsed time teach the client
// to hold for less.
func TestHoldAdaptsToAPathThatCutsHeldPolls(t *testing.T) {
	ts := startServer(t, serverOpts{})
	proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{CutAfter: 1500 * time.Millisecond})
	c := dial(t, ts, DialConfig{Proxy: proxy.ProxyFunc(), Hold: 4 * time.Second})
	echo(ts.accept(t))
	cl := asClient(t, c)
	eventually(t, 20*time.Second, "the hold to drop below the cut", func() bool {
		return time.Duration(cl.hold.Load()) < 1500*time.Millisecond
	})
	roundTrip(t, c, randomBytes(3, 64<<10), 10*time.Second)
}

// A path that fails every request for less than the grace period costs
// nothing but time; one that fails for longer ends the pipe.
func TestOutageWithinAndBeyondGrace(t *testing.T) {
	t.Run("within", func(t *testing.T) {
		ts := startServer(t, serverOpts{})
		proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{})
		c := dial(t, ts, DialConfig{Proxy: proxy.ProxyFunc(), Hold: time.Second, Grace: 10 * time.Second})
		echo(ts.accept(t))
		roundTrip(t, c, []byte("before"), 10*time.Second)
		proxy.SetOutage(true)
		before, _, _, _ := proxy.Stats()
		eventually(t, 10*time.Second, "requests to fail during the outage", func() bool {
			n, _, _, _ := proxy.Stats()
			return n >= before+3
		})
		proxy.SetOutage(false)
		roundTrip(t, c, []byte("after"), 10*time.Second)
	})
	t.Run("beyond", func(t *testing.T) {
		ts := startServer(t, serverOpts{})
		proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{})
		c := dial(t, ts, DialConfig{Proxy: proxy.ProxyFunc(), Hold: time.Second, Grace: 2 * time.Second})
		_ = ts.accept(t)
		proxy.SetOutage(true)
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
		_, err := c.Read(make([]byte, 1))
		if err == nil || !strings.Contains(err.Error(), "no exchange") {
			t.Fatalf("Read during a long outage: %v, want the grace period's failure", err)
		}
	})
}

// A session the broker removes ends the pipe at once: the held poll carries
// the reason, and any later request gets a 404. Neither is retried.
func TestUnknownSessionEndsThePipe(t *testing.T) {
	ts := startServer(t, serverOpts{})
	c := dial(t, ts, DialConfig{Hold: time.Second})
	_ = ts.accept(t)
	cl := asClient(t, c)
	id := cl.sessURL[strings.LastIndex(cl.sessURL, "/")+1:]
	ts.srv.remove(ts.srv.lookup(id), errors.New("test removed it"))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var se *StatusError
	got404 := errors.As(err, &se) && se.StatusCode == http.StatusNotFound
	gotReason := err != nil && strings.Contains(err.Error(), "test removed it")
	if !got404 && !gotReason {
		t.Fatalf("Read after the session vanished: %v, want the broker's reason or a 404", err)
	}
}

// Closing either end reaches the other as EOF, and the server's session and
// its admission slot go away.
func TestCloseEndsTheSession(t *testing.T) {
	t.Run("client closes", func(t *testing.T) {
		ts := startServer(t, serverOpts{})
		c := dial(t, ts, DialConfig{Hold: time.Second})
		sc := ts.accept(t)
		if _, err := c.Write([]byte("last words")); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		got, err := io.ReadAll(sc)
		if err != nil || string(got) != "last words" {
			t.Fatalf("server read %q, %v; want the data and then EOF", got, err)
		}
		_ = sc.Close()
		eventually(t, 5*time.Second, "the session to end", func() bool { return ts.srv.Sessions() == 0 && ts.held.Load() == 0 })
	})
	t.Run("server closes", func(t *testing.T) {
		ts := startServer(t, serverOpts{})
		c := dial(t, ts, DialConfig{Hold: time.Second})
		sc := ts.accept(t)
		if _, err := sc.Write([]byte("goodbye")); err != nil {
			t.Fatal(err)
		}
		_ = sc.Close()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "goodbye" {
			t.Fatalf("client read %q, %v; want the data and then EOF", got, err)
		}
		_ = c.Close()
		eventually(t, 5*time.Second, "the session to end", func() bool { return ts.srv.Sessions() == 0 && ts.held.Load() == 0 })
	})
}

// http:// through a proxy would hand the token to the proxy in the clear.
func TestPlaintextThroughAProxyRefusesATokenButNotNone(t *testing.T) {
	proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{NoConnect: true})
	cfg := DialConfig{URL: "http://broker.example/ccb/tunnel", Token: "secret", Proxy: proxy.ProxyFunc()}
	if _, err := cfg.ResolvedProxy(); err == nil || !strings.Contains(err.Error(), "in the clear") {
		t.Fatalf("ResolvedProxy with a token over http:// via a proxy: %v, want a refusal", err)
	}
	cfg.Token, cfg.Unauthenticated = "", true
	if u, err := cfg.ResolvedProxy(); err != nil || u == nil {
		t.Fatalf("ResolvedProxy with no token: %v, %v; want the proxy", u, err)
	}
}

// A forward proxy with no CONNECT is the one route this carrier opens that a
// WebSocket cannot take.
func TestThroughAForwardProxyWithNoCONNECT(t *testing.T) {
	ts := startServer(t, serverOpts{})
	proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{NoConnect: true})
	c := dial(t, ts, DialConfig{Proxy: proxy.ProxyFunc(), Hold: time.Second})
	echo(ts.accept(t))
	roundTrip(t, c, randomBytes(4, 256<<10), 20*time.Second)
	if _, fwd, _, _ := proxy.Stats(); fwd == 0 {
		t.Fatal("no request went through the proxy")
	}
}

// Every Nth request reset, before or after the broker answered: the stream
// still arrives intact.
func TestThroughAResettingProxy(t *testing.T) {
	ts := startServer(t, serverOpts{tls: true})
	proxy, siteTLS := interceptingProxy(t, ts, proxytest.HTTPOptions{ResetEvery: 3})
	c := dial(t, ts, DialConfig{TLS: siteTLS, Proxy: proxy.ProxyFunc(), Hold: time.Second})
	echo(ts.accept(t))
	roundTrip(t, c, randomBytes(5, 1<<20), 60*time.Second)
	if _, _, resets, _ := proxy.Stats(); resets == 0 {
		t.Fatal("the proxy reset nothing")
	}
}

func TestProbeReportsStreamingAndBuffering(t *testing.T) {
	ts := startServer(t, serverOpts{tls: true})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res := Probe(ctx, DialConfig{URL: ts.url, Unauthenticated: true, TLS: ts.clientTLS(), Proxy: wscarrier.NoProxy})
	t.Log("\n" + res.String())
	if err := res.Err(); err != nil {
		t.Fatalf("probe of a direct path: %v", err)
	}
	st := stage(t, res, StageStreaming)
	if st.Warning || st.Err != nil {
		t.Fatalf("a direct path reported %+v at the streaming stage", st)
	}

	proxy, siteTLS := interceptingProxy(t, ts, proxytest.HTTPOptions{Buffer: true})
	res = Probe(ctx, DialConfig{URL: ts.url, Unauthenticated: true, TLS: siteTLS, Proxy: proxy.ProxyFunc()})
	t.Log("\n" + res.String())
	if err := res.Err(); err != nil {
		t.Fatalf("probe through a buffering proxy failed rather than warned: %v", err)
	}
	if st := stage(t, res, StageStreaming); !st.Warning {
		t.Fatalf("a buffering path was not reported as a warning: %+v", st)
	}
	// Each probe ended its session with a FIN; the pipe above sees EOF and
	// closes, which is what lets the session go.
	for range 2 {
		c := ts.accept(t)
		if _, err := io.ReadAll(c); err != nil {
			t.Fatalf("a probe session did not end in EOF: %v", err)
		}
		_ = c.Close()
	}
	eventually(t, 5*time.Second, "the probe's sessions to end", func() bool { return ts.srv.Sessions() == 0 })
}

func TestProbeNamesAnIntermediarysRefusal(t *testing.T) {
	ts := startServer(t, serverOpts{tls: true})
	proxy, siteTLS := interceptingProxy(t, ts, proxytest.HTTPOptions{})
	proxy.SetOutage(true)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res := Probe(ctx, DialConfig{URL: ts.url, Unauthenticated: true, TLS: siteTLS, Proxy: proxy.ProxyFunc()})
	t.Log("\n" + res.String())
	st := stage(t, res, StageSession)
	if st.Err == nil || !strings.Contains(st.Err.Error(), "not the broker") {
		t.Fatalf("session stage %+v; want a failure naming something other than the broker", st)
	}
}

func stage(t *testing.T, res wscarrier.ProbeResult, name wscarrier.Stage) wscarrier.StageResult {
	t.Helper()
	for _, st := range res.Stages {
		if st.Stage == name {
			return st
		}
	}
	t.Fatalf("no %s stage in the report", name)
	return wscarrier.StageResult{}
}

var _ net.Conn = (*client)(nil)

// rawFirstByte sends a POST to path on addr with headers only, declaring a body
// of declared bytes and withholding all but prefix, and reports how long the
// first line of the answer took (or wait if none came).
func rawFirstByte(t *testing.T, addr, path string, hdr map[string]string, declared int, prefix []byte, wait time.Duration) (time.Duration, string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n", path, addr, declared)
	for k, v := range hdr {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n")
	start := time.Now()
	if _, err := io.WriteString(c, b.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(prefix); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return wait, "(no answer)"
	}
	return time.Since(start), strings.TrimSpace(line)
}

// Without the key in the header, the broker reads only the leading KEY frame
// before answering, for any session ID, so a live session and an unknown one
// answer alike: both wait for that frame, and given a wrong one both answer
// 404 without reading the rest of the body.
func TestUnknownAndLiveSessionsAnswerAlike(t *testing.T) {
	ts := startServer(t, serverOpts{})
	c := dial(t, ts, DialConfig{Hold: time.Second})
	_ = ts.accept(t)
	cl := asClient(t, c)
	live := cl.sessURL[strings.Index(cl.sessURL, wscarrier.DefaultPath):]
	unknown := wscarrier.DefaultPath + "/" + strings.Repeat("ab", 16)
	addr := ts.hs.Listener.Addr().String()
	bad := map[string]string{KeyHeader: strings.Repeat("0", 64)}

	// The body withheld entirely: neither answers.
	dU, aU := rawFirstByte(t, addr, unknown, bad, 512<<10, nil, time.Second)
	dL, aL := rawFirstByte(t, addr, live, bad, 512<<10, nil, time.Second)
	if (dU < time.Second) != (dL < time.Second) {
		t.Errorf("with the body withheld: unknown %q after %s, live %q after %s", aU, dU, aL, dL)
	}
	// A wrong KEY frame, and the rest withheld: both answer 404 at once.
	wrongKey := (&frame.Frame{Type: frame.KEY, Payload: make([]byte, sessionKeyLen)}).AppendTo(nil)
	for _, path := range []string{unknown, live} {
		d, a := rawFirstByte(t, addr, path, nil, 512<<10, wrongKey, 5*time.Second)
		if d >= 5*time.Second || !strings.Contains(a, "404") {
			t.Errorf("%s with a wrong KEY frame and the rest withheld: %q after %s; want a 404 at once", path, a, d.Round(time.Millisecond))
		}
	}
}
