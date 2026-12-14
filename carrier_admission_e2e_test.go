package ccbserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// startAdmissionBroker starts an outside broker whose carrier takes no token
// and whose limits apply to loopback, so the test's own pipes are admitted
// and scored as a remote source's would be. It returns the broker and its
// carrier's ws:// URL.
func startAdmissionBroker(t *testing.T, lim Limits, adjust func(*Config)) (*Server, string) {
	t.Helper()
	wsURL, ln := heldCarrier(t, "ws")
	cl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lim.LimitLoopback = true
	cfg := Config{
		PublicAddress:           cl.Addr().String(),
		Security:                claimSec(),
		RequestTimeout:          5 * time.Second,
		CarrierListen:           wsURL,
		CarrierInner:            ln,
		CarrierUnauthenticated:  true,
		OutboundProxy:           true,
		OutboundTargetAllowlist: []string{"127.0.0.1/32"},
		Limits:                  lim,
		Logger:                  slog.New(slog.DiscardHandler),
	}
	if adjust != nil {
		adjust(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, cl) }()
	return srv, wsURL
}

// waitUntil polls cond until it holds or 10 s pass.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// openPipe dials an unauthenticated carrier pipe to url and wraps it in yamux.
func openPipe(t *testing.T, url string) *carrier.MuxDialer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var pipe net.Conn
	var err error
	if u, ok := parseCarrierRef(url); ok && u.scheme == "https" {
		pipe, err = httpcarrier.Dial(ctx, httpcarrier.DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
	} else {
		pipe, err = wscarrier.Dial(ctx, wscarrier.DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	}
	if err != nil {
		t.Fatal(err)
	}
	md, err := carrier.NewMuxDialer(pipe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = md.Close() })
	return md
}

// authorizedPipe opens a pipe to url and authorizes it with an
// authenticated CCB_PROXY_CONNECT handshake over a stream of it.
func authorizedPipe(t *testing.T, url string) *carrier.MuxDialer {
	t.Helper()
	md := openPipe(t, url)
	conn, err := md.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	handshake(t, conn, ccb.CommandProxyConnect)
	return md
}

// sendGarbage opens a stream over md and sends what no CEDAR peer does.
func sendGarbage(t *testing.T, md *carrier.MuxDialer) {
	t.Helper()
	st, err := md.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
}

// Through a real broker, over both carriers: what a pipe not yet authorized
// sends over its streams is scored against the address it came from; once a
// pipe from that address is authorized the address is vouched for, and what
// an authorized pipe's streams send is not scored against it.
func TestCarrierPipeOutcomesScoreTheSource(t *testing.T) {
	for _, scheme := range []string{"ws", "https"} {
		t.Run(scheme, func(t *testing.T) {
			srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) { c.anyIdentityVouches = true })
			url := wsURL
			if scheme == "https" {
				url = pollURL(wsURL)
			}
			lm := srv.limits
			const src = "127.0.0.1"

			sendGarbage(t, openPipe(t, url))
			waitUntil(t, "the garbage to be scored", func() bool { return repReasons(lm, src, trackProbe)[reasonNonCEDAR] == 1 })

			authed := authorizedPipe(t, url)
			waitUntil(t, "the source to be vouched for", func() bool { return repVouched(lm, src) })
			sendGarbage(t, authed)
			// Then once more on an unauthorized pipe, which is scored: it is
			// the marker that the authorized pipe's stream has been handled.
			sendGarbage(t, openPipe(t, url))
			waitUntil(t, "the second unauthorized garbage", func() bool { return repReasons(lm, src, trackProbe)[reasonNonCEDAR] >= 2 })
			if n := repReasons(lm, src, trackProbe)[reasonNonCEDAR]; n != 2 {
				t.Fatalf("non-CEDAR scored %d times, want 2 (the authorized pipe's stream is not scored)", n)
			}
		})
	}
}

// A pipe that sends no command within the first-bytes deadline is closed and
// scored as silent; one that does is kept.
func TestCarrierFirstBytesDeadline(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) {
		c.CarrierPipeFirstBytes = 300 * time.Millisecond
	})
	silent := openPipe(t, wsURL)
	waitUntil(t, "the silent pipe to close", silent.Closed)
	if n := repReasons(srv.limits, "127.0.0.1", trackProbe)[reasonSilent]; n != 1 {
		t.Fatalf("silent scored %d times, want 1", n)
	}
}

// A locked-out source is refused at the carrier port, over both carriers,
// with the broker's 503 and the time left on its lockout; the HTTPS dial
// returns it at once rather than retrying within its budget.
func TestCarrierPortRefusesLockedOutSource(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), nil)
	lockOut(t, srv.limits, "127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ban := DefaultProbeLockout.BanTime
	near := func(d time.Duration) bool { return d > ban-time.Minute && d <= ban }

	_, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: wsURL, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	var de *wscarrier.DialError
	if !errors.As(err, &de) || de.StatusCode != http.StatusServiceUnavailable || !de.FromBroker {
		t.Fatalf("WebSocket dial = %v, want the broker's 503", err)
	}
	if !near(de.BrokerRetryAfter()) {
		t.Fatalf("WebSocket dial: Retry-After %v, want the lockout's %v", de.BrokerRetryAfter(), ban)
	}
	start := time.Now()
	_, err = httpcarrier.Dial(ctx, httpcarrier.DialConfig{URL: pollURL(wsURL), Unauthenticated: true, Proxy: wscarrier.NoProxy})
	var se *httpcarrier.StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusServiceUnavailable || !se.FromBroker {
		t.Fatalf("HTTPS dial = %v, want the broker's 503", err)
	}
	if !near(se.BrokerRetryAfter()) {
		t.Fatalf("HTTPS dial: Retry-After %v, want the lockout's %v", se.BrokerRetryAfter(), ban)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the HTTPS dial took %v; a Retry-After past its budget should end it at once", d)
	}
}

// With a token required, a refused token scores on the source's auth track.
func TestCarrierPortScoresRefusedTokens(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) {
		c.CarrierUnauthenticated = false
		c.CarrierTokenVerify = func(_ context.Context, tok string) (string, error) {
			if tok != "good" {
				return "", errors.New("bad token")
			}
			return "node", nil
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: wsURL, Token: "wrong", Proxy: wscarrier.NoProxy}); err == nil {
		t.Fatal("a bad token was accepted")
	}
	if n := repReasons(srv.limits, "127.0.0.1", trackAuth)[reasonBadToken]; n != 1 {
		t.Fatalf("bad_token scored %d times, want 1", n)
	}
}

// Through a real broker: a pipe not yet authorized holds at most its cap of
// streams, a stream past it is closed at once, and once a command over the
// pipe is authorized further streams are served.
func TestCarrierUnauthorizedStreamCap(t *testing.T) {
	_, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) {
		c.CarrierMaxUnauthorizedStreams = 2
	})
	md := openPipe(t, wsURL)
	idle, err := md.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idle.Close() })
	// The second stream registers, authorizing the pipe; until then a third
	// is refused.
	cmd, err := md.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Close() })
	extra, err := md.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("a third stream on a pipe capped at 2 read %v, want EOF", err)
	}
	_ = extra.Close()
	registerOver(t, cmd)
	for range 3 {
		st, err := md.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		handshake(t, st, ccb.CommandProxyConnect)
	}
}

// handshake runs an authenticated CEDAR handshake for command over conn, and
// returns the stream. cedar answers the handshake before the command's
// handler runs, so the pipe may not yet be authorized when it returns.
func handshake(t *testing.T, conn net.Conn, command int) *stream.Stream {
	t.Helper()
	cfg := *claimSec()
	cfg.Command = command
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st := stream.NewStream(conn)
	if _, err := security.NewAuthenticator(&cfg, st).ClientHandshake(ctx); err != nil {
		t.Fatalf("handshake for command %d: %v", command, err)
	}
	return st
}

// registerOver registers a daemon over conn, as an inside broker does,
// returning once the broker has answered: by then the registration has
// authorized the pipe.
func registerOver(t *testing.T, conn net.Conn) {
	t.Helper()
	st := handshake(t, conn, ccb.CommandRegister)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ad := ccb.NewAd(map[string]any{ccb.AttrCommand: ccb.CommandRegister, ccb.AttrName: "inside-broker"})
	if err := ccb.WriteControlAd(ctx, st, ad); err != nil {
		t.Fatalf("sending the registration: %v", err)
	}
	reply, err := ccb.ReadControlAd(ctx, st)
	if err != nil {
		t.Fatalf("reading the registration's reply: %v", err)
	}
	if ccb.AdString(reply, ccb.AttrCCBID) == "" {
		t.Fatalf("the registration was not accepted: %v", reply)
	}
}

// An inside broker opens its other connections as soon as its registration
// is answered. The broker authorizes the pipe before it answers, so a stream
// opened at once is served, not refused at the stream cap -- here one, held
// by the registration itself. The registration's handler is held just after
// its reply until that stream has been served, so nothing it does afterwards
// can be what let the stream in.
func TestCarrierStreamRightAfterRegistering(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) {
		c.CarrierMaxUnauthorizedStreams = 1
	})
	release := make(chan struct{})
	srv.afterRegisterReply = func() { <-release }
	md := openPipe(t, wsURL)
	reg, err := md.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	registerOver(t, reg)
	next, err := md.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = next.Close() })
	handshake(t, next, ccb.CommandProxyConnect)
	close(release)
}

// With the probation off, pipes that are never authorized do not hold their
// source's pending places: more of them than the pending-pipes cap open from
// one address.
func TestCarrierProbationOffHoldsNoPending(t *testing.T) {
	lim := lockoutLimits(BanEnforce)
	lim.Default.MaxPendingPipes = 2
	srv, wsURL := startAdmissionBroker(t, lim, func(c *Config) { c.CarrierPipeProbationOff = true })
	for range 4 {
		openPipe(t, wsURL)
	}
	if n := pendingPipesFrom(srv.limits, "127.0.0.1"); n != 0 {
		t.Fatalf("%d pending places held by pipes with the probation off", n)
	}
}

// With a token required, plain GETs on the carrier path -- an uptime or
// load-balancer health check -- are answered and not scored, and a node
// from the same address still gets its tunnel.
func TestCarrierHealthChecksAreNotScored(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) {
		c.CarrierUnauthenticated = false
		c.CarrierTokenVerify = func(_ context.Context, tok string) (string, error) {
			if tok != "good" {
				return "", errors.New("bad token")
			}
			return "node", nil
		}
	})
	httpURL := "http" + strings.TrimPrefix(wsURL, "ws")
	for range 50 {
		resp, err := http.Get(httpURL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("a health check got %d", resp.StatusCode)
		}
	}
	if lv := repLevel(srv.limits, "127.0.0.1", trackProbe) + repLevel(srv.limits, "127.0.0.1", trackAuth); lv != 0 {
		t.Fatalf("health checks scored %v", lv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: wsURL, Token: "good", Proxy: wscarrier.NoProxy})
	if err != nil {
		t.Fatalf("a node with a valid token was refused after the health checks: %v", err)
	}
	_ = c.Close()
}

// An inside broker whose pipe, each time it comes up, carries a burst of
// outbound connections queued while it was down -- more than the stream cap,
// each closing as a CEDAR client does when the broker closes it -- keeps its
// pipe, is not scored, and is never locked out, however many times it
// reconnects.
func TestCarrierReconnectBurstsAreNotScored(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, DefaultLimits(), nil)
	const burst = 40
	for cycle := range 5 {
		md := openPipe(t, wsURL)
		var refused atomic.Int32
		var opened []net.Conn
		for range burst {
			st, err := md.Open(t.Context())
			if err != nil {
				t.Fatalf("cycle %d: %v", cycle, err)
			}
			opened = append(opened, st)
			go func() {
				// A refused stream reads EOF at once; an accepted one reads
				// nothing until the test closes it.
				if _, err := st.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
					refused.Add(1)
					_ = st.Close()
				}
			}()
		}
		waitUntil(t, "the streams over the cap to be refused", func() bool {
			return int(refused.Load()) == burst-carrier.DefaultUnauthorizedStreams
		})
		if md.Closed() {
			t.Fatalf("cycle %d: the burst closed the pipe", cycle)
		}
		for _, st := range opened {
			_ = st.Close()
		}
		_ = md.Close()
	}
	if lv := repLevel(srv.limits, "127.0.0.1", trackProbe); lv != 0 {
		t.Fatalf("reconnect bursts scored %v: %v", lv, repReasons(srv.limits, "127.0.0.1", trackProbe))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: wsURL, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	if err != nil {
		t.Fatalf("after five reconnect bursts the address is refused: %v", err)
	}
	_ = c.Close()
}

// CarrierMaxUnauthorized and CarrierHTTPSMaxSessions reach the carrier
// listener: past the first, a pipe not yet authorized is refused; past the
// second, an HTTPS session is, while a WebSocket pipe still opens.
func TestCarrierSessionLimitsReachTheListener(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	refused := func(err error) bool {
		var de *wscarrier.DialError
		var se *httpcarrier.StatusError
		return (errors.As(err, &de) && de.StatusCode == http.StatusServiceUnavailable) ||
			(errors.As(err, &se) && se.StatusCode == http.StatusServiceUnavailable)
	}

	_, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) { c.CarrierMaxUnauthorized = 1 })
	openPipe(t, wsURL)
	if _, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: wsURL, Unauthenticated: true, Proxy: wscarrier.NoProxy}); !refused(err) {
		t.Fatalf("a second pipe not yet authorized, past CarrierMaxUnauthorized = 1: %v", err)
	}

	_, wsURL2 := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) { c.CarrierHTTPSMaxSessions = 1 })
	first := openPipe(t, pollURL(wsURL2))
	st, err := first.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	handshake(t, st, ccb.CommandProxyConnect) // the broker holds the first session now
	sctx, scancel := context.WithTimeout(ctx, 2*time.Second)
	defer scancel()
	if c, err := httpcarrier.Dial(sctx, httpcarrier.DialConfig{URL: pollURL(wsURL2), Unauthenticated: true, Proxy: wscarrier.NoProxy}); err == nil {
		_ = c.Close()
		t.Fatal("a second HTTPS session was opened past CarrierHTTPSMaxSessions = 1")
	} else if !refused(err) {
		t.Fatalf("a second HTTPS session: %v, want the broker's 503", err)
	}
	openPipe(t, wsURL2) // a WebSocket pipe is not counted against the HTTPS limit
}

// Through a real broker: pipes the broker refuses after admitting them --
// here at its session limit -- spend none of their source's pipe churn, so a
// site refused for the broker's own capacity during a restart is admitted
// once there is room.
func TestCarrierCapacityRefusalsSpendNoChurn(t *testing.T) {
	lim := DefaultLimits()
	lim.Default.PipeChurn = Rate{PerSecond: 0.001, Burst: 5}
	srv, wsURL := startAdmissionBroker(t, lim, func(c *Config) { c.CarrierMaxSessions = 1 })
	// Held by a pipe not yet authorized, so the source is not vouched for.
	holder := openPipe(t, wsURL)
	for i := range 10 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: wsURL, Unauthenticated: true, Proxy: wscarrier.NoProxy})
		cancel()
		var de *wscarrier.DialError
		if !errors.As(err, &de) || de.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("dial %d at the session limit: %v", i, err)
		}
	}
	if tokens := churnTokens(srv.limits, "127.0.0.1"); tokens < 4.9 {
		t.Fatalf("%.2f of 5 pipe-churn tokens left after 10 refusals at the session limit, want all", tokens)
	}
	_ = holder.Close()
	waitUntil(t, "a pipe admitted once the session limit has room", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: wsURL, Unauthenticated: true, Proxy: wscarrier.NoProxy})
		if err != nil {
			if strings.Contains(err.Error(), string(kindPipeChurn)) {
				t.Fatalf("refused for pipe churn after capacity refusals: %v", err)
			}
			return false
		}
		_ = c.Close()
		return true
	})
}

// Pipe churn counts pipes closed within the probation (and a little after,
// so the probation's own closes count), and none with the probation off.
func TestCarrierChurnWindowFollowsProbation(t *testing.T) {
	srv, _ := startAdmissionBroker(t, DefaultLimits(), func(c *Config) { c.CarrierPipeProbation = 5 * time.Second })
	if w := srv.pipes.churnWindow; w != 5*time.Second+churnSlack {
		t.Fatalf("churn window %v with a 5s probation, want %v", w, 5*time.Second+churnSlack)
	}
	srv, _ = startAdmissionBroker(t, DefaultLimits(), func(c *Config) { c.CarrierPipeProbationOff = true })
	if w := srv.pipes.churnWindow; w != 0 {
		t.Fatalf("churn window %v with the probation off, want none", w)
	}
}

// Through a real broker with a probation shorter than the default: a pipe
// the probation closes counts as churn, unless the broker is saturated at
// the time, when its own deadline may be why the pipe was not authorized.
func TestCarrierProbationClosesSpendChurnUnlessCrowded(t *testing.T) {
	lim := DefaultLimits()
	lim.Default.PipeChurn = Rate{PerSecond: 0.001, Burst: 5}
	srv, wsURL := startAdmissionBroker(t, lim, func(c *Config) {
		c.CarrierPipeProbation = 500 * time.Millisecond
		c.CarrierPipeFirstBytesOff = true
	})
	if w := srv.pipes.churnWindow; w != 500*time.Millisecond+churnSlack {
		t.Fatalf("churn window %v, want the configured probation's %v", w, 500*time.Millisecond+churnSlack)
	}
	var saturated atomic.Bool
	saturated.Store(true)
	srv.limits.rep.setSaturated(func(endpoint) bool { return saturated.Load() })
	md := openPipe(t, wsURL)
	waitUntil(t, "the probation to close the pipe", md.Closed)
	waitUntil(t, "the broker to return the pipe's ticket", func() bool { return pendingPipesFrom(srv.limits, "127.0.0.1") == 0 })
	if tokens := churnTokens(srv.limits, "127.0.0.1"); tokens < 4.9 {
		t.Fatalf("%.2f of 5 tokens left after a pipe the probation closed while the broker was saturated, want all", tokens)
	}
	saturated.Store(false)
	md = openPipe(t, wsURL)
	waitUntil(t, "the probation to close the pipe", md.Closed)
	waitUntil(t, "the pipe's churn to be spent", func() bool { return churnTokens(srv.limits, "127.0.0.1") < 4.1 })
	// Had the first pipe spent too, by now two would have.
	if tokens := churnTokens(srv.limits, "127.0.0.1"); tokens < 3.9 {
		t.Fatalf("%.2f of 5 tokens left, want 4: only the pipe closed while the broker was not saturated spends", tokens)
	}
}
