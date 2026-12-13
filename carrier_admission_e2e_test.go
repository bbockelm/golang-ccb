package ccbserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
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
			srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), nil)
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
	// The second stream authorizes the pipe; until then a third is refused.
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
	handshake(t, cmd, ccb.CommandProxyConnect)
	for range 3 {
		st, err := md.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		handshake(t, st, ccb.CommandProxyConnect)
	}
}

// handshake runs an authenticated CEDAR handshake for command over conn.
func handshake(t *testing.T, conn net.Conn, command int) {
	t.Helper()
	cfg := *claimSec()
	cfg.Command = command
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := security.NewAuthenticator(&cfg, stream.NewStream(conn)).ClientHandshake(ctx); err != nil {
		t.Fatalf("handshake for command %d: %v", command, err)
	}
}

// Through a real broker, over both carriers: each connection to the carrier
// port starts with small socket buffers, and a connection carrying an
// authorized pipe -- for HTTPS, a request of an authorized session -- gets
// the authorized size.
func TestCarrierSocketBuffers(t *testing.T) {
	for _, scheme := range []string{"ws", "https"} {
		t.Run(scheme, func(t *testing.T) {
			var mu sync.Mutex
			sets := map[net.Conn][]int{}
			_, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) {
				c.carrierSetSocketBuffer = func(conn net.Conn, size int) {
					mu.Lock()
					defer mu.Unlock()
					sets[conn] = append(sets[conn], size)
				}
			})
			url := wsURL
			if scheme == "https" {
				url = pollURL(wsURL)
			}
			md := authorizedPipe(t, url)
			raised := func() bool {
				mu.Lock()
				defer mu.Unlock()
				for _, s := range sets {
					if len(s) == 2 && s[0] == wscarrier.DefaultUnauthorizedSocketBuffer && s[1] == wscarrier.DefaultAuthorizedSocketBuffer {
						return true
					}
				}
				return false
			}
			// An HTTPS session's connections are raised by its next requests.
			st, err := md.Open(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			waitUntil(t, "a connection's buffers to be raised", raised)
			mu.Lock()
			defer mu.Unlock()
			for c, s := range sets {
				if s[0] != wscarrier.DefaultUnauthorizedSocketBuffer {
					t.Errorf("connection %v started at %d, want %d", c.RemoteAddr(), s[0], wscarrier.DefaultUnauthorizedSocketBuffer)
				}
			}
		})
	}
}
