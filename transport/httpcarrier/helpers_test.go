package httpcarrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// testServer is a Server mounted on an httptest server, with an Accept queue
// and a session count standing in for the listener's.
type testServer struct {
	srv      *Server
	hs       *httptest.Server
	url      string
	conns    chan net.Conn
	done     chan struct{}
	held     atomic.Int64 // admission slots taken and not returned
	requests atomic.Int64 // session requests seen (polls and sends)
	protos   sync.Map     // proto string -> true, for every request seen
}

type serverOpts struct {
	tls    bool
	h2     bool
	verify wscarrier.TokenVerifier
	window int
	wrap   func(http.Handler) http.Handler
	// refuse, if set, makes Acquire refuse while it reports true.
	refuse func() bool
	// admit, screen and rejected are the listener's hooks.
	admit    func(string) (wscarrier.Ticket, error)
	screen   func(string) error
	rejected func(string, wscarrier.Rejection)
	// tight is ServerConfig.Tight.
	tight func(remote string) bool
	// unauthSched is the listener's schedule for pipes not yet authorized.
	unauthSched *wscarrier.Schedule
	// expirySlack, if set, shortens a session's idle lifetime.
	expirySlack time.Duration
	// authorizedBudget is ServerConfig.AuthorizedBudget.
	authorizedBudget int64
}

func startServer(t *testing.T, o serverOpts) *testServer {
	t.Helper()
	ts := &testServer{conns: make(chan net.Conn, 16), done: make(chan struct{})}
	ts.srv = Handler(ServerConfig{
		Admission: wscarrier.Admission{
			Path:   wscarrier.DefaultPath,
			Verify: o.verify,
			Acquire: func(string) bool {
				if o.refuse != nil && o.refuse() {
					return false
				}
				ts.held.Add(1)
				return true
			},
			Release: func(string) { ts.held.Add(-1) },
			Deliver: func(ctx context.Context, c net.Conn) error {
				select {
				case ts.conns <- c:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				case <-ts.done:
					return net.ErrClosed
				}
			},
			Done:     ts.done,
			Admit:    o.admit,
			Screen:   o.screen,
			Rejected: o.rejected,

			UnauthorizedSchedule: o.unauthSched,
		},
		Window:           o.window,
		Tight:            o.tight,
		expirySlack:      o.expirySlack,
		AuthorizedBudget: o.authorizedBudget,
	})
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.protos.Store(r.Proto, true)
		if r.URL.Path != wscarrier.DefaultPath {
			ts.requests.Add(1)
		}
		ts.srv.ServeHTTP(w, r)
	})
	if o.wrap != nil {
		h = o.wrap(h)
	}
	ts.hs = httptest.NewUnstartedServer(h)
	ts.hs.EnableHTTP2 = o.h2
	scheme := "http"
	if o.tls {
		ts.hs.StartTLS()
		scheme = "https"
	} else {
		ts.hs.Start()
	}
	ts.url = scheme + "://" + ts.hs.Listener.Addr().String() + wscarrier.DefaultPath
	t.Cleanup(func() {
		close(ts.done)
		ts.hs.Close()
	})
	return ts
}

// clientTLS trusts the test server's certificate.
func (ts *testServer) clientTLS() *tls.Config {
	return ts.hs.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
}

func (ts *testServer) accept(t *testing.T) net.Conn {
	t.Helper()
	select {
	case c := <-ts.conns:
		t.Cleanup(func() { _ = c.Close() })
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("the server never accepted the session")
		return nil
	}
}

// dial opens a client session to ts, unauthenticated and direct unless cfg
// says otherwise.
func dial(t *testing.T, ts *testServer, cfg DialConfig) net.Conn {
	t.Helper()
	if cfg.URL == "" {
		cfg.URL = ts.url
	}
	if cfg.Proxy == nil {
		cfg.Proxy = wscarrier.NoProxy
	}
	if cfg.Token == "" && cfg.TokenSource == nil {
		cfg.Unauthenticated = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func randomBytes(seed uint64, n int) []byte {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

// echo copies everything c reads back to c.
func echo(c net.Conn) {
	go func() { _, _ = io.Copy(c, c) }()
}

// roundTrip writes payload to c from one goroutine while reading the same
// number of bytes back from another, and checks they match.
func roundTrip(t *testing.T, c net.Conn, payload []byte, within time.Duration) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(within))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	werr := make(chan error, 1)
	go func() {
		// Varied write sizes, as yamux produces.
		rng := rand.New(rand.NewPCG(7, 7))
		p := payload
		for len(p) > 0 {
			n := min(len(p), 1+rng.IntN(64<<10))
			if _, err := c.Write(p[:n]); err != nil {
				werr <- err
				return
			}
			p = p[n:]
		}
		werr <- nil
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("reading the echo: %v", err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("writing: %v", err)
	}
	if !bytes.Equal(got, payload) {
		i := 0
		for i < len(got) && got[i] == payload[i] {
			i++
		}
		t.Fatalf("the echoed stream differs from what was sent, first at byte %d of %d", i, len(payload))
	}
}

// eventually polls cond until it holds or within passes.
func eventually(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", within, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// interceptingProxy starts an HTTPProxy that intercepts TLS to ts with a site
// CA of its own, returning it and a client TLS config trusting that CA.
func interceptingProxy(t *testing.T, ts *testServer, opts proxytest.HTTPOptions) (*proxytest.HTTPProxy, *tls.Config) {
	t.Helper()
	siteServer, siteClient := proxytest.SelfSignedTLS(t)
	opts.InterceptTLS = siteServer
	opts.UpstreamTLS = ts.clientTLS()
	return proxytest.StartHTTP(t, opts), siteClient
}

func asClient(t *testing.T, c net.Conn) *client {
	t.Helper()
	cc, ok := c.(*client)
	if !ok {
		t.Fatalf("Dial returned %T, not *client", c)
	}
	return cc
}
