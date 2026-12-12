package ccbserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// stripUpgradeIngress is a reverse proxy in front of the carrier listener that
// drops the hop-by-hop Upgrade and Connection headers, as an ingress or proxy
// that does not support WebSocket does, and otherwise relays (streaming).
func stripUpgradeIngress(t *testing.T, backend string) string {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := r.Clone(r.Context())
		out.RequestURI = ""
		out.URL.Scheme = "http"
		out.URL.Host = backend
		out.Header.Del("Upgrade")
		out.Header.Del("Connection")
		resp, err := tr.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		rc := http.NewResponseController(w)
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				_ = rc.Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(hs.Close)
	return hs.Listener.Addr().String()
}

// An ingress in front of the broker that strips Upgrade and Connection: the
// broker itself answers the upgrade with 426, and that counts as a failure in
// the path. With CCB_CARRIER_FALLBACK = https the carrier falls back, and the
// health check agrees: without it, the check suggests it.
func TestFallbackThroughAnIngressThatStripsUpgrade(t *testing.T) {
	ln, err := wscarrier.Listen(wscarrier.ListenConfig{
		Addr:                 "127.0.0.1:0",
		AllowUnauthenticated: true,
		Mount: func(a wscarrier.Admission) http.Handler {
			return httpcarrier.Handler(httpcarrier.ServerConfig{Admission: a})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }(c)
		}
	}()
	front := stripUpgradeIngress(t, ln.Addr().String())
	wsURL := "ws://" + front + wscarrier.DefaultPath

	for _, fallback := range []bool{false, true} {
		ref, _ := parseCarrierRef(wsURL)
		c := &carrierClient{
			ref:             ref,
			log:             slog.New(slog.DiscardHandler),
			unauthenticated: true,
			proxy:           wscarrier.NoProxy,
			pollHold:        time.Second,
			fallback:        fallback,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		res := c.probeHTTP(ctx)
		t.Logf("fallback=%v\n%s", fallback, res.String())
		up := stageNamed(t, res, wscarrier.StageUpgrade)
		if fallback {
			if err := res.Err(); err != nil || !up.Warning {
				t.Errorf("with fallback on, the check should pass with the upgrade as a warning: err=%v stage=%+v", err, up)
			}
			pipe, err := c.fallbackSource("test").Pipe(ctx)
			if err != nil {
				t.Errorf("the carrier did not fall back through an ingress that strips Upgrade: %v", err)
			} else {
				_ = pipe.Close()
			}
		} else if up.Err == nil || !strings.Contains(up.Advice, "CCB_CARRIER_FALLBACK") {
			t.Errorf("with fallback off, the upgrade should fail and suggest the fallback: %+v", up)
		}
		cancel()
	}
}

// A carrier path with a trailing slash starts, as it did before the HTTPS
// carrier was mounted on the same listener.
func TestCarrierListenWithTrailingSlash(t *testing.T) {
	s := &Server{cfg: Config{CarrierUnauthenticated: true}, log: slog.New(slog.DiscardHandler)}
	ref, _ := parseCarrierRef("ws://127.0.0.1:0/ccb/tunnel/")
	ln, err := s.carrierNetListener(ref)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
}

// The HTTPS carrier's stall bound follows the keepalive: no downstream byte may
// wait in a held-back poll for more than half a keepalive ping's wait.
func TestHTTPSCarrierStallBoundFollowsTheKeepalive(t *testing.T) {
	for _, tc := range []struct {
		keepalive, want time.Duration
	}{
		{0, 5 * time.Second},                // the default 20 s keepalive waits 10 s for a ping
		{20 * time.Second, 5 * time.Second}, // the same, set explicitly
		{4 * time.Second, 2 * time.Second},  // a short keepalive waits only that long
		{2 * time.Second, 1 * time.Second},
	} {
		c := &carrierClient{keepalive: tc.keepalive}
		if got := c.httpDialConfig("https://cm.example.org/ccb/tunnel").MaxStall; got != tc.want {
			t.Errorf("keepalive %s: MaxStall %s, want %s", tc.keepalive, got, tc.want)
		}
	}
}
