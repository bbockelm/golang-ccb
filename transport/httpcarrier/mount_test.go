package httpcarrier

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Mounted on the WebSocket listener, the HTTPS carrier shares its port, its
// Accept queue and its session limit: one WebSocket pipe and one HTTPS session
// count against the same MaxSessions.
func TestMountedOnTheWebSocketListener(t *testing.T) {
	ln, err := wscarrier.Listen(wscarrier.ListenConfig{
		Addr:                 "127.0.0.1:0",
		AllowUnauthenticated: true,
		MaxSessions:          1,
		Mount: func(a wscarrier.Admission) http.Handler {
			return Handler(ServerConfig{Admission: a})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	base := ln.Addr().String() + wscarrier.DefaultPath
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	poll, err := Dial(ctx, DialConfig{URL: "http://" + base, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
	if err != nil {
		t.Fatalf("HTTPS carrier on the WebSocket listener: %v", err)
	}
	var server net.Conn
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal("the HTTPS session never reached the listener's Accept")
	}
	echo(server)
	roundTrip(t, poll, []byte("through the shared listener"), 10*time.Second)

	// The one slot is taken: a WebSocket is refused.
	if _, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: "ws://" + base, Unauthenticated: true, Proxy: wscarrier.NoProxy}); err == nil {
		t.Fatal("a WebSocket got a slot the HTTPS session holds")
	}
	// ... and so is another HTTPS session. Dial retries a busy SYN for a while;
	// a short budget, and a context of its own, keep that from using up the
	// time the steps after it need.
	refusedCtx, refusedCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer refusedCancel()
	_, err = Dial(refusedCtx, DialConfig{URL: "http://" + base, Unauthenticated: true, Proxy: wscarrier.NoProxy, synRetryBudget: time.Millisecond})
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusServiceUnavailable || !se.FromBroker {
		t.Fatalf("a second HTTPS session: %v, want 503 from the broker", err)
	}

	// Closing the session returns the slot.
	_ = poll.Close()
	_ = server.Close()
	eventually(t, 5*time.Second, "the slot to come back", func() bool { return ln.Sessions() == 0 })
	ws, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: "ws://" + base, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	if err != nil {
		t.Fatalf("a WebSocket after the HTTPS session ended: %v", err)
	}
	// The WebSocket close handshake waits seconds for an answer nobody here
	// sends; it is not what this test is about.
	go func() { _ = ws.Close() }()
}

// A carrier path with a trailing slash, or the root, is served as before: the
// WebSocket upgrade and the HTTPS carrier both.
func TestListenPathWithTrailingSlash(t *testing.T) {
	for _, path := range []string{"/ccb/tunnel/", "/"} {
		t.Run(path, func(t *testing.T) {
			ln, err := wscarrier.Listen(wscarrier.ListenConfig{
				Addr:                 "127.0.0.1:0",
				AllowUnauthenticated: true,
				Path:                 path,
				Mount: func(a wscarrier.Admission) http.Handler {
					return Handler(ServerConfig{Admission: a})
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			accepted := make(chan net.Conn, 2)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					accepted <- c
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			base := ln.Addr().String() + path

			c, err := Dial(ctx, DialConfig{URL: "http://" + base, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
			if err != nil {
				t.Fatalf("HTTPS carrier at %q: %v", path, err)
			}
			defer func() { _ = c.Close() }()
			select {
			case sc := <-accepted:
				echo(sc)
			case <-ctx.Done():
				t.Fatal("the HTTPS session never reached Accept")
			}
			roundTrip(t, c, []byte("trailing slash"), 10*time.Second)

			ws, err := wscarrier.Dial(ctx, wscarrier.DialConfig{URL: "ws://" + base, Unauthenticated: true, Proxy: wscarrier.NoProxy})
			if err != nil {
				t.Fatalf("WebSocket at %q: %v", path, err)
			}
			go func() { _ = ws.Close() }()
		})
	}
}

// Unauthenticated sessions use the same 1 MiB buffer as a WebSocket pipe
// allows an unauthenticated peer; with a token they get the full window. Both
// ends follow it.
func TestBufferSizesFollowTheAuthMode(t *testing.T) {
	verify := func(_ context.Context, tok string) (string, error) { return "pilot", nil }
	for _, tc := range []struct {
		name   string
		verify wscarrier.TokenVerifier
		want   uint64
	}{
		{"none", nil, wscarrier.DefaultUnauthReadLimit},
		{"token", verify, DefaultWindow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := wscarrier.Listen(wscarrier.ListenConfig{
				Addr:                 "127.0.0.1:0",
				Verify:               tc.verify,
				AllowUnauthenticated: tc.verify == nil,
				Mount: func(a wscarrier.Admission) http.Handler {
					return Handler(ServerConfig{Admission: a})
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cfg := DialConfig{URL: "http://" + ln.Addr().String() + wscarrier.DefaultPath, Proxy: wscarrier.NoProxy, Hold: time.Second}
			if tc.verify == nil {
				cfg.Unauthenticated = true
			} else {
				cfg.Token = "a-token"
			}
			c, err := Dial(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			sc, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sc.Close() }()
			if got := sc.(*pipe).window; got != tc.want {
				t.Errorf("the broker's window is %d, want %d", got, tc.want)
			}
			if got := asClient(t, c).window; got != tc.want {
				t.Errorf("the client's window is %d, want %d", got, tc.want)
			}
		})
	}
}

// Redirects are not followed: a carrier URL that answers with one is refused,
// with the redirect named, and nothing reaches where it points.
func TestRedirectsAreNotFollowed(t *testing.T) {
	ts := startServer(t, serverOpts{})
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, ts.url, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)
	u := redirector.URL + wscarrier.DefaultPath
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := Dial(ctx, DialConfig{URL: u, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	var se *StatusError
	if !errors.As(err, &se) || !se.Redirect() || se.FromBroker || se.Location != ts.url {
		t.Fatalf("Dial through a redirect: %v, want a redirect to %s reported as not followed", err, ts.url)
	}
	if !strings.Contains(err.Error(), "does not follow") {
		t.Errorf("the error does not say the redirect was not followed: %v", err)
	}
	if ts.srv.Sessions() != 0 || ts.held.Load() != 0 {
		t.Fatal("the redirect was followed: a session opened where it pointed")
	}

	res := Probe(ctx, DialConfig{URL: u, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	t.Log("\n" + res.String())
	if st := stage(t, res, StageSession); st.Err == nil || !strings.Contains(st.Advice, "redirect") {
		t.Fatalf("the health check's session stage: %+v; want a failure whose advice names the redirect", st)
	}
}
