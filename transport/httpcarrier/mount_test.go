package httpcarrier

import (
	"context"
	"errors"
	"net"
	"net/http"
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
	// ... and so is another HTTPS session.
	_, err = Dial(ctx, DialConfig{URL: "http://" + base, Unauthenticated: true, Proxy: wscarrier.NoProxy})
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
