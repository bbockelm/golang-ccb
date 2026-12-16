package wtcarrier

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

const testToken = "let-me-in"

func verifyTestToken(_ context.Context, token string) (string, error) {
	if token != testToken {
		return "", errors.New("no such token")
	}
	return "tester", nil
}

// testServer is a WebSocket listener with a WebTransport server on the same
// admission, as a broker runs them.
type testServer struct {
	ws  *wscarrier.Listener
	wt  *Server
	url string
	tls *tls.Config // for a client
}

func startServer(t *testing.T, lc wscarrier.ListenConfig, change ...func(*ServeConfig)) *testServer {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	lc.Addr = "127.0.0.1:0"
	return startServerOn(t, sock, lc, change...)
}

func startServerOn(t *testing.T, sock net.PacketConn, lc wscarrier.ListenConfig, change ...func(*ServeConfig)) *testServer {
	t.Helper()
	serverTLS, clientTLS := proxytest.SelfSignedTLS(t)
	clientTLS.ServerName = "127.0.0.1"
	var adm wscarrier.Admission
	lc.TLS = serverTLS
	if lc.Verify == nil && !lc.AllowUnauthenticated {
		lc.Verify = verifyTestToken
	}
	lc.Mount = func(a wscarrier.Admission) http.Handler {
		adm = a
		return http.NotFoundHandler()
	}
	ws, err := wscarrier.Listen(lc)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServeConfig{Conn: sock, TLS: serverTLS, Admission: adm}
	for _, f := range change {
		f(&cfg)
	}
	wt, err := Serve(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = wt.Close()
		_ = ws.Close()
	})
	return &testServer{ws: ws, wt: wt, tls: clientTLS, url: "wts://" + sock.LocalAddr().String() + wscarrier.DefaultPath}
}

func (s *testServer) client() DialConfig {
	return DialConfig{DialConfig: wscarrier.DialConfig{URL: s.url, Token: testToken, TLS: s.tls, Proxy: wscarrier.NoProxy,
		HandshakeTimeout: 30 * time.Second}}
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func mustDial(t *testing.T, cfg DialConfig) *Pipe {
	t.Helper()
	p, err := Dial(testContext(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// accept returns the next pipe the server side accepted.
func (s *testServer) accept(t *testing.T) *Pipe {
	t.Helper()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := s.ws.Accept()
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		t.Cleanup(func() { _ = r.c.Close() })
		return r.c.(*Pipe)
	case <-testContext(t).Done():
		t.Fatal("no pipe was accepted")
		return nil
	}
}

func waitDone(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-testContext(t).Done():
		t.Fatalf("%s did not happen", what)
	}
}

// eventually waits for ok to hold.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	ctx := testContext(t)
	for !ok() {
		select {
		case <-ctx.Done():
			t.Fatalf("never: %s", what)
		case <-time.After(5 * time.Millisecond):
		}
	}
}
