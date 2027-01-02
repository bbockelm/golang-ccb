package jobproxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// silent opens n connections to addr that send nothing.
func silent(t *testing.T, addr string, n int) []net.Conn {
	t.Helper()
	conns := make([]net.Conn, n)
	for i := range conns {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		conns[i] = c
	}
	return conns
}

// closed lists which of conns the proxy has closed.
func closed(conns []net.Conn) []int {
	gone := make([]bool, len(conns))
	deadline := time.Now().Add(100 * time.Millisecond)
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Go(func() {
			_ = c.SetReadDeadline(deadline)
			_, err := c.Read(make([]byte, 1))
			gone[i] = !errors.Is(err, os.ErrDeadlineExceeded)
		})
	}
	wg.Wait()
	var out []int
	for i, g := range gone {
		if g {
			out = append(out, i)
		}
	}
	return out
}

// closedByProxy reports whether the proxy closes c within a while.
func closedByProxy(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

func echoHandler(t *testing.T) (*testHandler, []byte) {
	t.Helper()
	h := &testHandler{reg: &Registry{}, names: map[string]string{"echo.test:1": echoServer(t)}}
	secret := newSecret(t)
	if _, _, err := h.reg.Register(secret, "u", os.Getuid(), ""); err != nil {
		t.Fatal(err)
	}
	return h, secret
}

// Connections that send nothing do not hold up a client. No timeout ends
// them during the test: the client is served while they are all open.
func TestSilentConnectionsDoNotDelayAClient(t *testing.T) {
	h, secret := echoHandler(t)
	_, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour,
		HandshakeTimeout: time.Hour, PreAuthTimeout: time.Hour}), nil)
	quiet := silent(t, addr, 200)
	c, err := dialSOCKS(t, addr, secret, "echo.test:1")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "through")
	_ = c.Close()
	if gone := closed(quiet); len(gone) > 0 {
		t.Errorf("silent connections %v were closed", gone)
	}
}

// When the child has MaxHandshakes connections in progress, a new one takes
// the place of the oldest that has not presented a credential.
func TestFullChildClosesTheOldestSilentConnection(t *testing.T) {
	const max = 8
	h, secret := echoHandler(t)
	_, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour,
		HandshakeTimeout: time.Hour, PreAuthTimeout: time.Hour, MaxHandshakes: max}), nil)
	quiet := silent(t, addr, 2*max)
	c, err := dialSOCKS(t, addr, secret, "echo.test:1")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "through")
	_ = c.Close()
	// The client was the last of 2*max+1 to arrive: the first max+1 silent
	// ones made room, and the max-1 newest are open still.
	for i, q := range quiet[:max+1] {
		if !closedByProxy(q) {
			t.Errorf("silent connection %d is open", i)
		}
	}
	for _, i := range closed(quiet[max+1:]) {
		t.Errorf("silent connection %d was closed", max+1+i)
	}
}

// A connection has PreAuthTimeout to send its first byte, then
// HandshakeTimeout for the rest.
func TestPreAuthTimeout(t *testing.T) {
	h, _ := echoHandler(t)
	_, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour,
		HandshakeTimeout: time.Hour, PreAuthTimeout: 500 * time.Millisecond}), nil)
	quiet := silent(t, addr, 1)[0]
	started := silent(t, addr, 1)[0]
	if _, err := io.WriteString(started, "C"); err != nil {
		t.Fatal(err)
	}
	if !closedByProxy(quiet) {
		t.Error("a connection that sent nothing is open")
	}
	_ = started.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := started.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a connection that began its request: %v", err)
	}
}

// socksAuth opens a SOCKS5 connection and authenticates with secret, and
// returns the connection and the server's answer to the authentication.
func socksAuth(t *testing.T, addr string, secret []byte) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	msg := append([]byte{5, 1, 2, 1, 3, 'j', 'o', 'b', byte(len(secret))}, secret...)
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(c, reply); err != nil {
		return c, 0xff
	}
	return c, reply[3]
}

// askSOCKS finishes a SOCKS5 request on an authenticated connection.
func askSOCKS(t *testing.T, c net.Conn, host string, port uint16) error {
	t.Helper()
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return err
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		return err
	}
	if reply[1] != 0 {
		return fmt.Errorf("reply %#x", reply[1])
	}
	_ = c.SetDeadline(time.Time{})
	return nil
}

// A connection whose secret the broker accepted is not evicted, however
// many connections that send nothing arrive after it.
func TestAcceptedConnectionSurvivesEviction(t *testing.T) {
	const max = 8
	h, secret := echoHandler(t)
	_, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour,
		HandshakeTimeout: time.Hour, PreAuthTimeout: time.Hour, MaxHandshakes: max}), nil)
	c, code := socksAuth(t, addr, secret)
	if code != 0 {
		t.Fatalf("authentication: %#x", code)
	}
	quiet := silent(t, addr, 4*max)
	// Each arrival past the cap evicted an older silent one.
	if !closedByProxy(quiet[0]) {
		t.Fatal("no eviction happened")
	}
	if err := askSOCKS(t, c, "echo.test", 1); err != nil {
		t.Fatalf("the accepted connection after the flood: %v", err)
	}
	echoes(t, c, "still here")
}

// Connections that present a wrong secret are answered at once and free
// their slots: a flood of them, with the broker holding each for up to a
// minute if it held answers, does not hold up a client with a good secret.
func TestWrongSecretsDoNotHoldSlots(t *testing.T) {
	const max = 8
	h, secret := echoHandler(t)
	_, addr := proxyWith(t, SupervisorConfig{Handler: h, HandshakeTimeout: time.Minute,
		AuthFailures: rate.NewLimiter(rate.Every(time.Hour), 1),
		Spawn: UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour,
			HandshakeTimeout: time.Hour, PreAuthTimeout: time.Hour, MaxHandshakes: max})})
	wrong := bytes.Repeat([]byte("0"), len(secret))
	var held []net.Conn
	for range 4 * max {
		c, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_, _ = c.Write(append([]byte{5, 1, 2, 1, 3, 'j', 'o', 'b', byte(len(wrong))}, wrong...))
		held = append(held, c)
	}
	// Each is refused, or, arriving while the child was full of requests
	// not yet answered, closed to make room; none is held.
	deadline := time.Now().Add(20 * time.Second)
	for i, c := range held {
		_ = c.SetReadDeadline(deadline)
		reply, err := io.ReadAll(c)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("wrong secret %d: its connection is still open", i)
		}
		if len(reply) == 4 && !bytes.Equal(reply, []byte{5, 2, 1, 1}) {
			t.Errorf("wrong secret %d: reply %v", i, reply)
		}
	}
	c, err := dialSOCKS(t, addr, secret, "echo.test:1")
	if err != nil {
		t.Fatalf("a good secret after the flood: %v", err)
	}
	echoes(t, c, "through")
	_ = c.Close()
}

// At most MaxAuthenticatedPerSecret connections of one secret are kept
// from eviction.
func TestAcceptedConnectionsPerSecretAreBounded(t *testing.T) {
	const max = 8
	h, secret := echoHandler(t)
	_, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour,
		HandshakeTimeout: time.Hour, PreAuthTimeout: time.Hour, MaxHandshakes: max, MaxAuthenticatedPerSecret: 2}), nil)
	var conns []net.Conn
	for i := range 3 {
		c, code := socksAuth(t, addr, secret)
		if code != 0 {
			t.Fatalf("authentication %d: %#x", i, code)
		}
		conns = append(conns, c)
	}
	// The third is evictable: max silent arrivals push it out.
	silent(t, addr, max)
	if !closedByProxy(conns[2]) {
		t.Error("the third accepted connection of one secret was kept")
	}
	for i, c := range conns[:2] {
		if err := askSOCKS(t, c, "echo.test", 1); err != nil {
			t.Errorf("accepted connection %d: %v", i, err)
		}
	}
}
