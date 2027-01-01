package jobproxy

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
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
