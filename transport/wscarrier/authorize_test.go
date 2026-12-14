package wscarrier

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

type authorizer interface {
	Authorized() bool
	Authorize()
}

func dialUnauth(t *testing.T, base string) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return Dial(ctx, DialConfig{URL: base, Unauthenticated: true, Proxy: NoProxy})
}

func acceptOne(t *testing.T, ln *Listener) net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			ch <- c
		}
	}()
	select {
	case c := <-ch:
		t.Cleanup(func() { go c.Close() }) // a WebSocket close waits for its peer's
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no pipe accepted")
		return nil
	}
}

// Without a token a pipe starts with the small read limit; once its peer is
// authorized it reads messages as large as a pipe with a token does.
func TestReadLimitRisesOnAuthorization(t *testing.T) {
	ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true})
	big := make([]byte, 2*DefaultUnauthReadLimit)

	read := func(c net.Conn) error {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.ReadFull(c, make([]byte, len(big)))
		return err
	}
	// Before authorization: one message over the limit ends the pipe.
	c1, err := dialUnauth(t, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c1.Close() }()
	s1 := acceptOne(t, ln)
	if s1.(authorizer).Authorized() {
		t.Fatal("a pipe without a token was authorized at admission")
	}
	go func() { _, _ = c1.Write(big) }()
	if err := read(s1); err == nil {
		t.Fatal("a pipe not yet authorized read a message past the unauthenticated limit")
	}

	// After: the same message arrives.
	c2, err := dialUnauth(t, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c2.Close() }()
	s2 := acceptOne(t, ln)
	s2.(authorizer).Authorize()
	go func() { _, _ = c2.Write(big) }()
	if err := read(s2); err != nil {
		t.Fatalf("an authorized pipe could not read a %d-byte message: %v", len(big), err)
	}
}

// With a token a pipe is authorized at admission, with the authorized read
// limit, and nothing is counted among pipes not yet authorized.
func TestTokenPipesStartAuthorized(t *testing.T) {
	ln, base := listenLocal(t, ListenConfig{Verify: goodTokenVerifier})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{URL: base, Token: "letmein", Proxy: NoProxy})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c.Close() }()
	s := acceptOne(t, ln)
	if !s.(authorizer).Authorized() || ln.Unauthorized() != 0 {
		t.Fatalf("a pipe with a token: authorized=%v, %d counted as not yet authorized", s.(authorizer).Authorized(), ln.Unauthorized())
	}
	big := make([]byte, 2*DefaultUnauthReadLimit)
	go func() { _, _ = c.Write(big) }()
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(s, make([]byte, len(big))); err != nil {
		t.Fatalf("a pipe with a token could not read a %d-byte message: %v", len(big), err)
	}
}

// Pipes not yet authorized have a limit of their own, without a token: past
// it an upgrade is refused 503 with Retry-After, and a place frees when a pipe
// is authorized or closes.
func TestPipesNotYetAuthorizedHaveALimit(t *testing.T) {
	ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true, MaxUnauthorized: 2})
	var held []net.Conn
	for range 2 {
		c, err := dialUnauth(t, base)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { go c.Close() })
		held = append(held, acceptOne(t, ln))
	}
	if ln.Unauthorized() != 2 {
		t.Fatalf("%d pipes counted as not yet authorized, want 2", ln.Unauthorized())
	}
	_, err := dialUnauth(t, base)
	var de *DialError
	if !errors.As(err, &de) || de.StatusCode != http.StatusServiceUnavailable || !de.FromBroker {
		t.Fatalf("a third pipe: %v, want 503 from the broker", err)
	}

	held[0].(authorizer).Authorize()
	if ln.Unauthorized() != 1 {
		t.Fatalf("after one was authorized: %d not yet authorized, want 1", ln.Unauthorized())
	}
	c3, err := dialUnauth(t, base)
	if err != nil {
		t.Fatalf("a pipe after a place freed: %v", err)
	}
	defer func() { go c3.Close() }()
	s3 := acceptOne(t, ln)

	go held[1].Close()
	go s3.Close()
	held[0].(authorizer).Authorize() // already authorized: no change
	deadline := time.Now().Add(5 * time.Second)
	for ln.Unauthorized() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if ln.Unauthorized() != 0 {
		t.Fatalf("after the rest closed: %d not yet authorized, want 0", ln.Unauthorized())
	}
}

// The limit on pipes not yet authorized does not grow with the session
// limit; it is DefaultMaxUnauthorized, or the session limit if that is fewer.
func TestUnauthorizedLimitScales(t *testing.T) {
	for _, tc := range []struct{ maxSessions, want int }{{0, 1}, {100, 100}, {DefaultMaxSessions, DefaultMaxUnauthorized}, {1_000_000, DefaultMaxUnauthorized}} {
		if got := UnauthorizedLimit(tc.maxSessions); got != tc.want {
			t.Errorf("UnauthorizedLimit(%d) = %d, want %d", tc.maxSessions, got, tc.want)
		}
	}
}

// A client's DialConfig.ReadLimit caps the messages it reads.
func TestDialReadLimit(t *testing.T) {
	ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{URL: base, Unauthenticated: true, Proxy: NoProxy, ReadLimit: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c.Close() }()
	s := acceptOne(t, ln)
	s.(authorizer).Authorize()
	go func() { _, _ = s.Write(make([]byte, 256<<10)) }()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 256<<10)); err == nil {
		t.Fatal("a client with a 64 KiB read limit read a 256 KiB message")
	}
}

// A listener's defaults: room for many sites' nodes, and a limit on those
// not yet authorized that does not grow with it.
func TestListenerSessionDefaults(t *testing.T) {
	ln, _ := listenLocal(t, ListenConfig{AllowUnauthenticated: true})
	if ln.maxSessions != DefaultMaxSessions || DefaultMaxSessions != 32768 {
		t.Fatalf("session limit %d, want 32768", ln.maxSessions)
	}
	if ln.maxUnauthorized != DefaultMaxUnauthorized || DefaultMaxUnauthorized != 1024 {
		t.Fatalf("limit on pipes not yet authorized %d, want 1024", ln.maxUnauthorized)
	}
	set, _ := listenLocal(t, ListenConfig{AllowUnauthenticated: true, MaxUnauthorized: 7})
	if set.maxUnauthorized != 7 {
		t.Fatalf("MaxUnauthorized 7 gave %d", set.maxUnauthorized)
	}
}
