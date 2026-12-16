package wtcarrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

func TestParseURL(t *testing.T) {
	for raw, want := range map[string]string{
		"wts://h.example/ccb/tunnel":      "https://h.example:443/ccb/tunnel",
		"wts://h.example:8443/ccb/tunnel": "https://h.example:8443/ccb/tunnel",
		"wts://[2001:db8::1]/x":           "https://[2001:db8::1]:443/x",
	} {
		u, err := parseURL(raw)
		if err != nil || u.String() != want {
			t.Errorf("parseURL(%q) = %v, %v; want %s", raw, u, err, want)
		}
	}
	for _, raw := range []string{"wss://h/x", "wt://h/x", "wts:///x", "wts://h\x7f/"} {
		if u, err := parseURL(raw); err == nil {
			t.Errorf("parseURL(%q) = %v, want an error", raw, u)
		}
	}
	if got := WebSocketURL("wts://h:1/p"); got != "wss://h:1/p" {
		t.Errorf("WebSocketURL = %q", got)
	}
}

// TestStreamsBothWays opens streams from each end and checks data, half-close
// and the final close in both directions.
func TestStreamsBothWays(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	client := mustDial(t, s.client())
	server := s.accept(t)
	payload := make([]byte, 3<<20)
	_, _ = rand.Read(payload)
	for _, tc := range []struct {
		name     string
		from, to *Pipe
	}{{"client opens", client, server}, {"server opens", server, client}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := testContext(t)
			a, err := tc.from.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			// The peer sees the stream before any data.
			b, err := tc.to.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if a.StreamID() != b.StreamID() {
				t.Errorf("stream ids differ: %d and %d", a.StreamID(), b.StreamID())
			}
			errs := make(chan error, 1)
			go func() {
				_, err := a.Write(payload)
				if err == nil {
					err = a.CloseWrite()
				}
				errs <- err
			}()
			got, err := io.ReadAll(b)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("read %d bytes, %v", len(got), err)
			}
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
			// The other direction still works after the half-close, and what
			// was written arrives though the stream is closed at once.
			go func() {
				_, err := b.Write(payload)
				_ = b.Close()
				errs <- err
			}()
			got, err = io.ReadAll(a)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("read back %d bytes, %v", len(got), err)
			}
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
			_ = a.Close()
			if n := tc.from.NumStreams() + tc.to.NumStreams(); n != 0 {
				t.Errorf("%d streams still counted", n)
			}
		})
	}
}

// TestCloseUnblocks: closing a stream ends a read and a write blocked on it,
// and the peer's.
func TestCloseUnblocks(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	client, server := mustDial(t, s.client()), s.accept(t)
	ctx := testContext(t)
	a, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 2)
	go func() { // nobody reads: it fills the window and blocks
		_, _ = a.Write(make([]byte, 2*maxStreamWindow))
		done <- struct{}{}
	}()
	go func() {
		_, _ = a.Read(make([]byte, 1))
		done <- struct{}{}
	}()
	if _, err := io.ReadFull(b, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	waitDone(t, "the first blocked call's return", done)
	waitDone(t, "the second blocked call's return", done)
	if _, err := io.Copy(io.Discard, b); err == nil {
		t.Error("the peer saw a clean end of a stream closed in the middle of a write")
	}
}

// TestMux runs the carrier package's listener and dialer over it.
func TestMux(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	var opened, closed atomic.Int32
	ml := carrier.NewMuxListener(s.ws, carrier.WithPipeHooks(carrier.PipeHooks{
		Open:  func(uint64) { opened.Add(1) },
		Close: func(uint64) { closed.Add(1) },
	}))
	defer func() { _ = ml.Close() }()
	go func() {
		for {
			c, err := ml.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	md, err := carrier.NewMuxDialer(mustDial(t, s.client()))
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		c, err := md.Open(testContext(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, "hello"); err != nil {
			t.Fatal(err)
		}
		if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(c); err != nil || string(got) != "hello" {
			t.Fatalf("echo: %q, %v", got, err)
		}
		_ = c.Close()
	}
	if md.NumStreams() != 0 || md.Closed() {
		t.Errorf("streams %d, closed %v", md.NumStreams(), md.Closed())
	}
	_ = md.Close()
	eventually(t, "the listener sees the pipe close", func() bool { return closed.Load() == 1 })
	if opened.Load() != 1 {
		t.Errorf("opened %d pipes, want 1", opened.Load())
	}
	eventually(t, "the session is given back to the limits", func() bool { return s.ws.Sessions() == 0 && s.wt.Sessions() == 0 })
}

// TestHandshake checks what TLS and QUIC negotiate: a hybrid key exchange,
// and no 0-RTT even for a client that resumes and asks for it.
func TestHandshake(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	cfg := s.client()
	cfg.TLS = cfg.TLS.Clone()
	cfg.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	p := mustDial(t, cfg)
	if st := p.conn.ConnectionState(); st.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange %v, want X25519MLKEM768", st.TLS.CurveID)
	}
	server := s.accept(t)
	if st := server.conn.ConnectionState(); st.TLS.CurveID != tls.X25519MLKEM768 || st.Used0RTT {
		t.Errorf("server: key exchange %v, 0-RTT %v", st.TLS.CurveID, st.Used0RTT)
	}

	u, err := parseURL(cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	tc := cfg.TLS.Clone()
	tc.ServerName, tc.NextProtos = u.Hostname(), []string{"h3"}
	qc := quicConfig(0)
	qc.Allow0RTT = true
	var resumed bool
	// A ticket may arrive after the handshake: dial until one was used.
	for range 20 {
		c, err := quic.DialAddrEarly(testContext(t), u.Host, tc, qc)
		if err != nil {
			t.Fatal(err)
		}
		waitDone(t, "the handshake", c.HandshakeComplete())
		st := c.ConnectionState()
		if st.Used0RTT {
			t.Fatal("the server accepted 0-RTT")
		}
		resumed = resumed || st.TLS.DidResume
		_ = c.CloseWithError(0, "")
		if resumed {
			break
		}
	}
	if !resumed {
		t.Error("no connection was resumed, so 0-RTT was never possible and nothing was tested")
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("token", func(t *testing.T) {
		var got atomic.Int32
		s := startServer(t, wscarrier.ListenConfig{Rejected: func(_ string, why wscarrier.Rejection) { got.Store(int32(why)) }})
		for token, want := range map[string]wscarrier.Rejection{"wrong": wscarrier.RejectBadToken, "": wscarrier.RejectNoToken} {
			cfg := s.client()
			cfg.Token = token
			_, err := Dial(ctx, cfg)
			var de *DialError
			if !errors.As(err, &de) || de.StatusCode != http.StatusUnauthorized || !de.FromBroker || FallBack(err) {
				t.Errorf("token %q: %v", token, err)
			}
			if wscarrier.Rejection(got.Load()) != want {
				t.Errorf("token %q: reported as %v", token, wscarrier.Rejection(got.Load()))
			}
		}
		if s.ws.Sessions() != 0 {
			t.Errorf("%d sessions held", s.ws.Sessions())
		}
	})
	t.Run("admission", func(t *testing.T) {
		s := startServer(t, wscarrier.ListenConfig{Admit: func(string) (wscarrier.Ticket, error) { return nil, waitError{7 * time.Second} }})
		_, err := Dial(ctx, s.client())
		var de *DialError
		if !errors.As(err, &de) || de.BrokerRetryAfter() != 7*time.Second || FallBack(err) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("sessions shared with the WebSocket", func(t *testing.T) {
		s := startServer(t, wscarrier.ListenConfig{MaxSessions: 1})
		ws := s.client().DialConfig
		ws.URL = "wss://" + s.ws.Addr().String() + wscarrier.DefaultPath
		c, err := wscarrier.Dial(ctx, ws)
		if err != nil {
			t.Fatal(err)
		}
		sc, err := s.ws.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_, err = Dial(ctx, s.client())
		var de *DialError
		if !errors.As(err, &de) || de.StatusCode != http.StatusServiceUnavailable || de.BrokerRetryAfter() <= 0 {
			t.Errorf("got %v", err)
		}
		go func() { _ = c.Close() }()
		_ = sc.Close()
		eventually(t, "the slot is free", func() bool { return s.ws.Sessions() == 0 })
		p := mustDial(t, s.client())
		s.accept(t)
		if _, err := wscarrier.Dial(ctx, ws); err == nil {
			t.Error("a WebSocket was admitted over a limit a WebTransport session holds")
		}
		_ = p.Close()
	})
	t.Run("locked out", func(t *testing.T) {
		s := startServer(t, wscarrier.ListenConfig{Screen: func(string) error { return errors.New("locked out") }})
		_, err := Dial(ctx, s.client())
		var de *DialError
		if !errors.As(err, &de) || de.Stage != StageHandshake || !de.Refused() || !FallBack(err) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("another path", func(t *testing.T) {
		s := startServer(t, wscarrier.ListenConfig{})
		cfg := s.client()
		cfg.URL = strings.TrimSuffix(cfg.URL, "tunnel") + "other"
		_, err := Dial(ctx, cfg)
		var de *DialError
		if !errors.As(err, &de) || de.StatusCode != http.StatusNotFound || !FallBack(err) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("proxy", func(t *testing.T) {
		s := startServer(t, wscarrier.ListenConfig{})
		cfg := s.client()
		cfg.Proxy = nil
		t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
		cfg.URL = "wts://broker.example/ccb/tunnel"
		if _, err := Dial(ctx, cfg); !errors.Is(err, ErrProxied) || !FallBack(err) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("silence", func(t *testing.T) {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sock.Close() }()
		err = Reach(ctx, DialConfig{DialConfig: wscarrier.DialConfig{URL: "wts://" + sock.LocalAddr().String() + "/x",
			Proxy: wscarrier.NoProxy, HandshakeTimeout: 100 * time.Millisecond}})
		var de *DialError
		if !errors.As(err, &de) || !de.Silent() || !FallBack(err) {
			t.Errorf("got %v", err)
		}
	})
}

type waitError struct{ d time.Duration }

func (e waitError) Error() string             { return "not now" }
func (e waitError) RetryAfter() time.Duration { return e.d }

func TestReach(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{Admit: func(string) (wscarrier.Ticket, error) {
		t.Error("a reachability test was admitted as a pipe")
		return nil, errors.New("no")
	}})
	if err := Reach(testContext(t), s.client()); err != nil {
		t.Fatal(err)
	}
}

// TestStalledFlows: streams nobody reads do not stop the others.
func TestStalledFlows(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	client, server := mustDial(t, s.client()), s.accept(t)
	ctx := testContext(t)
	for range 64 {
		st, err := client.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := server.AcceptStream(ctx); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = st.Write(make([]byte, 2*streamWindow)) }()
	}
	eventually(t, "the stalled streams' windows are full", func() bool {
		return server.conn.ConnectionStats().BytesReceived >= 64*streamWindow
	})
	a, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = a.Write(make([]byte, 4<<20))
		_ = a.CloseWrite()
	}()
	if n, err := io.Copy(io.Discard, b); err != nil || n != 4<<20 {
		t.Errorf("%d bytes, %v", n, err)
	}
}

// TestStreamLimit: a stream over the limit waits for another to end.
func TestStreamLimit(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{}, func(c *ServeConfig) { c.MaxStreams = 2 })
	client, server := mustDial(t, s.client()), s.accept(t)
	var open []carrier.Stream
	for {
		short, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		st, err := client.OpenStream(short)
		cancel()
		if err != nil {
			if !strings.Contains(err.Error(), "no more streams") {
				t.Fatal(err)
			}
			break
		}
		open = append(open, st)
		if len(open) > 2+extraStreams {
			t.Fatal("the limit does not hold")
		}
	}
	if len(open) < 2 {
		t.Fatalf("only %d streams opened", len(open))
	}
	got := make(chan error, 1)
	go func() {
		_, err := client.OpenStream(testContext(t))
		got <- err
	}()
	_ = open[0].Close()
	st, err := server.AcceptStream(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if err := <-got; err != nil {
		t.Errorf("a stream was not opened once another had ended: %v", err)
	}
}

// TestUnauthorized checks what holds until the peer is authorized, on a
// listener that takes no token.
func TestUnauthorized(t *testing.T) {
	noToken := func() wscarrier.ListenConfig { return wscarrier.ListenConfig{AllowUnauthenticated: true} }
	t.Run("too much data", func(t *testing.T) {
		var got atomic.Int32
		lc := noToken()
		lc.Rejected = func(_ string, why wscarrier.Rejection) { got.Store(int32(why)) }
		s := startServer(t, lc)
		client := mustDial(t, s.client())
		server := s.accept(t)
		if server.Authorized() || s.ws.Unauthorized() != 1 {
			t.Fatalf("authorized %v, %d counted as not", server.Authorized(), s.ws.Unauthorized())
		}
		for range 8 {
			st, err := client.OpenStream(testContext(t))
			if err != nil {
				break
			}
			go func() { _, _ = st.Write(make([]byte, streamWindow)) }()
		}
		waitDone(t, "the pipe's end", client.Done())
		if wscarrier.Rejection(got.Load()) != wscarrier.RejectTooLarge {
			t.Errorf("reported as %v", wscarrier.Rejection(got.Load()))
		}
		eventually(t, "its places are free", func() bool { return s.ws.Unauthorized() == 0 })
	})
	t.Run("authorized", func(t *testing.T) {
		s := startServer(t, noToken())
		client := mustDial(t, s.client())
		server := s.accept(t)
		server.Authorize()
		if !server.Authorized() || s.ws.Unauthorized() != 0 {
			t.Fatalf("authorized %v, %d counted as not", server.Authorized(), s.ws.Unauthorized())
		}
		a, err := client.OpenStream(testContext(t))
		if err != nil {
			t.Fatal(err)
		}
		b, err := server.AcceptStream(testContext(t))
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = a.Write(make([]byte, 4*maxUnauthorizedBytes)); _ = a.CloseWrite() }()
		if n, err := io.Copy(io.Discard, b); err != nil || n != 4*maxUnauthorizedBytes {
			t.Errorf("%d bytes, %v", n, err)
		}
	})
	t.Run("address change", func(t *testing.T) {
		s := startServer(t, noToken())
		relay := proxytest.NewUDPRelay(t, s.wt.Addr().String())
		cfg := s.client()
		cfg.URL = "wts://" + relay.Addr() + wscarrier.DefaultPath
		client := mustDial(t, cfg)
		s.accept(t)
		relay.Rebind()
		if _, err := client.OpenStream(testContext(t)); err != nil {
			t.Fatal(err)
		}
		waitDone(t, "the pipe's end", client.Done())
	})
	t.Run("budget", func(t *testing.T) {
		lc := noToken()
		tk := &budgetTicket{limit: int64(DefaultMaxStreams*streamCost) - 1}
		lc.Admit = func(string) (wscarrier.Ticket, error) { return tk, nil }
		s := startServer(t, lc)
		_, err := Dial(testContext(t), s.client())
		var de *DialError
		if !errors.As(err, &de) || de.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("got %v", err)
		}
		if !tk.done.Load() || s.ws.Sessions() != 0 || s.ws.Unauthorized() != 0 {
			t.Errorf("a refused pipe holds something: done %v, sessions %d, unauthorized %d",
				tk.done.Load(), s.ws.Sessions(), s.ws.Unauthorized())
		}
	})
}

type budgetTicket struct {
	limit int64
	held  atomic.Int64
	done  atomic.Bool
}

func (b *budgetTicket) Authorized() {}
func (b *budgetTicket) Done()       { b.done.Store(true) }
func (b *budgetTicket) Release(int) {}
func (b *budgetTicket) Reserve(n int) error {
	if b.held.Add(int64(n)) > b.limit {
		return errors.New("over budget")
	}
	return nil
}

// TestMigration: an authorized peer whose address changes keeps its pipe,
// which still counts against the address it was opened from.
func TestMigration(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	relay := proxytest.NewUDPRelay(t, s.wt.Addr().String())
	cfg := s.client()
	cfg.URL = "wts://" + relay.Addr() + wscarrier.DefaultPath
	client, server := mustDial(t, cfg), s.accept(t)
	was := server.conn.RemoteAddr().String()
	relay.Rebind()
	a, err := client.OpenStream(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := server.AcceptStream(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.WriteString(a, "still here"); _ = a.CloseWrite() }()
	if got, err := io.ReadAll(b); err != nil || string(got) != "still here" {
		t.Fatalf("%q, %v", got, err)
	}
	eventually(t, "the server moves to the new address", func() bool { return server.conn.RemoteAddr().String() != was })
	if server.RemoteAddr().String() != was {
		t.Errorf("the pipe's address is %v, opened from %s", server.RemoteAddr(), was)
	}
}

// TestSessionless: a connection without a session is closed in time, and
// there may be only so many.
func TestSessionless(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{}, func(c *ServeConfig) {
		c.sessionWait = 300 * time.Millisecond
		c.MaxStreams = sessionlessBytes / streamCost / 4 // so the fewest: 16, and 8 from one address
	})
	cfg := s.client()
	u, err := parseURL(cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	var conns []*quic.Conn
	for {
		c, err := dialQUIC(testContext(t), u, cfg)
		if err != nil {
			var de *DialError
			if !errors.As(err, &de) || !de.Refused() {
				t.Fatal(err)
			}
			break
		}
		if conns = append(conns, c); len(conns) > 200 {
			t.Fatal("no limit on connections without a session")
		}
	}
	for _, c := range conns {
		waitDone(t, "the end of a connection without a session", c.Context().Done())
	}
	eventually(t, "their places are free", func() bool {
		s.wt.mu.Lock()
		defer s.wt.mu.Unlock()
		return s.wt.sessionless == 0 && len(s.wt.perSource) == 0
	})
	mustDial(t, cfg)
}

// TestListenerClose: closing the listener tells the clients, who do not take
// it for a broken path.
func TestListenerClose(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	client := mustDial(t, s.client())
	s.accept(t)
	_ = s.ws.Close()
	waitDone(t, "the pipe's end", client.Done())
	if err := client.PathFailed(); err != nil {
		t.Errorf("taken for a broken path: %v", err)
	}
	waitDone(t, "the connection's end", client.conn.Context().Done())
}

func TestResetKey(t *testing.T) {
	one, _ := proxytest.SelfSignedTLS(t)
	two, _ := proxytest.SelfSignedTLS(t)
	addr, other := &net.UDPAddr{Port: 1}, &net.UDPAddr{Port: 2}
	k := resetKey(one, addr)
	if k == nil || *k != *resetKey(one, addr) {
		t.Fatal("the key is not the same after a restart")
	}
	if *k == *resetKey(two, addr) || *k == *resetKey(one, other) {
		t.Error("another certificate or address has the same key")
	}
	if resetKey(&tls.Config{}, addr) != nil {
		t.Error("a key from no certificate")
	}
}
