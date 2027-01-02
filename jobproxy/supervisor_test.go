package jobproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// scriptedChild runs script as the child: it is given the child's end of
// the socket pair and the proxy's listener.
func scriptedChild(script func(ctrl *net.UnixConn, ln net.Listener)) (SpawnFunc, *atomic.Int32) {
	var kills atomic.Int32
	return func(lnf, ctrlf *os.File) (Child, error) {
		c, err := net.FileConn(ctrlf)
		if err != nil {
			return nil, err
		}
		ln, err := net.FileListener(lnf)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		ctrl := c.(*net.UnixConn)
		ch := &scripted{done: make(chan struct{}), kills: &kills, ctrl: ctrl}
		go func() {
			defer close(ch.done)
			defer func() { _ = ln.Close(); _ = ctrl.Close() }()
			script(ctrl, ln)
		}()
		return ch, nil
	}, &kills
}

type scripted struct {
	done  chan struct{}
	kills *atomic.Int32
	ctrl  *net.UnixConn
	once  sync.Once
}

func (c *scripted) Wait() error { <-c.done; return nil }
func (c *scripted) Kill() {
	c.once.Do(func() { c.kills.Add(1); _ = c.ctrl.Close() })
}

// supervised is a Supervisor on a loopback listener, not yet running.
func supervised(t *testing.T, h Handler, spawn SpawnFunc, timeout time.Duration) (*Supervisor, *net.TCPListener) {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	sup, err := NewSupervisor(SupervisorConfig{Listener: ln, Handler: h, Spawn: spawn, HandshakeTimeout: timeout,
		Owner: func(netip.AddrPort, netip.AddrPort) (int, error) { return os.Getuid(), nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sup.wait.Close() })
	return sup, ln
}

func sendFrame(t *testing.T, ctrl *net.UnixConn, f Frame, fd int) {
	t.Helper()
	b, err := AppendFrame(nil, f)
	if err != nil {
		t.Error(err)
		return
	}
	if err := writeFrame(ctrl, b, fd); err != nil {
		t.Errorf("sending %+v: %v", f, err)
	}
}

// readResults reads results from the broker until n have come.
func readResults(t *testing.T, ctrl *net.UnixConn, n int) map[uint32]Code {
	t.Helper()
	got := map[uint32]Code{}
	var buf []byte
	tmp := make([]byte, 64<<10)
	_ = ctrl.SetReadDeadline(time.Now().Add(30 * time.Second))
	for len(got) < n {
		k, err := ctrl.Read(tmp)
		buf = append(buf, tmp[:k]...)
		for {
			f, used, derr := DecodeFrame(buf)
			if derr != nil {
				t.Errorf("decoding: %v", derr)
				return got
			}
			if used == 0 {
				break
			}
			buf = buf[used:]
			got[f.ID] = f.Code
		}
		if err != nil && len(got) < n {
			t.Errorf("after %d results: %v", len(got), err)
			return got
		}
	}
	return got
}

// recorder is a Pending that records what became of it.
type recorder struct {
	abandoned, relayed atomic.Bool
}

func (r *recorder) Relay(c net.Conn, _ []byte) { r.relayed.Store(true); _ = c.Close() }
func (r *recorder) Abandon()                   { r.abandoned.Store(true) }

type funcHandler struct {
	check   func([]byte) Code
	connect func(context.Context, Request) (Pending, Code)
}

func (h funcHandler) Check(s []byte) Code { return h.check(s) }

// Owner says every secret is this test's user's.
func (h funcHandler) Owner([]byte) (int, bool) { return os.Getuid(), true }
func (h funcHandler) Connect(ctx context.Context, r Request) (Pending, Code) {
	return h.connect(ctx, r)
}

var testSecret = []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

// A client that resets its connection after its answer, before the broker
// adopts it, is a client that left, not a fault of the child's.
func TestHandoffOfADepartedClient(t *testing.T) {
	rec := &recorder{}
	h := funcHandler{
		check:   func([]byte) Code { return CodeOK },
		connect: func(context.Context, Request) (Pending, Code) { return rec, CodeOK },
	}
	reset := make(chan struct{})
	spawn, kills := scriptedChild(func(ctrl *net.UnixConn, ln net.Listener) {
		conn, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		<-reset
		// The client's reset has arrived once a read fails.
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("the client's reset did not arrive")
		}
		sendFrame(t, ctrl, Frame{Type: FrameConnect, ID: 1, Proto: ProtoSOCKS5, Secret: testSecret, Host: "x.test", Port: 1,
			Client: clientAddr(conn)}, -1)
		if got := readResults(t, ctrl, 1); got[1] != CodeOK {
			t.Errorf("connect: %v", got)
		}
		raw, _ := conn.(*net.TCPConn).SyscallConn()
		_ = raw.Control(func(fd uintptr) { sendFrame(t, ctrl, Frame{Type: FrameHandoff, ID: 1}, int(fd)) })
		// The broker still answers this child.
		sendFrame(t, ctrl, Frame{Type: FrameCheck, ID: 2, Secret: testSecret, Client: cl}, -1)
		if got := readResults(t, ctrl, 1); got[2] != CodeOK {
			t.Errorf("check after the handoff: %v", got)
		}
	})
	sup, ln := supervised(t, h, spawn, time.Minute)
	c, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sup.runChild(t.Context()) }()
	_ = c.SetLinger(0)
	_ = c.Close()
	close(reset)
	if err := <-done; err != nil {
		t.Errorf("serving the child: %v", err)
	}
	if kills.Load() != 1 { // runChild ends every child it serves, once
		t.Errorf("the child was ended %d times", kills.Load())
	}
	if !rec.abandoned.Load() && !rec.relayed.Load() {
		t.Error("the destination reached for the client was neither abandoned nor relayed")
	}
}

// Clients that reset after their answers, many times over, do not make the
// broker restart the child.
func TestClientsThatResetKeepTheChild(t *testing.T) {
	h := &testHandler{reg: &Registry{}, names: map[string]string{"echo.test:1": echoServer(t)}}
	secret := newSecret(t)
	if _, _, err := h.reg.Register(secret, "u", os.Getuid(), ""); err != nil {
		t.Fatal(err)
	}
	sup, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour}), nil)
	for range 200 {
		c, err := dialSOCKS(t, addr, secret, "echo.test:1")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.(*net.TCPConn).SetLinger(0)
		_ = c.Close()
	}
	c, err := dialSOCKS(t, addr, secret, "echo.test:1")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "still one child")
	_ = c.Close()
	if n := sup.Spawned(); n != 1 {
		t.Errorf("%d children started, want 1", n)
	}
}

// A child that sends requests and never reads the answers is ended once a
// write to it has waited HandshakeTimeout; the requests waiting on it are
// bounded meanwhile.
func TestChildThatDoesNotReadIsEnded(t *testing.T) {
	var answered atomic.Int64
	h := funcHandler{
		check:   func([]byte) Code { answered.Add(1); return CodeOK },
		connect: func(context.Context, Request) (Pending, Code) { return nil, CodeFailed },
	}
	spawn, kills := scriptedChild(func(ctrl *net.UnixConn, _ net.Listener) {
		var b []byte
		for id := uint32(1); ; id++ {
			b, _ = AppendFrame(b[:0], Frame{Type: FrameCheck, ID: id, Secret: testSecret, Client: cl})
			if _, err := ctrl.Write(b); err != nil {
				return
			}
		}
	})
	sup, ln := supervised(t, h, spawn, 200*time.Millisecond)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	err = sup.runChild(t.Context())
	if !errors.Is(err, errChild) {
		t.Errorf("serving a child that does not read: %v", err)
	}
	if kills.Load() != 1 {
		t.Errorf("the child was ended %d times", kills.Load())
	}
	t.Logf("%d checks answered before the child was ended", answered.Load())
}

// Past maxInFlight requests the broker answers CodeLimited and keeps the
// child; a request the child gives up on is cancelled.
func TestRequestsBeyondTheLimit(t *testing.T) {
	var cancelled atomic.Int64
	h := funcHandler{
		check: func([]byte) Code { return CodeOK },
		connect: func(ctx context.Context, _ Request) (Pending, Code) {
			<-ctx.Done()
			cancelled.Add(1)
			return nil, CodeFailed
		},
	}
	spawn, kills := scriptedChild(func(ctrl *net.UnixConn, _ net.Listener) {
		for id := uint32(1); id <= maxInFlight; id++ {
			sendFrame(t, ctrl, Frame{Type: FrameConnect, ID: id, Proto: ProtoHTTP, Secret: testSecret, Host: "x.test", Port: 1, Client: cl}, -1)
		}
		sendFrame(t, ctrl, Frame{Type: FrameConnect, ID: maxInFlight + 1, Proto: ProtoHTTP, Secret: testSecret, Host: "x.test", Port: 1, Client: cl}, -1)
		if got := readResults(t, ctrl, 1); got[maxInFlight+1] != CodeLimited {
			t.Errorf("the request past the limit: %v, want CodeLimited", got)
		}
		for id := uint32(1); id <= maxInFlight; id++ {
			sendFrame(t, ctrl, Frame{Type: FrameAbandon, ID: id}, -1)
		}
		got := readResults(t, ctrl, maxInFlight)
		for id := uint32(1); id <= maxInFlight; id++ {
			if got[id] != CodeFailed {
				t.Errorf("request %d given up: %v", id, got[id])
				break
			}
		}
	})
	sup, ln := supervised(t, h, spawn, time.Hour)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := sup.runChild(t.Context()); err != nil {
		t.Errorf("serving the child: %v", err)
	}
	if n := cancelled.Load(); n != maxInFlight {
		t.Errorf("%d requests cancelled, want %d", n, maxInFlight)
	}
	if kills.Load() != 1 {
		t.Errorf("the child was ended %d times", kills.Load())
	}
}

// A child that hands over a client other than the one it asked for is
// ended: the broker checked the owner of the one it asked for.
func TestHandoffOfAnotherClientEndsTheChild(t *testing.T) {
	rec := &recorder{}
	h := funcHandler{
		check:   func([]byte) Code { return CodeOK },
		connect: func(context.Context, Request) (Pending, Code) { return rec, CodeOK },
	}
	spawn, kills := scriptedChild(func(ctrl *net.UnixConn, ln net.Listener) {
		a, err1 := ln.Accept()
		b, err2 := ln.Accept()
		if err1 != nil || err2 != nil {
			t.Error(err1, err2)
			return
		}
		defer func() { _ = a.Close(); _ = b.Close() }()
		sendFrame(t, ctrl, Frame{Type: FrameConnect, ID: 1, Proto: ProtoSOCKS5, Secret: testSecret, Host: "x.test", Port: 1,
			Client: clientAddr(a)}, -1)
		if got := readResults(t, ctrl, 1); got[1] != CodeOK {
			t.Errorf("connect: %v", got)
		}
		raw, _ := b.(*net.TCPConn).SyscallConn()
		_ = raw.Control(func(fd uintptr) { sendFrame(t, ctrl, Frame{Type: FrameHandoff, ID: 1}, int(fd)) })
		_, _ = ctrl.Read(make([]byte, 1)) // until the broker closes the socket pair
	})
	sup, ln := supervised(t, h, spawn, time.Minute)
	for range 2 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	if err := sup.runChild(t.Context()); !errors.Is(err, errFrame) {
		t.Errorf("serving the child: %v, want a broken rule", err)
	}
	if !rec.abandoned.Load() || rec.relayed.Load() {
		t.Error("the destination was not abandoned")
	}
	if kills.Load() != 1 {
		t.Errorf("the child was ended %d times", kills.Load())
	}
}

// signalled is a Pending that closes abandoned when it is abandoned.
type signalled struct{ abandoned chan struct{} }

func (p signalled) Relay(c net.Conn, _ []byte) { _ = c.Close() }
func (p signalled) Abandon()                   { close(p.abandoned) }

// A destination reached after the child gave up on its request is released
// at once, not held until the handshake timeout.
func TestDestinationReachedAfterAbandonIsReleased(t *testing.T) {
	p := signalled{abandoned: make(chan struct{})}
	entered := make(chan struct{})
	h := funcHandler{
		check: func([]byte) Code { return CodeOK },
		connect: func(ctx context.Context, _ Request) (Pending, Code) {
			close(entered)
			<-ctx.Done()
			return p, CodeOK // reached all the same
		},
	}
	released := make(chan struct{})
	spawn, _ := scriptedChild(func(ctrl *net.UnixConn, _ net.Listener) {
		sendFrame(t, ctrl, Frame{Type: FrameConnect, ID: 1, Proto: ProtoSOCKS5, Secret: testSecret, Host: "x.test", Port: 1, Client: cl}, -1)
		<-entered
		sendFrame(t, ctrl, Frame{Type: FrameAbandon, ID: 1}, -1)
		<-released
	})
	sup, _ := supervised(t, h, spawn, time.Hour)
	done := make(chan error, 1)
	go func() { done <- sup.runChild(t.Context()) }()
	select {
	case <-p.abandoned:
	case <-time.After(20 * time.Second):
		t.Error("the destination was not released while the child lived")
	}
	close(released)
	if err := <-done; err != nil {
		t.Errorf("serving the child: %v", err)
	}
}

// relayedSignal is a Pending that closes relayed when it relays.
type relayedSignal struct{ relayed chan struct{} }

func (p relayedSignal) Relay(c net.Conn, _ []byte) { _ = c.Close(); close(p.relayed) }
func (p relayedSignal) Abandon()                   {}

// The owner lookup for a handoff does not hold up the child's other
// requests.
func TestHandoffOwnerLookupDoesNotBlockRequests(t *testing.T) {
	p := relayedSignal{relayed: make(chan struct{})}
	h := funcHandler{
		check:   func([]byte) Code { return CodeOK },
		connect: func(context.Context, Request) (Pending, Code) { return p, CodeOK },
	}
	var lookups atomic.Int32
	inLookup, release := make(chan struct{}), make(chan struct{})
	owner := func(netip.AddrPort, netip.AddrPort) (int, error) {
		if lookups.Add(1) == 2 { // the handoff's, after the connect's
			close(inLookup)
			<-release
		}
		return os.Getuid(), nil
	}
	answered := make(chan struct{})
	spawn, _ := scriptedChild(func(ctrl *net.UnixConn, ln net.Listener) {
		a, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = a.Close() }()
		sendFrame(t, ctrl, Frame{Type: FrameConnect, ID: 1, Proto: ProtoSOCKS5, Secret: testSecret, Host: "x.test", Port: 1,
			Client: clientAddr(a)}, -1)
		if got := readResults(t, ctrl, 1); got[1] != CodeOK {
			t.Errorf("connect: %v", got)
		}
		raw, _ := a.(*net.TCPConn).SyscallConn()
		_ = raw.Control(func(fd uintptr) { sendFrame(t, ctrl, Frame{Type: FrameHandoff, ID: 1}, int(fd)) })
		select {
		case <-inLookup:
		case <-time.After(20 * time.Second):
			t.Error("the handoff's owner was not looked up")
			return
		}
		sendFrame(t, ctrl, Frame{Type: FrameCheck, ID: 2, Secret: testSecret, Client: clientAddr(a)}, -1)
		_ = ctrl.SetReadDeadline(time.Now().Add(20 * time.Second))
		if got := readResults(t, ctrl, 1); got[2] != CodeOK {
			t.Errorf("a check during the lookup: %v", got)
		} else {
			close(answered)
		}
	})
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	sup, err := NewSupervisor(SupervisorConfig{Listener: ln, Handler: h, Spawn: spawn, HandshakeTimeout: time.Minute, Owner: owner})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.wait.Close() }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	done := make(chan error, 1)
	go func() { done <- sup.runChild(t.Context()) }()
	select {
	case <-answered:
	case err := <-done:
		t.Fatalf("the child ended first: %v", err)
	case <-time.After(30 * time.Second):
		t.Error("the check was not answered while the lookup ran")
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("serving the child: %v", err)
	}
	select {
	case <-p.relayed:
	case <-time.After(20 * time.Second):
		t.Error("the client was not relayed once its owner was found")
	}
}
