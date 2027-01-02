package jobproxy

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"
	"golang.org/x/time/rate"
)

const envChild = "JOBPROXY_TEST_CHILD"

func TestMain(m *testing.M) {
	switch {
	case os.Getenv(envChild) != "":
		// "confined" or "unconfined", and the ids to take, if any.
		mode, ids, _ := strings.Cut(os.Getenv(envChild), ":")
		uid, gid := -1, -1
		if u, g, ok := strings.Cut(ids, ":"); ok {
			uid, _ = strconv.Atoi(u)
			gid, _ = strconv.Atoi(g)
		}
		seccompLogUnlisted = os.Getenv(envSeccompLog) != ""
		err := RunChildProcess(context.Background(), ChildOptions{UID: uid, GID: gid,
			RequireConfinement: mode == "confined", SkipLandlock: os.Getenv(envNoLandlock) != "", IdleTimeout: time.Hour,
			Logger: slog.New(slog.NewTextHandler(os.Stderr, nil))})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	case os.Getenv(envProbe) != "":
		seccompLogUnlisted = os.Getenv(envSeccompLog) != ""
		os.Exit(runProbe())
	case os.Getenv(envDialer) != "":
		os.Exit(runDialer(os.Getenv(envDialer)))
	}
	os.Exit(m.Run())
}

// envNoLandlock, set for a test run, confines its child processes with the
// seccomp allowlist alone, as on a kernel without Landlock; envSeccompLog
// makes their filters log calls off the list instead of refusing them, to
// find what the list needs.
const (
	envNoLandlock = "JOBPROXY_TEST_NO_LANDLOCK"
	envSeccompLog = "JOBPROXY_TEST_SECCOMP_LOG"
)

// childEnv is env with envNoLandlock and envSeccompLog passed on.
func childEnv(env ...string) []string {
	for _, k := range []string{envNoLandlock, envSeccompLog} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// testHandler is a broker that knows the secrets of reg and connects names
// it has been told of to addresses of this host.
type testHandler struct {
	reg   *Registry
	names map[string]string // host -> address

	mu      sync.Mutex
	relays  int
	refused []string
}

func (h *testHandler) Check(secret []byte) Code {
	if h.reg.Lookup(secret) == nil {
		return CodeBadCredential
	}
	return CodeOK
}

func (h *testHandler) Owner(secret []byte) (int, bool) {
	if c := h.reg.Lookup(secret); c != nil {
		return c.UID, true
	}
	return 0, false
}

func (h *testHandler) Connect(ctx context.Context, r Request) (Pending, Code) {
	if h.reg.Lookup(r.Secret) == nil {
		return nil, CodeBadCredential
	}
	addr, ok := h.names[net.JoinHostPort(r.Host, strconv.Itoa(int(r.Port)))]
	if !ok {
		h.mu.Lock()
		h.refused = append(h.refused, r.Host)
		h.mu.Unlock()
		return nil, CodeNotAllowed
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, CodeUnreachable
	}
	return &testPending{h: h, far: c}, CodeOK
}

type testPending struct {
	h   *testHandler
	far net.Conn
}

func (p *testPending) Relay(client net.Conn, early []byte) {
	p.h.mu.Lock()
	p.h.relays++
	p.h.mu.Unlock()
	defer func() { _ = client.Close(); _ = p.far.Close() }()
	if _, err := p.far.Write(early); err != nil {
		return
	}
	go func() { _, _ = io.Copy(p.far, client) }()
	_, _ = io.Copy(client, p.far)
}

func (p *testPending) Abandon() { _ = p.far.Close() }

// echoServer echoes what each connection sends.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func newSecret(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i*7 + len(t.Name()))
	}
	return []byte(hex.EncodeToString(b))
}

// proxyUnder starts a Supervisor on a loopback listener with spawn, and
// returns the proxy's address.
func proxyUnder(t *testing.T, h Handler, spawn SpawnFunc, lim *rate.Limiter) (*Supervisor, string) {
	t.Helper()
	return proxyWith(t, SupervisorConfig{Handler: h, Spawn: spawn, AuthFailures: lim})
}

// proxyWith is proxyUnder with cfg, whose Listener it sets.
func proxyWith(t *testing.T, cfg SupervisorConfig) (*Supervisor, string) {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listener = ln
	if cfg.Owner == nil && os.Geteuid() == 0 {
		// Run as root, the tests' clients are root's, which the owner
		// lookup refuses; TestSocketOwnerOfAnotherUser tests the lookup.
		cfg.Owner = ownerIs(os.Getuid)
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}
	sup, err := NewSupervisor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := sup.Run(ctx); err != nil {
			t.Errorf("supervisor: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); <-done; _ = ln.Close() })
	return sup, ln.Addr().String()
}

func echoes(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo: %q, %v", buf, err)
	}
}

// deadlineDialer dials TCP connections that give up 20 seconds on.
type deadlineDialer struct{}

func (deadlineDialer) Dial(network, addr string) (net.Conn, error) {
	c, err := net.DialTimeout(network, addr, 20*time.Second)
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	}
	return c, err
}

// dialSOCKS connects to target through the proxy, giving up after 20
// seconds.
func dialSOCKS(t *testing.T, proxyAddr string, secret []byte, target string) (net.Conn, error) {
	t.Helper()
	d, err := proxy.SOCKS5("tcp", proxyAddr, &proxy.Auth{User: "job", Password: string(secret)}, deadlineDialer{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", target)
	if err == nil {
		_ = c.SetDeadline(time.Time{})
	}
	return c, err
}

// dialCONNECT asks for target with HTTP CONNECT and returns the status line.
func dialCONNECT(t *testing.T, proxyAddr string, secret []byte, target, early string) (net.Conn, string) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n%s", target, target, basic("job", string(secret)), early)
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	if strings.Contains(status, " 200 ") && br.Buffered() > 0 {
		t.Fatalf("%d bytes after the reply's head", br.Buffered())
	}
	return c, strings.TrimSpace(status)
}

func TestProxy(t *testing.T) {
	reg := &Registry{}
	secret := newSecret(t)
	_, release, err := reg.Register(secret, "slot1", os.Getuid(), "job.example#1.0#1")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	h := &testHandler{reg: reg, names: map[string]string{"echo.test:7": echoServer(t)}}
	_, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour}), nil)

	// SOCKS5, with the name passed on as it is.
	c, err := dialSOCKS(t, addr, secret, "echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "over socks")
	_ = c.Close()

	// CONNECT, with bytes sent before the reply.
	c, status := dialCONNECT(t, addr, secret, "echo.test:7", "early ")
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT: %q", status)
	}
	buf := make([]byte, len("early "))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "early " {
		t.Fatalf("early bytes came back as %q, %v", buf, err)
	}
	echoes(t, c, "over connect")

	// A secret nobody registered.
	if c, err := dialSOCKS(t, addr, newSecret(&testing.T{}), "echo.test:7"); err == nil {
		_ = c.Close()
		t.Error("SOCKS5 with a secret nobody registered connected")
	}
	if _, status := dialCONNECT(t, addr, []byte("nope"), "echo.test:7", ""); !strings.Contains(status, " 407 ") {
		t.Errorf("CONNECT with a secret nobody registered: %q", status)
	}
	// A destination the broker does not allow.
	if _, status := dialCONNECT(t, addr, secret, "other.test:7", ""); !strings.Contains(status, " 403 ") {
		t.Errorf("CONNECT to a destination not allowed: %q", status)
	}
	if c, err := dialSOCKS(t, addr, secret, "other.test:7"); err == nil {
		_ = c.Close()
		t.Error("SOCKS5 to a destination not allowed connected")
	}
}

// countingSpawner records the children it starts and their exits.
type countingSpawner struct {
	inner  SpawnFunc
	exited chan struct{}
}

func (s *countingSpawner) spawn(ln, ctrl *os.File) (Child, error) {
	c, err := s.inner(ln, ctrl)
	if err != nil {
		return nil, err
	}
	return &notifyChild{Child: c, exited: s.exited}, nil
}

type notifyChild struct {
	Child
	exited chan struct{}
	once   sync.Once
}

func (c *notifyChild) Wait() error {
	err := c.Child.Wait()
	c.once.Do(func() { c.exited <- struct{}{} })
	return err
}

// A child exits when it has been idle, and the next connection starts
// another; a connection it handed over goes on.
func TestChildIdleExitAndRespawn(t *testing.T) {
	reg := &Registry{}
	secret := newSecret(t)
	_, release, _ := reg.Register(secret, "slot1", os.Getuid(), "")
	defer release()
	h := &testHandler{reg: reg, names: map[string]string{"echo.test:7": echoServer(t)}}
	cs := &countingSpawner{inner: UnconfinedSpawner(ChildConfig{IdleTimeout: 50 * time.Millisecond}), exited: make(chan struct{}, 4)}
	sup, addr := proxyUnder(t, h, cs.spawn, nil)
	if n := sup.Spawned(); n != 0 {
		t.Fatalf("%d children before any connection", n)
	}
	held, err := dialSOCKS(t, addr, secret, "echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	echoes(t, held, "first")
	select {
	case <-cs.exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the child did not exit when idle")
	}
	echoes(t, held, "after the child exited")
	c, err := dialSOCKS(t, addr, secret, "echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "second")
	_ = c.Close()
	if n := sup.Spawned(); n != 2 {
		t.Errorf("%d children started, want 2", n)
	}
}

// A bad secret is answered at once, past the rate of failures too: an
// answer held back would hold a handshake slot.
func TestBadSecretsAnsweredAtOnce(t *testing.T) {
	h := &testHandler{reg: &Registry{}, names: map[string]string{}}
	lim := rate.NewLimiter(rate.Every(time.Hour), 1)
	_, addr := proxyUnder(t, h, UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour}), lim)
	for i := range 3 {
		start := time.Now()
		if _, status := dialCONNECT(t, addr, []byte("a"), "x.test:1", ""); !strings.Contains(status, " 407 ") {
			t.Fatalf("failure %d: %q", i, status)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("failure %d was answered after %v", i, d)
		}
	}
}

// The broker ends a child that hands it a socket that is not a client of
// the proxy.
func TestHandoffOfAnotherSocketEndsTheChild(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	var ended atomic.Bool
	spawn := func(lnf, ctrlf *os.File) (Child, error) {
		c, err := net.FileConn(ctrlf)
		if err != nil {
			return nil, err
		}
		ctrl := c.(*net.UnixConn)
		o, err := net.Dial("tcp", other.Addr().String())
		if err != nil {
			return nil, err
		}
		raw, _ := o.(*net.TCPConn).SyscallConn()
		b, _ := AppendFrame(nil, Frame{Type: FrameHandoff, ID: 1})
		_ = raw.Control(func(fd uintptr) { _ = writeFrame(ctrl, b, int(fd)) })
		done := make(chan struct{})
		go func() {
			_, _ = ctrl.Read(make([]byte, 1)) // until the broker closes its end
			ended.Store(true)
			_ = ctrl.Close()
			_ = o.Close()
			close(done)
		}()
		return &fakeChild{done: done}, nil
	}
	sup, err := NewSupervisor(SupervisorConfig{Listener: ln, Handler: &testHandler{reg: &Registry{}}, Spawn: spawn})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", ln.Addr().String()) // makes the listener readable
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := sup.runChild(context.Background()); err == nil || !errors.Is(err, errFrame) {
		t.Errorf("serving the child: %v", err)
	}
	if !ended.Load() {
		t.Error("the broker did not close its end")
	}
}

type fakeChild struct{ done chan struct{} }

func (c *fakeChild) Wait() error { <-c.done; return nil }
func (c *fakeChild) Kill()       {}
