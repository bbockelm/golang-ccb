package ccbserver

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	"golang.org/x/net/proxy"

	"github.com/bbockelm/golang-ccb/jobproxy"
	"github.com/bbockelm/golang-ccb/jobproxy/registration"
)

// proxyRig is a broker on the jobs' host serving the job proxy, and the exit
// at the far end of its WebSocket carrier.
type proxyRig struct {
	t            *testing.T
	exit, inside *Server
	exitAudit    *fakeJournal
	insideAddr   string // where a wrapper registers
	fsDir        string // the inside broker's FS directory
	host         string // a non-loopback address of this host
	echo         string // host:port, on the job allow-list
	other        string // host:port, on the daemons' allow-list alone
	childExits   atomic.Int32
}

type rigOptions struct {
	exit      func(*Config)
	inside    func(*JobProxyConfig)
	childIdle time.Duration
}

// echoServer serves an echo on host until the test ends, and returns its
// address.
func echoServer(t *testing.T, host string) string {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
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
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func currentAccount(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skipf("no current user: %v", err)
	}
	if u.Username == "root" {
		t.Skip("the job proxy takes no registration from root")
	}
	return u.Username
}

// childCounter wraps a child to count its exits.
type childCounter struct {
	jobproxy.Child
	n *atomic.Int32
}

func (c childCounter) Wait() error {
	err := c.Child.Wait()
	c.n.Add(1)
	return err
}

func startProxyRig(t *testing.T, o rigOptions) *proxyRig {
	t.Helper()
	account := currentAccount(t)
	r := &proxyRig{t: t, host: nonLoopbackIPv4(t)}
	r.echo, r.other = echoServer(t, r.host), echoServer(t, r.host)
	_, port, _ := net.SplitHostPort(r.echo)
	allow, err := ParseJobProxyTargets(r.echo + ", echo.test:" + port)
	if err != nil {
		t.Fatal(err)
	}
	carrierURL, carrierLn := heldCarrier(t, "ws")
	_, r.exit, r.exitAudit = startAuditServer(t, AuditEvents{JobFlows: true}, func(c *Config) {
		c.OutboundProxy, c.VPNAuthorizer = true, anySender
		c.CarrierListen, c.CarrierInner, c.CarrierUnauthenticated = carrierURL, carrierLn, true
		c.JobProxyExit, c.JobProxyTargetAllowlist = true, allow
		c.OutboundTargetAllowlist = []string{r.host}
		if o.exit != nil {
			o.exit(c)
		}
	})
	// A name the job gives resolves at the exit.
	r.exit.jobProxyExit.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "echo.test." {
			return []netip.Addr{netip.MustParseAddr(r.host)}, nil
		}
		return nil, fmt.Errorf("no such host %s", host)
	}

	proxyLn, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })
	idle := o.childIdle
	if idle == 0 {
		idle = time.Minute
	}
	spawn := jobproxy.UnconfinedSpawner(jobproxy.ChildConfig{IdleTimeout: idle, HandshakeTimeout: 5 * time.Second})
	if os.Getenv(envExecJobProxyChild) != "" {
		// The child as the broker runs it: a process of its own, confined.
		env := []string{envJobProxyChild + "=" + idle.String()}
		if v := os.Getenv(envJobProxyNoLandlock); v != "" {
			env = append(env, envJobProxyNoLandlock+"="+v)
		}
		spawn = jobproxy.ExecSpawner(os.Args[0], nil, env, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	}
	r.fsDir = t.TempDir()
	jc := &JobProxyConfig{
		Listener:    proxyLn,
		FSDir:       r.fsDir,
		MayRegister: func(a string) bool { return a == account },
		Spawn: func(l, c *os.File) (jobproxy.Child, error) {
			ch, err := spawn(l, c)
			if err != nil {
				return nil, err
			}
			return childCounter{Child: ch, n: &r.childExits}, nil
		},
	}
	if o.inside != nil {
		o.inside(jc)
	}
	r.insideAddr, r.inside, _ = startAuditServer(t, AuditEvents{}, func(c *Config) {
		c.OutboundNextHop, c.OutboundNextHopSecurity = carrierURL, plaintextSec()
		c.CarrierUnauthenticated = true
		c.JobProxy = jc
	})
	return r
}

func (r *proxyRig) proxyAddr() string {
	return r.inside.cfg.JobProxy.Listener.Addr().String()
}

// register registers a secret as the wrapper would.
func (r *proxyRig) register(jobID string) *registration.Registration {
	r.t.Helper()
	reg, err := registration.Register(r.t.Context(), registration.Config{Broker: r.insideAddr, FSDir: r.fsDir, GlobalJobID: jobID})
	if err != nil {
		r.t.Fatalf("registering: %v", err)
	}
	r.t.Cleanup(func() { _ = reg.Close() })
	return reg
}

// socks connects to target through the proxy over SOCKS5.
func (r *proxyRig) socks(secret, target string) (net.Conn, error) {
	d, err := proxy.SOCKS5("tcp", r.proxyAddr(), &proxy.Auth{User: "job", Password: secret}, &net.Dialer{Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	return d.Dial("tcp", target)
}

// connect connects to target through the proxy with HTTP CONNECT, and
// returns the connection and the proxy's status.
func (r *proxyRig) connect(secret, target string) (net.Conn, int, error) {
	c, err := net.DialTimeout("tcp", r.proxyAddr(), 10*time.Second)
	if err != nil {
		return nil, 0, err
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if secret != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("job:"+secret)) + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		_ = c.Close()
		return nil, 0, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = c.Close()
		return nil, 0, err
	}
	_ = resp.Body.Close() // the answer to a CONNECT has no body
	if resp.StatusCode != http.StatusOK {
		_ = c.Close()
		return nil, resp.StatusCode, nil
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		_ = c.Close()
		return nil, 0, errors.New("bytes after the proxy's answer")
	}
	return c, resp.StatusCode, nil
}

func echoes(t *testing.T, c net.Conn, what string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	send(t, c, what)
	wantRead(t, "the echo", c, what)
}

func TestJobProxyReachesAllowedTargets(t *testing.T) {
	r := startProxyRig(t, rigOptions{})
	reg := r.register("submit.example#12.0#1700000000")
	if got := r.inside.JobProxyRegistrations(); got != 1 {
		t.Fatalf("registrations = %d, want 1", got)
	}
	_, port, _ := net.SplitHostPort(r.echo)

	for _, target := range []string{r.echo, "echo.test:" + port} {
		c, err := r.socks(reg.Secret(), target)
		if err != nil {
			t.Fatalf("SOCKS5 to %s: %v", target, err)
		}
		echoes(t, c, "over socks to "+target)
		_ = c.Close()

		c, code, err := r.connect(reg.Secret(), target)
		if err != nil || code != http.StatusOK {
			t.Fatalf("CONNECT to %s: %d %v", target, code, err)
		}
		echoes(t, c, "over connect to "+target)
		_ = c.Close()
	}

	// The exit's journal says which job each connection was for.
	eventually(t, "the exit's journal records the job", func() bool {
		for _, e := range r.exitAudit.all() {
			if name, _ := e.Details["Name"].(string); strings.Contains(name, "submit.example#12.0#1700000000") {
				return true
			}
		}
		return false
	})
}

func TestJobProxyRefusesCredentials(t *testing.T) {
	r := startProxyRig(t, rigOptions{})
	reg := r.register("")
	unknown := strings.Repeat("0f", 32)
	if c, err := r.socks(unknown, r.echo); err == nil {
		_ = c.Close()
		t.Error("SOCKS5 with an unregistered secret was let through")
	}
	if _, code, err := r.connect(unknown, r.echo); err != nil || code != http.StatusProxyAuthRequired {
		t.Errorf("CONNECT with an unregistered secret: %d %v, want 407", code, err)
	}
	if _, code, err := r.connect("", r.echo); err != nil || code != http.StatusProxyAuthRequired {
		t.Errorf("CONNECT with no credentials: %d %v, want 407", code, err)
	}

	// A connection open when the registration closes is ended, and the
	// secret no longer works.
	c, err := r.socks(reg.Secret(), r.echo)
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "before")
	secret := reg.Secret()
	_ = reg.Close()
	eventually(t, "the secret to be forgotten", func() bool { return r.inside.JobProxyRegistrations() == 0 })
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the connection outlived its registration")
	}
	if c, err := r.socks(secret, r.echo); err == nil {
		_ = c.Close()
		t.Error("SOCKS5 with a revoked secret was let through")
	}
	if _, code, err := r.connect(secret, r.echo); err != nil || code != http.StatusProxyAuthRequired {
		t.Errorf("CONNECT with a revoked secret: %d %v, want 407", code, err)
	}
}

func TestJobProxyRefusesTargets(t *testing.T) {
	r := startProxyRig(t, rigOptions{})
	reg := r.register("")
	_, otherPort, _ := net.SplitHostPort(r.other)

	// r.other is on the daemons' allow-list: a daemon may reach it through
	// the exit.
	conn, err := ccb.OutboundConnect(t.Context(), r.exit.cfg.PublicAddress, "<"+r.other+">", ccb.OutboundOptions{
		Security: plaintextSec(), Name: "a daemon", Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("a daemon's connection to %s: %v", r.other, err)
	}
	echoes(t, conn, "daemon")
	_ = conn.Close()

	for target, why := range map[string]string{
		r.other:                                   "this broker's own address",                 // the daemons' allow-list only, on this host
		"echo.test:" + otherPort:                  "refused by CCB_JOB_PROXY_TARGET_ALLOWLIST", // a listed name on another port
		"127.0.0.1:" + otherPort:                  "not an address jobs may reach",             // loopback
		"elsewhere.test:" + otherPort:             "refused by CCB_JOB_PROXY_TARGET_ALLOWLIST", // not listed
		net.JoinHostPort("169.254.169.254", "80"): "not an address jobs may reach",             // link-local
	} {
		// The exit's reason.
		host, port, _ := net.SplitHostPort(target)
		n, _ := strconv.Atoi(port)
		if _, err := r.exit.connectJobProxyTarget(t.Context(), jobProxyTarget(host, uint16(n))); err == nil ||
			!errors.As(err, new(targetRefused)) || !strings.Contains(err.Error(), why) {
			t.Errorf("the exit on %s: %v, want %q", target, err, why)
		}
		// x/net/proxy reports reply 0x02 as "not allowed by ruleset".
		if c, err := r.socks(reg.Secret(), target); err == nil {
			_ = c.Close()
			t.Errorf("SOCKS5 to %s was let through", target)
		} else if !strings.Contains(err.Error(), "not allowed by ruleset") {
			t.Errorf("SOCKS5 to %s: %v, want a refusal by ruleset", target, err)
		}
		if _, code, err := r.connect(reg.Secret(), target); err != nil || code != http.StatusForbidden {
			t.Errorf("CONNECT to %s: %d %v, want 403", target, code, err)
		}
	}

	// Plain HTTP through the proxy is refused with a status that says so.
	c, err := net.Dial("tcp", r.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET http://"+r.echo+"/ HTTP/1.1\r\nHost: "+r.echo+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("GET through the proxy: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET through the proxy: %d, want 405", resp.StatusCode)
	}
}

func TestJobProxyRegistrationRules(t *testing.T) {
	r := startProxyRig(t, rigOptions{inside: func(jc *JobProxyConfig) {
		jc.MayRegister = func(string) bool { return false }
	}})
	if _, err := registration.Register(t.Context(), registration.Config{Broker: r.insideAddr, FSDir: r.fsDir}); err == nil ||
		!strings.Contains(err.Error(), "may not register") {
		t.Errorf("an account not allowed registered: %v", err)
	}
	// A GlobalJobId that is not printable ASCII is refused.
	r2 := startProxyRig(t, rigOptions{})
	for _, id := range []string{"a\nb", "a b", strings.Repeat("x", 257), "caf\u00e9"} {
		if _, err := registration.Register(t.Context(), registration.Config{Broker: r2.insideAddr, FSDir: r2.fsDir, GlobalJobID: id}); err == nil ||
			!strings.Contains(err.Error(), "GlobalJobId") {
			t.Errorf("GlobalJobId %q: %v", id, err)
		}
	}
	// A handshake without FS is refused.
	none := &security.SecurityConfig{Authentication: security.SecurityNever, Encryption: security.SecurityNever, Integrity: security.SecurityNever}
	if _, err := registration.Register(t.Context(), registration.Config{Broker: r.insideAddr, FSDir: r.fsDir, Security: none}); err == nil {
		t.Error("a registration without authentication was taken")
	}
}

// Jobs' connections use a carrier session of their own, which closes when
// idle.
func TestJobProxyOwnCarrier(t *testing.T) {
	r := startProxyRig(t, rigOptions{inside: func(jc *JobProxyConfig) { jc.TunnelIdleTimeout = 200 * time.Millisecond }})
	reg := r.register("")
	daemons, err := r.inside.carrier.session(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.inside.jobCarriers) != 1 {
		t.Fatalf("%d jobs' carriers, want 1", len(r.inside.jobCarriers))
	}
	jobs := r.inside.jobCarriers[0]
	c, err := r.socks(reg.Secret(), r.echo)
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "hello")
	md, err := jobs.liveSession()
	if err != nil || md == nil {
		t.Fatalf("the jobs' carrier has no session: %v", err)
	}
	if n := md.NumStreams(); n != 1 {
		t.Errorf("the jobs' carrier carries %d streams, want 1", n)
	}
	if n := daemons.NumStreams(); n != 0 {
		t.Errorf("the daemons' carrier carries %d streams, want 0", n)
	}
	_ = c.Close()
	eventually(t, "the idle jobs' carrier to close", func() bool {
		jobs.mu.Lock()
		defer jobs.mu.Unlock()
		return jobs.md == nil
	})
	if daemons.Closed() {
		t.Error("the daemons' carrier closed with the jobs'")
	}
	// The next connection opens another.
	c, err = r.socks(reg.Secret(), r.echo)
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "again")
	_ = c.Close()
}

// The child exits when idle, and another starts with the next connection.
func TestJobProxyChildIdleExit(t *testing.T) {
	r := startProxyRig(t, rigOptions{childIdle: 100 * time.Millisecond})
	reg := r.register("")
	c, err := r.socks(reg.Secret(), r.echo)
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "first")
	_ = c.Close()
	if n := r.inside.JobProxyChildren(); n != 1 {
		t.Fatalf("%d children started, want 1", n)
	}
	eventually(t, "the idle child to exit", func() bool { return r.childExits.Load() == 1 })
	c, err = r.socks(reg.Secret(), r.echo)
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "second")
	_ = c.Close()
	if n := r.inside.JobProxyChildren(); n != 2 {
		t.Errorf("%d children started, want 2", n)
	}
}

func TestJobProxyLimits(t *testing.T) {
	t.Run("per job", func(t *testing.T) {
		r := startProxyRig(t, rigOptions{inside: func(jc *JobProxyConfig) { jc.MaxStreamsPerJob = 2 }})
		a, b := r.register(""), r.register("")
		var open []net.Conn
		defer func() {
			for _, c := range open {
				_ = c.Close()
			}
		}()
		for i := range 2 {
			c, err := r.socks(a.Secret(), r.echo)
			if err != nil {
				t.Fatalf("connection %d: %v", i, err)
			}
			open = append(open, c)
		}
		if _, code, _ := r.connect(a.Secret(), r.echo); code != http.StatusTooManyRequests {
			t.Errorf("a third connection: %d, want 429", code)
		}
		// Another job is not held back by it.
		c, err := r.socks(b.Secret(), r.echo)
		if err != nil {
			t.Fatalf("another job: %v", err)
		}
		open = append(open, c)
		// One closed makes room.
		_ = open[0].Close()
		eventually(t, "room for another connection", func() bool {
			c, err := r.socks(a.Secret(), r.echo)
			if err != nil {
				return false
			}
			open = append(open, c)
			return true
		})
	})
	t.Run("per machine", func(t *testing.T) {
		r := startProxyRig(t, rigOptions{inside: func(jc *JobProxyConfig) { jc.MaxStreams = 1 }})
		a, b := r.register(""), r.register("")
		c, err := r.socks(a.Secret(), r.echo)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if _, code, _ := r.connect(b.Secret(), r.echo); code != http.StatusTooManyRequests {
			t.Errorf("past CCB_JOB_PROXY_MAX_STREAMS: %d, want 429", code)
		}
	})
	t.Run("registrations per account", func(t *testing.T) {
		r := startProxyRig(t, rigOptions{inside: func(jc *JobProxyConfig) { jc.MaxRegistrationsPerAccount = 1 }})
		a := r.register("")
		if _, err := registration.Register(t.Context(), registration.Config{Broker: r.insideAddr, FSDir: r.fsDir}); err == nil ||
			!strings.Contains(err.Error(), "too many") {
			t.Errorf("a second registration of the account: %v", err)
		}
		_ = a.Close()
		eventually(t, "room for another registration", func() bool { return r.inside.JobProxyRegistrations() == 0 })
		r.register("")
	})
	t.Run("bytes sent with the request", func(t *testing.T) {
		const burst = 1 << 20
		r := startProxyRig(t, rigOptions{inside: func(jc *JobProxyConfig) {
			jc.BandwidthPerJob = Rate{PerSecond: 1, Burst: burst}
		}})
		a := r.register("")
		c, err := net.Dial("tcp", r.proxyAddr())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		early := strings.Repeat("e", 1000)
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nProxy-Authorization: Basic %s\r\n\r\n%s", r.echo,
			base64.StdEncoding.EncodeToString([]byte("job:"+a.Secret())), early)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT: %v %v", resp, err)
		}
		_ = resp.Body.Close()
		if br.Buffered() > 0 {
			t.Fatal("bytes after the proxy's answer")
		}
		wantRead(t, "the echo of the early bytes", c, early)
		// The early bytes and their echo both passed the job's limiter.
		cred := r.inside.jobProxy.registry.Lookup([]byte(a.Secret()))
		if used := burst - r.inside.jobProxy.jobLimiter(cred).Tokens(); used < float64(2*len(early)-10) {
			t.Errorf("the job's limiter counted %.0f bytes, want %d", used, 2*len(early))
		}
	})
	t.Run("per pipe at the exit", func(t *testing.T) {
		r := startProxyRig(t, rigOptions{exit: func(c *Config) { c.JobProxyMaxStreamsPerPipe = 1 }})
		a := r.register("")
		c, err := r.socks(a.Secret(), r.echo)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if _, code, _ := r.connect(a.Secret(), r.echo); code != http.StatusTooManyRequests {
			t.Errorf("past CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE: %d, want 429", code)
		}
	})
	t.Run("bandwidth per job", func(t *testing.T) {
		const rate = 256 << 10
		r := startProxyRig(t, rigOptions{inside: func(jc *JobProxyConfig) {
			jc.BandwidthPerJob = Rate{PerSecond: rate, Burst: 64 << 10}
		}})
		a := r.register("")
		c, err := r.socks(a.Secret(), r.echo)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		// Each byte crosses the relay twice, there and back: 192 KiB each way
		// is at least a second past the burst.
		const n = 192 << 10
		start := time.Now()
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = c.Write(make([]byte, n)) })
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.CopyN(io.Discard, c, n); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		if d := time.Since(start); d < time.Second {
			t.Errorf("%d bytes there and back took %v, under CCB_JOB_PROXY_BANDWIDTH_PER_JOB of %d bytes a second", n, d, rate)
		}
	})
}

// A secret is the account's that registered it, and stays registered while
// any registration holds it.
func TestJobProxySecretHeldTwice(t *testing.T) {
	r := startProxyRig(t, rigOptions{})
	secret := strings.Repeat("a1", 32)
	first, err := registration.Register(t.Context(), registration.Config{Broker: r.insideAddr, FSDir: r.fsDir, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	second, err := registration.Register(t.Context(), registration.Config{Broker: r.insideAddr, FSDir: r.fsDir, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	c, err := r.socks(secret, r.echo)
	if err != nil {
		t.Fatalf("the secret a second registration holds: %v", err)
	}
	echoes(t, c, "held")
	_ = c.Close()
	_ = second.Close()
	eventually(t, "the secret to be forgotten", func() bool { return r.inside.JobProxyRegistrations() == 0 })
}

func TestParseJobProxyTargets(t *testing.T) {
	good := map[string]string{
		"example.org:443":         "example.org:443",
		"*.example.org:*":         "*.example.org:*",
		"10.0.0.0/8:22":           "10.0.0.0/8:22",
		"[2001:db8::/32]:443":     "[2001:db8::/32]:443",
		"[2001:db8::1]:80":        "[2001:db8::1]:80",
		"192.0.2.1:8080":          "192.0.2.1:8080",
		"[::ffff:10.0.0.0/104]:1": "[::ffff:10.0.0.0/104]:1",
	}
	for in := range good {
		ts, err := ParseJobProxyTargets(in)
		if err != nil || len(ts) != 1 {
			t.Errorf("%q: %v", in, err)
		}
	}
	if ts, _ := ParseJobProxyTargets("[::ffff:10.0.0.0/104]:1"); ts[0].prefix != netip.MustParsePrefix("10.0.0.0/8") {
		t.Errorf("an IPv4 block written as IPv6 is %v", ts[0].prefix)
	}
	for _, bad := range []string{"example.org", "*:443", "example.org:0", "example.org:http", "bad_name!:1", "10.0.0.0/33:1", "*.:1", "[fe80::1%en0]:1"} {
		if _, err := ParseJobProxyTargets(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	ts, err := ParseJobProxyTargets("a.example:1, *.b.example:*  192.0.2.0/24:5")
	if err != nil || len(ts) != 3 {
		t.Fatalf("a list: %v %v", ts, err)
	}
}

// With no allow-list, a job reaches every destination but those the exit
// always refuses: loopback, link-local and metadata addresses, this
// broker's own, and the deny-list and blocked ports.
func TestJobProxyPolicyWithoutAllowlist(t *testing.T) {
	exit := &jobExitPolicy{deny: prefixes("203.0.113.0/24"), blocked: []uint16{25},
		ownAddresses: func(context.Context, string) (map[netip.Addr]bool, error) {
			return map[netip.Addr]bool{netip.MustParseAddr("198.51.100.7"): true}, nil
		}}
	names := map[string][]netip.Addr{
		"public.test":  {netip.MustParseAddr("9.9.9.9")},
		"private.test": {netip.MustParseAddr("10.9.9.8")},
		"ula.test":     {netip.MustParseAddr("fd00::1")},
		"lo.test":      {netip.MustParseAddr("127.0.0.1")},
		"own.test":     {netip.MustParseAddr("198.51.100.7")},
		"deny.test":    {netip.MustParseAddr("203.0.113.5")},
		"mixed.test":   {netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("9.9.9.8")},
	}
	// Addresses that are loopback, unspecified, link-local or a cloud's
	// metadata service written another way; refused as literals and as what
	// a name resolves to.
	special := []string{"::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "0.0.0.0", "::", "fe80::1%eth0",
		"fd00:ec2::254", "100.100.100.200"}
	for _, a := range special {
		names["special-"+a+".test"] = []netip.Addr{netip.MustParseAddr(a)}
	}
	p := &jobProxyPolicy{all: true, exit: exit, lookup: func(_ context.Context, h string) ([]netip.Addr, error) {
		if as, ok := names[strings.TrimSuffix(h, ".")]; ok {
			return as, nil
		}
		return nil, errors.New("no such host")
	}}
	type resolveCase struct {
		host string
		port uint16
		want string // the one address reached, or "" for a refusal
	}
	cases := []resolveCase{
		{"public.test", 443, "9.9.9.9"},
		{"private.test", 22, ""},
		{"ula.test", 80, ""},
		{"mixed.test", 80, "9.9.9.8"},
		{"8.8.8.8", 1, "8.8.8.8"},
		{"10.2.2.3", 8080, ""},
		{"lo.test", 80, ""},
		{"own.test", 80, ""},
		{"deny.test", 80, ""},
		{"public.test", 25, ""},
		{"127.0.0.1", 80, ""},
		{"169.254.169.254", 80, ""},
		{"198.51.100.7", 80, ""},
		{"unknown.test", 443, ""},
		{"not a name", 443, ""},
	}
	for _, a := range special {
		cases = append(cases, resolveCase{a, 80, ""}, resolveCase{"special-" + a + ".test", 443, ""})
	}
	check := func(p *jobProxyPolicy, cases []resolveCase) {
		t.Helper()
		for _, tc := range cases {
			got, err := p.resolve(t.Context(), tc.host, tc.port)
			switch {
			case tc.want == "" && err == nil:
				t.Errorf("%s:%d reached %v, want a refusal", tc.host, tc.port, got)
			case tc.want != "" && err != nil:
				t.Errorf("%s:%d refused: %v", tc.host, tc.port, err)
			case tc.want != "" && (len(got) != 1 || asIPv4(got[0].Addr()).String() != tc.want):
				t.Errorf("%s:%d reached %v, want %s", tc.host, tc.port, got, tc.want)
			}
		}
	}
	check(p, cases)

	// With a VPN allow-list, proxy connections follow it as VPN traffic does.
	exit.allow = prefixes("10.9.9.0/24")
	check(p, []resolveCase{
		{"private.test", 22, "10.9.9.8"},
		{"10.9.9.1", 80, "10.9.9.1"},
		{"public.test", 443, ""},
		{"10.2.2.3", 8080, ""},
		{"lo.test", 80, ""},
		{"public.test", 25, ""},
	})
}

// An exit without CCB_JOB_PROXY_EXIT carries no job proxy traffic; with it
// and no list, the classes the exit always refuses stay refused.
func TestJobProxyExitKnob(t *testing.T) {
	r := startProxyRig(t, rigOptions{exit: func(c *Config) { c.JobProxyTargetAllowlist = nil }})
	if p := r.exit.jobProxyExit; p == nil || !p.all {
		t.Fatalf("an exit with no list: %+v", p)
	}
	noList := r.exit.jobProxyExit
	host, port, _ := net.SplitHostPort(r.echo)
	n, _ := strconv.Atoi(port)
	r.exit.jobProxyExit = nil // as with CCB_JOB_PROXY_EXIT unset
	if _, err := r.exit.connectJobProxyTarget(t.Context(), jobProxyTarget(host, uint16(n))); err == nil ||
		!errors.As(err, new(targetRefused)) || !strings.Contains(err.Error(), "CCB_JOB_PROXY_EXIT") {
		t.Errorf("an exit that is off: %v", err)
	}
	reg := r.register("")
	if c, err := r.socks(reg.Secret(), r.echo); err == nil {
		_ = c.Close()
		t.Error("SOCKS5 through an exit that is off was let through")
	}
	r.exit.jobProxyExit = noList
	for target, why := range map[string]string{
		r.echo:                       "this broker's own address",
		"127.0.0.1:" + port:          "not an address jobs may reach",
		"169.254.169.254:80":         "not an address jobs may reach",
		net.JoinHostPort(host, "25"): "CCB_VPN_BLOCKED_PORTS",
	} {
		h, p, _ := net.SplitHostPort(target)
		n, _ := strconv.Atoi(p)
		if _, err := r.exit.connectJobProxyTarget(t.Context(), jobProxyTarget(h, uint16(n))); err == nil ||
			!strings.Contains(err.Error(), why) {
			t.Errorf("no list, %s: %v, want %q", target, err, why)
		}
	}
	if err := (&Config{PublicAddress: "x", Security: plaintextSec(), JobProxyExit: true}).check(); err == nil {
		t.Error("JobProxyExit without OutboundProxy was taken")
	}
	if err := (&Config{PublicAddress: "x", Security: plaintextSec(), OutboundProxy: true,
		JobProxyTargetAllowlist: []JobProxyTarget{{}}}).check(); err == nil {
		t.Error("JobProxyTargetAllowlist without JobProxyExit was taken")
	}
}

func TestJobProxyPolicy(t *testing.T) {
	allow, err := ParseJobProxyTargets("named.test:443, *.wild.test:*, both.wild.test:80, 192.0.2.10:443, 10.1.0.0/16:22, 0.0.0.0/0:8443, 198.51.100.7:9")
	if err != nil {
		t.Fatal(err)
	}
	exit := &jobExitPolicy{deny: prefixes("203.0.113.0/24"), blocked: []uint16{25},
		ownAddresses: func(context.Context, string) (map[netip.Addr]bool, error) {
			return map[netip.Addr]bool{netip.MustParseAddr("198.51.100.7"): true, netip.MustParseAddr("198.51.100.8"): true}, nil
		}}
	names := map[string][]netip.Addr{
		"named.test":      {netip.MustParseAddr("10.9.9.9")}, // private, allowed by a name entry
		"a.wild.test":     {netip.MustParseAddr("9.9.9.9")},
		"own.wild.test":   {netip.MustParseAddr("198.51.100.8")}, // this broker, no exact entry
		"me.wild.test":    {netip.MustParseAddr("198.51.100.7")}, // this broker, exact entry on port 9
		"lo.wild.test":    {netip.MustParseAddr("127.0.0.1")},
		"deny.wild.test":  {netip.MustParseAddr("203.0.113.5")},
		"mixed.wild.test": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("9.9.9.8")},
		"priv.wild.test":  {netip.MustParseAddr("10.9.9.8")},        // private, under a wildcard only
		"both.wild.test":  {netip.MustParseAddr("10.9.9.7")},        // private, with an exact entry too
		"cgn.wild.test":   {netip.MustParseAddr("100.64.1.1")},      // shared address space
		"v6.wild.test":    {netip.MustParseAddr("fd00::1")},         // unique local
		"pub6.wild.test":  {netip.MustParseAddr("2001:4860::8888")}, // public
		"net.wild.test":   {netip.MustParseAddr("10.1.2.4")},        // private, with an address entry
	}
	p := &jobProxyPolicy{allow: allow, exit: exit, lookup: func(_ context.Context, h string) ([]netip.Addr, error) {
		// Names are looked up absolute.
		if as, ok := names[strings.TrimSuffix(h, ".")]; ok && strings.HasSuffix(h, ".") {
			return as, nil
		}
		return nil, errors.New("no such host")
	}}
	for _, tc := range []struct {
		host string
		port uint16
		want string // the one address reached, or "" for a refusal
	}{
		{"named.test", 443, "10.9.9.9"},
		{"NAMED.test.", 443, "10.9.9.9"},
		{"named.test", 80, ""},
		{"a.wild.test", 1234, "9.9.9.9"},
		{"wild.test", 1234, ""},
		{"own.wild.test", 9, ""},
		{"me.wild.test", 9, "198.51.100.7"},
		{"me.wild.test", 10, ""},
		{"lo.wild.test", 80, ""},
		{"deny.wild.test", 80, ""},
		{"a.wild.test", 25, ""},
		{"mixed.wild.test", 80, "9.9.9.8"},
		{"priv.wild.test", 80, ""},
		{"both.wild.test", 80, "10.9.9.7"},
		{"cgn.wild.test", 80, ""},
		{"v6.wild.test", 80, ""},
		{"pub6.wild.test", 80, "2001:4860::8888"},
		{"net.wild.test", 22, "10.1.2.4"},
		{"net.wild.test", 23, ""},
		{"192.0.2.10", 443, "192.0.2.10"},
		{"192.0.2.10", 444, ""},
		{"10.1.2.3", 22, "10.1.2.3"},
		{"10.2.2.3", 22, ""},
		{"8.8.8.8", 8443, "8.8.8.8"},
		{"10.2.2.3", 8443, ""},     // not public, and 0.0.0.0/0 is the Internet
		{"198.51.100.8", 8443, ""}, // this broker
		{"198.51.100.7", 9, "198.51.100.7"},
		{"::ffff:192.0.2.10", 443, "192.0.2.10"},
		{"unknown.test", 443, ""},
	} {
		got, err := p.resolve(t.Context(), tc.host, tc.port)
		switch {
		case tc.want == "" && err == nil:
			t.Errorf("%s:%d reached %v, want a refusal", tc.host, tc.port, got)
		case tc.want != "" && err != nil:
			t.Errorf("%s:%d refused: %v", tc.host, tc.port, err)
		case tc.want != "" && (len(got) != 1 || asIPv4(got[0].Addr()).String() != tc.want):
			t.Errorf("%s:%d reached %v, want %s", tc.host, tc.port, got, tc.want)
		}
	}
	// With CCB_JOB_PROXY_WILDCARD_PRIVATE, *.DOMAIN entries reach private
	// addresses; what the exit never lets jobs reach stays refused.
	p.wildcardPrivate = true
	for host, want := range map[string]string{"priv.wild.test": "10.9.9.8", "v6.wild.test": "fd00::1", "lo.wild.test": ""} {
		got, err := p.resolve(t.Context(), host, 80)
		if want == "" && err == nil || want != "" && (err != nil || len(got) != 1 || got[0].Addr().String() != want) {
			t.Errorf("with wildcardPrivate, %s: %v %v", host, got, err)
		}
	}
}

func TestJobProxyTargetForm(t *testing.T) {
	for _, tc := range []struct {
		host string
		port uint16
		want string
	}{
		{"example.org", 443, "vpn+name://example.org:443"},
		{"2001:db8::1", 80, "vpn+name://[2001:db8::1]:80"},
	} {
		if got := jobProxyTarget(tc.host, tc.port); got != tc.want || !isJobTarget(got) || !isJobProxyTarget(got) {
			t.Errorf("jobProxyTarget(%q, %d) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}
	// An exit that carries no job proxy traffic refuses the form.
	s := &Server{cfg: Config{RequestTimeout: time.Second}}
	if _, err := s.connectJobTarget(t.Context(), jobProxyTarget("example.org", 443)); err == nil ||
		!errors.As(err, new(targetRefused)) {
		t.Errorf("an exit with no allow-list: %v", err)
	}
}

// The exit parses a job proxy target a sender chose, and an administrator's
// allow-list; neither may panic, and what the policy lets through is on the
// list.
func FuzzJobProxyTarget(f *testing.F) {
	for _, s := range []string{"vpn+name://example.org:443", "vpn+name://[2001:db8::1]:80", "vpn+name://192.0.2.1:1",
		"vpn+name://*.:1", "vpn+name://a..b:2", "vpn+name://:0", "example.org:443, *.x:*"} {
		f.Add(s)
	}
	allow, err := ParseJobProxyTargets("example.org:443, *.wild.test:*, 192.0.2.0/24:1, [2001:db8::/32]:80")
	if err != nil {
		f.Fatal(err)
	}
	p := &jobProxyPolicy{allow: allow,
		exit: &jobExitPolicy{ownAddresses: func(context.Context, string) (map[netip.Addr]bool, error) { return map[netip.Addr]bool{}, nil }},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
		}}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseJobProxyTargets(s)
		host, portStr, err := net.SplitHostPort(strings.TrimPrefix(s, jobTargetName))
		if err != nil {
			return
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return
		}
		dsts, err := p.resolve(t.Context(), host, uint16(port))
		if err != nil {
			return
		}
		for _, d := range dsts {
			if err := p.checkAddr(t.Context(), d, p.reachFor(strings.ToLower(strings.TrimSuffix(host, ".")), uint16(port))); err != nil {
				t.Errorf("%q reached %v, which the policy refuses: %v", s, d, err)
			}
		}
		name := strings.ToLower(strings.TrimSuffix(host, "."))
		if _, isAddr := netip.ParseAddr(host); isAddr != nil && name != "example.org" && !strings.HasSuffix(name, ".wild.test") {
			t.Errorf("%q: the name %q is not on the list", s, host)
		}
	})
}

// revokingTransport revokes a credential as its connection is made.
type revokingTransport struct {
	outboundTransport
	revoke func()
}

func (t revokingTransport) connect(ctx context.Context, target string, ttl int) (net.Conn, error) {
	c, err := t.outboundTransport.connect(ctx, target, ttl)
	t.revoke()
	return c, err
}

// A credential revoked while its connection is made gets no connection.
func TestJobProxyRevokedDuringConnect(t *testing.T) {
	r := startProxyRig(t, rigOptions{})
	jp := r.inside.jobProxy
	secret := []byte(strings.Repeat("ab", 32))
	_, release, err := jp.registry.Register(secret, "slot1", os.Getuid(), "")
	if err != nil {
		t.Fatal(err)
	}
	jp.out = revokingTransport{outboundTransport: jp.out, revoke: release}
	host, port, _ := net.SplitHostPort(r.echo)
	n, _ := strconv.Atoi(port)
	p, code := jp.Connect(t.Context(), jobproxy.Request{Proto: jobproxy.ProtoSOCKS5, Secret: secret, Host: host, Port: uint16(n)})
	if p != nil || code != jobproxy.CodeBadCredential {
		t.Errorf("Connect: %v %v, want no connection and a bad credential", p, code)
	}
	if n := jp.streams.Load(); n != 0 {
		t.Errorf("%d streams counted after the refusal", n)
	}
}
