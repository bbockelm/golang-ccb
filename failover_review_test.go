package ccbserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/bbockelm/golang-ccb/transport/sshcarrier"
)

// --- outbound next-hop selection --------------------------------------------

// fakeHop is an outboundTransport whose connect is a test function.
type fakeHop func(ctx context.Context) (net.Conn, error)

func (f fakeHop) connect(ctx context.Context, _ string, _ int) (net.Conn, error) { return f(ctx) }
func (f fakeHop) describe() string                                               { return "fake" }

func allUp(string) bool { return true }

// hungHop never answers; it closes cancelled once its attempt is cancelled.
func hungHop(cancelled chan<- struct{}) fakeHop {
	return func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	}
}

func okHop(conn net.Conn) fakeHop {
	return func(context.Context) (net.Conn, error) { return conn, nil }
}

func firstHop(m *multiHopTransport) string { return m.order()[0].broker }

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s was never cancelled", what)
	}
}

// A hop that hangs is overtaken by the next one after the stagger, its attempt
// is cancelled, and it is tried last until its cooldown ends.
func TestMultiHopHungHopIsOvertaken(t *testing.T) {
	cancelled := make(chan struct{})
	conn, peer := net.Pipe()
	defer peer.Close()
	m := newMultiHopTransport([]hopTransport{
		{broker: "a", t: hungHop(cancelled)},
		{broker: "b", t: okHop(conn)},
	}, allUp, 20*time.Millisecond, time.Hour, 0)

	// No deadline: only connect itself may cancel the hung attempt.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got, err := m.connect(ctx, "<t>", 8)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if got != conn {
		t.Fatal("connect returned a pipe that is not the healthy hop's")
	}
	waitClosed(t, cancelled, "the hung hop's attempt")
	if h := firstHop(m); h != "b" {
		t.Fatalf("after hop a hung, %s is tried first; want b", h)
	}
}

// A hop that fails moves the request on at once, without waiting out the
// stagger. A refusal from the hop leaves it in place; a failure to reach it
// demotes it.
func TestMultiHopFailureMovesOnAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		demoted bool
	}{
		{"refused by the hop", fmt.Errorf("next-hop a: ccb: broker a failed outbound connect to <t>: target host not permitted"), false},
		{"hop unreachable", fmt.Errorf("next-hop a: dial tcp: connection refused"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer peer.Close()
			m := newMultiHopTransport([]hopTransport{
				{broker: "a", t: fakeHop(func(context.Context) (net.Conn, error) { return nil, tc.err })},
				{broker: "b", t: okHop(conn)},
			}, allUp, time.Hour, time.Hour, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := m.connect(ctx, "<t>", 8); err != nil {
				t.Fatalf("connect: %v", err)
			}
			want := "a"
			if tc.demoted {
				want = "b"
			}
			if h := firstHop(m); h != want {
				t.Fatalf("after %q, %s is tried first; want %s", tc.err, h, want)
			}
		})
	}
}

// An attempt that produces a pipe after another hop has won has that pipe
// closed: nothing is relayed for a request that has already been answered.
func TestMultiHopLatePipeIsClosed(t *testing.T) {
	release := make(chan struct{})
	lateConn, latePeer := net.Pipe()
	defer latePeer.Close()
	slow := fakeHop(func(context.Context) (net.Conn, error) {
		<-release // answers late, whatever its context says
		return lateConn, nil
	})
	conn, peer := net.Pipe()
	defer peer.Close()
	m := newMultiHopTransport([]hopTransport{
		{broker: "a", t: slow},
		{broker: "b", t: okHop(conn)},
	}, allUp, 20*time.Millisecond, time.Hour, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if got, err := m.connect(ctx, "<t>", 8); err != nil || got != conn {
		t.Fatalf("connect = %v, %v; want the healthy hop's pipe", got, err)
	}
	close(release)
	_ = latePeer.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := latePeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("the late pipe was left open (read: %v)", err)
	}
	if h := firstHop(m); h != "b" {
		t.Fatalf("hop a was overtaken but %s is tried first", h)
	}
}

// When no hop answers in time the request fails at the deadline, every
// attempt is cancelled, and every hop is demoted.
func TestMultiHopAllHungTimesOut(t *testing.T) {
	ca, cb := make(chan struct{}), make(chan struct{})
	m := newMultiHopTransport([]hopTransport{
		{broker: "a", t: hungHop(ca)},
		{broker: "b", t: hungHop(cb)},
	}, allUp, 20*time.Millisecond, time.Hour, 200*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := m.connect(ctx, "<t>", 8)
	if err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("connect error %v, want a deadline", err)
	}
	waitClosed(t, ca, "hop a's attempt")
	waitClosed(t, cb, "hop b's attempt")
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range []string{"a", "b"} {
		if !now.Before(m.demoted[h]) {
			t.Errorf("hop %s timed out but is not demoted", h)
		}
	}
}

// freezer is a TCP forwarder in front of a broker. Once frozen, connections
// already forwarded keep working (the inside broker's registration stays up)
// while new ones are accepted and never answered.
type freezer struct {
	ln     net.Listener
	frozen atomic.Bool
	held   atomic.Int32 // connections accepted while frozen
	mu     sync.Mutex
	conns  []net.Conn
}

func startFreezer(t *testing.T, listen, target string) *freezer {
	t.Helper()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	f := &freezer{ln: ln}
	t.Cleanup(func() {
		_ = ln.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			if target == "" || f.frozen.Load() {
				f.held.Add(1)
				continue // hold it, say nothing
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			f.mu.Lock()
			f.conns = append(f.conns, up)
			f.mu.Unlock()
			go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
			go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
		}
	}()
	return f
}

func (f *freezer) addr() string { return f.ln.Addr().String() }

// TestTunnelFailoverHungHop: next hop A is registered but hung -- it accepts
// new connections and never answers. An outbound request still reaches the
// target through B well inside the requester's deadline, and A is tried last
// afterwards. Scaled 10x down from the defaults: RequestTimeout 6s (60s), the
// stagger 200ms (2s), the requester's wait 2s (HTCondor's 20s).
func TestTunnelFailoverHungHop(t *testing.T) {
	checkNoLeaks(t)
	targetIP := nonLoopbackIPv4(t)
	served := make(chan struct{}, 4)
	targetAddr, stopTgt := startCedarDialTarget(t, targetIP, served)
	defer stopTgt()
	allow := func(c *Config) {
		c.OutboundProxy = true
		c.OutboundTargetAllowlist = []string{targetIP + "/32"}
	}
	a := startKillableBroker(t, "127.0.0.1:0", allow)
	b := startKillableBroker(t, "127.0.0.1:0", allow)
	fa := startFreezer(t, "127.0.0.1:0", a.addr)

	hops := []string{fa.addr(), b.addr}
	insideAddr, inside := startMultiInside(t, hops, func(c *Config) {
		c.OutboundProxy = true
		c.OutboundNextHops = hops
		c.OutboundNextHopSecurity = plaintextSec()
		c.RequestTimeout = 6 * time.Second
		c.outboundHopStagger = 200 * time.Millisecond
	})
	waitReady(t, inside, "inside")

	fa.frozen.Store(true)
	if st := hopState(inside, 0).State; st != UpstreamRegistered {
		t.Fatalf("precondition: hop A is %s, want registered", st)
	}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		start := time.Now()
		err := outboundDCNop(ctx, insideAddr, "<"+targetAddr+">")
		cancel()
		if err != nil {
			t.Fatalf("request %d failed after %v although next hop B is healthy: %v", i+1, time.Since(start).Round(time.Millisecond), err)
		}
		<-served
		if i == 0 && fa.held.Load() == 0 {
			t.Fatal("precondition: the first request never tried hop A")
		}
		if h := firstHop(inside.outbound.(*multiHopTransport)); h != b.addr {
			t.Fatalf("after hop A hung, %s is tried first; want B (%s)", h, b.addr)
		}
	}
}

// TestTunnelOutboundSkipsDownHop: a next hop whose upstream registration is
// down is tried after the ones that are up. Here A's address accepts and
// never answers, and the stagger is long, so a request that tried A first
// would miss its deadline.
func TestTunnelOutboundSkipsDownHop(t *testing.T) {
	checkNoLeaks(t)
	targetIP := nonLoopbackIPv4(t)
	served := make(chan struct{}, 1)
	targetAddr, stopTgt := startCedarDialTarget(t, targetIP, served)
	defer stopTgt()
	allow := func(c *Config) {
		c.OutboundProxy = true
		c.OutboundTargetAllowlist = []string{targetIP + "/32"}
	}
	a := startKillableBroker(t, "127.0.0.1:0", allow)
	b := startKillableBroker(t, "127.0.0.1:0", allow)
	hops := []string{a.addr, b.addr}
	insideAddr, inside := startMultiInside(t, hops, func(c *Config) {
		c.OutboundProxy = true
		c.OutboundNextHops = hops
		c.OutboundNextHopSecurity = plaintextSec()
		c.outboundHopStagger = time.Hour
	})
	waitReady(t, inside, "inside")

	a.kill()
	startFreezer(t, a.addr, "") // A's address now swallows connections
	eventually(t, "the inside CCB to notice upstream A is gone", func() bool {
		return hopState(inside, 0).State == UpstreamDisconnected
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := outboundDCNop(ctx, insideAddr, "<"+targetAddr+">"); err != nil {
		t.Fatalf("outbound with hop A down and hung: %v", err)
	}
	<-served
}

// --- CCB_GET_TUNNEL_ADDRESS ---------------------------------------------------

// CCB_GET_TUNNEL_ADDRESS answers only once the broker is tunnel-ready, as
// registrations and the ready file do.
func TestGetTunnelAddressWaitsForReady(t *testing.T) {
	checkNoLeaks(t)
	a := startKillableBroker(t, "127.0.0.1:0", nil)
	b := startKillableBroker(t, "127.0.0.1:0", nil)
	b.kill()

	readyFile := filepath.Join(t.TempDir(), "ready")
	insideAddr, inside := startMultiInside(t, []string{a.addr, b.addr}, func(c *Config) {
		c.Upstream.SettleTime = time.Hour
		c.Upstream.ReadyFile = readyFile
	})
	eventually(t, "upstream A to register", func() bool { return len(inside.TunnelContacts()) == 1 })
	if _, err := os.Stat(readyFile); err == nil {
		t.Fatal("precondition: ready file already written")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got, err := ccb.GetTunnelAddress(ctx, insideAddr, plaintextSec(), "MASTER"); err == nil {
		t.Fatalf("CCB_GET_TUNNEL_ADDRESS answered %q before the broker was tunnel-ready", got)
	}

	b.start()
	waitReady(t, inside, "inside")
	got, err := ccb.GetTunnelAddress(ctx, insideAddr, plaintextSec(), "MASTER")
	if err != nil {
		t.Fatalf("CCB_GET_TUNNEL_ADDRESS once ready: %v", err)
	}
	if n := len(strings.Fields(got)); n != 2 {
		t.Fatalf("CCB_GET_TUNNEL_ADDRESS answered %q, want two contacts", got)
	}
}

// --- carriers that need an operator -----------------------------------------

// kbdOnlySSHServer accepts TCP and demands keyboard-interactive auth, which
// an inside broker with no operator attached cannot answer: its carrier parks.
func kbdOnlySSHServer(t *testing.T) (addr string, hostLine string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, chal ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			if _, err := chal("", "Two-factor required", []string{"Verification code:"}, []bool{false}); err != nil {
				return nil, err
			}
			return nil, errors.New("bad code")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer nc.Close()
				_, _, _, _ = ssh.NewServerConn(nc, cfg)
			}()
		}
	}()
	addr = ln.Addr().String()
	return addr, knownhosts.Line([]string{knownhosts.Normalize(addr)}, sshPub)
}

// countingListener counts TCP connections: whether a carrier even tried.
func countingListener(t *testing.T) (addr string, n *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	n = &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	return ln.Addr().String(), n
}

// One ssh:// next hop parked for an operator does not stop another from
// dialing.
func TestParkedSSHHopDoesNotBlockAnother(t *testing.T) {
	addr1, line1 := kbdOnlySSHServer(t)
	addr2, tries2 := countingListener(t)

	srv, err := New(Config{
		PublicAddress:           "127.0.0.1:9618",
		Security:                plaintextSec(),
		OutboundNextHops:        []string{"ssh://u@" + addr1, "ssh://u@" + addr2},
		OutboundNextHopSecurity: plaintextSec(),
		CarrierSSH: SSHCarrierConfig{
			HostKeys: []string{line1},
			Command:  "htc-ccb -carrier-stdio",
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() {
		for _, cc := range srv.hopCarriers {
			cc.close()
		}
	}()
	if len(srv.hopCarriers) != 2 {
		t.Fatalf("%d carriers, want 2", len(srv.hopCarriers))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = srv.hopCarriers[0].dial(ctx, "")
	if _, parked := srv.hopCarriers[0].gate.Parked(); !parked {
		t.Fatalf("precondition: carrier 1 did not park (err %v)", err)
	}
	_, err = srv.hopCarriers[1].dial(ctx, "")
	if err != nil && strings.Contains(err.Error(), "waiting for an operator") {
		t.Fatalf("carrier 2 refused to dial because carrier 1 is waiting for an operator: %v", err)
	}
	if tries2.Load() == 0 {
		t.Fatalf("carrier 2 never connected to %s (err %v)", addr2, err)
	}
}

// An operator who attaches releases every parked carrier, and the question
// they are handed names the carrier asking.
func TestConsoleNamesTheCarrierAndReleasesEveryGate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	kh := t.TempDir() + "/known_hosts"
	if err := writeFile(kh, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PublicAddress:           ln.Addr().String(),
		Security:                plaintextSec(),
		OperatorWait:            10 * time.Second,
		OutboundNextHops:        []string{"ssh://login1.cluster.edu", "ssh://login2.cluster.edu"},
		OutboundNextHopSecurity: plaintextSec(),
		CarrierSSH:              SSHCarrierConfig{KnownHosts: []string{kh}, StageBinary: "/nonexistent/htc-ccb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })

	for _, cc := range srv.hopCarriers {
		cc.gate.Park(sshcarrier.ErrNoOperator)
	}
	asker := srv.hopCarriers[1]
	go func() {
		pctx, pcancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer pcancel()
		for !srv.console.anyAttached() && pctx.Err() == nil {
			runtime.Gosched()
		}
		_, _ = asker.prompter.Prompt(pctx, sshcarrier.Challenge{
			Addr:      "login2.cluster.edu:22",
			Questions: []sshcarrier.Question{{Prompt: "Verification code:"}},
		})
	}()

	var seen OperatorChallenge
	fctx, fcancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer fcancel()
	if err := FinishLogin(fctx, ln.Addr().String(), plaintextSec(), func(c OperatorChallenge) ([]string, error) {
		seen = c
		return []string{"424242"}, nil
	}); err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if seen.Carrier != asker.describe() {
		t.Errorf("the challenge names carrier %q, want %q", seen.Carrier, asker.describe())
	}
	for _, cc := range srv.hopCarriers {
		if _, parked := cc.gate.Parked(); parked {
			t.Errorf("carrier %s is still parked after an operator attached", cc.describe())
		}
	}
}

// --- configuration -------------------------------------------------------------

// A single fs: next hop keeps its whole path, spaces and commas included, and
// New refuses an entry that is not a broker address.
func TestNextHopValidation(t *testing.T) {
	for _, v := range []string{"fs:/gpfs/My Project/ccb-tunnel", "fs:/gpfs/pool,shared/ccb-tunnel"} {
		if got := SplitNextHops(v); len(got) != 1 || got[0] != v {
			t.Errorf("SplitNextHops(%q) = %q, want the one hop", v, got)
		}
	}
	for _, hops := range [][]string{
		{"fs:" + t.TempDir(), "Project/ccb-tunnel"},
		{"ccb.example.org"},
		{"ccb.example.org:http"},
		{"<garbage"},
	} {
		srv, err := New(Config{
			PublicAddress:           "127.0.0.1:9618",
			Security:                plaintextSec(),
			OutboundNextHops:        hops,
			OutboundNextHopSecurity: plaintextSec(),
		})
		if err == nil {
			for _, cc := range srv.hopCarriers {
				cc.close()
			}
			t.Errorf("New accepted next hops %q", hops)
		}
	}
	for _, hops := range [][]string{
		{"ccb.example.org:9618", "<192.0.2.1:9618?addrs=192.0.2.1-9618>", "[2001:db8::1]:9618"},
	} {
		if _, err := New(Config{
			PublicAddress:           "127.0.0.1:9618",
			Security:                plaintextSec(),
			OutboundNextHops:        hops,
			OutboundNextHopSecurity: plaintextSec(),
		}); err != nil {
			t.Errorf("New refused next hops %q: %v", hops, err)
		}
	}
}

// New closes the carriers it built when it then fails.
func TestNewClosesCarriersOnError(t *testing.T) {
	d1, d2 := t.TempDir(), t.TempDir()
	pipe, peer := net.Pipe()
	defer pipe.Close()
	defer peer.Close()
	for _, cfg := range []Config{
		{ // a duplicate upstream
			Upstream: &UpstreamConfig{BrokerAddrs: []string{"fs:" + d1, "fs:" + d2, "fs:" + d1 + " "}, Security: plaintextSec()},
		},
		{ // next hops without security
			OutboundNextHops: []string{"fs:" + d1, "fs:" + d2},
		},
		{ // stdio: in both roles
			OutboundNextHops:        []string{"fs:" + d1, "stdio:"},
			OutboundNextHopSecurity: plaintextSec(),
			CarrierListen:           "stdio:",
			CarrierPipe:             pipe,
		},
	} {
		cfg.PublicAddress = "127.0.0.1:9618"
		cfg.Security = plaintextSec()
		base := runtime.NumGoroutine()
		for i := 0; i < 20; i++ {
			if _, err := New(cfg); err == nil {
				t.Fatalf("precondition: New accepted %+v", cfg)
			}
		}
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine()-base >= 20 {
			if time.Now().After(deadline) {
				t.Fatalf("%d goroutines left behind by 20 failed New calls", runtime.NumGoroutine()-base)
			}
			runtime.Gosched()
		}
	}
}

// --- carrier checks ------------------------------------------------------------

// Each carrier's check has its own deadline: a dead carrier listed first does
// not use up the time of a healthy one after it.
func TestCarrierChecksAreIndependent(t *testing.T) {
	checkNoLeaks(t)
	dead, live := t.TempDir(), t.TempDir()
	startKillableBroker(t, "127.0.0.1:0", func(c *Config) { c.CarrierListen = "fs:" + live })
	_, inside := startMultiInside(t, []string{"fs:" + dead, "fs:" + live}, func(c *Config) {
		c.Upstream.SettleTime = 200 * time.Millisecond
	})
	waitReady(t, inside, "inside")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	res := inside.CheckCarriers(ctx)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the checks took %v with a 3s deadline", d.Round(time.Second))
	}
	if len(res) != 2 {
		t.Fatalf("%d results, want 2", len(res))
	}
	if res[0].Err() == nil {
		t.Errorf("the dead carrier %s passed its check", res[0].URL)
	}
	if err := res[1].Err(); err != nil {
		t.Errorf("the live carrier %s failed its check: %v", res[1].URL, err)
	}
}
