package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	htaudit "github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// ownPolicy is a policy for a broker with the given addresses of its own.
func ownPolicy(t *testing.T, allow string, own ...string) *jobExitPolicy {
	t.Helper()
	var ps []netip.Prefix
	if allow != "" {
		var err error
		if ps, err = ParseJobAllowlist(strings.Fields(allow)); err != nil {
			t.Fatal(err)
		}
	}
	mine := map[netip.Addr]bool{}
	for _, a := range own {
		mine[netip.MustParseAddr(a)] = true
	}
	return &jobExitPolicy{allow: ps, ownAddresses: func(context.Context, string) (map[netip.Addr]bool, error) { return mine, nil }}
}

func TestJobExitPolicy(t *testing.T) {
	const own, ownPrivate = "93.184.216.1", "10.0.0.5"
	// Refused whatever the allow-list says.
	never := []string{"127.0.0.1", "127.8.8.8", "0.0.0.0", "0.1.2.3", "169.254.169.254", "169.254.1.1",
		"224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255", "::1", "2001:4860:4860::8888", "fd00::1",
		"fe80::1", "64:ff9b::8.8.8.8", "::ffff:127.0.0.1", "::ffff:169.254.169.254"}
	for _, tc := range []struct {
		name, allow      string
		allowed, refused []string
	}{
		{"default", "",
			[]string{"8.8.8.8", "93.184.216.34", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "::ffff:8.8.8.8"},
			[]string{"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "100.127.255.255",
				"192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "::ffff:10.0.0.1", own, ownPrivate}},
		{"everything", "0.0.0.0/0",
			[]string{"8.8.8.8"},
			[]string{"10.0.0.1", "192.168.1.1", "100.64.0.1", own, ownPrivate}},
		{"a public range", "93.184.216.0/24",
			[]string{"93.184.216.34"},
			[]string{"8.8.8.8", "10.0.0.1", own}},
		{"a private range", "10.0.0.0/8",
			[]string{"10.0.0.1", "10.9.9.9"},
			[]string{"8.8.8.8", "192.168.1.1", ownPrivate}},
		{"a range wider than a private one", "10.0.0.0/7",
			[]string{"11.0.0.1"},
			[]string{"10.0.0.1"}},
		{"the broker itself", "10.0.0.5 93.184.216.1/32",
			[]string{ownPrivate, own},
			[]string{"10.0.0.6", "93.184.216.2"}},
		{"what is never allowed", "127.0.0.0/8 127.0.0.1 169.254.169.254 224.0.0.1 0.0.0.0/0",
			[]string{"8.8.8.8"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ownPolicy(t, tc.allow, own, ownPrivate)
			for _, a := range tc.allowed {
				if err := p.check(t.Context(), netip.AddrPortFrom(netip.MustParseAddr(a), 80)); err != nil {
					t.Errorf("%s: %v", a, err)
				}
			}
			for _, a := range append(tc.refused, never...) {
				if p.check(t.Context(), netip.AddrPortFrom(netip.MustParseAddr(a), 80)) == nil {
					t.Errorf("%s is allowed", a)
				}
			}
		})
	}
}

// Until the broker knows its own addresses it carries nothing; after that, a
// failure to read them again leaves those it knew.
func TestJobExitPolicyOwnAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		own, err := map[netip.Addr]bool(nil), errors.New("no such host")
		p := &jobExitPolicy{ownAddresses: func(context.Context, string) (map[netip.Addr]bool, error) { return own, err }}
		mine := netip.MustParseAddr("93.184.216.1")
		otherPort, minePort := netip.MustParseAddrPort("8.8.8.8:80"), netip.AddrPortFrom(mine, 80)
		if p.check(t.Context(), otherPort) == nil {
			t.Error("allowed before the broker's own addresses are known")
		}
		own, err = map[netip.Addr]bool{mine: true}, nil
		time.Sleep(jobOwnAddressesRetry)
		if e := p.check(t.Context(), otherPort); e != nil {
			t.Error(e)
		}
		if p.check(t.Context(), minePort) == nil {
			t.Error("the broker's own address is allowed")
		}
		own, err = nil, errors.New("no such host")
		time.Sleep(jobOwnAddressesEvery)
		if p.check(t.Context(), minePort) == nil {
			t.Error("the broker's own address is allowed once it cannot be read again")
		}
		if e := p.check(t.Context(), otherPort); e != nil {
			t.Error(e)
		}
	})
}

func TestParseJobPorts(t *testing.T) {
	for in, want := range map[string]string{"25": "[25]", "25 1 65535": "[25 1 65535]", "none": "[]", "NONE": "[]"} {
		if got, err := ParseJobPorts(strings.Fields(in)); err != nil || got == nil || fmt.Sprint(got) != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0", "65536", "-1", "smtp", "25-30", "none 25", "25 none", "25/tcp"} {
		if got, err := ParseJobPorts(strings.Fields(bad)); err == nil {
			t.Errorf("%q is accepted, as %v", bad, got)
		}
	}
}

// A blocked port is refused over TCP and UDP, at addresses the allow-list
// names too, and only to jobs.
func TestJobBlockedPorts(t *testing.T) {
	host := nonLoopbackIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	allow, _ := ParseJobAllowlist([]string{host})
	at := func(port uint16) string {
		return netip.AddrPortFrom(netip.MustParseAddr(host), port).String()
	}
	for _, tc := range []struct {
		name    string
		blocked []uint16
		refused []uint16
		allowed bool // port, where something listens
	}{
		{"default", nil, []uint16{25}, true},
		{"others", []uint16{port, 465}, []uint16{port, 465}, false},
		{"none", []uint16{}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, srv, _ := startAuditServer(t, AuditEvents{}, func(c *Config) {
				c.OutboundProxy, c.VPNExit, c.VPNTargetAllowlist, c.VPNBlockedPorts = true, true, allow, tc.blocked
			})
			for _, p := range tc.refused {
				for _, target := range []string{jobTargetTCP, jobTargetUDP} {
					_, err := srv.outbound.connect(t.Context(), target+at(p), 8)
					if !errors.As(err, new(targetRefused)) || !strings.Contains(err.Error(), "CCB_VPN_BLOCKED_PORTS") {
						t.Errorf("%s%s: %v", target, at(p), err)
					}
				}
			}
			c, err := srv.outbound.connect(t.Context(), jobTargetTCP+at(port), 8)
			if (err == nil) != tc.allowed {
				t.Errorf("to port %d: %v", port, err)
			}
			if err == nil {
				_ = c.Close()
			}
			if tc.blocked != nil { // connecting a UDP socket needs no server
				c, err := srv.outbound.connect(t.Context(), jobTargetUDP+at(25), 8)
				if err != nil {
					t.Errorf("to port 25: %v", err)
				} else {
					_ = c.Close()
				}
			}
			// A daemon's is refused only for want of a server.
			if _, err := srv.outbound.connect(t.Context(), "<"+at(25)+">", 8); err != nil && strings.Contains(err.Error(), "refused by") {
				t.Errorf("a daemon's connection to port 25: %v", err)
			}
		})
	}
}

func TestParseJobAllowlist(t *testing.T) {
	if _, err := ParseJobAllowlist(nil); err == nil {
		t.Error("a list of nothing is accepted")
	}
	got, err := ParseJobAllowlist([]string{"10.1.2.3", "10.1.2.3/8"})
	if err != nil || len(got) != 2 || got[0].String() != "10.1.2.3/32" || got[1].String() != "10.0.0.0/8" {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"*", "example.org", "10.0.0.0/33", "::/0", "10.0.0.1:80", ""} {
		if _, err := ParseJobAllowlist([]string{bad}); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}

// The outbound proxy's own allow-list never matches a job's target, not even
// one that permits everything. A broker that predates job traffic has only
// that check, so it refuses job traffic too.
func TestJobTargetsAreNotDaemonTargets(t *testing.T) {
	srv, err := New(Config{PublicAddress: "127.0.0.1:1", Security: plaintextSec(), OutboundProxy: true,
		OutboundTargetAllowlist: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"vpn+tcp://93.184.216.34:80", "vpn+udp://93.184.216.34:53", jobTargetCheck} {
		if addr, _, err := srv.outboundTargetAllowed(target); err == nil {
			t.Errorf("the outbound proxy would dial %s as %s", target, addr)
		}
		_, err := srv.outbound.connect(t.Context(), target, 8)
		if !errors.As(err, new(targetRefused)) || !strings.Contains(err.Error(), "CCB_VPN_EXIT") {
			t.Errorf("%s at a broker that is not an exit for jobs: %v", target, err)
		}
	}
}

// jobBrokers is a local broker and the exit that is its next hop.
func jobBrokers(t *testing.T, mod func(exit *Config)) (local *Server, exit *Server, localAudit, exitAudit *fakeJournal) {
	t.Helper()
	exitAddr, exit, exitAudit := startAuditServer(t, AuditEvents{Requests: true}, func(c *Config) {
		c.OutboundProxy = true
		c.VPNExit = true
		if mod != nil {
			mod(c)
		}
	})
	_, local, localAudit = startAuditServer(t, AuditEvents{Requests: true}, func(c *Config) {
		c.OutboundNextHop = "<" + exitAddr + ">"
		c.OutboundNextHopSecurity = plaintextSec()
	})
	return local, exit, localAudit, exitAudit
}

func stat(t *testing.T, s *Server, name string) int64 {
	t.Helper()
	ad := classad.New()
	s.PublishStats(ad)
	v, ok := ad.EvaluateAttrInt(name)
	if !ok {
		return -1
	}
	return v
}

func TestJobFlow(t *testing.T) {
	host := nonLoopbackIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	allow, err := ParseJobAllowlist([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	local, exit, localAudit, exitAudit := jobBrokers(t, func(c *Config) { c.VPNTargetAllowlist = allow })
	if got := stat(t, local, "CCBVPNFlows"); got != -1 {
		t.Errorf("a broker with no VPN publishes CCBVPNFlows = %d", got)
	}
	jn := local.JobNetwork()
	if x, err := jn.Check(t.Context()); err != nil || !x.UDP {
		t.Fatalf("Check = %+v, %v", x, err)
	}

	dst := netip.MustParseAddrPort(ln.Addr().String())
	near, far := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- jn.Relay(t.Context(), JobFlow{Network: "tcp", Dst: dst, UID: 1234, Label: "job"},
			func() (net.Conn, error) { return far, nil })
	}()
	_ = near.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := near.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(near, got); err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v", got, err)
	}
	_ = near.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// A destination the exit refuses is refused here, and accept not called.
	refused := netip.MustParseAddrPort("169.254.169.254:80")
	err = jn.Relay(t.Context(), JobFlow{Network: "tcp", Dst: refused}, func() (net.Conn, error) {
		t.Error("accept called for a refused destination")
		return nil, errors.New("refused")
	})
	if err == nil || !strings.Contains(err.Error(), "169.254.169.254") {
		t.Errorf("flow to a link-local address: %v", err)
	}

	for _, s := range []*Server{local, exit} {
		waitFor(t, "both flows to be counted", func() bool { return stat(t, s, "CCBVPNFlows") == 2 })
		if n := stat(t, s, "CCBVPNFlowsFailed"); n != 1 {
			t.Errorf("CCBVPNFlowsFailed = %d, want 1", n)
		}
	}
	e := waitEvents(t, localAudit, recordRequest, 2)[0]
	if e.Outcome != htaudit.OutcomeSuccess || e.Actor != "uid 1234" || detail(e, "Op") != OpJobFlow {
		t.Errorf("local record = %+v", e)
	}
	waitFor(t, "the exit's records", func() bool { return len(exitAudit.of(recordRequest)) >= 3 })
}

func TestJobFlowUDP(t *testing.T) {
	host := nonLoopbackIPv4(t)
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	allow, _ := ParseJobAllowlist([]string{host})
	local, _, _, _ := jobBrokers(t, func(c *Config) { c.VPNTargetAllowlist = allow })
	app, sock := net.Pipe() // the job's datagram socket: a write is a datagram
	go func() {
		_ = local.JobNetwork().Relay(t.Context(), JobFlow{Network: "udp", Dst: netip.MustParseAddrPort(pc.LocalAddr().String())},
			func() (net.Conn, error) { return vpnwire.NewDatagramStream(sock), nil })
	}()
	defer func() { _ = app.Close() }()
	_ = app.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 100)
	for _, d := range []string{"one", "two"} {
		if _, err := app.Write([]byte(d)); err != nil {
			t.Fatal(err)
		}
		if n, err := app.Read(buf); err != nil || string(buf[:n]) != d {
			t.Fatalf("read %q, %v; want %q", buf[:n], err, d)
		}
	}
}

// A broker whose exit does not carry job traffic has no sessions to offer.
func TestJobCheckRefused(t *testing.T) {
	local, _, _, _ := jobBrokers(t, func(c *Config) { c.VPNExit = false })
	if _, err := local.JobNetwork().Check(t.Context()); err == nil || !strings.Contains(err.Error(), "CCB_VPN_EXIT") {
		t.Errorf("Check: %v", err)
	}
}

// Job traffic goes by its own allow-list and a daemon's by the other: neither
// list opens anything to the other kind.
func TestJobPolicySeparate(t *testing.T) {
	host := nonLoopbackIPv4(t)
	served := make(chan struct{}, 1)
	target, stop := startCedarDialTarget(t, host, served)
	defer stop()
	allow, _ := ParseJobAllowlist([]string{host})

	addr, srv, _ := startAuditServer(t, AuditEvents{}, func(c *Config) {
		c.OutboundProxy, c.VPNExit = true, true
		c.OutboundTargetAllowlist = []string{"203.0.113.1"}
		c.VPNTargetAllowlist = allow
	})
	if c, err := srv.outbound.connect(t.Context(), jobTargetTCP+target, 8); err != nil {
		t.Errorf("a job's flow its list allows: %v", err)
	} else {
		_ = c.Close()
	}
	if err := outboundDCNop(t.Context(), addr, "<"+target+">"); err == nil {
		t.Error("the jobs' allow-list let a daemon through")
	}

	addr, srv, _ = startAuditServer(t, AuditEvents{}, func(c *Config) {
		c.OutboundProxy, c.VPNExit = true, true
		c.OutboundTargetAllowlist = []string{host}
	})
	if _, err := srv.outbound.connect(t.Context(), jobTargetTCP+target, 8); err == nil {
		t.Error("the daemons' allow-list let a job through")
	}
	if err := outboundDCNop(t.Context(), addr, "<"+target+">"); err != nil {
		t.Errorf("a daemon its list allows: %v", err)
	}
}

func TestVPNExitNeedsOutboundProxy(t *testing.T) {
	if _, err := New(Config{PublicAddress: "127.0.0.1:1", Security: plaintextSec(), VPNExit: true}); err == nil {
		t.Error("New accepts VPNExit without OutboundProxy")
	}
}
